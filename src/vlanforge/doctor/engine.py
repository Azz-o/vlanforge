"""Network Doctor: trace Packet Tracer topologies, pinpoint faults, and build IOS fixes."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Literal

from vlanforge.doctor.ios_parser import ParsedDeviceState, ParsedInterface, parse_ios_config
from vlanforge.importer.xml_parser import ImportedDevice, ImportedLink, ImportedTopology

SymptomType = Literal["full_audit", "ping_failure", "trunk_issue", "mgmt_unreachable"]
FindingSeverity = Literal["CRITICAL", "WARNING"]


@dataclass(frozen=True)
class DeviceCliFix:
    """Minimal Cisco IOS remediation block for one network device."""

    device: str
    commands: tuple[str, ...]
    patch_kind: str
    patch_params: dict[str, str]


@dataclass(frozen=True)
class HostIpFix:
    """Recommended IP configuration fix for a Packet Tracer end host (PC)."""

    host: str
    ip_address: str
    subnet_mask: str
    gateway: str
    reason: str


@dataclass(frozen=True)
class DiagnosticFinding:
    """A single root-cause finding discovered by Network Doctor."""

    code: str
    severity: FindingSeverity
    device: str
    title: str
    explanation: str
    how_to_fix: str
    cli_fixes: tuple[DeviceCliFix, ...] = ()
    host_fix: HostIpFix | None = None


@dataclass(frozen=True)
class TraceHop:
    """One hop in an end-to-end packet trace (used for ping failure diagnosis)."""

    device: str
    detail: str
    status: Literal["OK", "FAIL", "WARN"]


@dataclass(frozen=True)
class DiagnosisReport:
    """Complete troubleshooting output: findings, path trace, and grouped remediations."""

    symptom: SymptomType
    source_host: str | None
    target_host: str | None
    findings: tuple[DiagnosticFinding, ...]
    trace: tuple[TraceHop, ...]
    remediation_by_device: dict[str, str]
    host_fixes: tuple[HostIpFix, ...]
    hosts_available: tuple[str, ...]
    devices_inspected: int

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "CRITICAL")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "WARNING")

    @property
    def healthy(self) -> bool:
        return self.critical_count == 0


def _get_iface(state: ParsedDeviceState, port: str) -> ParsedInterface:
    iface = state.interfaces.get(port)
    if iface is not None:
        return iface
    mode: Literal["routed", "dynamic"] = "routed" if state.role == "router" else "dynamic"
    return ParsedInterface(name=port, mode=mode)


def _trunk_allows(iface: ParsedInterface, vlan_id: int) -> bool:
    if iface.allowed_vlans is None:
        return True
    return vlan_id in iface.allowed_vlans


def _router_subifs_by_vlan(
    states: dict[str, ParsedDeviceState],
) -> dict[int, tuple[str, ParsedInterface]]:
    """Map VLAN ID -> (router_name, subinterface) for all configured ROAS subinterfaces."""
    mapping: dict[int, tuple[str, ParsedInterface]] = {}
    for name, st in states.items():
        if st.role != "router":
            continue
        for iface in st.interfaces.values():
            if iface.encapsulation_vlan is not None:
                mapping[iface.encapsulation_vlan] = (name, iface)
    return mapping


def _find_physical_path(
    start: str,
    goal: str,
    links: tuple[ImportedLink, ...],
) -> list[tuple[str, str, str, str]] | None:
    """BFS physical cable path returning [(dev_a, port_a, dev_b, port_b), ...]."""
    adj: dict[str, list[tuple[str, str, str]]] = {}
    for link in links:
        adj.setdefault(link.device_a, []).append((link.device_b, link.port_a, link.port_b))
        adj.setdefault(link.device_b, []).append((link.device_a, link.port_b, link.port_a))

    visited: set[str] = {start}
    queue: deque[tuple[str, list[tuple[str, str, str, str]]]] = deque([(start, [])])
    while queue:
        curr, path = queue.popleft()
        if curr == goal:
            return path
        for nxt, p_curr, p_nxt in adj.get(curr, ()):
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*path, (curr, p_curr, nxt, p_nxt)]))
    return None


def _check_inter_device_links(
    links: tuple[ImportedLink, ...],
    states: dict[str, ParsedDeviceState],
) -> list[DiagnosticFinding]:
    """Audit all switch-switch and switch-router trunk links."""
    findings: list[DiagnosticFinding] = []

    for link in links:
        st_a = states.get(link.device_a)
        st_b = states.get(link.device_b)
        if st_a is None or st_b is None:
            continue
        if st_a.role not in {"router", "switch"} or st_b.role not in {"router", "switch"}:
            continue

        if_a = _get_iface(st_a, link.port_a)
        if_b = _get_iface(st_b, link.port_b)

        # DOC-001: Administratively shutdown link endpoints
        for st, port, iface in ((st_a, link.port_a, if_a), (st_b, link.port_b, if_b)):
            if iface.shutdown:
                findings.append(
                    DiagnosticFinding(
                        code="DOC-001",
                        severity="CRITICAL",
                        device=st.name,
                        title=f"Interface {st.name}:{port} is administratively shutdown",
                        explanation=(
                            f"The uplink {st.name}:{port} connected to "
                            f"{link.device_b if st.name == link.device_a else link.device_a} "
                            "is shut down, dropping all traffic across this cable."
                        ),
                        how_to_fix=f"Bring {port} up with 'no shutdown'.",
                        cli_fixes=(
                            DeviceCliFix(
                                device=st.name,
                                commands=(f"interface {port}", " no shutdown", "exit"),
                                patch_kind="no_shutdown",
                                patch_params={"interface": port},
                            ),
                        ),
                    )
                )

        # Switch <-> Switch trunk checks
        if st_a.role == "switch" and st_b.role == "switch":
            if if_a.mode != "trunk" or if_b.mode != "trunk":
                bad_sides: list[tuple[ParsedDeviceState, str, ParsedInterface]] = []
                if if_a.mode != "trunk":
                    bad_sides.append((st_a, link.port_a, if_a))
                if if_b.mode != "trunk":
                    bad_sides.append((st_b, link.port_b, if_b))
                fixes = tuple(
                    DeviceCliFix(
                        device=st.name,
                        commands=(
                            f"interface {port}",
                            " switchport mode trunk",
                            " no shutdown",
                            "exit",
                        ),
                        patch_kind="set_trunk",
                        patch_params={"interface": port},
                    )
                    for st, port, _ in bad_sides
                )
                findings.append(
                    DiagnosticFinding(
                        code="DOC-002",
                        severity="CRITICAL",
                        device=f"{st_a.name} <-> {st_b.name}",
                        title=(
                            f"Trunk mode mismatch on {st_a.name}:{link.port_a} ({if_a.mode}) "
                            f"<-> {st_b.name}:{link.port_b} ({if_b.mode})"
                        ),
                        explanation=(
                            "Inter-switch links carrying multiple VLANs must be configured as "
                            "802.1Q trunks on both ends; otherwise VLAN tags are stripped or "
                            "dropped."
                        ),
                        how_to_fix="Set 'switchport mode trunk' on both switch uplink ports.",
                        cli_fixes=fixes,
                    )
                )
            else:
                # Native VLAN mismatch
                if if_a.native_vlan != if_b.native_vlan:
                    target_native = (
                        if_a.native_vlan if if_a.native_vlan != 1 else if_b.native_vlan
                    )
                    fix_sw, fix_port = (
                        (st_b.name, link.port_b)
                        if if_b.native_vlan != target_native
                        else (st_a.name, link.port_a)
                    )
                    findings.append(
                        DiagnosticFinding(
                            code="DOC-003",
                            severity="CRITICAL",
                            device=f"{st_a.name} <-> {st_b.name}",
                            title=(
                                f"Native VLAN mismatch: {st_a.name}:{link.port_a} uses VLAN "
                                f"{if_a.native_vlan}, {st_b.name}:{link.port_b} uses VLAN "
                                f"{if_b.native_vlan}"
                            ),
                            explanation=(
                                "Mismatched native VLANs cause untagged frames to cross into the "
                                "wrong broadcast domain and trigger CDP/STP blocking."
                            ),
                            how_to_fix=(
                                f"Align both ends to native VLAN {target_native} "
                                f"on {fix_sw}:{fix_port}."
                            ),
                            cli_fixes=(
                                DeviceCliFix(
                                    device=fix_sw,
                                    commands=(
                                        f"interface {fix_port}",
                                        f" switchport trunk native vlan {target_native}",
                                        "exit",
                                    ),
                                    patch_kind="set_native_vlan",
                                    patch_params={
                                        "interface": fix_port,
                                        "vlan": str(target_native),
                                    },
                                ),
                            ),
                        )
                    )

                # Allowed VLAN asymmetry
                if if_a.allowed_vlans is not None or if_b.allowed_vlans is not None:
                    if if_a.allowed_vlans is not None and if_b.allowed_vlans is not None:
                        only_a = sorted(if_a.allowed_vlans - if_b.allowed_vlans)
                        only_b = sorted(if_b.allowed_vlans - if_a.allowed_vlans)
                        if only_a or only_b:
                            fixes_list: list[DeviceCliFix] = []
                            if only_a:
                                v_csv = ",".join(str(v) for v in only_a)
                                fixes_list.append(
                                    DeviceCliFix(
                                        device=st_b.name,
                                        commands=(
                                            f"interface {link.port_b}",
                                            f" switchport trunk allowed vlan add {v_csv}",
                                            "exit",
                                        ),
                                        patch_kind="add_allowed_vlan",
                                        patch_params={"interface": link.port_b, "vlans": v_csv},
                                    )
                                )
                            if only_b:
                                v_csv = ",".join(str(v) for v in only_b)
                                fixes_list.append(
                                    DeviceCliFix(
                                        device=st_a.name,
                                        commands=(
                                            f"interface {link.port_a}",
                                            f" switchport trunk allowed vlan add {v_csv}",
                                            "exit",
                                        ),
                                        patch_kind="add_allowed_vlan",
                                        patch_params={"interface": link.port_a, "vlans": v_csv},
                                    )
                                )
                            findings.append(
                                DiagnosticFinding(
                                    code="DOC-004",
                                    severity="CRITICAL",
                                    device=f"{st_a.name} <-> {st_b.name}",
                                    title=(
                                        f"Allowed VLAN mismatch between {st_a.name}:{link.port_a} "
                                        f"and {st_b.name}:{link.port_b}"
                                    ),
                                    explanation=(
                                        f"{st_a.name} allows {sorted(if_a.allowed_vlans)}, while "
                                        f"{st_b.name} allows {sorted(if_b.allowed_vlans)}. "
                                        "Traffic for unmatched VLANs is dropped on the trunk."
                                    ),
                                    how_to_fix=(
                                        "Add the missing VLAN IDs to the trunk allowed list."
                                    ),
                                    cli_fixes=tuple(fixes_list),
                                )
                            )

            # VTP domain mismatch warning
            if (
                st_a.vtp_domain
                and st_b.vtp_domain
                and st_a.vtp_domain != st_b.vtp_domain
                and st_a.vtp_mode != "transparent"
                and st_b.vtp_mode != "transparent"
            ):
                findings.append(
                    DiagnosticFinding(
                        code="DOC-010",
                        severity="WARNING",
                        device=f"{st_a.name} <-> {st_b.name}",
                        title=(
                            f"VTP domain mismatch: {st_a.name} ('{st_a.vtp_domain}') vs "
                            f"{st_b.name} ('{st_b.vtp_domain}')"
                        ),
                        explanation=(
                            "Switches in different VTP domains will not synchronize VLAN "
                            "databases over trunks."
                        ),
                        how_to_fix=(
                            f"Set both switches to the same VTP domain ('{st_a.vtp_domain}')."
                        ),
                        cli_fixes=(
                            DeviceCliFix(
                                device=st_b.name,
                                commands=(f"vtp domain {st_a.vtp_domain}",),
                                patch_kind="vtp_domain",
                                patch_params={"domain": st_a.vtp_domain},
                            ),
                        ),
                    )
                )

        # Switch <-> Router ROAS link checks
        elif {st_a.role, st_b.role} == {"switch", "router"}:
            sw_st, sw_port, sw_if, rtr_st, rtr_port = (
                (st_a, link.port_a, if_a, st_b, link.port_b)
                if st_a.role == "switch"
                else (st_b, link.port_b, if_b, st_a, link.port_a)
            )
            rtr_subifs = [
                iface
                for iface in rtr_st.interfaces.values()
                if iface.parent_port == rtr_port and iface.encapsulation_vlan is not None
            ]
            if rtr_subifs and sw_if.mode != "trunk":
                findings.append(
                    DiagnosticFinding(
                        code="DOC-002",
                        severity="CRITICAL",
                        device=sw_st.name,
                        title=(
                            f"Router uplink {sw_st.name}:{sw_port} is '{sw_if.mode}', "
                            "not an 802.1Q trunk"
                        ),
                        explanation=(
                            f"Router {rtr_st.name}:{rtr_port} has {len(rtr_subifs)} 802.1Q "
                            f"subinterface(s), but {sw_st.name}:{sw_port} is not trunking."
                        ),
                        how_to_fix=f"Configure {sw_st.name}:{sw_port} as 'switchport mode trunk'.",
                        cli_fixes=(
                            DeviceCliFix(
                                device=sw_st.name,
                                commands=(
                                    f"interface {sw_port}",
                                    " switchport mode trunk",
                                    " no shutdown",
                                    "exit",
                                ),
                                patch_kind="set_trunk",
                                patch_params={"interface": sw_port},
                            ),
                        ),
                    )
                )

            # Check native VLAN alignment between router native subinterface and switch trunk
            rtr_native_sub = next((s for s in rtr_subifs if s.encapsulation_native), None)
            if (
                sw_if.mode == "trunk"
                and rtr_native_sub is not None
                and rtr_native_sub.encapsulation_vlan != sw_if.native_vlan
            ):
                target_nat = rtr_native_sub.encapsulation_vlan
                assert target_nat is not None
                findings.append(
                    DiagnosticFinding(
                        code="DOC-003",
                        severity="CRITICAL",
                        device=sw_st.name,
                        title=(
                            f"Native VLAN mismatch on router uplink: {rtr_st.name} uses native "
                            f"VLAN {target_nat}, {sw_st.name}:{sw_port} uses VLAN "
                            f"{sw_if.native_vlan}"
                        ),
                        explanation=(
                            "Switch trunk native VLAN does not match the router's "
                            "'encapsulation dot1Q <id> native' subinterface."
                        ),
                        how_to_fix=f"Set native VLAN {target_nat} on {sw_st.name}:{sw_port}.",
                        cli_fixes=(
                            DeviceCliFix(
                                device=sw_st.name,
                                commands=(
                                    f"interface {sw_port}",
                                    f" switchport trunk native vlan {target_nat}",
                                    "exit",
                                ),
                                patch_kind="set_native_vlan",
                                patch_params={"interface": sw_port, "vlan": str(target_nat)},
                            ),
                        ),
                    )
                )

            # Check if router subinterfaces are blocked on the switch uplink's allowed list
            if sw_if.mode == "trunk" and sw_if.allowed_vlans is not None:
                missing_on_uplink = sorted(
                    {
                        s.encapsulation_vlan
                        for s in rtr_subifs
                        if s.encapsulation_vlan is not None
                        and s.ip_address is not None
                        and s.encapsulation_vlan not in sw_if.allowed_vlans
                    }
                )
                if missing_on_uplink:
                    v_csv = ",".join(str(v) for v in missing_on_uplink)
                    findings.append(
                        DiagnosticFinding(
                            code="DOC-004",
                            severity="CRITICAL",
                            device=sw_st.name,
                            title=(
                                f"Switch uplink {sw_st.name}:{sw_port} blocks routed "
                                f"VLAN(s) {v_csv}"
                            ),
                            explanation=(
                                f"Router {rtr_st.name} has active subinterfaces for VLAN(s) "
                                f"{v_csv}, but {sw_st.name}:{sw_port} does not permit them."
                            ),
                            how_to_fix=f"Allow VLAN(s) {v_csv} on {sw_st.name}:{sw_port}.",
                            cli_fixes=(
                                DeviceCliFix(
                                    device=sw_st.name,
                                    commands=(
                                        f"interface {sw_port}",
                                        f" switchport trunk allowed vlan add {v_csv}",
                                        "exit",
                                    ),
                                    patch_kind="add_allowed_vlan",
                                    patch_params={"interface": sw_port, "vlans": v_csv},
                                ),
                            ),
                        )
                    )

    return findings


def _check_switch_management(
    topology: ImportedTopology,
    states: dict[str, ParsedDeviceState],
) -> list[DiagnosticFinding]:
    """Audit switch management SVIs, default gateways, and router reachability."""
    findings: list[DiagnosticFinding] = []
    subifs_by_vlan = _router_subifs_by_vlan(states)

    for st in states.values():
        if st.role != "switch":
            continue
        svis = [
            iface
            for iface in st.interfaces.values()
            if iface.svi_vlan is not None and iface.ip_address is not None
        ]
        for svi in svis:
            assert svi.svi_vlan is not None
            if svi.shutdown:
                findings.append(
                    DiagnosticFinding(
                        code="DOC-009",
                        severity="CRITICAL",
                        device=st.name,
                        title=f"Management SVI {st.name}:{svi.name} is administratively shutdown",
                        explanation=(
                            f"Switch {st.name} has IP {svi.ip_address} on {svi.name}, "
                            "but the interface is shut down so it cannot reply to pings/SSH."
                        ),
                        how_to_fix=f"Enable {svi.name} with 'no shutdown'.",
                        cli_fixes=(
                            DeviceCliFix(
                                device=st.name,
                                commands=(f"interface {svi.name}", " no shutdown", "exit"),
                                patch_kind="no_shutdown",
                                patch_params={"interface": svi.name},
                            ),
                        ),
                    )
                )

            rtr_info = subifs_by_vlan.get(svi.svi_vlan)
            expected_gw = rtr_info[1].ip_address if rtr_info is not None else None

            if st.default_gateway is None:
                if expected_gw is not None:
                    findings.append(
                        DiagnosticFinding(
                            code="DOC-009",
                            severity="CRITICAL",
                            device=st.name,
                            title=f"Switch {st.name} is missing 'ip default-gateway'",
                            explanation=(
                                f"Without 'ip default-gateway {expected_gw}', {st.name} cannot "
                                "reply to management traffic originating from other VLANs."
                            ),
                            how_to_fix=f"Set 'ip default-gateway {expected_gw}' on {st.name}.",
                            cli_fixes=(
                                DeviceCliFix(
                                    device=st.name,
                                    commands=(f"ip default-gateway {expected_gw}",),
                                    patch_kind="set_default_gateway",
                                    patch_params={"gateway": str(expected_gw)},
                                ),
                            ),
                        )
                    )
            elif expected_gw is not None and st.default_gateway != expected_gw:
                findings.append(
                    DiagnosticFinding(
                        code="DOC-009",
                        severity="CRITICAL",
                        device=st.name,
                        title=(
                            f"Switch {st.name} default gateway ({st.default_gateway}) "
                            f"does not match router VLAN {svi.svi_vlan} IP ({expected_gw})"
                        ),
                        explanation=(
                            f"Management replies from {st.name} are sent to {st.default_gateway} "
                            f"instead of router gateway {expected_gw}."
                        ),
                        how_to_fix=f"Update 'ip default-gateway {expected_gw}' on {st.name}.",
                        cli_fixes=(
                            DeviceCliFix(
                                device=st.name,
                                commands=(f"ip default-gateway {expected_gw}",),
                                patch_kind="set_default_gateway",
                                patch_params={"gateway": str(expected_gw)},
                            ),
                        ),
                    )
                )

            # Verify trunk path from this switch to the router allows the management VLAN
            if rtr_info is not None:
                rtr_name = rtr_info[0]
                path = _find_physical_path(st.name, rtr_name, topology.links)
                if path is None:
                    findings.append(
                        DiagnosticFinding(
                            code="DOC-012",
                            severity="CRITICAL",
                            device=st.name,
                            title=f"Switch {st.name} has no physical path to router {rtr_name}",
                            explanation="Connect this switch to the campus trunk topology.",
                            how_to_fix=f"Cable {st.name} into a trunk port linked to {rtr_name}.",
                        )
                    )
                else:
                    for dev_a, port_a, dev_b, port_b in path:
                        for dname, port in ((dev_a, port_a), (dev_b, port_b)):
                            dst = states[dname]
                            if dst.role != "switch":
                                continue
                            dif = _get_iface(dst, port)
                            if dif.mode == "trunk" and not _trunk_allows(dif, svi.svi_vlan):
                                findings.append(
                                    DiagnosticFinding(
                                        code="DOC-004",
                                        severity="CRITICAL",
                                        device=dname,
                                        title=(
                                            f"Management VLAN {svi.svi_vlan} for {st.name} is "
                                            f"blocked on trunk {dname}:{port}"
                                        ),
                                        explanation=(
                                            f"{dname}:{port} does not include VLAN {svi.svi_vlan} "
                                            "in its allowed VLAN list."
                                        ),
                                        how_to_fix=(
                                            f"Allow VLAN {svi.svi_vlan} on {dname}:{port}."
                                        ),
                                        cli_fixes=(
                                            DeviceCliFix(
                                                device=dname,
                                                commands=(
                                                    f"interface {port}",
                                                    " switchport trunk allowed vlan add "
                                                    f"{svi.svi_vlan}",
                                                    "exit",
                                                ),
                                                patch_kind="add_allowed_vlan",
                                                patch_params={
                                                    "interface": port,
                                                    "vlans": str(svi.svi_vlan),
                                                },
                                            ),
                                        ),
                                    )
                                )

    return findings


def _check_duplicate_ips(
    topology: ImportedTopology,
    states: dict[str, ParsedDeviceState],
) -> list[DiagnosticFinding]:
    """Detect duplicate IPv4 addresses across routers, switch SVIs, and PCs."""
    seen: dict[str, str] = {}
    findings: list[DiagnosticFinding] = []

    for st in states.values():
        for iface in st.interfaces.values():
            if iface.ip_address is None:
                continue
            ip_str = str(iface.ip_address)
            label = f"{st.name}:{iface.name}"
            if ip_str in seen:
                findings.append(
                    DiagnosticFinding(
                        code="DOC-011",
                        severity="CRITICAL",
                        device=label,
                        title=f"Duplicate IP address {ip_str} on {label} and {seen[ip_str]}",
                        explanation="Two devices sharing an IPv4 address cause ARP collisions.",
                        how_to_fix=f"Assign a unique IP address to {label}.",
                    )
                )
            else:
                seen[ip_str] = label

    for dev in topology.devices:
        if dev.role != "host" or dev.host_ip is None or not dev.host_ip.ip_address:
            continue
        ip_str = dev.host_ip.ip_address
        if ip_str in seen:
            findings.append(
                DiagnosticFinding(
                    code="DOC-011",
                    severity="CRITICAL",
                    device=dev.name,
                    title=f"Duplicate IP address {ip_str} on {dev.name} and {seen[ip_str]}",
                    explanation="Duplicate host IP causes intermittent or total ping failure.",
                    how_to_fix=f"Change {dev.name}'s static IP to an unused address in its subnet.",
                )
            )
        else:
            seen[ip_str] = dev.name

    return findings


def _pick_free_host_ip(
    network: IPv4Network,
    used_ips: set[IPv4Address],
    gateway: IPv4Address | None,
) -> str:
    blocked = set(used_ips)
    if gateway is not None:
        blocked.add(gateway)
    for host_ip in network.hosts():
        if host_ip not in blocked:
            used_ips.add(host_ip)
            return str(host_ip)
    return str(network.network_address + 2)


def _check_host_attachment(
    host_dev: ImportedDevice,
    topology: ImportedTopology,
    states: dict[str, ParsedDeviceState],
    subifs_by_vlan: dict[int, tuple[str, ParsedInterface]],
    used_ips: set[IPv4Address],
) -> tuple[list[DiagnosticFinding], list[TraceHop], int | None, str | None]:
    """Validate one PC's IP/GW, its switch access port, VLAN DB, and trunk path to router."""
    findings: list[DiagnosticFinding] = []
    hops: list[TraceHop] = []

    host_link = next(
        (lk for lk in topology.links if host_dev.name in {lk.device_a, lk.device_b}),
        None,
    )
    if host_link is None:
        hops.append(TraceHop(host_dev.name, "Not connected to any switch", "FAIL"))
        findings.append(
            DiagnosticFinding(
                code="DOC-012",
                severity="CRITICAL",
                device=host_dev.name,
                title=f"Host {host_dev.name} has no cable connected",
                explanation="An uncabled host cannot send or receive traffic.",
                how_to_fix=f"Connect {host_dev.name} to an access port on a switch.",
            )
        )
        return findings, hops, None, None

    sw_name, sw_port = (
        (host_link.device_b, host_link.port_b)
        if host_link.device_a == host_dev.name
        else (host_link.device_a, host_link.port_a)
    )
    sw_state = states.get(sw_name)
    if sw_state is None or sw_state.role != "switch":
        hops.append(TraceHop(host_dev.name, f"Connected to {sw_name}:{sw_port}", "WARN"))
        return findings, hops, None, sw_name

    sw_if = _get_iface(sw_state, sw_port)
    access_vlan = sw_if.access_vlan

    if sw_if.shutdown:
        hops.append(TraceHop(f"{sw_name}:{sw_port}", "Access port is shutdown", "FAIL"))
        findings.append(
            DiagnosticFinding(
                code="DOC-001",
                severity="CRITICAL",
                device=sw_name,
                title=(
                    f"Access port {sw_name}:{sw_port} "
                    f"(connected to {host_dev.name}) is shutdown"
                ),
                explanation=(
                    f"{host_dev.name} cannot communicate while its switchport is shut down."
                ),
                how_to_fix=f"Run 'no shutdown' on {sw_name}:{sw_port}.",
                cli_fixes=(
                    DeviceCliFix(
                        device=sw_name,
                        commands=(f"interface {sw_port}", " no shutdown", "exit"),
                        patch_kind="no_shutdown",
                        patch_params={"interface": sw_port},
                    ),
                ),
            )
        )
    else:
        hops.append(
            TraceHop(
                f"{sw_name}:{sw_port}",
                f"Access port UP in VLAN {access_vlan}",
                "OK",
            )
        )

    # DOC-005: Access VLAN missing in switch VLAN database (skip if VTP client)
    if access_vlan != 1 and access_vlan not in sw_state.vlans and sw_state.vtp_mode != "client":
        hops.append(TraceHop(sw_name, f"VLAN {access_vlan} missing from VLAN database", "FAIL"))
        findings.append(
            DiagnosticFinding(
                code="DOC-005",
                severity="CRITICAL",
                device=sw_name,
                title=f"VLAN {access_vlan} does not exist in {sw_name}'s VLAN database",
                explanation=(
                    f"{sw_name}:{sw_port} is assigned to VLAN {access_vlan}, but VLAN "
                    f"{access_vlan} was never created on {sw_name}. IOS drops frames on "
                    "nonexistent VLANs."
                ),
                how_to_fix=f"Create 'vlan {access_vlan}' on {sw_name}.",
                cli_fixes=(
                    DeviceCliFix(
                        device=sw_name,
                        commands=(f"vlan {access_vlan}", f" name VLAN{access_vlan}", "exit"),
                        patch_kind="create_vlan",
                        patch_params={"vlan": str(access_vlan), "name": f"VLAN{access_vlan}"},
                    ),
                ),
            )
        )

    # Router subinterface check for this host's access VLAN
    rtr_info = subifs_by_vlan.get(access_vlan)
    expected_net: IPv4Network | None = None
    expected_gw: IPv4Address | None = None

    if rtr_info is None:
        routers = [s for s in states.values() if s.role == "router"]
        if routers and access_vlan != 1:
            rtr_name = routers[0].name
            hops.append(
                TraceHop(rtr_name, f"Missing ROAS subinterface for VLAN {access_vlan}", "FAIL")
            )
            findings.append(
                DiagnosticFinding(
                    code="DOC-006",
                    severity="CRITICAL",
                    device=rtr_name,
                    title=f"Router {rtr_name} has no subinterface for VLAN {access_vlan}",
                    explanation=(
                        f"Host {host_dev.name} is in VLAN {access_vlan}, but {rtr_name} has no "
                        f"802.1Q subinterface with 'encapsulation dot1Q {access_vlan}'."
                    ),
                    how_to_fix=(
                        f"Create subinterface <uplink>.{access_vlan} on {rtr_name} with "
                        f"'encapsulation dot1Q {access_vlan}' and the VLAN gateway IP."
                    ),
                )
            )
    else:
        rtr_name, rtr_sub = rtr_info
        expected_net = rtr_sub.network
        expected_gw = rtr_sub.ip_address

        if rtr_sub.shutdown:
            hops.append(TraceHop(f"{rtr_name}:{rtr_sub.name}", "Subinterface is shutdown", "FAIL"))
            findings.append(
                DiagnosticFinding(
                    code="DOC-001",
                    severity="CRITICAL",
                    device=rtr_name,
                    title=f"Router subinterface {rtr_name}:{rtr_sub.name} is shutdown",
                    explanation="A shut down router subinterface blocks all inter-VLAN routing.",
                    how_to_fix=f"Run 'no shutdown' on {rtr_name}:{rtr_sub.name}.",
                    cli_fixes=(
                        DeviceCliFix(
                            device=rtr_name,
                            commands=(f"interface {rtr_sub.name}", " no shutdown", "exit"),
                            patch_kind="no_shutdown",
                            patch_params={"interface": rtr_sub.name},
                        ),
                    ),
                )
            )

        if rtr_sub.parent_port:
            parent_if = _get_iface(states[rtr_name], rtr_sub.parent_port)
            if parent_if.shutdown:
                hops.append(
                    TraceHop(
                        f"{rtr_name}:{rtr_sub.parent_port}",
                        "Parent router interface is shutdown",
                        "FAIL",
                    )
                )

        if rtr_sub.ip_address is None:
            hops.append(
                TraceHop(f"{rtr_name}:{rtr_sub.name}", "Subinterface has no IP address", "FAIL")
            )
            findings.append(
                DiagnosticFinding(
                    code="DOC-006",
                    severity="CRITICAL",
                    device=rtr_name,
                    title=f"Subinterface {rtr_name}:{rtr_sub.name} has no IP address configured",
                    explanation="Router-on-a-Stick subinterfaces need a gateway IP to route.",
                    how_to_fix=f"Configure 'ip address <gw> <mask>' on {rtr_name}:{rtr_sub.name}.",
                )
            )

        # Trace trunk hops from switch to router for access_vlan
        path_to_rtr = _find_physical_path(sw_name, rtr_name, topology.links)
        if path_to_rtr is None:
            hops.append(TraceHop(sw_name, f"No physical trunk path to {rtr_name}", "FAIL"))
        else:
            for dev_a, port_a, dev_b, port_b in path_to_rtr:
                for dname, port in ((dev_a, port_a), (dev_b, port_b)):
                    dst = states[dname]
                    if dst.role != "switch":
                        continue
                    dif = _get_iface(dst, port)
                    if dif.mode == "trunk" and not _trunk_allows(dif, access_vlan):
                        hops.append(
                            TraceHop(
                                f"{dname}:{port}",
                                f"Blocks VLAN {access_vlan}",
                                "FAIL",
                            )
                        )
                        findings.append(
                            DiagnosticFinding(
                                code="DOC-004",
                                severity="CRITICAL",
                                device=dname,
                                title=(
                                    f"Trunk {dname}:{port} blocks VLAN {access_vlan} "
                                    f"(needed by {host_dev.name})"
                                ),
                                explanation=(
                                    f"{host_dev.name} is on VLAN {access_vlan}, but trunk "
                                    f"{dname}:{port} along the path to {rtr_name} drops VLAN "
                                    f"{access_vlan}."
                                ),
                                how_to_fix=f"Add VLAN {access_vlan} to {dname}:{port}.",
                                cli_fixes=(
                                    DeviceCliFix(
                                        device=dname,
                                        commands=(
                                            f"interface {port}",
                                            f" switchport trunk allowed vlan add {access_vlan}",
                                            "exit",
                                        ),
                                        patch_kind="add_allowed_vlan",
                                        patch_params={
                                            "interface": port,
                                            "vlans": str(access_vlan),
                                        },
                                    ),
                                ),
                            )
                        )

    # Check PC's own IP, mask, and gateway against expected VLAN subnet
    hip = host_dev.host_ip
    if hip is None or not hip.ip_address or not hip.subnet_mask:
        hops.insert(0, TraceHop(host_dev.name, "No IPv4 address configured", "FAIL"))
        hfix: HostIpFix | None = None
        if expected_net is not None and expected_gw is not None:
            sug_ip = _pick_free_host_ip(expected_net, used_ips, expected_gw)
            hfix = HostIpFix(
                host=host_dev.name,
                ip_address=sug_ip,
                subnet_mask=str(expected_net.netmask),
                gateway=str(expected_gw),
                reason=f"Assign valid VLAN {access_vlan} IP settings",
            )
        findings.append(
            DiagnosticFinding(
                code="DOC-007",
                severity="CRITICAL",
                device=host_dev.name,
                title=f"Host {host_dev.name} has no IPv4 address/mask configured",
                explanation="A host without an IP address cannot initiate or reply to pings.",
                how_to_fix=(
                    f"Set IP {hfix.ip_address} / {hfix.subnet_mask} GW {hfix.gateway} on "
                    f"{host_dev.name}."
                    if hfix
                    else f"Configure a static IP, subnet mask, and gateway on {host_dev.name}."
                ),
                host_fix=hfix,
            )
        )
    else:
        try:
            host_if = IPv4Interface(f"{hip.ip_address}/{hip.subnet_mask}")
        except ValueError:
            hops.insert(0, TraceHop(host_dev.name, f"Invalid IP '{hip.ip_address}'", "FAIL"))
            findings.append(
                DiagnosticFinding(
                    code="DOC-007",
                    severity="CRITICAL",
                    device=host_dev.name,
                    title=f"Host {host_dev.name} has invalid IP/mask ({hip.ip_address})",
                    explanation="The configured IPv4 address or subnet mask is malformed.",
                    how_to_fix=f"Correct the IPv4 settings on {host_dev.name}.",
                )
            )
            return findings, hops, access_vlan, sw_name

        if expected_net is not None and expected_gw is not None:
            host_net_ok = host_if.ip in expected_net and host_if.network == expected_net
            gw_ok = hip.gateway == str(expected_gw)
            if not host_net_ok:
                sug_ip = _pick_free_host_ip(expected_net, used_ips, expected_gw)
                hfix = HostIpFix(
                    host=host_dev.name,
                    ip_address=sug_ip,
                    subnet_mask=str(expected_net.netmask),
                    gateway=str(expected_gw),
                    reason=f"Host IP does not belong to VLAN {access_vlan} subnet {expected_net}",
                )
                hops.insert(
                    0,
                    TraceHop(
                        host_dev.name,
                        f"IP {host_if.with_prefixlen} mismatches VLAN {access_vlan} "
                        f"({expected_net})",
                        "FAIL",
                    ),
                )
                findings.append(
                    DiagnosticFinding(
                        code="DOC-008",
                        severity="CRITICAL",
                        device=host_dev.name,
                        title=(
                            f"Host {host_dev.name} IP ({host_if.with_prefixlen}) does not match "
                            f"VLAN {access_vlan} subnet ({expected_net})"
                        ),
                        explanation=(
                            f"{host_dev.name} is plugged into {sw_name}:{sw_port} (VLAN "
                            f"{access_vlan}), whose router subnet is {expected_net}."
                        ),
                        how_to_fix=(
                            f"Set {host_dev.name} to IP {sug_ip}, Mask {expected_net.netmask}, "
                            f"Gateway {expected_gw}."
                        ),
                        host_fix=hfix,
                    )
                )
            elif not gw_ok:
                hfix = HostIpFix(
                    host=host_dev.name,
                    ip_address=str(host_if.ip),
                    subnet_mask=str(expected_net.netmask),
                    gateway=str(expected_gw),
                    reason=f"Default gateway should be {expected_gw}",
                )
                hops.insert(
                    0,
                    TraceHop(
                        host_dev.name,
                        f"Wrong default gateway '{hip.gateway or 'none'}' "
                        f"(expected {expected_gw})",
                        "FAIL",
                    ),
                )
                findings.append(
                    DiagnosticFinding(
                        code="DOC-007",
                        severity="CRITICAL",
                        device=host_dev.name,
                        title=(
                            f"Host {host_dev.name} has wrong default gateway "
                            f"('{hip.gateway or 'none'}' vs expected '{expected_gw}')"
                        ),
                        explanation=(
                            f"Inter-VLAN packets from {host_dev.name} cannot reach router "
                            f"gateway {expected_gw} with the current default gateway."
                        ),
                        how_to_fix=f"Set {host_dev.name}'s default gateway to {expected_gw}.",
                        host_fix=hfix,
                    )
                )
            else:
                hops.insert(
                    0,
                    TraceHop(
                        host_dev.name,
                        f"IP {host_if.with_prefixlen} · GW {hip.gateway}",
                        "OK",
                    ),
                )
        else:
            hops.insert(
                0,
                TraceHop(
                    host_dev.name,
                    f"IP {host_if.with_prefixlen} · GW {hip.gateway or 'none'}",
                    "OK",
                ),
            )

    return findings, hops, access_vlan, sw_name


def _dedupe_findings(findings: list[DiagnosticFinding]) -> tuple[DiagnosticFinding, ...]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[DiagnosticFinding] = []
    for f in findings:
        key = (f.code, f.device, f.title)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    sev_rank = {"CRITICAL": 0, "WARNING": 1}
    unique.sort(key=lambda f: (sev_rank[f.severity], f.code, f.device, f.title))
    return tuple(unique)


def _aggregate_cli_remediations(
    findings: tuple[DiagnosticFinding, ...],
) -> dict[str, str]:
    """Group minimal IOS remediation commands per device into copy-paste conf-t scripts."""
    by_dev: dict[str, list[tuple[str, ...]]] = {}
    seen_blocks: set[tuple[str, tuple[str, ...]]] = set()

    for finding in findings:
        for fix in finding.cli_fixes:
            key = (fix.device, fix.commands)
            if key in seen_blocks:
                continue
            seen_blocks.add(key)
            by_dev.setdefault(fix.device, []).append(fix.commands)

    scripts: dict[str, str] = {}
    for dev, blocks in sorted(by_dev.items()):
        lines = [
            f"! VLANForge Network Doctor — Minimal Fix for {dev}",
            "! Paste in global configuration mode (enable -> conf t)",
            "!",
        ]
        for cmds in blocks:
            lines.extend(cmds)
            lines.append("!")
        lines.append("end")
        scripts[dev] = "\n".join(lines) + "\n"
    return scripts


def diagnose_topology(
    topology: ImportedTopology,
    *,
    symptom: SymptomType = "full_audit",
    source_host: str | None = None,
    target_host: str | None = None,
) -> DiagnosisReport:
    """Analyze a Packet Tracer topology's live configs and report root causes + fixes."""
    states: dict[str, ParsedDeviceState] = {
        dev.name: parse_ios_config(dev) for dev in topology.devices
    }
    hosts = [d for d in topology.devices if d.role == "host"]
    host_by_name = {h.name: h for h in hosts}
    subifs_by_vlan = _router_subifs_by_vlan(states)

    used_ips: set[IPv4Address] = set()
    for st in states.values():
        for iface in st.interfaces.values():
            if iface.ip_address is not None:
                used_ips.add(iface.ip_address)
    for h in hosts:
        if h.host_ip and h.host_ip.ip_address:
            try:
                used_ips.add(IPv4Address(h.host_ip.ip_address))
            except ValueError:
                pass

    findings: list[DiagnosticFinding] = []
    trace: list[TraceHop] = []

    if symptom in {"full_audit", "trunk_issue", "ping_failure"}:
        findings.extend(_check_inter_device_links(topology.links, states))

    if symptom in {"full_audit", "mgmt_unreachable"}:
        findings.extend(_check_switch_management(topology, states))

    if symptom in {"full_audit", "ping_failure"}:
        findings.extend(_check_duplicate_ips(topology, states))

    if symptom == "ping_failure":
        selected_hosts: list[ImportedDevice] = []
        if source_host and source_host in host_by_name:
            selected_hosts.append(host_by_name[source_host])
        if target_host and target_host in host_by_name and target_host != source_host:
            selected_hosts.append(host_by_name[target_host])
        if not selected_hosts:
            selected_hosts = hosts

        for h in selected_hosts:
            h_findings, h_hops, _, _ = _check_host_attachment(
                h, topology, states, subifs_by_vlan, used_ips
            )
            findings.extend(h_findings)
            trace.extend(h_hops)

        if source_host in host_by_name and target_host in host_by_name:
            phys = _find_physical_path(source_host, target_host, topology.links)
            if phys is None:
                trace.append(
                    TraceHop(
                        f"{source_host} -> {target_host}",
                        "No physical path exists between source and target",
                        "FAIL",
                    )
                )
                findings.append(
                    DiagnosticFinding(
                        code="DOC-012",
                        severity="CRITICAL",
                        device=f"{source_host} -> {target_host}",
                        title=f"No physical path between {source_host} and {target_host}",
                        explanation="The two hosts are in disconnected physical topology islands.",
                        how_to_fix="Connect their switches with a trunk cable.",
                    )
                )

    elif symptom == "full_audit":
        for h in hosts:
            h_findings, _, _, _ = _check_host_attachment(
                h, topology, states, subifs_by_vlan, used_ips
            )
            findings.extend(h_findings)

    deduped = _dedupe_findings(findings)
    remediations = _aggregate_cli_remediations(deduped)

    host_fixes: list[HostIpFix] = []
    seen_hosts: set[str] = set()
    for f in deduped:
        if f.host_fix is not None and f.host_fix.host not in seen_hosts:
            seen_hosts.add(f.host_fix.host)
            host_fixes.append(f.host_fix)

    return DiagnosisReport(
        symptom=symptom,
        source_host=source_host,
        target_host=target_host,
        findings=deduped,
        trace=tuple(trace),
        remediation_by_device=remediations,
        host_fixes=tuple(host_fixes),
        hosts_available=tuple(h.name for h in hosts),
        devices_inspected=len(topology.devices),
    )

