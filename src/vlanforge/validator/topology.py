"""Hardware bounds, port collisions, STP/VTP/hardening checks, and reachability."""

from __future__ import annotations

from collections import deque

from vlanforge.models.hardware import get_hardware_profile
from vlanforge.models.schema import DeviceConfig, ProjectConfig, VlanConfig
from vlanforge.validator.types import ValidationFinding


def _can_reach_router_for_vlan(
    start_switch: str,
    router_name: str,
    vlan_id: int,
    link_edges: list[tuple[str, str, set[int]]],
) -> bool:
    """BFS from switch to router traversing only trunks that allow vlan_id."""
    adj: dict[str, list[str]] = {}
    for dev_a, dev_b, allowed in link_edges:
        if vlan_id in allowed:
            adj.setdefault(dev_a, []).append(dev_b)
            adj.setdefault(dev_b, []).append(dev_a)

    visited: set[str] = {start_switch}
    queue: deque[str] = deque([start_switch])
    while queue:
        current = queue.popleft()
        if current == router_name:
            return True
        for neighbor in adj.get(current, ()):
            if neighbor not in visited:
                visited.add(neighbor)
                queue.append(neighbor)
    return False


def _validate_stp_vtp_hardening(
    project: ProjectConfig,
    switch_names: set[str],
) -> list[ValidationFinding]:
    """Validate opt-in STP, VTP, and management-plane hardening settings."""
    findings: list[ValidationFinding] = []

    if project.stp.enabled:
        primary = project.stp.primary_root
        secondary = project.stp.secondary_root
        if primary not in {"auto", "none"} and primary not in switch_names:
            findings.append(
                ValidationFinding(
                    code="VF-E014",
                    severity="ERROR",
                    target="stp.primary_root",
                    message=f"STP primary_root '{primary}' is not a declared switch.",
                    hint="Use 'auto' or the hostname of a declared switch.",
                )
            )
        if secondary not in {"auto", "none"} and secondary not in switch_names:
            findings.append(
                ValidationFinding(
                    code="VF-E014",
                    severity="ERROR",
                    target="stp.secondary_root",
                    message=f"STP secondary_root '{secondary}' is not a declared switch.",
                    hint="Use 'auto', 'none', or the hostname of a declared switch.",
                )
            )
        if primary not in {"auto", "none"} and primary == secondary:
            findings.append(
                ValidationFinding(
                    code="VF-E014",
                    severity="ERROR",
                    target="stp.secondary_root",
                    message=f"STP primary_root and secondary_root cannot both be '{primary}'.",
                    hint="Pick a different switch for secondary_root or set it to 'none'.",
                )
            )

    if project.vtp.enabled:
        if not project.vtp.domain.strip():
            findings.append(
                ValidationFinding(
                    code="VF-E015",
                    severity="ERROR",
                    target="vtp.domain",
                    message="VTP is enabled, but 'vtp.domain' is empty.",
                    hint="Set a VTP domain name (e.g. 'CAMPUS').",
                )
            )
        if project.vtp.server != "auto" and project.vtp.server not in switch_names:
            findings.append(
                ValidationFinding(
                    code="VF-E014",
                    severity="ERROR",
                    target="vtp.server",
                    message=f"VTP server '{project.vtp.server}' is not a declared switch.",
                    hint="Use 'auto' or the hostname of a declared switch.",
                )
            )
        for sw_name in project.vtp.transparent_switches:
            if sw_name not in switch_names:
                findings.append(
                    ValidationFinding(
                        code="VF-E014",
                        severity="ERROR",
                        target="vtp.transparent_switches",
                        message=f"VTP transparent switch '{sw_name}' is not a declared switch.",
                        hint="List only declared switch hostnames in transparent_switches.",
                    )
                )
            elif project.vtp.server != "auto" and sw_name == project.vtp.server:
                findings.append(
                    ValidationFinding(
                        code="VF-E014",
                        severity="ERROR",
                        target="vtp.transparent_switches",
                        message=(
                            f"Switch '{sw_name}' cannot be both VTP server and transparent."
                        ),
                        hint="Remove it from transparent_switches or pick another VTP server.",
                    )
                )

    if project.hardening.enabled:
        if project.hardening.vty_transport == "ssh":
            if not project.hardening.ssh_domain:
                findings.append(
                    ValidationFinding(
                        code="VF-E016",
                        severity="ERROR",
                        target="hardening.ssh_domain",
                        message="SSH transport is enabled, but 'ssh_domain' is not set.",
                        hint="Set 'hardening.ssh_domain' (e.g. 'campus.local').",
                    )
                )
            if not project.hardening.ssh_username:
                findings.append(
                    ValidationFinding(
                        code="VF-E016",
                        severity="ERROR",
                        target="hardening.ssh_username",
                        message="SSH transport is enabled, but 'ssh_username' is not set.",
                        hint="Set 'hardening.ssh_username' (e.g. 'admin').",
                    )
                )
        elif project.hardening.vty_transport == "telnet":
            findings.append(
                ValidationFinding(
                    code="VF-W007",
                    severity="WARNING",
                    target="hardening.vty_transport",
                    message="VTY transport is set to unencrypted Telnet.",
                    hint="Prefer 'ssh' over 'telnet' for remote management.",
                )
            )

    return findings


def validate_topology(project: ProjectConfig) -> list[ValidationFinding]:
    """Validate device uniqueness, hardware ports, collisions, limits, and graph reachability."""
    findings: list[ValidationFinding] = []
    vlan_map: dict[int, VlanConfig] = {v.id: v for v in project.vlans}
    device_map: dict[str, DeviceConfig] = {}

    for dev in project.devices:
        if dev.name in device_map:
            findings.append(
                ValidationFinding(
                    code="VF-E001",
                    severity="ERROR",
                    target=f"device:{dev.name}",
                    message=f"Duplicate device name '{dev.name}'.",
                    hint="Give every router and switch a unique hostname.",
                )
            )
            continue
        device_map[dev.name] = dev

    used_ports: dict[str, dict[str, str]] = {name: {} for name in device_map}
    sec = project.security

    if sec.port_security.enabled and sec.port_security.max_mac < 1:
        findings.append(
            ValidationFinding(
                code="VF-E010",
                severity="ERROR",
                target="security.port_security.max_mac",
                message=f"Global port-security max_mac ({sec.port_security.max_mac}) must be >= 1.",
                hint="Set max_mac to a positive integer within the switch model's limit.",
            )
        )

    for dev in device_map.values():
        profile = get_hardware_profile(dev.model)

        if dev.type == "switch" and sec.port_security.enabled:
            if sec.port_security.max_mac > profile.max_port_security_mac:
                findings.append(
                    ValidationFinding(
                        code="VF-E010",
                        severity="ERROR",
                        target=f"{dev.name}:security.port_security",
                        message=(
                            f"Global max_mac ({sec.port_security.max_mac}) exceeds "
                            f"{dev.model} limit ({profile.max_port_security_mac})."
                        ),
                        hint=f"Lower max_mac to <= {profile.max_port_security_mac}.",
                    )
                )

        for group in dev.access_ports:
            target = f"{dev.name}:{group.ports}"
            if group.vlan not in vlan_map:
                findings.append(
                    ValidationFinding(
                        code="VF-E003",
                        severity="ERROR",
                        target=target,
                        message=f"Access ports reference undeclared VLAN {group.vlan}.",
                        hint=f"Declare VLAN {group.vlan} under 'vlans' or fix the port assignment.",
                    )
                )

            if group.port_security is not None and group.port_security.max_mac is not None:
                eff_enabled = (
                    group.port_security.enabled
                    if group.port_security.enabled is not None
                    else sec.port_security.enabled
                )
                max_mac = group.port_security.max_mac
                if eff_enabled and (max_mac < 1 or max_mac > profile.max_port_security_mac):
                    findings.append(
                        ValidationFinding(
                            code="VF-E010",
                            severity="ERROR",
                            target=target,
                            message=(
                                f"Port-security max_mac ({max_mac}) is outside "
                                f"{dev.model} bounds (1..{profile.max_port_security_mac})."
                            ),
                            hint=f"Set max_mac between 1 and {profile.max_port_security_mac}.",
                        )
                    )

            for port in group.expanded_ports:
                if not profile.has_port(port):
                    findings.append(
                        ValidationFinding(
                            code="VF-E004",
                            severity="ERROR",
                            target=f"{dev.name}:{port}",
                            message=f"Port '{port}' does not exist on model '{dev.model}'.",
                            hint=f"Use a valid physical interface for {dev.model}.",
                        )
                    )
                    continue
                if port in used_ports[dev.name]:
                    prior = used_ports[dev.name][port]
                    findings.append(
                        ValidationFinding(
                            code="VF-E005",
                            severity="ERROR",
                            target=f"{dev.name}:{port}",
                            message=f"Port '{port}' collides with prior assignment ({prior}).",
                            hint="Ensure access port ranges and trunk endpoints do not overlap.",
                        )
                    )
                else:
                    used_ports[dev.name][port] = f"access VLAN {group.vlan}"

    link_edges: list[tuple[str, str, set[int]]] = []
    effective_natives: set[int] = set()

    for idx, link in enumerate(project.links):
        link_target = f"links[{idx}]"
        ep_a, ep_b = link.endpoints

        if ep_a.device == ep_b.device:
            findings.append(
                ValidationFinding(
                    code="VF-E005",
                    severity="ERROR",
                    target=link_target,
                    message=f"Link connects device '{ep_a.device}' to itself.",
                    hint="Connect two distinct devices on each link.",
                )
            )

        endpoints_valid = True
        for ep in (ep_a, ep_b):
            if ep.device not in device_map:
                endpoints_valid = False
                findings.append(
                    ValidationFinding(
                        code="VF-E003",
                        severity="ERROR",
                        target=link_target,
                        message=f"Link endpoint references unknown device '{ep.device}'.",
                        hint="Declare the device under 'devices' or fix the hostname typo.",
                    )
                )
                continue

            dev = device_map[ep.device]
            profile = get_hardware_profile(dev.model)
            if not profile.has_port(ep.port):
                endpoints_valid = False
                findings.append(
                    ValidationFinding(
                        code="VF-E004",
                        severity="ERROR",
                        target=f"{ep.device}:{ep.port}",
                        message=f"Trunk port '{ep.port}' does not exist on model '{dev.model}'.",
                        hint=f"Use a valid physical interface for {dev.model}.",
                    )
                )
                continue

            if ep.port in used_ports[ep.device]:
                prior = used_ports[ep.device][ep.port]
                findings.append(
                    ValidationFinding(
                        code="VF-E005",
                        severity="ERROR",
                        target=f"{ep.device}:{ep.port}",
                        message=f"Trunk port '{ep.port}' collides with prior assignment ({prior}).",
                        hint="Each physical interface can only have one role.",
                    )
                )
            else:
                used_ports[ep.device][ep.port] = f"trunk {link_target}"

        link_native = (
            link.native_vlan if link.native_vlan is not None else project.network.native_vlan
        )
        effective_natives.add(link_native)
        if link.native_vlan is not None and link.native_vlan not in vlan_map:
            findings.append(
                ValidationFinding(
                    code="VF-E003",
                    severity="ERROR",
                    target=link_target,
                    message=f"Link native_vlan {link.native_vlan} is not declared in 'vlans'.",
                    hint=f"Declare VLAN {link.native_vlan} or omit native_vlan to use the default.",
                )
            )

        for vid in sorted(set(link.allowed_vlans)):
            if vid not in vlan_map:
                findings.append(
                    ValidationFinding(
                        code="VF-E003",
                        severity="ERROR",
                        target=link_target,
                        message=f"Link allowed_vlans references undeclared VLAN {vid}.",
                        hint=f"Declare VLAN {vid} under 'vlans' or remove it from allowed_vlans.",
                    )
                )

        if endpoints_valid and ep_a.device != ep_b.device:
            link_edges.append((ep_a.device, ep_b.device, set(link.allowed_vlans)))

    if len(effective_natives) > 1:
        sorted_natives = ", ".join(str(v) for v in sorted(effective_natives))
        findings.append(
            ValidationFinding(
                code="VF-W004",
                severity="WARNING",
                target="links",
                message=f"Inconsistent native VLANs used across campus trunks: {sorted_natives}.",
                hint="Standardize on a single native VLAN across all campus trunks.",
            )
        )

    routers = [d for d in device_map.values() if d.type == "router"]
    switches = [d for d in device_map.values() if d.type == "switch"]
    findings.extend(_validate_stp_vtp_hardening(project, {s.name for s in switches}))

    has_routed_vlans = any(v.routed for v in vlan_map.values())
    if len(routers) > 1:
        router_names = ", ".join(r.name for r in routers)
        findings.append(
            ValidationFinding(
                code="VF-E006",
                severity="ERROR",
                target="devices",
                message=(
                    f"v1.0 supports a single ROAS router, "
                    f"found {len(routers)}: {router_names}."
                ),
                hint="Keep exactly one router for v1.0 inter-VLAN routing.",
            )
        )
    elif len(routers) == 0 and has_routed_vlans:
        findings.append(
            ValidationFinding(
                code="VF-E006",
                severity="ERROR",
                target="devices",
                message="Routed VLANs are declared, but no router is defined.",
                hint="Add a router (e.g. model 'cisco-2911') and link it to a switch.",
            )
        )

    if len(routers) == 1:
        router_name = routers[0].name
        physical_adj: dict[str, list[str]] = {}
        for dev_a, dev_b, _ in link_edges:
            physical_adj.setdefault(dev_a, []).append(dev_b)
            physical_adj.setdefault(dev_b, []).append(dev_a)

        reachable_devices: set[str] = {router_name}
        queue: deque[str] = deque([router_name])
        while queue:
            current = queue.popleft()
            for neighbor in physical_adj.get(current, ()):
                if neighbor not in reachable_devices:
                    reachable_devices.add(neighbor)
                    queue.append(neighbor)

        mgmt_id = project.network.management_vlan
        for sw in switches:
            if sw.name not in reachable_devices:
                findings.append(
                    ValidationFinding(
                        code="VF-E007",
                        severity="ERROR",
                        target=f"device:{sw.name}",
                        message=f"Switch '{sw.name}' has no trunk path to router '{router_name}'.",
                        hint=f"Connect '{sw.name}' to '{router_name}' or an uplinked switch.",
                    )
                )
                continue

            required_vlans: set[int] = set()
            if mgmt_id in vlan_map and vlan_map[mgmt_id].routed:
                required_vlans.add(mgmt_id)
            for group in sw.access_ports:
                if group.vlan in vlan_map and vlan_map[group.vlan].routed:
                    required_vlans.add(group.vlan)

            for vid in sorted(required_vlans):
                if not _can_reach_router_for_vlan(sw.name, router_name, vid, link_edges):
                    role_note = " (management VLAN)" if vid == mgmt_id else ""
                    findings.append(
                        ValidationFinding(
                            code="VF-E008",
                            severity="ERROR",
                            target=f"{sw.name}:vlan:{vid}",
                            message=(
                                f"VLAN {vid}{role_note} on switch '{sw.name}' is blackholed: "
                                f"no trunk path to '{router_name}' allows VLAN {vid}."
                            ),
                            hint=(
                                f"Add {vid} to 'allowed_vlans' on every trunk along the path "
                                f"from '{sw.name}' to '{router_name}'."
                            ),
                        )
                    )

    return findings

