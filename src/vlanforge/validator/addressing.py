"""Pre-plan and post-plan VLSM, gateway, and management IP validation."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network

from vlanforge.models.hardware import get_hardware_profile
from vlanforge.models.schema import ProjectConfig, VlanConfig
from vlanforge.planner.ir import ResolvedNetwork
from vlanforge.planner.vlsm import PlanningError, SubnetRequest, allocate_subnets
from vlanforge.validator.types import ValidationFinding

HIGH_UTILIZATION_PCT = 80.0


def validate_addressing_pre_plan(project: ProjectConfig) -> list[ValidationFinding]:
    """Check pinned subnets, VLSM capacity, and pinned management IPs in one pass."""
    findings: list[ValidationFinding] = []
    vlan_map: dict[int, VlanConfig] = {}
    for vlan in project.vlans:
        if vlan.id not in vlan_map:
            vlan_map[vlan.id] = vlan

    mgmt_id = project.network.management_vlan
    switches = [d for d in project.devices if d.type == "switch"]
    base = project.network.base

    requests: list[SubnetRequest] = []
    for vlan in vlan_map.values():
        if not vlan.routed:
            continue
        infra_ips = 1 + (len(switches) if vlan.id == mgmt_id else 0)
        requests.append(
            SubnetRequest(
                vlan_id=vlan.id,
                vlan_name=vlan.name,
                requested_hosts=vlan.hosts,
                infra_ips=infra_ips,
                pinned_subnet=vlan.subnet,
            )
        )

    # Check all pinned subnets upfront so multiple VF-E011 issues report together
    pinned_ok = True
    reserved: list[tuple[int, IPv4Network]] = []
    pinned_reqs = sorted(
        (r for r in requests if r.pinned_subnet is not None),
        key=lambda r: r.vlan_id,
    )
    for req in pinned_reqs:
        pinned = req.pinned_subnet
        assert pinned is not None
        target = f"vlan:{req.vlan_id}"

        if pinned.prefixlen > 30:
            pinned_ok = False
            findings.append(
                ValidationFinding(
                    code="VF-E011",
                    severity="ERROR",
                    target=target,
                    message=f"Pinned subnet {pinned} must be /30 or larger.",
                    hint="Use a subnet prefix of /30 or shorter.",
                )
            )
            continue

        if not pinned.subnet_of(base):
            pinned_ok = False
            findings.append(
                ValidationFinding(
                    code="VF-E011",
                    severity="ERROR",
                    target=target,
                    message=f"Pinned subnet {pinned} is outside base network {base}.",
                    hint=f"Choose a subnet contained inside {base}.",
                )
            )

        for other_id, other_net in reserved:
            if pinned.overlaps(other_net):
                pinned_ok = False
                findings.append(
                    ValidationFinding(
                        code="VF-E011",
                        severity="ERROR",
                        target=target,
                        message=(
                            f"Pinned subnet {pinned} overlaps VLAN {other_id} "
                            f"subnet {other_net}."
                        ),
                        hint="Adjust pinned subnets so address ranges do not overlap.",
                    )
                )

        usable = pinned.num_addresses - 2
        if usable < req.required_ips:
            pinned_ok = False
            findings.append(
                ValidationFinding(
                    code="VF-E011",
                    severity="ERROR",
                    target=target,
                    message=(
                        f"Pinned subnet {pinned} has {usable} usable IPs, "
                        f"but {req.required_ips} are required "
                        f"({req.requested_hosts} hosts + {req.infra_ips} infra)."
                    ),
                    hint="Assign a larger CIDR block or unpin the subnet for auto-VLSM.",
                )
            )

        reserved.append((req.vlan_id, pinned))

    if not pinned_ok or not requests:
        return findings

    try:
        allocations = allocate_subnets(
            base=base,
            requests=requests,
            gateway_position=project.network.gateway_position,
        )
    except PlanningError as exc:
        findings.append(
            ValidationFinding(
                code=exc.code or "VF-E012",
                severity="ERROR",
                target="network.base",
                message=exc.message,
                hint="Expand 'network.base' or reduce requested host counts.",
            )
        )
        return findings

    alloc_by_vlan = {a.vlan_id: a for a in allocations}
    mgmt_alloc = alloc_by_vlan.get(mgmt_id)
    if mgmt_alloc is not None:
        seen_mgmt_ips: dict[IPv4Address, str] = {}
        for sw in switches:
            if sw.management_ip is None:
                continue
            ip = sw.management_ip
            target = f"device:{sw.name}"
            if not (mgmt_alloc.first_usable <= ip <= mgmt_alloc.last_usable):
                findings.append(
                    ValidationFinding(
                        code="VF-E013",
                        severity="ERROR",
                        target=target,
                        message=(
                            f"Pinned management_ip {ip} is outside usable range "
                            f"{mgmt_alloc.host_range_str} of VLAN {mgmt_id}."
                        ),
                        hint=f"Choose an IP inside {mgmt_alloc.subnet} or omit management_ip.",
                    )
                )
            elif ip == mgmt_alloc.gateway:
                findings.append(
                    ValidationFinding(
                        code="VF-E013",
                        severity="ERROR",
                        target=target,
                        message=(
                            f"Pinned management_ip {ip} conflicts with "
                            f"VLAN {mgmt_id} gateway {mgmt_alloc.gateway}."
                        ),
                        hint="Pick a different host IP in the management subnet.",
                    )
                )
            elif ip in seen_mgmt_ips:
                findings.append(
                    ValidationFinding(
                        code="VF-E013",
                        severity="ERROR",
                        target=target,
                        message=(
                            f"Pinned management_ip {ip} duplicates switch "
                            f"'{seen_mgmt_ips[ip]}'."
                        ),
                        hint="Assign a unique management IP to each switch.",
                    )
                )
            else:
                seen_mgmt_ips[ip] = sw.name

    return findings


def validate_resolved_network(resolved: ResolvedNetwork) -> list[ValidationFinding]:
    """Verify post-plan invariants (non-overlap, gateway bounds, SVI limits, utilization)."""
    findings: list[ValidationFinding] = []

    allocs = resolved.allocations
    for i, alloc in enumerate(allocs):
        for other in allocs[i + 1 :]:
            if alloc.subnet.overlaps(other.subnet):
                findings.append(
                    ValidationFinding(
                        code="VF-E011",
                        severity="ERROR",
                        target=f"vlan:{alloc.vlan_id}",
                        message=(
                            f"Allocated subnet {alloc.subnet} overlaps "
                            f"VLAN {other.vlan_id} ({other.subnet})."
                        ),
                    )
                )

        if not (alloc.first_usable <= alloc.gateway <= alloc.last_usable):
            findings.append(
                ValidationFinding(
                    code="VF-E011",
                    severity="ERROR",
                    target=f"vlan:{alloc.vlan_id}",
                    message=f"Gateway {alloc.gateway} is outside usable range for {alloc.subnet}.",
                )
            )

        if alloc.utilization_pct > HIGH_UTILIZATION_PCT:
            findings.append(
                ValidationFinding(
                    code="VF-W003",
                    severity="WARNING",
                    target=f"vlan:{alloc.vlan_id}",
                    message=(
                        f"VLAN {alloc.vlan_id} ({alloc.vlan_name}) uses "
                        f"{alloc.required_ips}/{alloc.usable_count} usable IPs "
                        f"({alloc.utilization_pct:.1f}% > {HIGH_UTILIZATION_PCT:.0f}%)."
                    ),
                    hint="Consider a larger subnet if host growth is expected.",
                )
            )

    for sw in resolved.switches:
        profile = get_hardware_profile(sw.model)
        active_svis = 1 if sw.management is not None else 0
        if active_svis > profile.max_active_svis:
            findings.append(
                ValidationFinding(
                    code="VF-E013",
                    severity="ERROR",
                    target=f"device:{sw.name}",
                    message=(
                        f"Switch '{sw.name}' has {active_svis} active SVIs, "
                        f"exceeding {sw.model} limit ({profile.max_active_svis})."
                    ),
                )
            )

    return findings

