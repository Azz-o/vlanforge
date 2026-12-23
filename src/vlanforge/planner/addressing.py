"""Build the complete ResolvedNetwork IR from a ProjectConfig."""

from __future__ import annotations

from ipaddress import IPv4Address
from typing import Literal

from vlanforge.models.hardware import get_hardware_profile
from vlanforge.models.ports import compress_ports
from vlanforge.models.schema import (
    AccessPortGroup,
    DeviceConfig,
    PortSecurityConfig,
    ProjectConfig,
    VlanConfig,
)
from vlanforge.planner.ir import (
    ResolvedAccessGroup,
    ResolvedNetwork,
    ResolvedPortSecurity,
    ResolvedRouter,
    ResolvedRouterUplink,
    ResolvedSubinterface,
    ResolvedSwitch,
    ResolvedSwitchManagement,
    ResolvedTrunkPort,
    ResolvedVlan,
    SubnetAllocation,
)
from vlanforge.planner.vlsm import PlanningError, SubnetRequest, allocate_subnets


def _resolve_port_security(
    base_ps: PortSecurityConfig,
    group: AccessPortGroup,
) -> ResolvedPortSecurity:
    override = group.port_security
    if override is None:
        return ResolvedPortSecurity(
            enabled=base_ps.enabled,
            max_mac=base_ps.max_mac,
            mac_mode=base_ps.mac_mode,
            violation=base_ps.violation,
        )
    return ResolvedPortSecurity(
        enabled=override.enabled if override.enabled is not None else base_ps.enabled,
        max_mac=override.max_mac if override.max_mac is not None else base_ps.max_mac,
        mac_mode=override.mac_mode if override.mac_mode is not None else base_ps.mac_mode,
        violation=override.violation if override.violation is not None else base_ps.violation,
    )


def _assign_switch_management_ips(
    switches: list[DeviceConfig],
    mgmt_alloc: SubnetAllocation,
    gateway_position: Literal["first", "last"],
) -> dict[str, tuple[IPv4Address, bool]]:
    """Assign pinned and automatic management IPs out of the management VLAN subnet."""
    used_ips: set[IPv4Address] = {mgmt_alloc.gateway}
    assigned: dict[str, tuple[IPv4Address, bool]] = {}

    for sw in switches:
        if sw.management_ip is None:
            continue
        ip = sw.management_ip
        if not (mgmt_alloc.first_usable <= ip <= mgmt_alloc.last_usable):
            raise PlanningError(
                f"Switch '{sw.name}' pinned management_ip {ip} is outside usable range "
                f"{mgmt_alloc.host_range_str} of VLAN {mgmt_alloc.vlan_id}.",
                code="VF-E013",
            )
        if ip == mgmt_alloc.gateway:
            raise PlanningError(
                f"Switch '{sw.name}' pinned management_ip {ip} conflicts with "
                f"VLAN {mgmt_alloc.vlan_id} gateway.",
                code="VF-E013",
            )
        if ip in used_ips:
            raise PlanningError(
                f"Switch '{sw.name}' pinned management_ip {ip} duplicates another switch IP.",
                code="VF-E013",
            )
        used_ips.add(ip)
        assigned[sw.name] = (ip, True)

    start = int(mgmt_alloc.first_usable)
    end = int(mgmt_alloc.last_usable)
    candidates = (
        range(start, end + 1) if gateway_position == "first" else range(end, start - 1, -1)
    )
    candidate_iter = iter(candidates)

    for sw in switches:
        if sw.name in assigned:
            continue
        chosen: IPv4Address | None = None
        for raw_ip in candidate_iter:
            candidate = IPv4Address(raw_ip)
            if candidate not in used_ips:
                chosen = candidate
                used_ips.add(candidate)
                break
        if chosen is None:
            raise PlanningError(
                f"VLAN {mgmt_alloc.vlan_id} ({mgmt_alloc.subnet}) ran out of management IPs "
                f"while assigning switch '{sw.name}'.",
                code="VF-E011",
            )
        assigned[sw.name] = (chosen, False)

    return assigned


def _index_lookups(
    project: ProjectConfig,
) -> tuple[dict[int, VlanConfig], dict[str, DeviceConfig]]:
    vlan_map: dict[int, VlanConfig] = {}
    for vlan in project.vlans:
        if vlan.id in vlan_map:
            raise PlanningError(f"Duplicate VLAN ID: {vlan.id}.", code="VF-E001")
        vlan_map[vlan.id] = vlan

    device_map: dict[str, DeviceConfig] = {}
    for device in project.devices:
        if device.name in device_map:
            raise PlanningError(f"Duplicate device name: '{device.name}'.", code="VF-E001")
        device_map[device.name] = device

    return vlan_map, device_map


def build_plan(project: ProjectConfig) -> ResolvedNetwork:
    """Resolve VLAN allocations, switch management IPs, trunks, and router subinterfaces."""
    vlan_map, device_map = _index_lookups(project)
    mgmt_vlan_id = project.network.management_vlan

    if mgmt_vlan_id not in vlan_map:
        raise PlanningError(
            f"management_vlan {mgmt_vlan_id} is not declared in vlans.",
            code="VF-E003",
        )
    if not vlan_map[mgmt_vlan_id].routed:
        raise PlanningError(
            f"management_vlan {mgmt_vlan_id} must be routed (routed: true).",
            code="VF-E003",
        )

    switches = [d for d in project.devices if d.type == "switch"]
    routers = [d for d in project.devices if d.type == "router"]

    requests: list[SubnetRequest] = []
    for vlan in project.vlans:
        if not vlan.routed:
            continue
        infra_ips = 1 + (len(switches) if vlan.id == mgmt_vlan_id else 0)
        requests.append(
            SubnetRequest(
                vlan_id=vlan.id,
                vlan_name=vlan.name,
                requested_hosts=vlan.hosts,
                infra_ips=infra_ips,
                pinned_subnet=vlan.subnet,
            )
        )

    allocations = allocate_subnets(
        base=project.network.base,
        requests=requests,
        gateway_position=project.network.gateway_position,
    )
    alloc_by_vlan = {alloc.vlan_id: alloc for alloc in allocations}

    resolved_vlans = tuple(
        ResolvedVlan(
            id=vlan.id,
            name=vlan.name,
            routed=vlan.routed,
            is_management=vlan.id == mgmt_vlan_id,
            is_native=vlan.id == project.network.native_vlan,
            is_parking=vlan.id == project.security.parking_vlan,
            allocation=alloc_by_vlan.get(vlan.id),
        )
        for vlan in sorted(project.vlans, key=lambda v: v.id)
    )

    mgmt_alloc = alloc_by_vlan[mgmt_vlan_id]
    mgmt_assignments = _assign_switch_management_ips(
        switches=switches,
        mgmt_alloc=mgmt_alloc,
        gateway_position=project.network.gateway_position,
    )

    links_by_device: dict[str, list[tuple[str, str, str, int, tuple[int, ...]]]] = {
        device.name: [] for device in project.devices
    }
    for link in project.links:
        ep_a, ep_b = link.endpoints
        if ep_a.device not in device_map:
            raise PlanningError(f"Link references unknown device '{ep_a.device}'.", code="VF-E003")
        if ep_b.device not in device_map:
            raise PlanningError(f"Link references unknown device '{ep_b.device}'.", code="VF-E003")
        link_native = (
            link.native_vlan if link.native_vlan is not None else project.network.native_vlan
        )
        if link_native not in vlan_map:
            raise PlanningError(
                f"Link native_vlan {link_native} is not declared in vlans.",
                code="VF-E003",
            )
        for vid in link.allowed_vlans:
            if vid not in vlan_map:
                raise PlanningError(
                    f"Link allowed_vlans references undeclared VLAN {vid}.",
                    code="VF-E003",
                )
        allowed = tuple(sorted(set(link.allowed_vlans)))
        links_by_device[ep_a.device].append(
            (ep_a.port, ep_b.device, ep_b.port, link_native, allowed)
        )
        links_by_device[ep_b.device].append(
            (ep_b.port, ep_a.device, ep_a.port, link_native, allowed)
        )

    resolved_routers: list[ResolvedRouter] = []
    for router in routers:
        uplinks: list[ResolvedRouterUplink] = []
        for port, peer_dev, peer_port, link_native, allowed in links_by_device[router.name]:
            subinterfaces: list[ResolvedSubinterface] = []
            for vid in allowed:
                vlan_cfg = vlan_map[vid]
                alloc = alloc_by_vlan.get(vid)
                subinterfaces.append(
                    ResolvedSubinterface(
                        parent_port=port,
                        vlan_id=vid,
                        vlan_name=vlan_cfg.name,
                        is_native=vid == link_native,
                        routed=alloc is not None,
                        ip_address=alloc.gateway if alloc is not None else None,
                        netmask=alloc.netmask if alloc is not None else None,
                    )
                )
            uplinks.append(
                ResolvedRouterUplink(
                    port=port,
                    peer_device=peer_dev,
                    peer_port=peer_port,
                    native_vlan=link_native,
                    subinterfaces=tuple(subinterfaces),
                )
            )
        resolved_routers.append(
            ResolvedRouter(name=router.name, model=router.model, uplinks=tuple(uplinks))
        )

    parking_vlan_id = project.security.parking_vlan
    parking_vlan_name = (
        vlan_map[parking_vlan_id].name if parking_vlan_id in vlan_map else "PARKING"
    )

    resolved_switches: list[ResolvedSwitch] = []
    for sw in switches:
        profile = get_hardware_profile(sw.model)
        access_groups: list[ResolvedAccessGroup] = []
        used_ports: set[str] = set()
        local_vlan_ids: set[int] = {mgmt_vlan_id}

        for group in sw.access_ports:
            if group.vlan not in vlan_map:
                raise PlanningError(
                    f"Switch '{sw.name}' access port group references "
                    f"undeclared VLAN {group.vlan}.",
                    code="VF-E003",
                )
            expanded = group.expanded_ports
            used_ports.update(expanded)
            local_vlan_ids.add(group.vlan)
            ps = _resolve_port_security(project.security.port_security, group)
            for selector in compress_ports(expanded):
                range_ports = tuple(
                    f"{selector.prefix}{selector.slot}{num}"
                    for num in range(selector.start, selector.end + 1)
                )
                access_groups.append(
                    ResolvedAccessGroup(
                        selector=selector,
                        ports=range_ports,
                        vlan_id=group.vlan,
                        description=group.description,
                        port_security=ps,
                        bpdu_guard=project.security.bpdu_guard,
                    )
                )

        trunk_ports: list[ResolvedTrunkPort] = []
        for port, peer_dev, peer_port, link_native, allowed in links_by_device[sw.name]:
            used_ports.add(port)
            local_vlan_ids.add(link_native)
            local_vlan_ids.update(allowed)
            trunk_ports.append(
                ResolvedTrunkPort(
                    port=port,
                    peer_device=peer_dev,
                    peer_port=peer_port,
                    native_vlan=link_native,
                    allowed_vlans=allowed,
                    disable_dtp=project.security.disable_dtp,
                    encapsulation_required=profile.trunk_encapsulation,
                )
            )

        unused_ports = [p for p in profile.all_ports if p not in used_ports]
        unused_ranges = tuple(compress_ports(unused_ports))
        use_parking = project.security.shutdown_unused_ports and bool(unused_ranges)
        if use_parking:
            local_vlan_ids.add(parking_vlan_id)

        local_vlans = tuple(
            (
                vid,
                parking_vlan_name
                if vid == parking_vlan_id and vid not in vlan_map
                else vlan_map[vid].name,
            )
            for vid in sorted(local_vlan_ids)
        )

        mgmt_ip, mgmt_pinned = mgmt_assignments[sw.name]
        management = ResolvedSwitchManagement(
            vlan_id=mgmt_vlan_id,
            vlan_name=mgmt_alloc.vlan_name,
            ip_address=mgmt_ip,
            netmask=mgmt_alloc.netmask,
            default_gateway=mgmt_alloc.gateway,
            pinned=mgmt_pinned,
        )

        resolved_switches.append(
            ResolvedSwitch(
                name=sw.name,
                model=sw.model,
                vlans=local_vlans,
                access_groups=tuple(access_groups),
                trunk_ports=tuple(trunk_ports),
                unused_ranges=unused_ranges,
                shutdown_unused_ports=project.security.shutdown_unused_ports,
                parking_vlan=parking_vlan_id if use_parking else None,
                management=management,
            )
        )

    return ResolvedNetwork(
        project_name=project.project.name,
        platform=project.project.platform,
        base_network=project.network.base,
        management_vlan=mgmt_vlan_id,
        native_vlan=project.network.native_vlan,
        gateway_position=project.network.gateway_position,
        vlans=resolved_vlans,
        allocations=tuple(allocations),
        routers=tuple(resolved_routers),
        switches=tuple(resolved_switches),
    )

