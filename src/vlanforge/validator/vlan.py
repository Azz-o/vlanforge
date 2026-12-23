"""VLAN ID, reference, usage, and Layer 2 security policy validation."""

from __future__ import annotations

from vlanforge.models.schema import ProjectConfig, VlanConfig
from vlanforge.validator.types import ValidationFinding


def _check_cisco_vlan_id(vid: int, target: str) -> ValidationFinding | None:
    if vid < 1 or vid > 4094:
        return ValidationFinding(
            code="VF-E002",
            severity="ERROR",
            target=target,
            message=f"VLAN ID {vid} is outside the valid IEEE 802.1Q range (1-4094).",
            hint="Choose a normal-range VLAN ID between 2 and 1001.",
        )
    if 1002 <= vid <= 1005:
        return ValidationFinding(
            code="VF-E002",
            severity="ERROR",
            target=target,
            message=f"VLAN ID {vid} is reserved by Cisco IOS for legacy FDDI/Token Ring.",
            hint="Choose a normal-range VLAN ID between 2 and 1001.",
        )
    if 1006 <= vid <= 4094:
        return ValidationFinding(
            code="VF-E002",
            severity="ERROR",
            target=target,
            message=(
                f"Extended-range VLAN ID {vid} (1006-4094) is unsupported on v1.0 L2 profiles "
                "without VTP transparent mode."
            ),
            hint="Choose a normal-range VLAN ID between 2 and 1001.",
        )
    return None


def validate_vlans(project: ProjectConfig) -> list[ValidationFinding]:
    """Validate VLAN definitions, network VLAN roles, usage, and security policies."""
    findings: list[ValidationFinding] = []
    vlan_map: dict[int, VlanConfig] = {}

    for vlan in project.vlans:
        if vlan.id in vlan_map:
            findings.append(
                ValidationFinding(
                    code="VF-E001",
                    severity="ERROR",
                    target=f"vlan:{vlan.id}",
                    message=f"Duplicate VLAN ID {vlan.id} ('{vlan.name}').",
                    hint="Assign a unique VLAN ID to every entry in 'vlans'.",
                )
            )
            continue
        vlan_map[vlan.id] = vlan

        id_err = _check_cisco_vlan_id(vlan.id, target=f"vlan:{vlan.id}")
        if id_err is not None:
            findings.append(id_err)

    # Check network.management_vlan and network.native_vlan references
    mgmt_id = project.network.management_vlan
    if mgmt_id not in vlan_map:
        findings.append(
            ValidationFinding(
                code="VF-E003",
                severity="ERROR",
                target="network.management_vlan",
                message=f"Management VLAN {mgmt_id} is not declared in 'vlans'.",
                hint=f"Add VLAN {mgmt_id} to 'vlans' with 'routed: true'.",
            )
        )
    elif not vlan_map[mgmt_id].routed:
        findings.append(
            ValidationFinding(
                code="VF-E003",
                severity="ERROR",
                target=f"vlan:{mgmt_id}",
                message=f"Management VLAN {mgmt_id} cannot be marked 'routed: false'.",
                hint="Set 'routed: true' so the router and switch SVIs receive addresses.",
            )
        )

    native_id = project.network.native_vlan
    if native_id not in vlan_map:
        findings.append(
            ValidationFinding(
                code="VF-E003",
                severity="ERROR",
                target="network.native_vlan",
                message=f"Native VLAN {native_id} is not declared in 'vlans'.",
                hint=f"Add VLAN {native_id} to 'vlans' (recommended with 'routed: false').",
            )
        )

    # Parking VLAN checks (only active when unused ports are shut down)
    sec = project.security
    if sec.shutdown_unused_ports:
        park_id = sec.parking_vlan
        park_id_err = _check_cisco_vlan_id(park_id, target="security.parking_vlan")
        if park_id_err is not None:
            findings.append(park_id_err)
        elif park_id == mgmt_id:
            findings.append(
                ValidationFinding(
                    code="VF-E009",
                    severity="ERROR",
                    target="security.parking_vlan",
                    message=f"Parking VLAN {park_id} collides with management_vlan.",
                    hint="Use a dedicated unused L2-only VLAN ID (e.g. 999) for parking_vlan.",
                )
            )
        elif park_id == native_id:
            findings.append(
                ValidationFinding(
                    code="VF-E009",
                    severity="ERROR",
                    target="security.parking_vlan",
                    message=f"Parking VLAN {park_id} collides with native_vlan.",
                    hint="Use a separate unused L2-only VLAN ID for parking_vlan.",
                )
            )
        elif park_id in vlan_map and vlan_map[park_id].routed:
            findings.append(
                ValidationFinding(
                    code="VF-E009",
                    severity="ERROR",
                    target="security.parking_vlan",
                    message=(
                        f"Parking VLAN {park_id} collides with routed VLAN "
                        f"'{vlan_map[park_id].name}'."
                    ),
                    hint="Set parking_vlan to a dedicated unrouted VLAN ID.",
                )
            )

    # VF-W001: VLAN 1 used as native or access VLAN
    if native_id == 1:
        findings.append(
            ValidationFinding(
                code="VF-W001",
                severity="WARNING",
                target="network.native_vlan",
                message="VLAN 1 is set as the default native VLAN.",
                hint="Use a dedicated non-default L2-only native VLAN (e.g. 99).",
            )
        )

    for idx, link in enumerate(project.links):
        if link.native_vlan == 1:
            findings.append(
                ValidationFinding(
                    code="VF-W001",
                    severity="WARNING",
                    target=f"links[{idx}]",
                    message="Trunk explicitly sets native_vlan to default VLAN 1.",
                    hint="Use a dedicated non-default native VLAN (e.g. 99).",
                )
            )

    for dev in project.devices:
        for group in dev.access_ports:
            if group.vlan == 1:
                findings.append(
                    ValidationFinding(
                        code="VF-W001",
                        severity="WARNING",
                        target=f"{dev.name}:{group.ports}",
                        message="Access ports are assigned to default VLAN 1.",
                        hint="Move user access ports to a dedicated data VLAN.",
                    )
                )

    # VF-W002: Declared VLAN is unused across all devices, roles, and trunks
    used_vlans: set[int] = {mgmt_id, native_id}
    if sec.shutdown_unused_ports:
        used_vlans.add(sec.parking_vlan)
    for dev in project.devices:
        for group in dev.access_ports:
            used_vlans.add(group.vlan)
    for link in project.links:
        used_vlans.update(link.allowed_vlans)
        if link.native_vlan is not None:
            used_vlans.add(link.native_vlan)

    for vid, vlan in sorted(vlan_map.items()):
        if vid not in used_vlans:
            findings.append(
                ValidationFinding(
                    code="VF-W002",
                    severity="WARNING",
                    target=f"vlan:{vid}",
                    message=f"Declared VLAN {vid} ('{vlan.name}') is never used.",
                    hint="Assign it to access ports/trunks or remove it from 'vlans'.",
                )
            )

    # VF-W005 & VF-W006: Security hardening advisories
    if not sec.shutdown_unused_ports:
        findings.append(
            ValidationFinding(
                code="VF-W005",
                severity="WARNING",
                target="security.shutdown_unused_ports",
                message="Unused switchport shutdown is disabled.",
                hint="Enable 'shutdown_unused_ports: true' to park and shut down unused ports.",
            )
        )
    if not sec.disable_dtp:
        findings.append(
            ValidationFinding(
                code="VF-W005",
                severity="WARNING",
                target="security.disable_dtp",
                message="DTP negotiation is not disabled on trunks ('disable_dtp: false').",
                hint="Enable 'disable_dtp: true' to emit 'switchport nonegotiate' on trunks.",
            )
        )
    if not sec.bpdu_guard:
        findings.append(
            ValidationFinding(
                code="VF-W005",
                severity="WARNING",
                target="security.bpdu_guard",
                message="BPDU Guard is disabled on access ports ('bpdu_guard: false').",
                hint="Enable 'bpdu_guard: true' alongside PortFast on access ports.",
            )
        )
    if not sec.port_security.enabled:
        findings.append(
            ValidationFinding(
                code="VF-W005",
                severity="WARNING",
                target="security.port_security",
                message="Global port security is disabled.",
                hint="Enable 'security.port_security.enabled: true' for access port hardening.",
            )
        )
    elif sec.port_security.violation == "protect":
        findings.append(
            ValidationFinding(
                code="VF-W006",
                severity="WARNING",
                target="security.port_security",
                message="Global port-security violation mode is 'protect' (drops silently).",
                hint="Prefer 'shutdown' or 'restrict' so violations are visible in logs/counters.",
            )
        )

    for dev in project.devices:
        for group in dev.access_ports:
            override = group.port_security
            if override is None:
                continue
            eff_enabled = (
                override.enabled if override.enabled is not None else sec.port_security.enabled
            )
            eff_violation = (
                override.violation
                if override.violation is not None
                else sec.port_security.violation
            )
            if sec.port_security.enabled and override.enabled is False:
                findings.append(
                    ValidationFinding(
                        code="VF-W005",
                        severity="WARNING",
                        target=f"{dev.name}:{group.ports}",
                        message="Port security is disabled for this access port group.",
                        hint="Re-enable port security unless this port connects to trusted gear.",
                    )
                )
            elif eff_enabled and override.violation == "protect" and eff_violation == "protect":
                findings.append(
                    ValidationFinding(
                        code="VF-W006",
                        severity="WARNING",
                        target=f"{dev.name}:{group.ports}",
                        message="Port-security violation mode is 'protect' (drops silently).",
                        hint="Prefer 'shutdown' or 'restrict' for visibility.",
                    )
                )

    return findings

