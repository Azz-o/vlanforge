"""Convert an ImportedTopology into a valid VLANForge YAML project file."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import yaml

from vlanforge.importer.xml_parser import ImportedDevice, ImportedTopology
from vlanforge.models.hardware import get_hardware_profile
from vlanforge.models.ports import compress_ports

INVALID_HOST_CHARS_RE = re.compile(r"[^A-Za-z0-9_-]+")
INVALID_VLAN_CHARS_RE = re.compile(r"[^A-Za-z0-9_-]+")


@dataclass(frozen=True)
class ImportSummary:
    project_name: str
    routers: tuple[str, ...]
    switches: tuple[str, ...]
    hosts: tuple[str, ...]
    trunk_count: int
    access_group_count: int
    notes: tuple[str, ...]


def _sanitize_hostname(raw: str, fallback: str) -> str:
    cleaned = INVALID_HOST_CHARS_RE.sub("-", raw.strip()).strip("-")
    if not cleaned:
        return fallback
    if not cleaned[0].isalpha():
        cleaned = f"D-{cleaned}"
    return cleaned[:63]


def _sanitize_vlan_name(raw: str, vid: int) -> str:
    cleaned = INVALID_VLAN_CHARS_RE.sub("_", raw.strip()).strip("_")
    return (cleaned or f"VLAN{vid}")[:32]


def _unique_hostnames(devices: list[ImportedDevice]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    used: set[str] = set()
    for idx, dev in enumerate(devices, start=1):
        base = _sanitize_hostname(dev.name, f"DEV{idx}")
        candidate = base
        suffix = 2
        while candidate in used:
            candidate = f"{base[:58]}_{suffix}"
            suffix += 1
        used.add(candidate)
        mapping[dev.name] = candidate
    return mapping


def topology_to_project_yaml(
    topology: ImportedTopology,
    *,
    project_name: str = "imported-campus",
    base_network: str = "192.168.0.0/16",
    management_vlan: int = 50,
    native_vlan: int = 99,
) -> tuple[str, ImportSummary]:
    """Build a starter VLANForge YAML document and summary from an ImportedTopology."""
    notes = list(topology.notes)
    managed = [d for d in topology.devices if d.role in {"router", "switch"} and d.mapped_profile]
    hosts = [d for d in topology.devices if d.role == "host"]
    ignored = [d for d in topology.devices if d.role == "other"]

    for dev in ignored:
        notes.append(f"Ignored unsupported device '{dev.name}' ({dev.raw_model}).")

    name_map = _unique_hostnames(managed)
    dev_by_orig = {d.name: d for d in managed}
    host_names = {h.name for h in hosts}

    for orig, clean in name_map.items():
        if orig != clean:
            notes.append(f"Normalized hostname '{orig}' -> '{clean}' for Cisco IOS compliance.")

    routers = [d for d in managed if d.role == "router"]
    switches = [d for d in managed if d.role == "switch"]

    # Determine starter VLAN set (reuse discovered data VLANs when present)
    vlan_entries: dict[int, dict[str, Any]] = {}
    for vid, vname in topology.discovered_vlans:
        if vid in {management_vlan, native_vlan, 999}:
            continue
        vlan_entries[vid] = {
            "id": vid,
            "name": _sanitize_vlan_name(vname, vid),
            "hosts": 30,
        }

    if not vlan_entries:
        # Create one clean data VLAN per switch (10, 20, 30...) or default VLAN 10
        count = max(1, min(len(switches), 4))
        for idx in range(count):
            vid = (idx + 1) * 10
            vlan_entries[vid] = {"id": vid, "name": f"USERS_{vid}", "hosts": 30}

    data_vlan_ids = sorted(vlan_entries)
    vlan_entries[management_vlan] = {"id": management_vlan, "name": "ADMIN", "hosts": 6}
    vlan_entries[native_vlan] = {"id": native_vlan, "name": "NATIVE", "routed": False}

    ordered_vlans = [vlan_entries[vid] for vid in sorted(vlan_entries)]
    all_trunk_vlans = sorted(vlan_entries)

    # Split links into infrastructure trunks vs host access ports
    trunk_links: list[dict[str, Any]] = []
    host_ports_by_switch: dict[str, list[tuple[str, str]]] = {
        name_map[s.name]: [] for s in switches
    }

    for link in topology.links:
        a_is_infra = link.device_a in dev_by_orig
        b_is_infra = link.device_b in dev_by_orig

        if a_is_infra and b_is_infra:
            dev_a = dev_by_orig[link.device_a]
            dev_b = dev_by_orig[link.device_b]
            prof_a = get_hardware_profile(dev_a.mapped_profile or "cisco-2960")
            prof_b = get_hardware_profile(dev_b.mapped_profile or "cisco-2960")
            if not prof_a.has_port(link.port_a) or not prof_b.has_port(link.port_b):
                notes.append(
                    f"Skipped link {link.device_a}:{link.port_a} <-> "
                    f"{link.device_b}:{link.port_b} (port outside mapped hardware profile)."
                )
                continue
            trunk_links.append(
                {
                    "type": "trunk",
                    "endpoints": [
                        f"{name_map[link.device_a]}:{link.port_a}",
                        f"{name_map[link.device_b]}:{link.port_b}",
                    ],
                    "native_vlan": native_vlan,
                    "allowed_vlans": all_trunk_vlans,
                }
            )
        elif (
            a_is_infra
            and link.device_b in host_names
            and dev_by_orig[link.device_a].role == "switch"
        ):
            sw_name = name_map[link.device_a]
            prof = get_hardware_profile(dev_by_orig[link.device_a].mapped_profile or "cisco-2960")
            if prof.has_port(link.port_a):
                host_ports_by_switch[sw_name].append((link.port_a, link.device_b))
        elif (
            b_is_infra
            and link.device_a in host_names
            and dev_by_orig[link.device_b].role == "switch"
        ):
            sw_name = name_map[link.device_b]
            prof = get_hardware_profile(dev_by_orig[link.device_b].mapped_profile or "cisco-2960")
            if prof.has_port(link.port_b):
                host_ports_by_switch[sw_name].append((link.port_b, link.device_a))

    device_entries: list[dict[str, Any]] = []
    for rtr in routers:
        device_entries.append(
            {
                "name": name_map[rtr.name],
                "type": "router",
                "model": rtr.mapped_profile,
            }
        )

    total_access_groups = 0
    for sw_idx, sw in enumerate(switches):
        sw_name = name_map[sw.name]
        assigned_vlan = data_vlan_ids[sw_idx % len(data_vlan_ids)]
        attached = host_ports_by_switch.get(sw_name, [])

        access_groups: list[dict[str, Any]] = []
        if attached:
            ports_only = [p for p, _ in attached]
            host_labels = ", ".join(sorted(h for _, h in attached)[:3])
            suffix = "..." if len(attached) > 3 else ""
            for rng in compress_ports(ports_only):
                selector = (
                    f"{rng.prefix}{rng.slot}{rng.start}-{rng.end}"
                    if rng.is_range
                    else f"{rng.prefix}{rng.slot}{rng.start}"
                )
                access_groups.append(
                    {
                        "ports": selector,
                        "vlan": assigned_vlan,
                        "description": f"Hosts ({host_labels}{suffix})",
                    }
                )
                total_access_groups += 1

        entry: dict[str, Any] = {
            "name": sw_name,
            "type": "switch",
            "model": sw.mapped_profile,
        }
        if access_groups:
            entry["access_ports"] = access_groups
        device_entries.append(entry)

    clean_proj_name = _sanitize_hostname(project_name, "imported-campus")
    doc: dict[str, Any] = {
        "project": {
            "name": clean_proj_name,
            "platform": "cisco-ios",
        },
        "network": {
            "base": base_network,
            "management_vlan": management_vlan,
            "native_vlan": native_vlan,
            "gateway_position": "first",
        },
        "security": {
            "shutdown_unused_ports": True,
            "parking_vlan": 999,
            "disable_dtp": True,
            "bpdu_guard": True,
            "port_security": {
                "enabled": True,
                "max_mac": 1,
                "mac_mode": "sticky",
                "violation": "shutdown",
            },
        },
        "vlans": ordered_vlans,
        "devices": device_entries,
        "links": trunk_links,
    }

    yaml_text = yaml.safe_dump(doc, sort_keys=False, indent=2)
    summary = ImportSummary(
        project_name=clean_proj_name,
        routers=tuple(name_map[r.name] for r in routers),
        switches=tuple(name_map[s.name] for s in switches),
        hosts=tuple(h.name for h in hosts),
        trunk_count=len(trunk_links),
        access_group_count=total_access_groups,
        notes=tuple(notes),
    )
    return yaml_text, summary

