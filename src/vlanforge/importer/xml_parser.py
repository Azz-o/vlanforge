"""Parse Packet Tracer XML into a reusable ImportedTopology intermediate model."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Literal

from vlanforge.models.ports import normalize_port

DeviceRole = Literal["router", "switch", "host", "other"]

MODEL_PROFILE_MAP: tuple[tuple[str, str, DeviceRole], ...] = (
    ("2960", "cisco-2960", "switch"),
    ("3560", "cisco-3560", "switch"),
    ("3650", "cisco-3560", "switch"),
    ("2950", "cisco-2960", "switch"),
    ("switch-pt", "cisco-2960", "switch"),
    ("2911", "cisco-2911", "router"),
    ("2901", "cisco-1941", "router"),
    ("1941", "cisco-1941", "router"),
    ("2811", "cisco-1941", "router"),
    ("4321", "cisco-1941", "router"),
    ("4331", "cisco-2911", "router"),
    ("router-pt", "cisco-2911", "router"),
)

HOST_KEYWORDS = ("pc-pt", "laptop-pt", "server-pt", "printer-pt", "pc", "laptop", "server")
IOS_VLAN_RE = re.compile(r"^vlan\s+(\d+)$", re.IGNORECASE)
IOS_VLAN_NAME_RE = re.compile(r"^\s+name\s+(\S+)$", re.IGNORECASE)


class PktParseError(Exception):
    """Raised when Packet Tracer XML cannot be parsed into a topology."""


@dataclass(frozen=True)
class ImportedHostIp:
    ip_address: str | None = None
    subnet_mask: str | None = None
    gateway: str | None = None
    dhcp: bool = False


@dataclass(frozen=True)
class ImportedDevice:
    save_ref_id: str
    name: str
    raw_model: str
    role: DeviceRole
    mapped_profile: str | None
    running_config: tuple[str, ...] = ()
    startup_config: tuple[str, ...] = ()
    host_ip: ImportedHostIp | None = None


@dataclass(frozen=True)
class ImportedLink:
    device_a: str
    port_a: str
    device_b: str
    port_b: str
    link_type: str = "straight"


@dataclass(frozen=True)
class ImportedTopology:
    devices: tuple[ImportedDevice, ...]
    links: tuple[ImportedLink, ...]
    discovered_vlans: tuple[tuple[int, str], ...] = ()
    notes: tuple[str, ...] = field(default_factory=tuple)


def _classify_device(raw_model: str, type_text: str) -> tuple[DeviceRole, str | None]:
    combined = f"{raw_model} {type_text}".lower()
    for needle, profile, role in MODEL_PROFILE_MAP:
        if needle in combined:
            return role, profile
    if any(kw in combined for kw in HOST_KEYWORDS):
        return "host", None
    if "switch" in combined:
        return "switch", "cisco-2960"
    if "router" in combined:
        return "router", "cisco-2911"
    return "other", None


def _extract_config_lines(engine: ET.Element, tag_name: str) -> tuple[str, ...]:
    block = engine.find(tag_name)
    if block is None:
        return ()
    lines = [el.text for el in block.findall("LINE") if el.text is not None]
    if lines:
        return tuple(lines)
    if block.text and block.text.strip():
        return tuple(block.text.splitlines())
    return ()


def _extract_host_ip(engine: ET.Element) -> ImportedHostIp | None:
    ip_addr = None
    mask = None
    gateway = None
    dhcp = False

    gw_el = engine.find(".//GATEWAY")
    if gw_el is not None and gw_el.text and gw_el.text.strip():
        gateway = gw_el.text.strip()

    for port_el in engine.findall(".//PORT"):
        ip_el = port_el.find("IP")
        mask_el = port_el.find("SUBNET")
        if ip_el is not None and ip_el.text and ip_el.text.strip():
            ip_addr = ip_el.text.strip()
            if mask_el is not None and mask_el.text and mask_el.text.strip():
                mask = mask_el.text.strip()
            dhcp_el = port_el.find("DHCP")
            if dhcp_el is not None and dhcp_el.text:
                dhcp = dhcp_el.text.strip().lower() in {"1", "true"}
            break

    if ip_addr is None and gateway is None:
        return None
    return ImportedHostIp(ip_address=ip_addr, subnet_mask=mask, gateway=gateway, dhcp=dhcp)


def _safe_normalize_port(raw_port: str) -> str:
    cleaned = raw_port.strip()
    try:
        return normalize_port(cleaned)
    except ValueError:
        return cleaned


def _extract_vlans_from_devices(devices: list[ImportedDevice]) -> tuple[tuple[int, str], ...]:
    vlans: dict[int, str] = {}
    for dev in devices:
        current_vid: int | None = None
        for line in dev.running_config:
            m_vid = IOS_VLAN_RE.match(line.strip())
            if m_vid:
                vid = int(m_vid.group(1))
                if 2 <= vid <= 1001:
                    current_vid = vid
                    vlans.setdefault(vid, f"VLAN{vid}")
                else:
                    current_vid = None
                continue
            if current_vid is not None:
                m_name = IOS_VLAN_NAME_RE.match(line)
                if m_name:
                    vlans[current_vid] = m_name.group(1)
                    continue
            if line.strip() == "!" or (line and not line.startswith(" ")):
                current_vid = None
    return tuple(sorted(vlans.items()))


def parse_packet_tracer_xml(xml_text: str) -> ImportedTopology:
    """Parse Packet Tracer XML into ImportedTopology (devices, links, live configs, host IPs)."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise PktParseError(f"Malformed Packet Tracer XML: {exc}") from exc

    network = root.find("NETWORK")
    if network is None:
        raise PktParseError("XML does not contain a <NETWORK> element.")

    devices: list[ImportedDevice] = []
    ref_to_name: dict[str, str] = {}
    notes: list[str] = []

    devices_el = network.find("DEVICES")
    if devices_el is not None:
        for idx, dev_el in enumerate(devices_el.findall("DEVICE")):
            engine = dev_el.find("ENGINE")
            if engine is None:
                continue

            name_el = engine.find("NAME")
            sys_name_el = engine.find("SYS_NAME")
            name_text = name_el.text.strip() if name_el is not None and name_el.text else ""
            sys_text = (
                sys_name_el.text.strip() if sys_name_el is not None and sys_name_el.text else ""
            )
            raw_name = name_text or sys_text or f"DEV{idx + 1}"

            ref_el = engine.find("SAVE_REF_ID")
            save_ref = (
                ref_el.text.strip()
                if ref_el is not None and ref_el.text and ref_el.text.strip()
                else raw_name
            )

            type_el = engine.find("TYPE")
            raw_model = ""
            type_text = ""
            if type_el is not None:
                raw_model = (type_el.attrib.get("model") or "").strip()
                type_text = (type_el.text or "").strip()
            if not raw_model:
                raw_model = type_text or "unknown"

            role, mapped_profile = _classify_device(raw_model, type_text)
            if role in {"router", "switch"} and mapped_profile is not None:
                if mapped_profile.split("-")[1] not in raw_model.lower():
                    notes.append(
                        f"Mapped '{raw_name}' ({raw_model}) to supported profile "
                        f"'{mapped_profile}'."
                    )

            running = _extract_config_lines(engine, "RUNNINGCONFIG")
            startup = _extract_config_lines(engine, "STARTUPCONFIG")
            host_ip = _extract_host_ip(engine) if role == "host" else None

            devices.append(
                ImportedDevice(
                    save_ref_id=save_ref,
                    name=raw_name,
                    raw_model=raw_model,
                    role=role,
                    mapped_profile=mapped_profile,
                    running_config=running,
                    startup_config=startup,
                    host_ip=host_ip,
                )
            )
            ref_to_name[save_ref] = raw_name
            ref_to_name[raw_name] = raw_name

    links: list[ImportedLink] = []
    links_el = network.find("LINKS")
    if links_el is not None:
        for link_el in links_el.findall("LINK"):
            cable = link_el.find("CABLE")
            if cable is None:
                continue
            from_el = cable.find("FROM")
            to_el = cable.find("TO")
            ports = [p.text.strip() for p in cable.findall("PORT") if p.text and p.text.strip()]
            if from_el is None or to_el is None or not from_el.text or not to_el.text:
                continue
            if len(ports) < 2:
                continue

            dev_a = ref_to_name.get(from_el.text.strip())
            dev_b = ref_to_name.get(to_el.text.strip())
            if not dev_a or not dev_b:
                continue

            link_type_el = cable.find("TYPE")
            link_type = (
                link_type_el.text.strip()
                if link_type_el is not None and link_type_el.text
                else "straight"
            )
            links.append(
                ImportedLink(
                    device_a=dev_a,
                    port_a=_safe_normalize_port(ports[0]),
                    device_b=dev_b,
                    port_b=_safe_normalize_port(ports[1]),
                    link_type=link_type,
                )
            )

    discovered_vlans = _extract_vlans_from_devices(devices)
    return ImportedTopology(
        devices=tuple(devices),
        links=tuple(links),
        discovered_vlans=discovered_vlans,
        notes=tuple(notes),
    )

