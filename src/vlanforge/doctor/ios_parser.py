"""Parse Cisco IOS running-config blocks from Packet Tracer devices into structured state."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Literal

from vlanforge.importer.xml_parser import ImportedDevice
from vlanforge.models.ports import normalize_port

INTERFACE_RE = re.compile(r"^interface\s+(\S+)$", re.IGNORECASE)
SUBIF_RE = re.compile(r"^(.+)\.(\d+)$")
SVI_RE = re.compile(r"^vlan\s*(\d+)$", re.IGNORECASE)
VLAN_BLOCK_RE = re.compile(r"^vlan\s+(\d+)$", re.IGNORECASE)
VLAN_NAME_RE = re.compile(r"^name\s+(\S+)$", re.IGNORECASE)
ACCESS_VLAN_RE = re.compile(r"^switchport\s+access\s+vlan\s+(\d+)$", re.IGNORECASE)
NATIVE_VLAN_RE = re.compile(r"^switchport\s+trunk\s+native\s+vlan\s+(\d+)$", re.IGNORECASE)
ALLOWED_VLAN_RE = re.compile(
    r"^switchport\s+trunk\s+allowed\s+vlan(?:\s+(add|remove|except))?\s+(\S+)$",
    re.IGNORECASE,
)
ENCAP_DOT1Q_RE = re.compile(
    r"^encapsulation\s+dot1q\s+(\d+)(\s+native)?$",
    re.IGNORECASE,
)
IP_ADDR_RE = re.compile(
    r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$",
    re.IGNORECASE,
)
DEFAULT_GW_RE = re.compile(r"^ip\s+default-gateway\s+(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE)
VTP_MODE_RE = re.compile(r"^vtp\s+mode\s+(server|client|transparent|off)$", re.IGNORECASE)
VTP_DOMAIN_RE = re.compile(r"^vtp\s+domain\s+(\S+)$", re.IGNORECASE)
HOSTNAME_RE = re.compile(r"^hostname\s+(\S+)$", re.IGNORECASE)

PortMode = Literal["access", "trunk", "dynamic", "routed", "svi"]


@dataclass
class ParsedInterface:
    """Parsed live state of a single IOS physical port, subinterface, or SVI."""

    name: str
    parent_port: str | None = None
    subinterface_id: int | None = None
    svi_vlan: int | None = None
    shutdown: bool = False
    mode: PortMode = "dynamic"
    access_vlan: int = 1
    native_vlan: int = 1
    allowed_vlans: set[int] | None = None  # None = all VLANs allowed (IOS default)
    encapsulation_vlan: int | None = None
    encapsulation_native: bool = False
    ip_address: IPv4Address | None = None
    netmask: IPv4Address | None = None
    network: IPv4Network | None = None
    port_security: bool = False


@dataclass
class ParsedDeviceState:
    """Structured IOS state extracted from a Packet Tracer device's running config."""

    name: str
    role: Literal["router", "switch", "host", "other"]
    raw_model: str
    hostname: str
    vlans: dict[int, str] = field(default_factory=lambda: {1: "default"})
    interfaces: dict[str, ParsedInterface] = field(default_factory=dict)
    default_gateway: IPv4Address | None = None
    vtp_mode: str | None = None
    vtp_domain: str | None = None


def _parse_vlan_list_expr(expr: str) -> set[int]:
    """Expand Cisco VLAN list expressions like '10,20,50-52,99' into a set of ints."""
    cleaned = expr.strip().lower()
    if cleaned in {"none", ""}:
        return set()
    if cleaned == "all":
        return set(range(1, 4095))
    out: set[int] = set()
    for token in cleaned.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            parts = token.split("-", 1)
            if parts[0].isdigit() and parts[1].isdigit():
                start, end = int(parts[0]), int(parts[1])
                if start <= end:
                    out.update(range(start, end + 1))
        elif token.isdigit():
            out.add(int(token))
    return out


def _canonical_if_name(raw_name: str) -> tuple[str, str | None, int | None, int | None]:
    """Return (canonical_name, parent_port, subif_id, svi_vlan)."""
    stripped = raw_name.strip()
    m_svi = SVI_RE.match(stripped)
    if m_svi:
        vid = int(m_svi.group(1))
        return f"Vlan{vid}", None, None, vid

    m_sub = SUBIF_RE.match(stripped)
    if m_sub:
        raw_parent, sub_str = m_sub.group(1), m_sub.group(2)
        try:
            parent = normalize_port(raw_parent)
        except ValueError:
            parent = raw_parent
        sub_id = int(sub_str)
        return f"{parent}.{sub_id}", parent, sub_id, None

    try:
        return normalize_port(stripped), None, None, None
    except ValueError:
        return stripped, None, None, None


def parse_ios_config(device: ImportedDevice) -> ParsedDeviceState:
    """Parse running_config (falling back to startup_config) of an ImportedDevice."""
    lines = device.running_config or device.startup_config
    state = ParsedDeviceState(
        name=device.name,
        role=device.role,
        raw_model=device.raw_model,
        hostname=device.name,
    )

    current_if: ParsedInterface | None = None
    current_vlan: int | None = None

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped == "!":
            if stripped == "!":
                current_if = None
                current_vlan = None
            continue

        is_indented = raw_line[0].isspace()

        if not is_indented:
            current_if = None
            current_vlan = None

            m_host = HOSTNAME_RE.match(stripped)
            if m_host:
                state.hostname = m_host.group(1)
                continue

            m_gw = DEFAULT_GW_RE.match(stripped)
            if m_gw:
                state.default_gateway = IPv4Address(m_gw.group(1))
                continue

            m_vtp_mode = VTP_MODE_RE.match(stripped)
            if m_vtp_mode:
                state.vtp_mode = m_vtp_mode.group(1).lower()
                continue

            m_vtp_dom = VTP_DOMAIN_RE.match(stripped)
            if m_vtp_dom:
                state.vtp_domain = m_vtp_dom.group(1)
                continue

            m_vlan = VLAN_BLOCK_RE.match(stripped)
            if m_vlan:
                vid = int(m_vlan.group(1))
                current_vlan = vid
                state.vlans.setdefault(vid, f"VLAN{vid:04d}")
                continue

            m_if = INTERFACE_RE.match(stripped)
            if m_if:
                canon, parent, sub_id, svi_vid = _canonical_if_name(m_if.group(1))
                default_mode: PortMode = (
                    "svi"
                    if svi_vid is not None
                    else ("routed" if device.role == "router" else "dynamic")
                )
                iface = state.interfaces.get(canon)
                if iface is None:
                    iface = ParsedInterface(
                        name=canon,
                        parent_port=parent,
                        subinterface_id=sub_id,
                        svi_vlan=svi_vid,
                        mode=default_mode,
                    )
                    state.interfaces[canon] = iface
                current_if = iface
                continue

        elif current_vlan is not None:
            m_vname = VLAN_NAME_RE.match(stripped)
            if m_vname:
                state.vlans[current_vlan] = m_vname.group(1)

        elif current_if is not None:
            lower = stripped.lower()
            if lower == "shutdown":
                current_if.shutdown = True
            elif lower == "no shutdown":
                current_if.shutdown = False
            elif lower == "switchport mode access":
                current_if.mode = "access"
            elif lower == "switchport mode trunk":
                current_if.mode = "trunk"
            elif lower.startswith("switchport mode dynamic"):
                current_if.mode = "dynamic"
            elif lower == "switchport port-security":
                current_if.port_security = True
            elif (m_acc := ACCESS_VLAN_RE.match(stripped)) is not None:
                current_if.access_vlan = int(m_acc.group(1))
            elif (m_nat := NATIVE_VLAN_RE.match(stripped)) is not None:
                current_if.native_vlan = int(m_nat.group(1))
            elif (m_all := ALLOWED_VLAN_RE.match(stripped)) is not None:
                op = (m_all.group(1) or "").lower()
                expr = m_all.group(2)
                if op == "add":
                    if current_if.allowed_vlans is not None:
                        current_if.allowed_vlans.update(_parse_vlan_list_expr(expr))
                elif op == "remove":
                    base_set = (
                        set(range(1, 4095))
                        if current_if.allowed_vlans is None
                        else current_if.allowed_vlans
                    )
                    base_set.difference_update(_parse_vlan_list_expr(expr))
                    current_if.allowed_vlans = base_set
                elif op == "except":
                    current_if.allowed_vlans = set(range(1, 4095)) - _parse_vlan_list_expr(expr)
                else:
                    if expr.strip().lower() == "all":
                        current_if.allowed_vlans = None
                    else:
                        current_if.allowed_vlans = _parse_vlan_list_expr(expr)
            elif (m_enc := ENCAP_DOT1Q_RE.match(stripped)) is not None:
                current_if.encapsulation_vlan = int(m_enc.group(1))
                current_if.encapsulation_native = bool(m_enc.group(2))
            elif (m_ip := IP_ADDR_RE.match(stripped)) is not None:
                ip_str, mask_str = m_ip.group(1), m_ip.group(2)
                try:
                    iface_obj = IPv4Interface(f"{ip_str}/{mask_str}")
                    current_if.ip_address = iface_obj.ip
                    current_if.netmask = IPv4Address(mask_str)
                    current_if.network = iface_obj.network
                except ValueError:
                    pass

    return state

