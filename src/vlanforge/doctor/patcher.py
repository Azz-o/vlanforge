"""Experimental Packet Tracer XML/.pkt patcher applying Network Doctor remediations."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from vlanforge.doctor.engine import DeviceCliFix, DiagnosisReport, HostIpFix
from vlanforge.importer.pkt_codec import encode_pkt_v7
from vlanforge.models.ports import normalize_port

IF_HEADER_RE = re.compile(r"^interface\s+(\S+)$", re.IGNORECASE)


def _match_interface_line(line: str, target_if: str) -> bool:
    m = IF_HEADER_RE.match(line.strip())
    if not m:
        return False
    raw = m.group(1)
    if raw.lower() == target_if.lower():
        return True
    try:
        return normalize_port(raw) == normalize_port(target_if)
    except ValueError:
        return False


def _locate_interface_block(lines: list[str], target_if: str) -> tuple[int, int] | None:
    """Return (start_idx, end_idx_exclusive) for an interface block inside running-config lines."""
    for idx, line in enumerate(lines):
        if _match_interface_line(line, target_if):
            end = idx + 1
            while end < len(lines) and (lines[end].startswith(" ") or lines[end].strip() == ""):
                end += 1
            return idx, end
    return None


def _ensure_interface_block(lines: list[str], target_if: str) -> tuple[int, int]:
    found = _locate_interface_block(lines, target_if)
    if found is not None:
        return found
    insert_at = len(lines)
    for idx, line in enumerate(lines):
        if line.strip().lower() == "end":
            insert_at = idx
            break
    block = ["!", f"interface {target_if}"]
    lines[insert_at:insert_at] = block
    return insert_at + 1, insert_at + 2


def _apply_cli_fix_to_lines(lines: list[str], fix: DeviceCliFix) -> None:
    kind = fix.patch_kind
    params = fix.patch_params

    if kind == "no_shutdown":
        start, end = _ensure_interface_block(lines, params["interface"])
        lines[start + 1 : end] = [
            ln for ln in lines[start + 1 : end] if ln.strip().lower() != "shutdown"
        ]

    elif kind == "set_trunk":
        start, end = _ensure_interface_block(lines, params["interface"])
        body = [
            ln
            for ln in lines[start + 1 : end]
            if ln.strip().lower() not in {"shutdown", "switchport mode access"}
            and not ln.strip().lower().startswith("switchport mode dynamic")
        ]
        if not any(ln.strip().lower() == "switchport mode trunk" for ln in body):
            body.insert(0, " switchport mode trunk")
        lines[start + 1 : end] = body

    elif kind == "set_native_vlan":
        start, end = _ensure_interface_block(lines, params["interface"])
        body = [
            ln
            for ln in lines[start + 1 : end]
            if not ln.strip().lower().startswith("switchport trunk native vlan")
        ]
        body.append(f" switchport trunk native vlan {params['vlan']}")
        lines[start + 1 : end] = body

    elif kind == "add_allowed_vlan":
        start, end = _ensure_interface_block(lines, params["interface"])
        new_vlans = {int(v) for v in params["vlans"].split(",") if v.isdigit()}
        body = list(lines[start + 1 : end])
        updated = False
        for i, ln in enumerate(body):
            m = re.match(r"^\s*switchport\s+trunk\s+allowed\s+vlan\s+(\S+)$", ln, re.IGNORECASE)
            if m:
                existing = {int(v) for v in m.group(1).split(",") if v.isdigit()}
                merged = ",".join(str(v) for v in sorted(existing | new_vlans))
                body[i] = f" switchport trunk allowed vlan {merged}"
                updated = True
                break
        if not updated:
            merged = ",".join(str(v) for v in sorted(new_vlans))
            body.append(f" switchport trunk allowed vlan {merged}")
        lines[start + 1 : end] = body

    elif kind == "create_vlan":
        vid = params["vlan"]
        vname = params.get("name", f"VLAN{vid}")
        if not any(ln.strip().lower() == f"vlan {vid}" for ln in lines):
            insert_at = 0
            for idx, ln in enumerate(lines):
                if ln.strip().lower().startswith("interface "):
                    insert_at = idx
                    break
            lines[insert_at:insert_at] = [f"vlan {vid}", f" name {vname}", "!"]

    elif kind == "set_default_gateway":
        gw = params["gateway"]
        lines[:] = [
            ln for ln in lines if not ln.strip().lower().startswith("ip default-gateway")
        ]
        insert_at = len(lines)
        for idx, ln in enumerate(lines):
            if ln.strip().lower() == "end":
                insert_at = idx
                break
        lines.insert(insert_at, f"ip default-gateway {gw}")

    elif kind == "vtp_domain":
        dom = params["domain"]
        lines[:] = [ln for ln in lines if not ln.strip().lower().startswith("vtp domain")]
        lines.insert(0, f"vtp domain {dom}")


def _write_config_lines(engine: ET.Element, tag_name: str, lines: list[str]) -> None:
    block = engine.find(tag_name)
    if block is None:
        return
    for child in list(block):
        block.remove(child)
    block.text = None
    for text in lines:
        line_el = ET.SubElement(block, "LINE")
        line_el.text = text


def _apply_host_fix(engine: ET.Element, hfix: HostIpFix) -> None:
    gw_el = engine.find(".//GATEWAY")
    if gw_el is None:
        gw_el = ET.SubElement(engine, "GATEWAY")
    gw_el.text = hfix.gateway

    for port_el in engine.findall(".//PORT"):
        ip_el = port_el.find("IP")
        mask_el = port_el.find("SUBNET")
        if ip_el is None:
            ip_el = ET.SubElement(port_el, "IP")
        if mask_el is None:
            mask_el = ET.SubElement(port_el, "SUBNET")
        ip_el.text = hfix.ip_address
        mask_el.text = hfix.subnet_mask
        break


def patch_packet_tracer_xml(xml_text: str, report: DiagnosisReport) -> str:
    """Apply Network Doctor remediations to Packet Tracer XML and return patched XML."""
    root = ET.fromstring(xml_text)
    network = root.find("NETWORK")
    if network is None:
        return xml_text

    fixes_by_device: dict[str, list[DeviceCliFix]] = {}
    for finding in report.findings:
        for fix in finding.cli_fixes:
            fixes_by_device.setdefault(fix.device, []).append(fix)

    host_fix_by_name = {hf.host: hf for hf in report.host_fixes}

    devices_el = network.find("DEVICES")
    if devices_el is not None:
        for dev_el in devices_el.findall("DEVICE"):
            engine = dev_el.find("ENGINE")
            if engine is None:
                continue
            name_el = engine.find("NAME")
            sys_el = engine.find("SYS_NAME")
            dev_name = (
                (name_el.text.strip() if name_el is not None and name_el.text else "")
                or (sys_el.text.strip() if sys_el is not None and sys_el.text else "")
            )
            if dev_name in fixes_by_device:
                for tag in ("RUNNINGCONFIG", "STARTUPCONFIG"):
                    block = engine.find(tag)
                    if block is None:
                        continue
                    existing = [el.text for el in block.findall("LINE") if el.text is not None]
                    for fix in fixes_by_device[dev_name]:
                        _apply_cli_fix_to_lines(existing, fix)
                    _write_config_lines(engine, tag, existing)

            if dev_name in host_fix_by_name:
                _apply_host_fix(engine, host_fix_by_name[dev_name])

    return ET.tostring(root, encoding="unicode", xml_declaration=True)


def patch_pkt_bytes(xml_text: str, report: DiagnosisReport) -> bytes:
    """Patch Packet Tracer XML and re-encode as a modern .pkt binary file (experimental)."""
    patched_xml = patch_packet_tracer_xml(xml_text, report)
    return encode_pkt_v7(patched_xml)

