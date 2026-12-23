"""Cisco Packet Tracer (.pkt / .xml) topology importer."""

from pathlib import Path

from vlanforge.importer.converter import ImportSummary, topology_to_project_yaml
from vlanforge.importer.pkt_codec import PktDecodeError, decode_pkt_to_xml, encode_pkt_v7
from vlanforge.importer.xml_parser import (
    ImportedDevice,
    ImportedHostIp,
    ImportedLink,
    ImportedTopology,
    PktParseError,
    parse_packet_tracer_xml,
)


def import_pkt_bytes(
    raw_bytes: bytes,
    *,
    filename: str = "imported.pkt",
) -> tuple[str, ImportSummary, ImportedTopology]:
    """Decode, parse, and convert Packet Tracer bytes (.pkt or .xml) to VLANForge YAML."""
    xml_text = decode_pkt_to_xml(raw_bytes)
    topology = parse_packet_tracer_xml(xml_text)
    project_name = Path(filename).stem or "imported-campus"
    yaml_text, summary = topology_to_project_yaml(topology, project_name=project_name)
    return yaml_text, summary, topology


__all__ = [
    "ImportSummary",
    "ImportedDevice",
    "ImportedHostIp",
    "ImportedLink",
    "ImportedTopology",
    "PktDecodeError",
    "PktParseError",
    "decode_pkt_to_xml",
    "encode_pkt_v7",
    "import_pkt_bytes",
    "parse_packet_tracer_xml",
    "topology_to_project_yaml",
]

