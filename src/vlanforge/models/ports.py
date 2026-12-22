"""Cisco IOS interface parsing, normalization, expansion, and range compression."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

PORT_SPEC_RE = re.compile(
    r"^(?P<prefix>[A-Za-z]+)\s*(?P<slot>(?:\d+/)+)(?P<start>\d+)(?:\s*-\s*(?P<end>\d+))?$"
)

PREFIX_ALIASES: dict[str, str] = {
    "fa": "FastEthernet",
    "fasteth": "FastEthernet",
    "fastethernet": "FastEthernet",
    "g": "GigabitEthernet",
    "gi": "GigabitEthernet",
    "gig": "GigabitEthernet",
    "gigeth": "GigabitEthernet",
    "gigabitethernet": "GigabitEthernet",
    "te": "TenGigabitEthernet",
    "tengigabitethernet": "TenGigabitEthernet",
}

PREFIX_ORDER: dict[str, int] = {
    "FastEthernet": 0,
    "GigabitEthernet": 1,
    "TenGigabitEthernet": 2,
}


@dataclass(frozen=True)
class PortRange:
    """A single Cisco IOS port or contiguous range within one interface prefix and slot."""

    prefix: str
    slot: str
    start: int
    end: int

    @property
    def is_range(self) -> bool:
        return self.end > self.start

    @property
    def ios_selector(self) -> str:
        if self.is_range:
            return f"{self.prefix}{self.slot}{self.start} - {self.end}"
        return f"{self.prefix}{self.slot}{self.start}"

    @property
    def ios_command(self) -> str:
        if self.is_range:
            return f"interface range {self.ios_selector}"
        return f"interface {self.ios_selector}"


def _canonical_prefix(raw_prefix: str) -> str:
    canonical = PREFIX_ALIASES.get(raw_prefix.lower())
    if canonical is None:
        raise ValueError(f"Unsupported interface prefix: '{raw_prefix}'")
    return canonical


def parse_port_parts(port: str) -> tuple[str, str, int]:
    """Parse a single Cisco IOS interface name into (canonical_prefix, slot, port_number)."""
    match = PORT_SPEC_RE.match(port.strip())
    if not match or match.group("end") is not None:
        raise ValueError(f"Invalid single interface name: '{port}'")
    prefix = _canonical_prefix(match.group("prefix"))
    return prefix, match.group("slot"), int(match.group("start"))


def normalize_port(port: str) -> str:
    """Normalize aliases like 'Gi0/1' or 'fa0/12' into canonical Cisco IOS names."""
    prefix, slot, number = parse_port_parts(port)
    return f"{prefix}{slot}{number}"


def expand_port_spec(spec: str) -> list[str]:
    """Expand a single port or same-slot range (e.g. 'Fa0/1-4') into canonical port names."""
    match = PORT_SPEC_RE.match(spec.strip())
    if not match:
        raise ValueError(f"Invalid interface specification: '{spec}'")

    prefix = _canonical_prefix(match.group("prefix"))
    slot = match.group("slot")
    start = int(match.group("start"))
    end = int(match.group("end")) if match.group("end") is not None else start

    if end < start:
        raise ValueError(f"Invalid descending port range: '{spec}'")

    return [f"{prefix}{slot}{num}" for num in range(start, end + 1)]


def _port_sort_key(port: str) -> tuple[int, str, tuple[int, ...], int]:
    prefix, slot, num = parse_port_parts(port)
    slot_tuple = tuple(int(part) for part in slot.rstrip("/").split("/"))
    return (PREFIX_ORDER.get(prefix, 99), prefix, slot_tuple, num)


def compress_ports(ports: Iterable[str]) -> list[PortRange]:
    """Group canonical port names into contiguous per-prefix/per-slot PortRange blocks."""
    normalized = sorted({normalize_port(p) for p in ports}, key=_port_sort_key)
    if not normalized:
        return []

    ranges: list[PortRange] = []
    cur_prefix, cur_slot, cur_start = parse_port_parts(normalized[0])
    cur_end = cur_start

    for port in normalized[1:]:
        prefix, slot, num = parse_port_parts(port)
        if prefix == cur_prefix and slot == cur_slot and num == cur_end + 1:
            cur_end = num
        else:
            ranges.append(PortRange(cur_prefix, cur_slot, cur_start, cur_end))
            cur_prefix, cur_slot, cur_start, cur_end = prefix, slot, num, num

    ranges.append(PortRange(cur_prefix, cur_slot, cur_start, cur_end))
    return ranges


def parse_endpoint(raw: str) -> tuple[str, str]:
    """Parse 'DEVICE:INTERFACE' into (device_name, canonical_port)."""
    parts = raw.split(":")
    if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
        raise ValueError(f"Invalid link endpoint '{raw}'; expected 'DEVICE:INTERFACE'")
    return parts[0].strip(), normalize_port(parts[1].strip())

