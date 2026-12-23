"""Cisco hardware profile registry for supported devices."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from vlanforge.models.ports import expand_port_spec, normalize_port


@dataclass(frozen=True)
class HardwareProfile:
    """Physical interface inventory and IOS feature capabilities for a device model."""

    model: str
    role: Literal["switch", "router"]
    port_specs: tuple[str, ...]
    trunk_encapsulation: bool = False
    max_active_svis: int = 0
    max_port_security_mac: int = 0
    supports_roas: bool = False
    vty_end: int = 4

    @property
    def all_ports(self) -> tuple[str, ...]:
        ports: list[str] = []
        for spec in self.port_specs:
            ports.extend(expand_port_spec(spec))
        return tuple(ports)

    def has_port(self, port: str) -> bool:
        try:
            canonical = normalize_port(port)
        except ValueError:
            return False
        return canonical in self.all_ports


HARDWARE_PROFILES: dict[str, HardwareProfile] = {
    "cisco-2960": HardwareProfile(
        model="cisco-2960",
        role="switch",
        port_specs=("FastEthernet0/1-24", "GigabitEthernet0/1-2"),
        trunk_encapsulation=False,
        max_active_svis=1,
        max_port_security_mac=132,
        supports_roas=False,
        vty_end=15,
    ),
    "cisco-3560": HardwareProfile(
        model="cisco-3560",
        role="switch",
        port_specs=("FastEthernet0/1-24", "GigabitEthernet0/1-2"),
        trunk_encapsulation=True,
        max_active_svis=1,
        max_port_security_mac=132,
        supports_roas=False,
        vty_end=15,
    ),
    "cisco-2911": HardwareProfile(
        model="cisco-2911",
        role="router",
        port_specs=("GigabitEthernet0/0-2",),
        trunk_encapsulation=False,
        max_active_svis=0,
        max_port_security_mac=0,
        supports_roas=True,
        vty_end=4,
    ),
    "cisco-1941": HardwareProfile(
        model="cisco-1941",
        role="router",
        port_specs=("GigabitEthernet0/0-1",),
        trunk_encapsulation=False,
        max_active_svis=0,
        max_port_security_mac=0,
        supports_roas=True,
        vty_end=4,
    ),
}


def get_hardware_profile(model: str) -> HardwareProfile:
    """Look up a hardware profile by model key."""
    try:
        return HARDWARE_PROFILES[model]
    except KeyError as exc:
        supported = ", ".join(sorted(HARDWARE_PROFILES))
        raise ValueError(f"Unsupported hardware model '{model}'. Supported: {supported}") from exc

