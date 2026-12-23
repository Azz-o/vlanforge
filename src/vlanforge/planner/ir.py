"""Immutable Intermediate Representation (IR) consumed by validation and IOS templates."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import Literal

from vlanforge.models.ports import PortRange
from vlanforge.planner.topology_intel import SwitchRecommendation


@dataclass(frozen=True)
class ResolvedPortSecurity:
    enabled: bool
    max_mac: int
    mac_mode: Literal["sticky", "dynamic"]
    violation: Literal["shutdown", "restrict", "protect"]


@dataclass(frozen=True)
class ResolvedStp:
    enabled: bool
    mode: Literal["rapid-pvst", "pvst"]
    role: Literal["primary", "secondary", "none"]
    vlans: tuple[int, ...]


@dataclass(frozen=True)
class ResolvedVtp:
    enabled: bool
    version: Literal[1, 2]
    mode: Literal["server", "client", "transparent"]
    domain: str


@dataclass(frozen=True)
class ResolvedHardening:
    enabled: bool
    service_password_encryption: bool
    banner_motd: str | None
    vty_transport: Literal["ssh", "telnet", "none"]
    vty_end: int
    ssh_domain: str | None
    ssh_username: str | None


@dataclass(frozen=True)
class ResolvedHostGuide:
    """Planned end-host (PC) addressing entry for a switch access-port group."""

    switch_name: str
    ports: str
    vlan_id: int
    vlan_name: str
    description: str | None
    subnet: IPv4Network
    netmask: str
    gateway: IPv4Address
    sample_pc_ip: IPv4Address | None
    usable_host_range: str


@dataclass(frozen=True)
class SubnetAllocation:
    vlan_id: int
    vlan_name: str
    subnet: IPv4Network
    gateway: IPv4Address
    first_usable: IPv4Address
    last_usable: IPv4Address
    usable_count: int
    requested_hosts: int
    infra_ips: int
    pinned: bool

    @property
    def required_ips(self) -> int:
        return self.requested_hosts + self.infra_ips

    @property
    def utilization_pct(self) -> float:
        return (self.required_ips / self.usable_count) * 100.0

    @property
    def host_range_str(self) -> str:
        return f"{self.first_usable} - {self.last_usable}"

    @property
    def netmask(self) -> str:
        return str(self.subnet.netmask)


@dataclass(frozen=True)
class ResolvedVlan:
    id: int
    name: str
    routed: bool
    is_management: bool
    is_native: bool
    is_parking: bool
    allocation: SubnetAllocation | None


@dataclass(frozen=True)
class ResolvedAccessGroup:
    selector: PortRange
    ports: tuple[str, ...]
    vlan_id: int
    description: str | None
    port_security: ResolvedPortSecurity
    bpdu_guard: bool


@dataclass(frozen=True)
class ResolvedTrunkPort:
    port: str
    peer_device: str
    peer_port: str
    native_vlan: int
    allowed_vlans: tuple[int, ...]
    disable_dtp: bool
    encapsulation_required: bool


@dataclass(frozen=True)
class ResolvedSubinterface:
    parent_port: str
    vlan_id: int
    vlan_name: str
    is_native: bool
    routed: bool
    ip_address: IPv4Address | None
    netmask: str | None


@dataclass(frozen=True)
class ResolvedRouterUplink:
    port: str
    peer_device: str
    peer_port: str
    native_vlan: int
    subinterfaces: tuple[ResolvedSubinterface, ...]


@dataclass(frozen=True)
class ResolvedRouter:
    name: str
    model: str
    uplinks: tuple[ResolvedRouterUplink, ...]
    hardening: ResolvedHardening | None = None


@dataclass(frozen=True)
class ResolvedSwitchManagement:
    vlan_id: int
    vlan_name: str
    ip_address: IPv4Address
    netmask: str
    default_gateway: IPv4Address
    pinned: bool


@dataclass(frozen=True)
class ResolvedSwitch:
    name: str
    model: str
    vlans: tuple[tuple[int, str], ...]
    access_groups: tuple[ResolvedAccessGroup, ...]
    trunk_ports: tuple[ResolvedTrunkPort, ...]
    unused_ranges: tuple[PortRange, ...]
    shutdown_unused_ports: bool
    parking_vlan: int | None
    management: ResolvedSwitchManagement | None
    emit_vlans: bool = True
    stp: ResolvedStp | None = None
    vtp: ResolvedVtp | None = None
    hardening: ResolvedHardening | None = None


@dataclass(frozen=True)
class ResolvedNetwork:
    project_name: str
    platform: str
    base_network: IPv4Network
    management_vlan: int
    native_vlan: int
    gateway_position: Literal["first", "last"]
    vlans: tuple[ResolvedVlan, ...]
    allocations: tuple[SubnetAllocation, ...]
    routers: tuple[ResolvedRouter, ...]
    switches: tuple[ResolvedSwitch, ...]
    switch_rankings: tuple[SwitchRecommendation, ...] = ()
    host_guides: tuple[ResolvedHostGuide, ...] = ()

