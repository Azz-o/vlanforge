"""Pydantic input schemas representing a VLANForge YAML project file."""

from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from vlanforge.models.hardware import HARDWARE_PROFILES
from vlanforge.models.ports import expand_port_spec, normalize_port, parse_endpoint

HOSTNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,62}$")
VLAN_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


class StrictModel(BaseModel):
    """Base model that rejects unknown YAML keys."""

    model_config = ConfigDict(extra="forbid")


class ProjectMetadata(StrictModel):
    name: str = Field(min_length=1, max_length=64)
    platform: Literal["cisco-ios"] = "cisco-ios"


class NetworkConfig(StrictModel):
    base: IPv4Network
    management_vlan: int
    native_vlan: int
    gateway_position: Literal["first", "last"] = "first"


class PortSecurityConfig(StrictModel):
    enabled: bool = True
    max_mac: int = 1
    mac_mode: Literal["sticky", "dynamic"] = "sticky"
    violation: Literal["shutdown", "restrict", "protect"] = "shutdown"


class PortSecurityOverride(StrictModel):
    enabled: bool | None = None
    max_mac: int | None = None
    mac_mode: Literal["sticky", "dynamic"] | None = None
    violation: Literal["shutdown", "restrict", "protect"] | None = None


class SecurityConfig(StrictModel):
    shutdown_unused_ports: bool = True
    parking_vlan: int = 999
    disable_dtp: bool = True
    bpdu_guard: bool = True
    port_security: PortSecurityConfig = Field(default_factory=PortSecurityConfig)


class VlanConfig(StrictModel):
    id: int
    name: str
    hosts: int = Field(default=0, ge=0)
    routed: bool = True
    subnet: IPv4Network | None = None

    @field_validator("name")
    @classmethod
    def _validate_vlan_name(cls, value: str) -> str:
        if not VLAN_NAME_RE.match(value):
            raise ValueError(
                f"Invalid Cisco VLAN name '{value}': use 1-32 alphanumeric, '_' or '-' characters."
            )
        return value


class AccessPortGroup(StrictModel):
    ports: str
    vlan: int
    description: str | None = None
    port_security: PortSecurityOverride | None = None

    @field_validator("ports")
    @classmethod
    def _validate_port_spec(cls, value: str) -> str:
        expand_port_spec(value)
        return value

    @property
    def expanded_ports(self) -> list[str]:
        return expand_port_spec(self.ports)


class DeviceConfig(StrictModel):
    name: str
    type: Literal["router", "switch"]
    model: str
    management_ip: IPv4Address | None = None
    access_ports: list[AccessPortGroup] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _validate_hostname(cls, value: str) -> str:
        if not HOSTNAME_RE.match(value):
            raise ValueError(
                f"Invalid Cisco hostname '{value}': must start with a letter and use "
                "alphanumeric, '_' or '-' characters (max 63)."
            )
        return value

    @field_validator("model")
    @classmethod
    def _validate_model(cls, value: str) -> str:
        if value not in HARDWARE_PROFILES:
            supported = ", ".join(sorted(HARDWARE_PROFILES))
            raise ValueError(f"Unsupported device model '{value}'. Supported: {supported}")
        return value

    @model_validator(mode="after")
    def _validate_device_role(self) -> DeviceConfig:
        profile = HARDWARE_PROFILES[self.model]
        if profile.role != self.type:
            raise ValueError(
                f"Device '{self.name}' has type '{self.type}', "
                f"but model '{self.model}' is a '{profile.role}'."
            )
        if self.type == "router" and self.access_ports:
            raise ValueError(f"Router '{self.name}' cannot define switch access_ports.")
        if self.type == "router" and self.management_ip is not None:
            raise ValueError(f"Router '{self.name}' cannot define a switch management_ip.")
        return self


class EndpointRef(StrictModel):
    device: str
    port: str

    @model_validator(mode="before")
    @classmethod
    def _parse_shorthand(cls, data: Any) -> Any:
        if isinstance(data, str):
            device, port = parse_endpoint(data)
            return {"device": device, "port": port}
        return data

    @field_validator("port")
    @classmethod
    def _normalize_port(cls, value: str) -> str:
        return normalize_port(value)


class LinkConfig(StrictModel):
    type: Literal["trunk"] = "trunk"
    endpoints: tuple[EndpointRef, EndpointRef]
    native_vlan: int | None = None
    allowed_vlans: list[int] = Field(min_length=1)


class ProjectConfig(StrictModel):
    project: ProjectMetadata
    network: NetworkConfig
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    vlans: list[VlanConfig] = Field(min_length=1)
    devices: list[DeviceConfig] = Field(min_length=1)
    links: list[LinkConfig] = Field(default_factory=list)

