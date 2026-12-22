from ipaddress import IPv4Network
from pathlib import Path

import pytest

from vlanforge.models import (
    ProjectLoadError,
    compress_ports,
    expand_port_spec,
    get_hardware_profile,
    load_project,
    normalize_port,
    parse_endpoint,
)

EXAMPLE_YAML = Path(__file__).resolve().parents[1] / "examples" / "campus.yaml"


def test_port_normalization_and_expansion() -> None:
    assert normalize_port("gi0/1") == "GigabitEthernet0/1"
    assert normalize_port("Fa0/12") == "FastEthernet0/12"
    assert expand_port_spec("Fa0/1-3") == [
        "FastEthernet0/1",
        "FastEthernet0/2",
        "FastEthernet0/3",
    ]
    assert parse_endpoint("SW1:Gi0/1") == ("SW1", "GigabitEthernet0/1")


def test_invalid_port_specs_raise() -> None:
    with pytest.raises(ValueError, match="descending"):
        expand_port_spec("FastEthernet0/10-5")
    with pytest.raises(ValueError, match="Unsupported"):
        normalize_port("Ethernet0/1")
    with pytest.raises(ValueError, match="Invalid single"):
        normalize_port("Fa0/1-4")
    with pytest.raises(ValueError, match="Invalid link endpoint"):
        parse_endpoint("SW1-Gi0/1")


def test_compress_ports_separates_prefixes_and_gaps() -> None:
    ports = [
        "Gi0/2",
        "Fa0/11",
        "Fa0/12",
        "Fa0/13",
        "Fa0/20",
    ]
    ranges = compress_ports(ports)
    assert [r.ios_command for r in ranges] == [
        "interface range FastEthernet0/11 - 13",
        "interface FastEthernet0/20",
        "interface GigabitEthernet0/2",
    ]


def test_hardware_profiles() -> None:
    sw = get_hardware_profile("cisco-2960")
    assert sw.role == "switch"
    assert len(sw.all_ports) == 26
    assert sw.has_port("Fa0/24")
    assert sw.has_port("Gi0/2")
    assert not sw.has_port("Gi0/3")

    rtr = get_hardware_profile("cisco-2911")
    assert rtr.role == "router"
    assert rtr.all_ports == (
        "GigabitEthernet0/0",
        "GigabitEthernet0/1",
        "GigabitEthernet0/2",
    )


def test_load_example_campus_yaml() -> None:
    cfg = load_project(EXAMPLE_YAML)
    assert cfg.project.name == "campus-network"
    assert cfg.network.base == IPv4Network("192.168.0.0/16")
    assert len(cfg.vlans) == 4
    assert cfg.vlans[2].subnet == IPv4Network("192.168.250.0/28")
    assert cfg.vlans[3].routed is False

    sw1 = next(d for d in cfg.devices if d.name == "SW1")
    assert len(sw1.access_ports[0].expanded_ports) == 12
    assert sw1.access_ports[2].port_security is not None
    assert sw1.access_ports[2].port_security.max_mac == 2
    assert sw1.access_ports[2].port_security.violation == "restrict"

    assert cfg.links[0].endpoints[0].device == "SW1"
    assert cfg.links[0].endpoints[0].port == "GigabitEthernet0/1"
    assert cfg.links[0].endpoints[1].device == "R1"
    assert cfg.links[0].endpoints[1].port == "GigabitEthernet0/0"


def test_loader_rejects_unknown_keys_and_bad_role(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text(
        """
project:
  name: test
network:
  base: 192.168.0.0/16
  management_vlan: 50
  native_vlan: 99
vlans:
  - id: 50
    name: ADMIN
    hosts: 5
devices:
  - name: R1
    type: router
    model: cisco-2960
""",
        encoding="utf-8",
    )
    with pytest.raises(ProjectLoadError, match="model 'cisco-2960' is a 'switch'"):
        load_project(bad_yaml)


def test_loader_rejects_non_strict_cidr_and_spaces_in_vlan_name(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad_cidr.yaml"
    bad_yaml.write_text(
        """
project:
  name: test
network:
  base: 192.168.0.1/16
  management_vlan: 10
  native_vlan: 99
vlans:
  - id: 10
    name: BAD NAME
    hosts: 5
devices:
  - name: R1
    type: router
    model: cisco-2911
""",
        encoding="utf-8",
    )
    with pytest.raises(ProjectLoadError, match="Schema validation failed"):
        load_project(bad_yaml)

