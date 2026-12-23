from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vlanforge.cli.main import app
from vlanforge.models import load_project
from vlanforge.planner import PlanningError, SubnetRequest, allocate_subnets, build_plan
from vlanforge.planner.vlsm import prefix_for_hosts

EXAMPLE_YAML = Path(__file__).resolve().parents[1] / "examples" / "campus.yaml"
runner = CliRunner()


def test_prefix_for_hosts_boundaries() -> None:
    assert prefix_for_hosts(0) == 30
    assert prefix_for_hosts(1) == 30
    assert prefix_for_hosts(2) == 30
    assert prefix_for_hosts(3) == 29
    assert prefix_for_hosts(6) == 29
    assert prefix_for_hosts(7) == 28
    assert prefix_for_hosts(13) == 28
    assert prefix_for_hosts(101) == 25
    assert prefix_for_hosts(126) == 25
    assert prefix_for_hosts(127) == 24


def test_campus_example_matches_m0_golden_plan() -> None:
    resolved = build_plan(load_project(EXAMPLE_YAML))
    alloc_map = {a.vlan_id: a for a in resolved.allocations}

    assert set(alloc_map) == {10, 20, 50}
    assert alloc_map[10].subnet == IPv4Network("192.168.0.0/25")
    assert alloc_map[10].gateway == IPv4Address("192.168.0.1")
    assert alloc_map[10].required_ips == 101
    assert not alloc_map[10].pinned

    assert alloc_map[20].subnet == IPv4Network("192.168.0.128/25")
    assert alloc_map[20].gateway == IPv4Address("192.168.0.129")

    assert alloc_map[50].subnet == IPv4Network("192.168.250.0/28")
    assert alloc_map[50].gateway == IPv4Address("192.168.250.1")
    assert alloc_map[50].required_ips == 13
    assert alloc_map[50].pinned

    sw1, sw2 = resolved.switches
    assert sw1.management is not None and sw1.management.ip_address == IPv4Address("192.168.250.2")
    assert sw2.management is not None and sw2.management.ip_address == IPv4Address("192.168.250.3")

    # Local VLAN pruning: SW2 does not carry VLAN 10
    assert [vid for vid, _ in sw1.vlans] == [10, 20, 50, 99, 999]
    assert [vid for vid, _ in sw2.vlans] == [20, 50, 99, 999]

    # Unused ports grouped per prefix
    assert [r.ios_command for r in sw1.unused_ranges] == ["interface range FastEthernet0/23 - 24"]
    assert [r.ios_command for r in sw2.unused_ranges] == [
        "interface range FastEthernet0/11 - 24",
        "interface GigabitEthernet0/2",
    ]

    # Per-port-group port-security override preserved on SW1 Fa0/21-22
    assert sw1.access_groups[0].port_security.max_mac == 1
    assert sw1.access_groups[0].port_security.violation == "shutdown"
    assert sw1.access_groups[2].port_security.max_mac == 2
    assert sw1.access_groups[2].port_security.violation == "restrict"

    # Router subinterfaces match trunk allowed VLANs
    r1 = resolved.routers[0]
    assert len(r1.uplinks) == 1
    subs = {s.vlan_id: s for s in r1.uplinks[0].subinterfaces}
    assert set(subs) == {10, 20, 50, 99}
    assert subs[99].is_native and not subs[99].routed and subs[99].ip_address is None
    assert subs[10].ip_address == IPv4Address("192.168.0.1")


def test_allocate_subnets_gateway_last_and_errors() -> None:
    reqs = [
        SubnetRequest(vlan_id=10, vlan_name="A", requested_hosts=10, infra_ips=1),
        SubnetRequest(
            vlan_id=20,
            vlan_name="B",
            requested_hosts=2,
            infra_ips=1,
            pinned_subnet=IPv4Network("10.0.1.0/29"),
        ),
    ]
    allocs = allocate_subnets(IPv4Network("10.0.0.0/23"), reqs, gateway_position="last")
    assert allocs[0].subnet == IPv4Network("10.0.0.0/28")
    assert allocs[0].gateway == IPv4Address("10.0.0.14")
    assert allocs[1].subnet == IPv4Network("10.0.1.0/29")
    assert allocs[1].gateway == IPv4Address("10.0.1.6")

    # Pinned subnet too small
    with pytest.raises(PlanningError) as exc_info:
        allocate_subnets(
            IPv4Network("10.0.0.0/24"),
            [SubnetRequest(10, "A", 10, 1, IPv4Network("10.0.0.0/29"))],
        )
    assert exc_info.value.code == "VF-E011"

    # Overlapping pinned subnets
    with pytest.raises(PlanningError) as exc_info:
        allocate_subnets(
            IPv4Network("10.0.0.0/24"),
            [
                SubnetRequest(10, "A", 2, 1, IPv4Network("10.0.0.0/26")),
                SubnetRequest(20, "B", 2, 1, IPv4Network("10.0.0.32/27")),
            ],
        )
    assert exc_info.value.code == "VF-E011"

    # Base network exhaustion
    with pytest.raises(PlanningError) as exc_info:
        allocate_subnets(
            IPv4Network("10.0.0.0/26"),
            [SubnetRequest(10, "BIG", 100, 1)],
        )
    assert exc_info.value.code == "VF-E012"


def test_pinned_management_ip_and_last_gateway(tmp_path: Path) -> None:
    yaml_path = tmp_path / "mgmt.yaml"
    yaml_path.write_text(
        """
project:
  name: mgmt-test
network:
  base: 10.10.0.0/24
  management_vlan: 50
  native_vlan: 99
  gateway_position: last
vlans:
  - id: 50
    name: ADMIN
    hosts: 5
  - id: 99
    name: NATIVE
    routed: false
devices:
  - name: R1
    type: router
    model: cisco-2911
  - name: SW1
    type: switch
    model: cisco-2960
    management_ip: 10.10.0.10
  - name: SW2
    type: switch
    model: cisco-2960
links:
  - type: trunk
    endpoints: [SW1:Gi0/1, R1:Gi0/0]
    allowed_vlans: [50, 99]
  - type: trunk
    endpoints: [SW1:Gi0/2, SW2:Gi0/1]
    allowed_vlans: [50, 99]
""",
        encoding="utf-8",
    )
    resolved = build_plan(load_project(yaml_path))
    sw1, sw2 = resolved.switches
    assert sw1.management is not None and sw1.management.ip_address == IPv4Address("10.10.0.10")
    assert sw1.management.pinned is True
    assert sw2.management is not None and sw2.management.ip_address == IPv4Address("10.10.0.13")
    assert sw2.management.pinned is False


def test_cli_plan_table_and_markdown() -> None:
    res_table = runner.invoke(app, ["plan", str(EXAMPLE_YAML)], env={"COLUMNS": "160"})
    assert res_table.exit_code == 0
    assert "192.168.0.0/25" in res_table.stdout
    assert "192.168.250.2" in res_table.stdout

    res_md = runner.invoke(app, ["plan", str(EXAMPLE_YAML), "--format", "md"])
    assert res_md.exit_code == 0
    assert "| 50 | ADMIN |" in res_md.stdout
    assert "`192.168.250.0/28`" in res_md.stdout

    res_bad_fmt = runner.invoke(app, ["plan", str(EXAMPLE_YAML), "--format", "json"])
    assert res_bad_fmt.exit_code == 2

