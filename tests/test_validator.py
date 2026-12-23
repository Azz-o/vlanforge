from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from vlanforge.cli.main import app
from vlanforge.models import ProjectConfig, load_project
from vlanforge.reporting import render_validation_markdown
from vlanforge.validator import validate_project

EXAMPLE_YAML = Path(__file__).resolve().parents[1] / "examples" / "campus.yaml"
runner = CliRunner()


def _base_data() -> dict[str, Any]:
    return {
        "project": {"name": "test-campus", "platform": "cisco-ios"},
        "network": {
            "base": "192.168.0.0/16",
            "management_vlan": 50,
            "native_vlan": 99,
            "gateway_position": "first",
        },
        "security": {
            "shutdown_unused_ports": True,
            "parking_vlan": 999,
            "disable_dtp": True,
            "bpdu_guard": True,
            "port_security": {
                "enabled": True,
                "max_mac": 1,
                "mac_mode": "sticky",
                "violation": "shutdown",
            },
        },
        "vlans": [
            {"id": 10, "name": "TI", "hosts": 20},
            {"id": 20, "name": "GPR", "hosts": 20},
            {"id": 50, "name": "ADMIN", "hosts": 5},
            {"id": 99, "name": "NATIVE", "routed": False},
        ],
        "devices": [
            {"name": "R1", "type": "router", "model": "cisco-2911"},
            {
                "name": "SW1",
                "type": "switch",
                "model": "cisco-2960",
                "access_ports": [{"ports": "Fa0/1-4", "vlan": 10}],
            },
            {
                "name": "SW2",
                "type": "switch",
                "model": "cisco-2960",
                "access_ports": [{"ports": "Fa0/1-4", "vlan": 20}],
            },
        ],
        "links": [
            {
                "type": "trunk",
                "endpoints": ["SW1:Gi0/1", "R1:Gi0/0"],
                "native_vlan": 99,
                "allowed_vlans": [10, 20, 50, 99],
            },
            {
                "type": "trunk",
                "endpoints": ["SW1:Gi0/2", "SW2:Gi0/1"],
                "native_vlan": 99,
                "allowed_vlans": [20, 50, 99],
            },
        ],
    }


def _codes(data: dict[str, Any]) -> tuple[set[str], set[str]]:
    cfg = ProjectConfig.model_validate(data)
    report, _ = validate_project(cfg)
    return {f.code for f in report.errors}, {f.code for f in report.warnings}


def test_clean_baseline_has_zero_errors_and_zero_warnings() -> None:
    cfg = ProjectConfig.model_validate(_base_data())
    report, resolved = validate_project(cfg)
    assert report.is_valid
    assert report.warning_count == 0
    assert resolved is not None


def test_example_campus_passes_with_utilization_warnings() -> None:
    cfg = load_project(EXAMPLE_YAML)
    report, resolved = validate_project(cfg)
    assert report.is_valid
    assert resolved is not None
    assert {w.code for w in report.warnings} == {"VF-W003"}
    assert len(report.warnings) == 3

    md = render_validation_markdown(report, cfg.project.name)
    assert "`PASSED`" in md
    assert "`VF-W003`" in md


def test_duplicate_ids_and_invalid_vlan_ranges() -> None:
    data = _base_data()
    data["vlans"].extend(
        [
            {"id": 10, "name": "DUP", "hosts": 5},
            {"id": 1002, "name": "FDDI", "hosts": 5},
            {"id": 2000, "name": "EXT", "hosts": 5},
        ]
    )
    data["devices"].append({"name": "SW1", "type": "switch", "model": "cisco-2960"})
    errors, _ = _codes(data)
    assert {"VF-E001", "VF-E002"}.issubset(errors)


def test_undefined_refs_port_bounds_and_collisions() -> None:
    data = _base_data()
    data["devices"][1]["access_ports"] = [
        {"ports": "Fa0/1-10", "vlan": 10},
        {"ports": "Fa0/8-12", "vlan": 77},  # collision + undeclared VLAN
        {"ports": "Gi0/3", "vlan": 10},  # out of bounds on 2960
    ]
    data["links"].append(
        {
            "type": "trunk",
            "endpoints": ["SW1:Gi0/1", "GHOST:Gi0/1"],  # port collision + unknown device
            "allowed_vlans": [50],
        }
    )
    errors, _ = _codes(data)
    assert {"VF-E003", "VF-E004", "VF-E005"}.issubset(errors)


def test_router_count_and_disconnected_switch() -> None:
    # Two routers -> VF-E006
    data = _base_data()
    data["devices"].append({"name": "R2", "type": "router", "model": "cisco-2911"})
    errors, _ = _codes(data)
    assert "VF-E006" in errors

    # Disconnected switch -> VF-E007
    data2 = _base_data()
    data2["devices"].append({"name": "SW3", "type": "switch", "model": "cisco-2960"})
    errors2, _ = _codes(data2)
    assert "VF-E007" in errors2


def test_multi_hop_blackholed_vlan_vf_e008() -> None:
    # SW2 has VLAN 20 access ports; SW2<->SW1 allows 20, but SW1<->R1 forgot 20!
    data = _base_data()
    data["links"][0]["allowed_vlans"] = [10, 50, 99]
    cfg = ProjectConfig.model_validate(data)
    report, resolved = validate_project(cfg)
    assert resolved is None
    assert any(f.code == "VF-E008" and f.target == "SW2:vlan:20" for f in report.errors)


def test_parking_vlan_and_port_security_errors() -> None:
    data = _base_data()
    data["security"]["parking_vlan"] = 10  # collides with routed VLAN 10
    data["devices"][1]["access_ports"][0]["port_security"] = {"max_mac": 200}
    errors, _ = _codes(data)
    assert {"VF-E009", "VF-E010"}.issubset(errors)


def test_addressing_errors_vf_e011_e012_e013() -> None:
    # VF-E011: pinned subnet outside base & too small
    data = _base_data()
    data["vlans"][0]["subnet"] = "10.0.0.0/29"
    errors, _ = _codes(data)
    assert "VF-E011" in errors

    # VF-E012: base too small for VLSM
    data2 = _base_data()
    data2["network"]["base"] = "192.168.0.0/27"
    errors2, _ = _codes(data2)
    assert "VF-E012" in errors2

    # VF-E013: pinned management IP collides with gateway / outside range
    data3 = _base_data()
    data3["vlans"][2]["subnet"] = "192.168.250.0/28"
    data3["devices"][1]["management_ip"] = "192.168.250.1"  # equals gateway
    data3["devices"][2]["management_ip"] = "192.168.1.5"  # outside VLAN 50 subnet
    errors3, _ = _codes(data3)
    assert "VF-E013" in errors3


def test_all_warning_rules_vf_w001_through_w006() -> None:
    data = _base_data()
    data["vlans"].extend(
        [
            {"id": 1, "name": "DEFAULT", "routed": False},
            {"id": 88, "name": "UNUSED_VLAN", "routed": False},
        ]
    )
    data["network"]["native_vlan"] = 1  # VF-W001
    data["links"][0]["native_vlan"] = 1
    data["links"][1]["native_vlan"] = 99  # VF-W004 (inconsistent native VLANs)
    data["security"]["shutdown_unused_ports"] = False  # VF-W005
    data["security"]["disable_dtp"] = False  # VF-W005
    data["security"]["bpdu_guard"] = False  # VF-W005
    data["security"]["port_security"]["violation"] = "protect"  # VF-W006
    # Trigger VF-W003 (>80% utilization on VLAN 10: 101/126)
    data["vlans"][0]["hosts"] = 100

    errors, warnings = _codes(data)
    assert not errors
    assert {"VF-W001", "VF-W002", "VF-W003", "VF-W004", "VF-W005", "VF-W006"}.issubset(warnings)


def test_cli_validate_normal_and_strict() -> None:
    res = runner.invoke(app, ["validate", str(EXAMPLE_YAML)], env={"COLUMNS": "160"})
    assert res.exit_code == 0
    assert "PASSED" in res.stdout
    assert "VF-W003" in res.stdout

    res_strict = runner.invoke(
        app, ["validate", str(EXAMPLE_YAML), "--strict"], env={"COLUMNS": "160"}
    )
    assert res_strict.exit_code == 1
    assert "FAILED" in res_strict.stdout

