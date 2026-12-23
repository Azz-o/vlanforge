from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from vlanforge.advisor import advise_project
from vlanforge.cli.main import app
from vlanforge.models import ProjectConfig, load_project, load_project_from_string
from vlanforge.planner import build_plan
from vlanforge.validator import validate_project
from vlanforge.web import create_app

EXAMPLE_YAML = Path(__file__).resolve().parents[1] / "examples" / "campus.yaml"
runner = CliRunner()


def _base_data() -> dict[str, Any]:
    return {
        "project": {"name": "advisor-test", "platform": "cisco-ios"},
        "network": {
            "base": "10.10.0.0/24",
            "management_vlan": 50,
            "native_vlan": 99,
            "gateway_position": "first",
        },
        "vlans": [
            {"id": 10, "name": "TI", "hosts": 40},
            {"id": 20, "name": "GPR", "hosts": 40},
            {"id": 50, "name": "ADMIN", "hosts": 8},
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
        ],
        "links": [
            {
                "type": "trunk",
                "endpoints": ["SW1:Gi0/1", "R1:Gi0/0"],
                "allowed_vlans": [10, 20, 50, 99],
            }
        ],
    }


def test_well_sized_rfc1918_network_has_zero_advice() -> None:
    cfg = ProjectConfig.model_validate(_base_data())
    resolved = build_plan(cfg)
    report = advise_project(cfg, resolved)
    assert report.count == 0
    assert report.recommended_base_prefix == 24


def test_adv001_oversized_and_adv004_home_conflict_and_adv003_tight() -> None:
    cfg = load_project(EXAMPLE_YAML)
    resolved = build_plan(cfg)
    report = advise_project(cfg, resolved)
    codes = {i.code for i in report.items}
    assert {"ADV-001", "ADV-003", "ADV-004"}.issubset(codes)
    assert report.recommended_base_prefix == 22

    # ADV-001 notes pinned VLAN 50 outside /22 and marks clear_incompatible_pins=True
    adv1 = next(i for i in report.items if i.code == "ADV-001")
    assert adv1.action is not None
    assert adv1.action.params["base"] == "192.168.0.0/22"
    assert adv1.action.params["clear_incompatible_pins"] is True


def test_adv002_public_ip_and_adv005_gateway_cliff() -> None:
    data = _base_data()
    data["network"]["base"] = "203.0.112.0/22"
    # 126 hosts + 1 GW = 127 -> crosses /25 boundary into /24 (ADV-005 cliff)
    data["vlans"][0]["hosts"] = 126
    cfg = ProjectConfig.model_validate(data)
    resolved = build_plan(cfg)
    report = advise_project(cfg, resolved)
    codes = {i.code for i in report.items}
    assert "ADV-002" in codes
    assert "ADV-005" in codes

    cliff = next(i for i in report.items if i.code == "ADV-005")
    assert cliff.action is not None
    assert cliff.action.params["hosts"] == 125


def test_cli_advise_table_and_markdown() -> None:
    res_tbl = runner.invoke(app, ["advise", str(EXAMPLE_YAML)], env={"COLUMNS": "160"})
    assert res_tbl.exit_code == 0
    assert "ADV-001" in res_tbl.stdout

    res_md = runner.invoke(app, ["advise", str(EXAMPLE_YAML), "--format", "md"])
    assert res_md.exit_code == 0
    assert "## [ADV-001]" in res_md.stdout


def test_web_update_design_and_apply_advisor_fix() -> None:
    raw_yaml = EXAMPLE_YAML.read_text(encoding="utf-8")
    client = TestClient(create_app())

    res = client.post("/api/analyze", json={"yaml": raw_yaml, "strict": False})
    assert res.status_code == 200
    body = res.json()
    assert body["advice"]["count"] >= 3
    assert body["design"]["network"]["base"] == "192.168.0.0/16"

    # Simulate user adding VLAN 30, resizing base to 10.10.0.0/22 (unpinning VLAN 50),
    # and remapping SW2 to VLAN 30 with auto-synced trunks
    design = body["design"]
    design["network"]["base"] = "10.10.0.0/22"
    design["vlans"].append({"id": 30, "name": "SEG", "hosts": 40, "routed": True, "subnet": None})
    design["switches"][1]["access_ports"][0]["vlan"] = 30

    res_upd = client.post(
        "/api/update-design",
        json={
            "yaml": raw_yaml,
            "network": design["network"],
            "vlans": design["vlans"],
            "device_ports": [
                {"name": sw["name"], "access_ports": sw["access_ports"]}
                for sw in design["switches"]
            ],
            "sync_trunks": True,
            "clear_incompatible_pins": True,
        },
    )
    assert res_upd.status_code == 200
    updated_yaml = res_upd.json()["yaml"]

    # Resulting YAML must validate cleanly and preserve SW1's port_security override!
    updated_project = load_project_from_string(updated_yaml)
    val_report, resolved = validate_project(updated_project)
    assert val_report.is_valid
    assert resolved is not None
    assert str(updated_project.network.base) == "10.10.0.0/22"
    sw1 = next(d for d in updated_project.devices if d.name == "SW1")
    assert sw1.access_ports[2].port_security is not None
    assert sw1.access_ports[2].port_security.max_mac == 2

