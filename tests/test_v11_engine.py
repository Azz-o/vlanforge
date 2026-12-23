from ipaddress import IPv4Address
from typing import Any

from vlanforge.generator import generate_configs
from vlanforge.models import ProjectConfig, RuntimeSecrets, get_hardware_profile
from vlanforge.planner import build_plan, rank_switches_for_core
from vlanforge.validator import validate_project


def _three_switch_data() -> dict[str, Any]:
    return {
        "project": {"name": "core-campus", "platform": "cisco-ios"},
        "network": {
            "base": "10.0.0.0/16",
            "management_vlan": 50,
            "native_vlan": 99,
            "gateway_position": "first",
        },
        "stp": {
            "enabled": True,
            "mode": "rapid-pvst",
            "primary_root": "auto",
            "secondary_root": "auto",
        },
        "vtp": {
            "enabled": True,
            "version": 2,
            "domain": "CAMPUS",
            "server": "auto",
            "transparent_switches": ["SW3"],
        },
        "hardening": {
            "enabled": True,
            "service_password_encryption": True,
            "banner_motd": "Authorized personnel only",
            "vty_transport": "ssh",
            "ssh_domain": "campus.local",
            "ssh_username": "netadmin",
        },
        "vlans": [
            {"id": 10, "name": "TI", "hosts": 20},
            {"id": 20, "name": "GPR", "hosts": 20},
            {"id": 50, "name": "ADMIN", "hosts": 5},
            {"id": 99, "name": "NATIVE", "routed": False},
        ],
        "devices": [
            {"name": "R1", "type": "router", "model": "cisco-1941"},
            {
                "name": "SW1",
                "type": "switch",
                "model": "cisco-3560",
                "access_ports": [{"ports": "Fa0/1-4", "vlan": 50, "description": "Admin"}],
            },
            {
                "name": "SW2",
                "type": "switch",
                "model": "cisco-2960",
                "access_ports": [{"ports": "Fa0/1-8", "vlan": 10, "description": "TI"}],
            },
            {
                "name": "SW3",
                "type": "switch",
                "model": "cisco-2960",
                "access_ports": [{"ports": "Fa0/1-8", "vlan": 20, "description": "GPR"}],
            },
        ],
        "links": [
            {
                "type": "trunk",
                "endpoints": ["SW1:Gi0/1", "R1:Gi0/0"],
                "allowed_vlans": [10, 20, 50, 99],
            },
            {
                "type": "trunk",
                "endpoints": ["SW1:Gi0/2", "SW2:Gi0/1"],
                "allowed_vlans": [10, 20, 50, 99],
            },
            {
                "type": "trunk",
                "endpoints": ["SW2:Gi0/2", "SW3:Gi0/1"],
                "allowed_vlans": [20, 50, 99],
            },
        ],
    }


def test_hardware_profiles_include_1941_and_3560() -> None:
    r1941 = get_hardware_profile("cisco-1941")
    assert r1941.all_ports == ("GigabitEthernet0/0", "GigabitEthernet0/1")
    assert r1941.vty_end == 4

    sw3560 = get_hardware_profile("cisco-3560")
    assert sw3560.trunk_encapsulation is True
    assert sw3560.vty_end == 15


def test_stp_vtp_ranking_and_ios_rendering() -> None:
    cfg = ProjectConfig.model_validate(_three_switch_data())
    rankings = rank_switches_for_core(cfg)

    # SW1 is 1 hop from R1 (2 trunks); SW2 is 2 hops (2 trunks); SW3 is 3 hops (1 trunk)
    assert [r.switch_name for r in rankings] == ["SW1", "SW2", "SW3"]
    assert rankings[0].recommended_role == "primary"
    assert rankings[1].recommended_role == "secondary"
    assert rankings[0].hops_to_router == 1

    report, resolved = validate_project(cfg)
    assert report.passed(strict=True)
    assert resolved is not None

    secrets = RuntimeSecrets(
        enable_secret="LabSecret123",
        console_password="ConPass456",
        ssh_password="SshPass789",
        vtp_password="VtpPass000",
    )
    configs = generate_configs(resolved, secrets=secrets)

    # R1 (cisco-1941): SSH hardening with line vty 0 4
    assert "enable secret LabSecret123" in configs["R1"]
    assert "banner motd #Authorized personnel only#" in configs["R1"]
    assert "username netadmin privilege 15 secret SshPass789" in configs["R1"]
    assert "line vty 0 4\n login local\n transport input ssh" in configs["R1"]

    # SW1 (cisco-3560): VTP server (emits all campus VLANs), STP primary root, dot1q encap
    assert "vtp mode server\nvtp domain CAMPUS\nvtp password VtpPass000" in configs["SW1"]
    assert "spanning-tree mode rapid-pvst\nspanning-tree vlan 10,20,50,99 root primary" in (
        configs["SW1"]
    )
    assert "switchport trunk encapsulation dot1q\n switchport mode trunk" in configs["SW1"]
    assert "vlan 10\n name TI" in configs["SW1"]
    assert "vlan 999\n name PARKING" in configs["SW1"]
    assert "line vty 0 15\n login local\n transport input ssh" in configs["SW1"]

    # SW2 (cisco-2960): VTP client (MUST NOT emit vlan creation blocks), STP secondary root
    assert "vtp mode client\nvtp domain CAMPUS" in configs["SW2"]
    assert "spanning-tree vlan 10,20,50,99 root secondary" in configs["SW2"]
    assert "\nvlan 10\n" not in configs["SW2"]

    # SW3 (cisco-2960): VTP transparent (emits local VLANs), no STP root override
    assert "vtp mode transparent\nvtp domain CAMPUS" in configs["SW3"]
    assert "root primary" not in configs["SW3"]
    assert "root secondary" not in configs["SW3"]
    assert "vlan 20\n name GPR" in configs["SW3"]


def test_pc_host_guide_skips_gateway_and_switch_svis() -> None:
    cfg = ProjectConfig.model_validate(_three_switch_data())
    resolved = build_plan(cfg)

    guide_by_sw = {g.switch_name: g for g in resolved.host_guides}
    # VLAN 50 has gateway .1 and 3 switch SVIs (.2, .3, .4), so first PC IP must be .5!
    admin_guide = guide_by_sw["SW1"]
    assert admin_guide.vlan_id == 50
    assert admin_guide.sample_pc_ip == IPv4Address("10.0.0.69")  # .64/28 -> .65 GW, .66-.68 SVIs

    # VLAN 10 on SW2 has gateway .1, so first PC IP is .2
    ti_guide = guide_by_sw["SW2"]
    assert ti_guide.vlan_id == 10
    assert ti_guide.sample_pc_ip == IPv4Address("10.0.0.2")


def test_validator_catches_bad_stp_vtp_and_hardening_settings() -> None:
    data = _three_switch_data()
    data["stp"]["primary_root"] = "NO_SUCH_SW"
    data["vtp"]["domain"] = ""
    data["vtp"]["server"] = "R1"  # router, not switch
    data["hardening"]["ssh_domain"] = None
    data["hardening"]["ssh_username"] = None

    cfg = ProjectConfig.model_validate(data)
    report, _ = validate_project(cfg)
    err_codes = {f.code for f in report.errors}
    assert {"VF-E014", "VF-E015", "VF-E016"}.issubset(err_codes)

    # Telnet triggers VF-W007
    data2 = _three_switch_data()
    data2["hardening"]["vty_transport"] = "telnet"
    report2, _ = validate_project(ProjectConfig.model_validate(data2))
    assert any(f.code == "VF-W007" for f in report2.warnings)

