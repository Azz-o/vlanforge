import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from tests.test_doctor import BROKEN_PT_XML
from vlanforge.importer import encode_pkt_v7
from vlanforge.web import create_app

EXAMPLE_YAML = Path(__file__).resolve().parents[1] / "examples" / "campus.yaml"


def test_web_index_and_starter() -> None:
    client = TestClient(create_app())
    res_html = client.get("/")
    assert res_html.status_code == 200
    assert "VLANFORGE" in res_html.text
    assert "Config Wizard" in res_html.text
    assert "Network Doctor" in res_html.text

    res_starter = client.get("/api/starter")
    assert res_starter.status_code == 200
    body = res_starter.json()
    assert body["filename"] == "campus.yaml"
    assert "project:" in body["yaml"]


def test_web_analyze_valid_strict_and_errors() -> None:
    raw_yaml = EXAMPLE_YAML.read_text(encoding="utf-8")
    client = TestClient(create_app(initial_yaml=raw_yaml, initial_filename="campus.yaml"))

    res = client.post("/api/analyze", json={"yaml": raw_yaml, "strict": False})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "passed"
    assert set(data["configs"]) == {"R1", "SW1", "SW2"}
    assert data["validation"]["warning_count"] == 3
    assert data["plan"]["base_network"] == "192.168.0.0/16"
    assert data["rankings"][0]["switch_name"] == "SW1"
    assert data["rankings"][0]["recommended_role"] == "primary"
    assert len(data["plan"]["host_guides"]) == 4

    res_strict = client.post("/api/analyze", json={"yaml": raw_yaml, "strict": True})
    assert res_strict.status_code == 200
    strict_data = res_strict.json()
    assert strict_data["status"] == "failed"
    assert strict_data["configs"] == {}

    res_bad = client.post("/api/analyze", json={"yaml": "project: [broken", "strict": False})
    assert res_bad.status_code == 200
    assert res_bad.json()["status"] == "schema_error"
    assert res_bad.json()["schema_error"] is not None


def test_web_wizard_overrides_ephemeral_secrets_and_sync() -> None:
    raw_yaml = EXAMPLE_YAML.read_text(encoding="utf-8")
    client = TestClient(create_app())

    payload = {
        "yaml": raw_yaml,
        "strict": False,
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
            "transparent_switches": [],
        },
        "hardening": {
            "enabled": True,
            "service_password_encryption": True,
            "banner_motd": "Authorized only",
            "vty_transport": "ssh",
            "ssh_domain": "campus.local",
            "ssh_username": "netadmin",
        },
        "secrets": {
            "enable_secret": "TopSecret99",
            "ssh_password": "SshSecret88",
            "vtp_password": "VtpSecret77",
        },
    }

    res = client.post("/api/analyze", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "passed"
    assert "spanning-tree vlan 10,20,50,99 root primary" in data["configs"]["SW1"]
    assert "vtp mode server" in data["configs"]["SW1"]
    assert "vtp password VtpSecret77" in data["configs"]["SW1"]
    assert "vtp mode client" in data["configs"]["SW2"]
    assert "enable secret TopSecret99" in data["configs"]["R1"]
    assert "username netadmin privilege 15 secret SshSecret88" in data["configs"]["R1"]

    res_zip = client.post("/api/export", json=payload)
    assert res_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(res_zip.content)) as zf:
        sw1_cfg = zf.read("configs/SW1.cfg").decode("utf-8")
        saved_yaml = zf.read("campus-network.yaml").decode("utf-8")
        plan_md = zf.read("addressing-plan.md").decode("utf-8")
        assert "TopSecret99" in sw1_cfg
        assert "TopSecret99" not in saved_yaml
        assert "SshSecret88" not in saved_yaml
        assert "## PC / End-Host Addressing Guide" in plan_md

    res_sync = client.post(
        "/api/sync-yaml",
        json={
            "yaml": raw_yaml,
            "stp": payload["stp"],
            "vtp": payload["vtp"],
            "hardening": payload["hardening"],
        },
    )
    assert res_sync.status_code == 200
    synced = res_sync.json()["yaml"]
    assert "domain: CAMPUS" in synced
    assert "ssh_domain: campus.local" in synced
    assert "TopSecret99" not in synced


def test_web_export_zip_bundle_and_rejects_invalid() -> None:
    raw_yaml = EXAMPLE_YAML.read_text(encoding="utf-8")
    client = TestClient(create_app())

    res = client.post("/api/export", json={"yaml": raw_yaml, "strict": False})
    assert res.status_code == 200
    assert res.headers["content-type"] == "application/zip"
    assert "campus-network-vlanforge.zip" in res.headers["content-disposition"]

    with zipfile.ZipFile(io.BytesIO(res.content)) as zf:
        names = set(zf.namelist())
        assert {
            "configs/R1.cfg",
            "configs/SW1.cfg",
            "configs/SW2.cfg",
            "addressing-plan.md",
            "validation-report.md",
            "campus-network.yaml",
        } == names
        assert "hostname SW1" in zf.read("configs/SW1.cfg").decode("utf-8")

    res_fail = client.post("/api/export", json={"yaml": raw_yaml, "strict": True})
    assert res_fail.status_code == 422


def test_web_doctor_diagnose_and_patch_roundtrip() -> None:
    client = TestClient(create_app())
    broken_pkt = encode_pkt_v7(BROKEN_PT_XML)

    res = client.post(
        "/api/doctor/diagnose?filename=broken.pkt&symptom=ping_failure&source=PC0&target=PC1",
        content=broken_pkt,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert res.status_code == 200
    diag = res.json()
    assert diag["healthy"] is False
    assert diag["critical_count"] >= 5
    assert diag["hosts_available"] == ["PC0", "PC1"]
    assert len(diag["trace"]) >= 2
    assert "SW1" in diag["remediation_by_device"]
    assert len(diag["host_fixes"]) == 2

    # Patch the full audit and verify the returned .pkt re-diagnoses as healthy!
    res_patch = client.post(
        "/api/doctor/patch?filename=broken.pkt&symptom=full_audit",
        content=broken_pkt,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert res_patch.status_code == 200
    assert "broken-fixed.pkt" in res_patch.headers["content-disposition"]

    res_after = client.post(
        "/api/doctor/diagnose?filename=broken-fixed.pkt&symptom=full_audit",
        content=res_patch.content,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert res_after.status_code == 200
    assert res_after.json()["healthy"] is True

    # Invalid file returns 422
    res_bad = client.post(
        "/api/doctor/diagnose?filename=bad.pkt",
        content=b"not-a-pkt",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert res_bad.status_code == 422

