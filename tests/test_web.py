import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from vlanforge.web import create_app

EXAMPLE_YAML = Path(__file__).resolve().parents[1] / "examples" / "campus.yaml"


def test_web_index_and_starter() -> None:
    client = TestClient(create_app())
    res_html = client.get("/")
    assert res_html.status_code == 200
    assert "VLANFORGE" in res_html.text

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

    # Strict mode blocks config output when warnings exist
    res_strict = client.post("/api/analyze", json={"yaml": raw_yaml, "strict": True})
    assert res_strict.status_code == 200
    strict_data = res_strict.json()
    assert strict_data["status"] == "failed"
    assert strict_data["configs"] == {}

    # Broken YAML returns schema_error cleanly
    res_bad = client.post("/api/analyze", json={"yaml": "project: [broken", "strict": False})
    assert res_bad.status_code == 200
    assert res_bad.json()["status"] == "schema_error"
    assert res_bad.json()["schema_error"] is not None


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

