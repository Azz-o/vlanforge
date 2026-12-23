from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from vlanforge.cli.main import app
from vlanforge.importer import (
    PktDecodeError,
    decode_pkt_to_xml,
    encode_pkt_v7,
    import_pkt_bytes,
    parse_packet_tracer_xml,
)
from vlanforge.importer.twofish import Twofish128, eax_decrypt, eax_encrypt
from vlanforge.models import load_project_from_string
from vlanforge.validator import validate_project
from vlanforge.web import create_app

runner = CliRunner()

SAMPLE_PT_XML = """\
<?xml version="1.0" encoding="utf-8"?>
<PACKETTRACER5>
  <VERSION>8.2.2.0400</VERSION>
  <NETWORK>
    <DEVICES>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>save-ref-id:101</SAVE_REF_ID>
          <NAME>Core Router</NAME>
          <TYPE model="2911">Router</TYPE>
          <RUNNINGCONFIG>
            <LINE>hostname R1</LINE>
          </RUNNINGCONFIG>
        </ENGINE>
      </DEVICE>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>save-ref-id:102</SAVE_REF_ID>
          <NAME>SW1</NAME>
          <TYPE model="2960-24TT">Switch</TYPE>
          <RUNNINGCONFIG>
            <LINE>vlan 10</LINE>
            <LINE> name TI</LINE>
            <LINE>vlan 20</LINE>
            <LINE> name GPR</LINE>
          </RUNNINGCONFIG>
        </ENGINE>
      </DEVICE>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>save-ref-id:103</SAVE_REF_ID>
          <NAME>SW2</NAME>
          <TYPE model="2960-24TT">Switch</TYPE>
        </ENGINE>
      </DEVICE>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>save-ref-id:201</SAVE_REF_ID>
          <NAME>PC0</NAME>
          <TYPE model="PC-PT">Pc</TYPE>
          <GATEWAY>192.168.10.1</GATEWAY>
          <MODULE>
            <SLOT>
              <PORT>
                <NAME>FastEthernet0</NAME>
                <IP>192.168.10.5</IP>
                <SUBNET>255.255.255.0</SUBNET>
              </PORT>
            </SLOT>
          </MODULE>
        </ENGINE>
      </DEVICE>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>save-ref-id:202</SAVE_REF_ID>
          <NAME>PC1</NAME>
          <TYPE model="PC-PT">Pc</TYPE>
        </ENGINE>
      </DEVICE>
    </DEVICES>
    <LINKS>
      <LINK>
        <CABLE>
          <TYPE>straight</TYPE>
          <FROM>save-ref-id:101</FROM>
          <TO>save-ref-id:102</TO>
          <PORT>GigabitEthernet0/0</PORT>
          <PORT>GigabitEthernet0/1</PORT>
        </CABLE>
      </LINK>
      <LINK>
        <CABLE>
          <TYPE>cross</TYPE>
          <FROM>save-ref-id:102</FROM>
          <TO>save-ref-id:103</TO>
          <PORT>GigabitEthernet0/2</PORT>
          <PORT>GigabitEthernet0/1</PORT>
        </CABLE>
      </LINK>
      <LINK>
        <CABLE>
          <TYPE>straight</TYPE>
          <FROM>save-ref-id:102</FROM>
          <TO>save-ref-id:201</TO>
          <PORT>FastEthernet0/1</PORT>
          <PORT>FastEthernet0</PORT>
        </CABLE>
      </LINK>
      <LINK>
        <CABLE>
          <TYPE>straight</TYPE>
          <FROM>save-ref-id:103</FROM>
          <TO>save-ref-id:202</TO>
          <PORT>FastEthernet0/1</PORT>
          <PORT>FastEthernet0</PORT>
        </CABLE>
      </LINK>
    </LINKS>
  </NETWORK>
</PACKETTRACER5>
"""


def test_twofish128_matches_official_schneier_ecb_vector() -> None:
    """Verify Twofish-128 against Schneier et al. official ECB test vector (I=1)."""
    cipher = Twofish128(b"\x00" * 16)
    ct = cipher.encrypt_block(b"\x00" * 16)
    assert ct == bytes.fromhex("9f589f5cf6122c32b6bfec2f2ae8c35a")


def test_twofish_eax_roundtrip_and_tamper_detection() -> None:
    key = bytes([137] * 16)
    iv = bytes([16] * 16)
    pt = b"<PACKETTRACER5><NETWORK/></PACKETTRACER5>"
    ct = eax_encrypt(key, iv, pt)
    assert eax_decrypt(key, iv, ct) == pt

    tampered = bytearray(ct)
    tampered[0] ^= 0xFF
    with pytest.raises(ValueError, match="tag mismatch"):
        eax_decrypt(key, iv, bytes(tampered))


def test_pkt_binary_roundtrip_and_strict_validation() -> None:
    pkt_bytes = encode_pkt_v7(SAMPLE_PT_XML)
    assert not pkt_bytes.startswith(b"<")
    assert decode_pkt_to_xml(pkt_bytes) == SAMPLE_PT_XML

    yaml_text, summary, topo = import_pkt_bytes(pkt_bytes, filename="lab-campus.pkt")
    assert summary.routers == ("Core-Router",)
    assert summary.switches == ("SW1", "SW2")
    assert summary.hosts == ("PC0", "PC1")
    assert summary.trunk_count == 2
    assert summary.access_group_count == 2
    assert any("Normalized hostname" in note for note in summary.notes)

    # Preserves host IP and running configs for v2.0 Troubleshooter
    pc0 = next(d for d in topo.devices if d.name == "PC0")
    assert pc0.host_ip is not None
    assert pc0.host_ip.ip_address == "192.168.10.5"
    assert pc0.host_ip.gateway == "192.168.10.1"
    assert topo.discovered_vlans == ((10, "TI"), (20, "GPR"))

    # Converted YAML must pass VLANForge strict validation out of the box
    project = load_project_from_string(yaml_text)
    report, resolved = validate_project(project)
    assert report.passed(strict=True)
    assert resolved is not None
    assert resolved.switch_rankings[0].switch_name == "SW1"


def test_parse_rejects_corrupt_bytes() -> None:
    with pytest.raises(PktDecodeError):
        decode_pkt_to_xml(b"not-a-valid-packet-tracer-file")

    topo = parse_packet_tracer_xml(SAMPLE_PT_XML)
    assert len(topo.devices) == 5


def test_cli_import_and_web_import_pkt(tmp_path: Path) -> None:
    pkt_file = tmp_path / "campus_lab.pkt"
    pkt_file.write_bytes(encode_pkt_v7(SAMPLE_PT_XML))
    out_yaml = tmp_path / "campus_lab.yaml"

    res = runner.invoke(app, ["import", str(pkt_file), "-o", str(out_yaml)])
    assert res.exit_code == 0
    assert out_yaml.exists()
    assert "Core-Router" in out_yaml.read_text(encoding="utf-8")

    # Web endpoint accepts raw .pkt bytes and returns valid YAML + summary
    client = TestClient(create_app())
    res_web = client.post(
        "/api/import-pkt?filename=campus_lab.pkt",
        content=pkt_file.read_bytes(),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert res_web.status_code == 200
    body = res_web.json()
    assert body["filename"] == "campus_lab.yaml"
    assert body["summary"]["switches"] == ["SW1", "SW2"]
    assert body["summary"]["trunk_count"] == 2

    res_bad = client.post(
        "/api/import-pkt?filename=broken.pkt",
        content=b"garbage",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert res_bad.status_code == 422

