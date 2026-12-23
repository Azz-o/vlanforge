from pathlib import Path

from typer.testing import CliRunner

from vlanforge.cli.main import app
from vlanforge.doctor import diagnose_topology, patch_packet_tracer_xml, patch_pkt_bytes
from vlanforge.importer import decode_pkt_to_xml, encode_pkt_v7, parse_packet_tracer_xml

runner = CliRunner()

BROKEN_PT_XML = """\
<?xml version="1.0" encoding="utf-8"?>
<PACKETTRACER5>
  <VERSION>8.2.2.0400</VERSION>
  <NETWORK>
    <DEVICES>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>ref:r1</SAVE_REF_ID>
          <NAME>R1</NAME>
          <TYPE model="2911">Router</TYPE>
          <RUNNINGCONFIG>
            <LINE>hostname R1</LINE>
            <LINE>interface GigabitEthernet0/0</LINE>
            <LINE> no ip address</LINE>
            <LINE> shutdown</LINE>
            <LINE>!</LINE>
            <LINE>interface GigabitEthernet0/0.10</LINE>
            <LINE> encapsulation dot1Q 10</LINE>
            <LINE> ip address 192.168.10.1 255.255.255.0</LINE>
            <LINE>!</LINE>
            <LINE>interface GigabitEthernet0/0.20</LINE>
            <LINE> encapsulation dot1Q 20</LINE>
            <LINE> ip address 192.168.20.1 255.255.255.0</LINE>
            <LINE>!</LINE>
            <LINE>interface GigabitEthernet0/0.50</LINE>
            <LINE> encapsulation dot1Q 50</LINE>
            <LINE> ip address 192.168.50.1 255.255.255.0</LINE>
            <LINE>!</LINE>
            <LINE>interface GigabitEthernet0/0.99</LINE>
            <LINE> encapsulation dot1Q 99 native</LINE>
            <LINE> no ip address</LINE>
            <LINE>!</LINE>
            <LINE>end</LINE>
          </RUNNINGCONFIG>
        </ENGINE>
      </DEVICE>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>ref:sw1</SAVE_REF_ID>
          <NAME>SW1</NAME>
          <TYPE model="2960-24TT">Switch</TYPE>
          <RUNNINGCONFIG>
            <LINE>hostname SW1</LINE>
            <LINE>vlan 10</LINE>
            <LINE> name TI</LINE>
            <LINE>vlan 20</LINE>
            <LINE> name GPR</LINE>
            <LINE>vlan 50</LINE>
            <LINE> name ADMIN</LINE>
            <LINE>vlan 99</LINE>
            <LINE> name NATIVE</LINE>
            <LINE>!</LINE>
            <LINE>interface FastEthernet0/1</LINE>
            <LINE> switchport mode access</LINE>
            <LINE> switchport access vlan 10</LINE>
            <LINE>!</LINE>
            <LINE>interface GigabitEthernet0/1</LINE>
            <LINE> switchport mode trunk</LINE>
            <LINE> switchport trunk native vlan 99</LINE>
            <LINE> switchport trunk allowed vlan 10,20,50,99</LINE>
            <LINE>!</LINE>
            <LINE>interface GigabitEthernet0/2</LINE>
            <LINE> switchport mode trunk</LINE>
            <LINE> switchport trunk native vlan 99</LINE>
            <LINE> switchport trunk allowed vlan 10,50,99</LINE>
            <LINE>!</LINE>
            <LINE>interface Vlan50</LINE>
            <LINE> ip address 192.168.50.2 255.255.255.0</LINE>
            <LINE> shutdown</LINE>
            <LINE>!</LINE>
            <LINE>end</LINE>
          </RUNNINGCONFIG>
        </ENGINE>
      </DEVICE>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>ref:sw2</SAVE_REF_ID>
          <NAME>SW2</NAME>
          <TYPE model="2960-24TT">Switch</TYPE>
          <RUNNINGCONFIG>
            <LINE>hostname SW2</LINE>
            <LINE>vlan 50</LINE>
            <LINE> name ADMIN</LINE>
            <LINE>vlan 99</LINE>
            <LINE> name NATIVE</LINE>
            <LINE>!</LINE>
            <LINE>interface FastEthernet0/1</LINE>
            <LINE> switchport mode access</LINE>
            <LINE> switchport access vlan 20</LINE>
            <LINE>!</LINE>
            <LINE>interface GigabitEthernet0/1</LINE>
            <LINE> switchport mode trunk</LINE>
            <LINE> switchport trunk native vlan 1</LINE>
            <LINE> switchport trunk allowed vlan 20,50,99</LINE>
            <LINE>!</LINE>
            <LINE>interface Vlan50</LINE>
            <LINE> ip address 192.168.50.3 255.255.255.0</LINE>
            <LINE>!</LINE>
            <LINE>ip default-gateway 192.168.50.99</LINE>
            <LINE>!</LINE>
            <LINE>end</LINE>
          </RUNNINGCONFIG>
        </ENGINE>
      </DEVICE>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>ref:pc0</SAVE_REF_ID>
          <NAME>PC0</NAME>
          <TYPE model="PC-PT">Pc</TYPE>
          <GATEWAY>192.168.10.254</GATEWAY>
          <MODULE>
            <SLOT>
              <PORT>
                <NAME>FastEthernet0</NAME>
                <IP>192.168.10.10</IP>
                <SUBNET>255.255.255.0</SUBNET>
              </PORT>
            </SLOT>
          </MODULE>
        </ENGINE>
      </DEVICE>
      <DEVICE>
        <ENGINE>
          <SAVE_REF_ID>ref:pc1</SAVE_REF_ID>
          <NAME>PC1</NAME>
          <TYPE model="PC-PT">Pc</TYPE>
          <GATEWAY>192.168.20.1</GATEWAY>
          <MODULE>
            <SLOT>
              <PORT>
                <NAME>FastEthernet0</NAME>
                <IP>192.168.10.20</IP>
                <SUBNET>255.255.255.0</SUBNET>
              </PORT>
            </SLOT>
          </MODULE>
        </ENGINE>
      </DEVICE>
    </DEVICES>
    <LINKS>
      <LINK>
        <CABLE>
          <FROM>ref:r1</FROM>
          <TO>ref:sw1</TO>
          <PORT>GigabitEthernet0/0</PORT>
          <PORT>GigabitEthernet0/1</PORT>
        </CABLE>
      </LINK>
      <LINK>
        <CABLE>
          <FROM>ref:sw1</FROM>
          <TO>ref:sw2</TO>
          <PORT>GigabitEthernet0/2</PORT>
          <PORT>GigabitEthernet0/1</PORT>
        </CABLE>
      </LINK>
      <LINK>
        <CABLE>
          <FROM>ref:sw1</FROM>
          <TO>ref:pc0</TO>
          <PORT>FastEthernet0/1</PORT>
          <PORT>FastEthernet0</PORT>
        </CABLE>
      </LINK>
      <LINK>
        <CABLE>
          <FROM>ref:sw2</FROM>
          <TO>ref:pc1</TO>
          <PORT>FastEthernet0/1</PORT>
          <PORT>FastEthernet0</PORT>
        </CABLE>
      </LINK>
    </LINKS>
  </NETWORK>
</PACKETTRACER5>
"""


def test_doctor_detects_all_broken_lab_faults_and_builds_fixes() -> None:
    topo = parse_packet_tracer_xml(BROKEN_PT_XML)
    report = diagnose_topology(topo, symptom="full_audit")

    assert not report.healthy
    codes = {f.code for f in report.findings}
    # DOC-001 (R1 Gi0/0 shutdown), DOC-003 (SW2 native 1 vs 99), DOC-004 (SW1 Gi0/2 missing 20),
    # DOC-005 (SW2 missing vlan 20), DOC-007 (PC0 wrong GW), DOC-008 (PC1 wrong subnet),
    # DOC-009 (SW1 Vlan50 shutdown + missing GW; SW2 wrong GW)
    assert {"DOC-001", "DOC-003", "DOC-004", "DOC-005", "DOC-007", "DOC-008", "DOC-009"}.issubset(
        codes
    )

    assert set(report.remediation_by_device) == {"R1", "SW1", "SW2"}
    assert "no shutdown" in report.remediation_by_device["R1"]
    assert "switchport trunk allowed vlan add 20" in report.remediation_by_device["SW1"]
    assert "ip default-gateway 192.168.50.1" in report.remediation_by_device["SW1"]
    assert "switchport trunk native vlan 99" in report.remediation_by_device["SW2"]
    assert "vlan 20" in report.remediation_by_device["SW2"]

    host_fix_map = {hf.host: hf for hf in report.host_fixes}
    assert host_fix_map["PC0"].gateway == "192.168.10.1"
    assert host_fix_map["PC1"].ip_address.startswith("192.168.20.")


def test_doctor_patch_turns_broken_topology_into_healthy_pkt() -> None:
    topo = parse_packet_tracer_xml(BROKEN_PT_XML)
    report = diagnose_topology(topo, symptom="full_audit")
    assert not report.healthy

    # Patch XML, re-encode to binary .pkt, decode back, and re-diagnose!
    patched_xml = patch_packet_tracer_xml(BROKEN_PT_XML, report)
    patched_pkt = patch_pkt_bytes(BROKEN_PT_XML, report)
    assert decode_pkt_to_xml(patched_pkt) == patched_xml

    reloaded = parse_packet_tracer_xml(decode_pkt_to_xml(patched_pkt))
    after = diagnose_topology(reloaded, symptom="full_audit")
    assert after.healthy, f"Remaining issues after patch: {after.findings}"


def test_doctor_ping_failure_trace_and_cli(tmp_path: Path) -> None:
    pkt_path = tmp_path / "broken.pkt"
    fixed_path = tmp_path / "fixed.pkt"
    pkt_path.write_bytes(encode_pkt_v7(BROKEN_PT_XML))

    res = runner.invoke(
        app,
        [
            "doctor",
            str(pkt_path),
            "--symptom",
            "ping_failure",
            "--source",
            "PC0",
            "--target",
            "PC1",
            "--fix-out",
            str(fixed_path),
        ],
        env={"COLUMNS": "160"},
    )
    assert res.exit_code == 1
    assert "DOC-007" in res.stdout
    assert "DOC-008" in res.stdout
    assert fixed_path.exists()

    # Re-running doctor on the patched .pkt for ping_failure should now pass (exit 0)!
    res_fixed = runner.invoke(
        app,
        [
            "doctor",
            str(fixed_path),
            "--symptom",
            "ping_failure",
            "--source",
            "PC0",
            "--target",
            "PC1",
        ],
        env={"COLUMNS": "160"},
    )
    assert res_fixed.exit_code == 0
    assert "HEALTHY" in res_fixed.stdout

