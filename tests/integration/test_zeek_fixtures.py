"""
Test Case ID: TC-04 (partial)
Purpose: Run real Zeek on the sample fixtures and check the expected logs appear.

Skipped unless PPS_RUN_ZEEK_TESTS=1, because it needs Zeek or Docker
(see docs/Zeek_Setup.md).
"""

import json
import os
from pathlib import Path

import pytest

from pps_analysis.zeek_runner import run_zeek

FIXTURES = Path(__file__).parent.parent / "fixtures"

pytestmark = pytest.mark.skipif(
    os.environ.get("PPS_RUN_ZEEK_TESTS") != "1", reason="set PPS_RUN_ZEEK_TESTS=1 to run real Zeek"
)


def read_log(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_http_dns_fixture_produces_conn_dns_http_logs(tmp_path):
    result = run_zeek(FIXTURES / "http_dns.pcap", tmp_path)
    assert result.ok, result.stderr
    assert {"conn", "dns", "http"} <= result.logs.keys()
    assert read_log(result.logs["dns"])[0]["query"] == "example.com"
    http = read_log(result.logs["http"])[0]
    assert (http["method"], http["host"], http["status_code"]) == ("GET", "example.com", 200)


@pytest.mark.parametrize("fixture", ["arp_spoof.pcap", "evil_twin_beacons.pcap"])
def test_layer2_fixtures_are_readable_by_zeek(tmp_path, fixture):
    # Both Ethernet and Radiotap link types remain supported with custom scripts loaded.
    result = run_zeek(FIXTURES / fixture, tmp_path)
    assert result.ok, result.stderr


def test_sql_injection_fixture_raises_zeek_alerts(tmp_path):
    from pps_analysis.session_analysis import AnalysisStatus, analyze_capture

    result = analyze_capture(FIXTURES / "sql_injection.pcap", "sess-sqli", "agent-1", tmp_path)
    assert result.status is AnalysisStatus.SUCCEEDED, result.detail
    assert "notice" in result.logs
    assert "HTTP::SQL_Injection_Attacker" in {a.kind for a in result.alerts}
    assert all(a.agent_id == "agent-1" and a.source == "zeek" for a in result.alerts)


def test_arp_spoofing_reaches_session_alerts(tmp_path):
    from pps_analysis.session_analysis import AnalysisStatus, analyze_capture

    result = analyze_capture(FIXTURES / "arp_spoof.pcap", "sess-arp", "agent-1", tmp_path)
    assert result.status is AnalysisStatus.SUCCEEDED, result.detail
    alerts = [a for a in result.alerts if a.kind == "PPS::ARP_Binding_Conflict"]
    assert len(alerts) == 1
    assert alerts[0].src == "192.168.1.1"
    assert "02:00:00:00:00:01" in alerts[0].message
    assert "02:00:00:00:00:66" in alerts[0].message
    assert alerts[0].time.timestamp() == 1760000002


def test_evil_twin_reaches_session_alerts(monkeypatch, tmp_path):
    from pps_analysis.session_analysis import AnalysisStatus, analyze_capture

    monkeypatch.setenv("PPS_AP_ALLOWLIST", str(FIXTURES / "ap_allowlist.json"))
    result = analyze_capture(FIXTURES / "evil_twin_beacons.pcap", "sess-ap", "agent-1", tmp_path)
    assert result.status is AnalysisStatus.SUCCEEDED, result.detail
    alerts = [a for a in result.alerts if a.kind == "PPS::Unexpected_BSSID"]
    assert len(alerts) == 1  # repeated beacons are deduplicated per capture
    assert "PES-Campus" in alerts[0].message
    assert "02:bb:00:00:00:99" in alerts[0].message
    assert alerts[0].time.timestamp() == pytest.approx(1760000000.1, rel=0, abs=0.000001)
    assert alerts[0].source == "zeek"
    assert alerts[0].session_id == "sess-ap"


def test_all_approved_bssids_and_unknown_ssids_do_not_alert(tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"PES-Campus": ["02:aa:00:00:00:01", "02:bb:00:00:00:99"]}))
    result = run_zeek(FIXTURES / "evil_twin_beacons.pcap", tmp_path / "approved", ap_allowlist=policy)
    assert result.ok, result.stderr
    assert "notice" not in result.logs
    policy.write_text(json.dumps({"Other": ["02:aa:00:00:00:01"]}))
    result = run_zeek(FIXTURES / "evil_twin_beacons.pcap", tmp_path / "unknown", ap_allowlist=policy)
    assert result.ok, result.stderr
    assert "notice" not in result.logs


def test_arp_benign_repeats_probes_and_expired_bindings_do_not_alert(tmp_path):
    from scapy.all import ARP, Ether, wrpcap

    packets = []
    for timestamp, ip, mac in [
        (1760000000, "192.168.1.1", "02:00:00:00:00:01"),
        (1760000001, "192.168.1.1", "02:00:00:00:00:01"),
        (1760000002, "0.0.0.0", "02:00:00:00:00:02"),
        (1760000003, "0.0.0.0", "02:00:00:00:00:03"),
        (1760000062, "192.168.1.1", "02:00:00:00:00:66"),
    ]:
        packet = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=ip, hwsrc=mac,
                                                                  pdst="192.168.1.10")
        packet.time = timestamp
        packets.append(packet)
    capture = tmp_path / "benign.pcap"
    wrpcap(str(capture), packets)
    result = run_zeek(capture, tmp_path / "out")
    assert result.ok, result.stderr
    assert "notice" not in result.logs


def test_traffic_spike_raises_anomaly_alert_with_real_zeek(tmp_path):
    from pps_analysis.session_analysis import AnalysisStatus, analyze_capture

    result = analyze_capture(FIXTURES / "traffic_spike.pcap", "sess-spike", "agent-1", tmp_path)
    assert result.status is AnalysisStatus.SUCCEEDED, result.detail
    [alert] = [a for a in result.alerts if a.source == "anomaly"]
    assert (alert.kind, alert.src) == ("PPS::Traffic_Spike", "192.168.1.30")
