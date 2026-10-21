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
    # Stock Zeek has no ARP or 802.11 beacon log; detections come with the custom scripts (#21).
    result = run_zeek(FIXTURES / fixture, tmp_path)
    assert result.ok, result.stderr


def test_sql_injection_fixture_raises_zeek_alerts(tmp_path):
    from pps_analysis.session_analysis import AnalysisStatus, analyze_capture

    result = analyze_capture(FIXTURES / "sql_injection.pcap", "sess-sqli", "agent-1", tmp_path)
    assert result.status is AnalysisStatus.SUCCEEDED, result.detail
    assert "notice" in result.logs
    assert "HTTP::SQL_Injection_Attacker" in {a.kind for a in result.alerts}
    assert all(a.agent_id == "agent-1" and a.source == "zeek" for a in result.alerts)
