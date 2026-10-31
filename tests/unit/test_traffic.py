"""Unit tests for traffic observation models and filtering (issue #23, FR-14, TC-07)."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scapy.all import ICMP, IP, TCP, Ether, IPv6, wrpcap

from pps_analysis.traffic import (
    TrafficRecord,
    extract_traffic_from_pcap,
    extract_traffic_from_zeek,
    filter_traffic,
    load_session_traffic,
)
from pps_central.app import create_app
from tests.auth_helpers import authenticated_client

FIXTURE_HTTP_DNS = Path(__file__).parent.parent / "fixtures" / "http_dns.pcap"
FIXTURE_ARP = Path(__file__).parent.parent / "fixtures" / "arp_spoof.pcap"


def make_record(
    ts: datetime,
    protocol: str = "TCP",
    src: str = "192.168.1.10",
    dst: str = "93.184.216.34",
    agent_id: str = "agent-1",
    session_id: str = "sess-1",
    transport: str | None = None,
) -> TrafficRecord:
    return TrafficRecord(
        timestamp=ts,
        protocol=protocol,
        src_addr=src,
        dst_addr=dst,
        length_bytes=100,
        src_port=12345,
        dst_port=80,
        transport_protocol=transport or protocol,
        agent_id=agent_id,
        session_id=session_id,
        info="test record",
    )


def test_traffic_record_serialization():
    now = datetime.now(UTC)
    record = make_record(now)
    data = record.to_dict()

    assert data["protocol"] == "TCP"
    assert data["src_addr"] == "192.168.1.10"
    assert data["timestamp"] == now.isoformat()

    restored = TrafficRecord.from_dict(data)
    assert restored.timestamp == now
    assert restored.protocol == "TCP"
    assert restored.src_addr == "192.168.1.10"


def test_filter_by_protocol_case_insensitive():
    t0 = datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC)
    r1 = make_record(t0, protocol="DNS", transport="UDP")
    r2 = make_record(t0, protocol="HTTP", transport="TCP")
    r3 = make_record(t0, protocol="TCP", transport="TCP")

    records = [r1, r2, r3]

    assert filter_traffic(records, protocol="dns") == [r1]
    assert filter_traffic(records, protocol="DNS") == [r1]
    assert filter_traffic(records, protocol="http") == [r2]
    # Transport matching: "tcp" matches both r2 (HTTP over TCP) and r3 (pure TCP)
    assert filter_traffic(records, protocol="tcp") == [r2, r3]


def test_filter_by_address_matches_src_or_dst():
    t0 = datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC)
    r1 = make_record(t0, src="10.0.0.1", dst="10.0.0.2")
    r2 = make_record(t0, src="10.0.0.3", dst="10.0.0.1")
    r3 = make_record(t0, src="192.168.1.1", dst="192.168.1.2")

    records = [r1, r2, r3]

    matched = filter_traffic(records, address="10.0.0.1")
    assert matched == [r1, r2]

    matched_single = filter_traffic(records, address="10.0.0.3")
    assert matched_single == [r2]

    assert filter_traffic(records, address="none") == []


def test_filter_by_time_range_with_naive_and_aware_datetimes():
    t0 = datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC)
    r1 = make_record(t0)
    r2 = make_record(t0 + timedelta(seconds=10))
    r3 = make_record(t0 + timedelta(seconds=20))

    records = [r1, r2, r3]

    # Naive datetimes should be handled cleanly
    naive_start = datetime(2026, 10, 20, 12, 0, 10)
    naive_end = datetime(2026, 10, 20, 12, 0, 20)
    assert filter_traffic(records, start_time=naive_start) == [r2, r3]
    assert filter_traffic(records, end_time=naive_end) == [r1, r2, r3]

    # Exact window
    assert filter_traffic(
        records,
        start_time=t0 + timedelta(seconds=5),
        end_time=t0 + timedelta(seconds=15),
    ) == [r2]


def test_filter_by_agent_id():
    t0 = datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC)
    r1 = make_record(t0, agent_id="agent-alpha")
    r2 = make_record(t0, agent_id="agent-beta")

    assert filter_traffic([r1, r2], agent_id="agent-alpha") == [r1]
    assert filter_traffic([r1, r2], agent_id="agent-beta") == [r2]


def test_filters_combine_and():
    """All non-None criteria must match together (AND logic)."""
    t0 = datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC)
    r_target = make_record(
        t0 + timedelta(seconds=5),
        protocol="HTTP",
        src="192.168.1.100",
        agent_id="agent-1",
    )
    r_diff_proto = make_record(
        t0 + timedelta(seconds=5),
        protocol="DNS",
        src="192.168.1.100",
        agent_id="agent-1",
    )
    r_diff_addr = make_record(
        t0 + timedelta(seconds=5),
        protocol="HTTP",
        src="10.0.0.1",
        agent_id="agent-1",
    )
    r_diff_time = make_record(
        t0 + timedelta(seconds=100),
        protocol="HTTP",
        src="192.168.1.100",
        agent_id="agent-1",
    )
    r_diff_agent = make_record(
        t0 + timedelta(seconds=5),
        protocol="HTTP",
        src="192.168.1.100",
        agent_id="agent-2",
    )

    all_records = [r_target, r_diff_proto, r_diff_addr, r_diff_time, r_diff_agent]

    # Combined filter requiring all 4 dimensions
    res = filter_traffic(
        all_records,
        protocol="HTTP",
        address="192.168.1.100",
        start_time=t0,
        end_time=t0 + timedelta(seconds=10),
        agent_id="agent-1",
    )
    assert res == [r_target]


def test_extract_traffic_from_pcap_fixture():
    records = extract_traffic_from_pcap(FIXTURE_HTTP_DNS, session_id="sess-pcap")
    assert len(records) == 12

    protocols = {r.protocol for r in records}
    assert "DNS" in protocols
    assert "HTTP" in protocols

    dns_records = filter_traffic(records, protocol="DNS")
    assert len(dns_records) == 2
    for r in dns_records:
        assert r.protocol == "DNS"
        assert "192.168.1.1" in (r.src_addr, r.dst_addr)


def test_extract_traffic_from_pcap_arp_and_missing(tmp_path):
    assert extract_traffic_from_pcap(tmp_path / "nonexistent.pcap") == []

    arp_records = extract_traffic_from_pcap(FIXTURE_ARP, session_id="sess-arp")
    assert len(arp_records) > 0
    arp_filtered = filter_traffic(arp_records, protocol="ARP")
    assert len(arp_filtered) > 0
    assert arp_filtered[0].protocol == "ARP"


def test_extract_traffic_from_pcap_icmp_tls_ipv6(tmp_path):
    pcap_path = tmp_path / "mixed.pcap"
    packets = [
        Ether(src="00:11:22:33:44:66", dst="00:11:22:33:44:55") / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=10000, dport=443),
        Ether(src="00:11:22:33:44:66", dst="00:11:22:33:44:55") / IP(src="1.1.1.1", dst="2.2.2.2") / ICMP(),
    ]
    wrpcap(str(pcap_path), packets)

    records = extract_traffic_from_pcap(pcap_path)
    assert len(records) == 2
    assert records[0].protocol == "TLS"
    assert records[0].src_addr == "2001:db8::1"
    assert records[1].protocol == "ICMP"


def test_extract_traffic_from_zeek(tmp_path):
    zeek_dir = tmp_path / "zeek"
    assert extract_traffic_from_zeek(zeek_dir) == []

    zeek_dir.mkdir()
    conn_log = zeek_dir / "conn.log"

    entries = [
        "not-json-line\n",
        json.dumps({
            "ts": 1760000000.0,
            "id.orig_h": "192.168.1.50",
            "id.orig_p": 54321,
            "id.resp_h": "1.1.1.1",
            "id.resp_p": 53,
            "proto": "udp",
            "service": "dns",
            "orig_bytes": 45,
            "resp_bytes": 80,
            "conn_state": "SF",
        }) + "\n",
        json.dumps({
            "ts": 1760000005.0,
            "id.orig_h": "192.168.1.50",
            "id.orig_p": 49152,
            "id.resp_h": "93.184.216.34",
            "id.resp_p": 80,
            "proto": "tcp",
            "service": "http",
            "orig_bytes": 200,
            "resp_bytes": 1000,
            "conn_state": "SF",
        }) + "\n",
    ]
    conn_log.write_text("".join(entries), encoding="utf-8")

    records = extract_traffic_from_zeek(zeek_dir, session_id="sess-z")
    assert len(records) == 2
    assert records[0].protocol == "DNS"
    assert records[0].src_addr == "192.168.1.50"
    assert records[1].protocol == "HTTP"


def test_load_session_traffic(tmp_path):
    # Missing session directory returns empty
    assert load_session_traffic(tmp_path, "non-existent") == []

    # Session with zeek folder
    sdir_zeek = tmp_path / "sess-zeek"
    (sdir_zeek / "zeek").mkdir(parents=True)
    conn_entry = {
        "ts": 1760000000.0,
        "id.orig_h": "10.0.0.1",
        "id.resp_h": "10.0.0.2",
        "proto": "tcp",
    }
    (sdir_zeek / "zeek" / "conn.log").write_text(json.dumps(conn_entry) + "\n", encoding="utf-8")

    z_records = load_session_traffic(tmp_path, "sess-zeek")
    assert len(z_records) == 1

    # Session with capture file (.pcapng)
    sdir = tmp_path / "sess-1"
    sdir.mkdir()
    (sdir / "capture.pcapng").write_bytes(FIXTURE_HTTP_DNS.read_bytes())

    records = load_session_traffic(tmp_path, "sess-1")
    assert len(records) == 12


def test_central_traffic_endpoints(tmp_path):
    records = extract_traffic_from_pcap(FIXTURE_HTTP_DNS, session_id="sess-api", agent_id="agent-test")
    app = create_app(
        results_root=tmp_path,
        traffic_provider=lambda sid: records,
        fleet_traffic_provider=lambda: records,
    )
    client = authenticated_client(app)

    # Session traffic endpoint
    res = client.get("/api/v1/sessions/sess-api/traffic?protocol=DNS")
    assert res.status_code == 200
    dns_items = res.json()
    assert len(dns_items) == 2
    for item in dns_items:
        assert item["protocol"] == "DNS"

    # Fleet traffic endpoint with combined filters
    res_fleet = client.get(
        "/api/v1/traffic?protocol=HTTP&address=93.184.216.34&agent_id=agent-test"
    )
    assert res_fleet.status_code == 200
    http_items = res_fleet.json()
    assert len(http_items) == 10
    for item in http_items:
        assert item["protocol"] == "HTTP"
        assert item["agent_id"] == "agent-test"
        assert "93.184.216.34" in (item["src_addr"], item["dst_addr"])

    # Default provider path with directory
    sdir = tmp_path / "s1"
    sdir.mkdir()
    (sdir / "capture.pcap").write_bytes(FIXTURE_HTTP_DNS.read_bytes())
    app2 = create_app(results_root=tmp_path)
    client2 = authenticated_client(app2)
    res_default = client2.get("/api/v1/traffic?session_id=s1")
    assert res_default.status_code == 200
    assert len(res_default.json()) == 12

    res_all = client2.get("/api/v1/traffic")
    assert res_all.status_code == 200
    assert len(res_all.json()) == 12


@pytest.mark.parametrize("endpoint", ["/api/v1/sessions/sess-api/traffic", "/api/v1/traffic"])
def test_traffic_endpoints_require_authentication(tmp_path, endpoint):
    def unexpected_provider(*args):
        pytest.fail("Unauthenticated requests must not load capture data")

    app = create_app(
        results_root=tmp_path,
        traffic_provider=unexpected_provider,
        fleet_traffic_provider=unexpected_provider,
    )
    client = TestClient(app)
    assert client.get(endpoint).status_code == 401
