"""Integration test for TC-07: Filter Traffic (FR-14, SAD 8.2).

Requirement: FR-14
Test Case ID: TC-07
Priority: Medium

Precondition: A session containing different types of traffic is available.
Steps:
1. Open the session.
2. Apply a protocol filter.
3. Apply an address filter.
4. Apply a time-range filter.
Expected Result:
The displayed traffic changes according to the selected filters.
Filters combine using logical AND.
"""

from datetime import UTC, datetime
from pathlib import Path

from tests.auth_helpers import authenticated_client

from pps_analysis.traffic import extract_traffic_from_pcap, filter_traffic
from pps_central.app import create_app

FIXTURE_HTTP_DNS = Path(__file__).parent.parent / "fixtures" / "http_dns.pcap"


def test_tc07_filter_traffic_integration(tmp_path):
    # Setup test session directory with mixed traffic capture
    session_id = "test-session-tc07"
    agent_id = "agent-node-1"
    session_dir = tmp_path / session_id
    session_dir.mkdir(parents=True)
    capture_file = session_dir / "capture.pcap"
    capture_file.write_bytes(FIXTURE_HTTP_DNS.read_bytes())

    # Step 1: Open the session
    all_records = extract_traffic_from_pcap(capture_file, session_id=session_id, agent_id=agent_id)
    assert len(all_records) == 12, "Precondition failed: session must contain 12 packets"

    # Step 2: Apply a protocol filter
    # Filter for DNS traffic
    dns_traffic = filter_traffic(all_records, protocol="DNS")
    assert len(dns_traffic) == 2
    for r in dns_traffic:
        assert r.protocol == "DNS"

    # Filter for HTTP traffic
    http_traffic = filter_traffic(all_records, protocol="HTTP")
    assert len(http_traffic) == 10
    for r in http_traffic:
        assert r.protocol == "HTTP"

    # Step 3: Apply an address filter
    # Address 93.184.216.34 (example.com)
    remote_ip_traffic = filter_traffic(all_records, address="93.184.216.34")
    assert len(remote_ip_traffic) == 10
    for r in remote_ip_traffic:
        assert "93.184.216.34" in (r.src_addr, r.dst_addr)

    # Address 192.168.1.1 (gateway / DNS server)
    dns_server_traffic = filter_traffic(all_records, address="192.168.1.1")
    assert len(dns_server_traffic) == 2
    for r in dns_server_traffic:
        assert "192.168.1.1" in (r.src_addr, r.dst_addr)

    # Step 4: Apply a time-range filter
    min_time = min(r.timestamp for r in all_records)
    mid_time = datetime.fromtimestamp(min_time.timestamp() + 0.05, UTC)
    early_traffic = filter_traffic(all_records, end_time=mid_time)
    assert len(early_traffic) > 0
    assert len(early_traffic) < len(all_records)
    for r in early_traffic:
        assert r.timestamp <= mid_time

    # Step 5: Test Combined Filters (AND Logic)
    # Combine Protocol + Address: DNS + 192.168.1.10
    combined_dns_client = filter_traffic(all_records, protocol="DNS", address="192.168.1.10")
    assert len(combined_dns_client) == 2

    # Combine Protocol + Address with non-overlapping criteria
    empty_combo = filter_traffic(all_records, protocol="DNS", address="93.184.216.34")
    assert len(empty_combo) == 0, "No DNS traffic to 93.184.216.34 exists; AND must return 0"

    # Verify through Central API
    app = create_app(results_root=tmp_path)
    client = authenticated_client(app)

    res_api = client.get(f"/api/v1/sessions/{session_id}/traffic?protocol=DNS&address=192.168.1.1")
    assert res_api.status_code == 200
    api_records = res_api.json()
    assert len(api_records) == 2
    assert api_records[0]["protocol"] == "DNS"
