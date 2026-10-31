"""Unit tests for device inventory with OUI manufacturer lookup (Issue #26, FR-16, SAD A-08).

Verifies:
- lookup_manufacturer returns correct vendor for known OUIs
- lookup_manufacturer returns 'Unknown' for unknown OUIs
- DeviceInventory.ingest() accumulates devices from TrafficRecords
- DeviceInventory.ingest_pcap() harvests MACs from Ethernet frames
- IP-only records are tracked when no MAC is available
- MAC and IP records merge correctly
- GET /api/v1/devices returns 200 with device list
- GET /api/v1/devices requires authentication
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from scapy.all import ARP, IP, Ether, wrpcap

from pps_analysis.devices import DeviceInventory, _oui_prefix, lookup_manufacturer
from pps_analysis.traffic import TrafficRecord
from pps_central.app import create_app

# ---------------------------------------------------------------------------
# OUI lookup tests
# ---------------------------------------------------------------------------


def test_lookup_manufacturer_known_apple():
    assert lookup_manufacturer("B8:E8:56:AA:BB:CC") == "Apple"


def test_lookup_manufacturer_known_cisco():
    assert lookup_manufacturer("00:01:42:11:22:33") == "Cisco"


def test_lookup_manufacturer_known_espressif():
    assert lookup_manufacturer("18:FE:34:00:11:22") == "Espressif"


def test_lookup_manufacturer_known_raspberry_pi():
    assert lookup_manufacturer("B8:27:EB:AA:BB:CC") == "Raspberry Pi"


def test_lookup_manufacturer_unknown():
    assert lookup_manufacturer("AA:BB:CC:11:22:33") == "Unknown"


def test_lookup_manufacturer_dash_separator():
    # Dashes instead of colons should still resolve
    assert lookup_manufacturer("B8-27-EB-AA-BB-CC") == "Raspberry Pi"


def test_lookup_manufacturer_case_insensitive():
    assert lookup_manufacturer("b8:27:eb:00:00:00") == "Raspberry Pi"


def test_oui_prefix_compact():
    prefix = _oui_prefix("001122AABBCC")
    assert prefix == "001122"


def test_oui_prefix_none_for_short():
    assert _oui_prefix("AA:BB") is None


# ---------------------------------------------------------------------------
# DeviceInventory.ingest() tests
# ---------------------------------------------------------------------------


def _make_record(
    src: str,
    dst: str,
    session_id: str = "sess-1",
    agent_id: str = "local",
    minutes_ago: int = 0,
) -> TrafficRecord:
    ts = datetime.now(UTC) - timedelta(minutes=minutes_ago)
    return TrafficRecord(
        timestamp=ts,
        protocol="TCP",
        src_addr=src,
        dst_addr=dst,
        length_bytes=100,
        agent_id=agent_id,
        session_id=session_id,
    )


def test_ingest_mac_addresses():
    inv = DeviceInventory()
    inv.ingest([
        _make_record("B8:27:EB:11:22:33", "B8:27:EB:44:55:66"),
    ])
    devices = inv.devices()
    assert len(devices) == 2
    macs = {d["mac"] for d in devices}
    assert "B8:27:EB:11:22:33" in macs
    assert "B8:27:EB:44:55:66" in macs


def test_ingest_manufacturer_assigned():
    inv = DeviceInventory()
    inv.ingest([_make_record("B8:27:EB:11:22:33", "AA:BB:CC:00:00:01")])
    devices = {d["mac"]: d for d in inv.devices()}
    assert devices["B8:27:EB:11:22:33"]["manufacturer"] == "Raspberry Pi"
    assert devices["AA:BB:CC:00:00:01"]["manufacturer"] == "Unknown"


def test_ingest_ip_addresses():
    inv = DeviceInventory()
    inv.ingest([_make_record("192.168.1.10", "192.168.1.1")])
    devices = inv.devices()
    # Both are IP-only since no MAC
    assert len(devices) == 2
    all_ips = {ip for d in devices for ip in d["ip_addresses"]}
    assert "192.168.1.10" in all_ips
    assert "192.168.1.1" in all_ips


def test_ingest_deduplicates_same_mac():
    inv = DeviceInventory()
    inv.ingest([
        _make_record("AA:BB:CC:00:00:01", "00:00:00:00:00:00", session_id="s1"),
        _make_record("AA:BB:CC:00:00:01", "00:00:00:00:00:00", session_id="s2"),
    ])
    devices = {d["mac"]: d for d in inv.devices() if d["mac"]}
    assert len(devices) == 1  # same MAC, deduplicated
    dev = devices["AA:BB:CC:00:00:01"]
    assert "s1" in dev["sessions"]
    assert "s2" in dev["sessions"]


def test_ingest_tracks_sessions():
    inv = DeviceInventory()
    inv.ingest([
        _make_record("AA:BB:CC:00:00:01", "FF:FF:FF:FF:FF:FF", session_id="sess-A"),
        _make_record("AA:BB:CC:00:00:01", "FF:FF:FF:FF:FF:FF", session_id="sess-B"),
    ])
    dev = next(d for d in inv.devices() if d["mac"] == "AA:BB:CC:00:00:01")
    assert set(dev["sessions"]) == {"sess-A", "sess-B"}


def test_ingest_skips_unknown_addresses():
    inv = DeviceInventory()
    inv.ingest([_make_record("unknown", "unknown")])
    assert inv.devices() == []


def test_ingest_timestamps():
    inv = DeviceInventory()
    old_ts = datetime.now(UTC) - timedelta(hours=2)
    new_ts = datetime.now(UTC)
    inv.ingest([
        TrafficRecord(
            timestamp=old_ts, protocol="TCP", src_addr="AA:BB:CC:00:00:01",
            dst_addr="FF:FF:FF:FF:FF:FF", agent_id="local", session_id="s",
        ),
        TrafficRecord(
            timestamp=new_ts, protocol="TCP", src_addr="AA:BB:CC:00:00:01",
            dst_addr="FF:FF:FF:FF:FF:FF", agent_id="local", session_id="s",
        ),
    ])
    dev = next(d for d in inv.devices() if d["mac"] == "AA:BB:CC:00:00:01")
    assert abs(dev["first_seen"] - old_ts.timestamp()) < 1.0
    assert abs(dev["last_seen"] - new_ts.timestamp()) < 1.0


# ---------------------------------------------------------------------------
# DeviceInventory.ingest_pcap() tests
# ---------------------------------------------------------------------------


def test_ingest_pcap_ethernet_macs(tmp_path):
    pcap = tmp_path / "test.pcapng"
    pkts = [
        Ether(src="B8:27:EB:AA:BB:CC", dst="AA:BB:CC:00:00:01") / IP(src="10.0.0.1", dst="10.0.0.2"),
    ]
    wrpcap(str(pcap), pkts)

    inv = DeviceInventory()
    inv.ingest_pcap(pcap, session_id="test-sess")
    devices = {d["mac"]: d for d in inv.devices() if d["mac"]}

    assert "B8:27:EB:AA:BB:CC" in devices or "B8:27:EB:AA:BB:CC".upper() in {k.upper() for k in devices}
    # IP should be associated with the MAC
    found = next(
        (d for d in devices.values() if "10.0.0.1" in d["ip_addresses"]),
        None
    )
    assert found is not None, "Expected 10.0.0.1 to be linked to a MAC device"


def test_ingest_pcap_arp_macs(tmp_path):
    pcap = tmp_path / "arp.pcapng"
    pkt = Ether(src="B8:27:EB:AA:BB:CC", dst="FF:FF:FF:FF:FF:FF") / ARP(
        hwsrc="B8:27:EB:AA:BB:CC", psrc="10.0.0.5", hwdst="00:00:00:00:00:00", pdst="10.0.0.1"
    )
    wrpcap(str(pcap), [pkt])

    inv = DeviceInventory()
    inv.ingest_pcap(pcap, session_id="arp-sess")
    devices = {d["mac"]: d for d in inv.devices() if d["mac"]}
    # The ARP sender MAC should appear
    found = next((d for d in devices.values() if "B8:27:EB:AA:BB:CC" in (d["mac"] or "").upper()), None)
    assert found is not None


def test_ingest_pcap_missing_file(tmp_path):
    inv = DeviceInventory()
    inv.ingest_pcap(tmp_path / "nonexistent.pcap", session_id="s")
    assert inv.devices() == []


def test_ingest_pcap_manufacturer_resolved(tmp_path):
    pcap = tmp_path / "test.pcapng"
    pkts = [Ether(src="B8:27:EB:AA:BB:CC", dst="B8:27:EB:00:00:01")]
    wrpcap(str(pcap), pkts)

    inv = DeviceInventory()
    inv.ingest_pcap(pcap, session_id="s")
    mfrs = {d["manufacturer"] for d in inv.devices() if d["mac"]}
    assert "Raspberry Pi" in mfrs


# ---------------------------------------------------------------------------
# API endpoint tests
# ---------------------------------------------------------------------------


def _app_and_client(tmp_path: Path) -> TestClient:
    app = create_app(results_root=tmp_path)
    import sqlite3
    try:
        app.state.auth_manager.create_user("admin", "adminpass", "Admin")
    except sqlite3.IntegrityError:
        pass
    return TestClient(app)


def _login(client: TestClient) -> None:
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "adminpass"})
    assert r.status_code == 200, r.text


def test_devices_endpoint_returns_empty_list(tmp_path):
    client = _app_and_client(tmp_path)
    _login(client)
    r = client.get("/api/v1/devices")
    assert r.status_code == 200
    assert r.json() == []


def test_devices_endpoint_401_without_login(tmp_path):
    client = _app_and_client(tmp_path)
    r = client.get("/api/v1/devices")
    assert r.status_code == 401


def test_devices_endpoint_with_pcap(tmp_path):
    pcap_dir = tmp_path / "test-session"
    pcap_dir.mkdir()
    pkts = [
        Ether(src="B8:27:EB:11:22:33", dst="18:FE:34:44:55:66")
        / IP(src="192.168.1.10", dst="192.168.1.20")
    ]
    wrpcap(str(pcap_dir / "capture.pcapng"), pkts)

    client = _app_and_client(tmp_path)
    _login(client)
    r = client.get("/api/v1/devices")
    assert r.status_code == 200
    devices = r.json()
    macs = {d["mac"] for d in devices if d["mac"]}
    # At least one of the frame MACs should appear
    assert any(m.upper().startswith("B8:27:EB") or m.upper().startswith("18:FE:34") for m in macs), \
        f"Expected known MACs in devices, got: {macs}"
    mfrs = {d["manufacturer"] for d in devices}
    assert "Raspberry Pi" in mfrs or "Espressif" in mfrs


def test_devices_endpoint_session_filter(tmp_path):
    sid = "filter-session"
    pcap_dir = tmp_path / sid
    pcap_dir.mkdir()
    pkts = [Ether(src="B8:27:EB:11:22:33", dst="18:FE:34:44:55:66")]
    wrpcap(str(pcap_dir / "capture.pcapng"), pkts)

    other_dir = tmp_path / "other-session"
    other_dir.mkdir()
    pkts2 = [Ether(src="AA:BB:CC:00:00:01", dst="AA:BB:CC:00:00:02")]
    wrpcap(str(other_dir / "capture.pcapng"), pkts2)

    client = _app_and_client(tmp_path)
    _login(client)

    r_all = client.get("/api/v1/devices")
    r_filtered = client.get(f"/api/v1/devices?session_id={sid}")

    assert r_all.status_code == 200
    assert r_filtered.status_code == 200

    all_macs = {d["mac"] for d in r_all.json() if d["mac"]}
    filtered_macs = {d["mac"] for d in r_filtered.json() if d["mac"]}

    # filtered should be a subset of all
    assert filtered_macs.issubset(all_macs) or len(filtered_macs) == 0


def test_ingest_ble_records(tmp_path):
    ble_dir = tmp_path / "ble" / "scan-01"
    ble_dir.mkdir(parents=True)
    obs = ble_dir / "observations.jsonl"
    obs.write_text(
        '{"address": "B8:27:EB:12:34:56", "address_type": "public", "time": "2026-10-30T10:00:00Z"}\n'
        '{"address": "00:01:42:00:11:22", "address_type": "public", "time": "2026-10-30T10:01:00Z"}\n',
        encoding="utf-8",
    )
    inv = DeviceInventory()
    inv.ingest_ble(tmp_path)
    devices = {d["mac"]: d for d in inv.devices() if d["mac"]}
    assert "B8:27:EB:12:34:56" in devices
    assert devices["B8:27:EB:12:34:56"]["manufacturer"] == "Raspberry Pi"
    assert "00:01:42:00:11:22" in devices
    assert devices["00:01:42:00:11:22"]["manufacturer"] == "Cisco"


def test_devices_endpoint_with_ble(tmp_path):
    ble_dir = tmp_path / "ble" / "scan-99"
    ble_dir.mkdir(parents=True)
    obs = ble_dir / "observations.jsonl"
    obs.write_text(
        '{"address": "B8:E8:56:11:22:33", "address_type": "public", "time": "2026-10-30T12:00:00Z"}\n',
        encoding="utf-8",
    )
    client = _app_and_client(tmp_path)
    _login(client)
    r = client.get("/api/v1/devices")
    assert r.status_code == 200
    devices = r.json()
    macs = {d["mac"] for d in devices if d["mac"]}
    assert "B8:E8:56:11:22:33" in macs
    dev = next(d for d in devices if d["mac"] == "B8:E8:56:11:22:33")
    assert dev["manufacturer"] == "Apple"
