"""Unit tests for probable cross-interface device correlation (issue #29, FR-17)."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from scapy.all import Dot11, Ether, wrpcap

from pps_agent.session import Session
from pps_agent.session_store import SessionStore
from pps_analysis.correlation import (
    DeviceObservation,
    ble_observations,
    correlate,
    pcap_observations,
    scapy_vendor,
    session_observations,
    vendor_of,
)
from pps_central.app import create_app
from tests.auth_helpers import authenticated_client

T0 = datetime(2026, 10, 30, 12, 0, tzinfo=UTC)
APPLE_ETH = "f4:5c:89:00:00:01"
APPLE_BLE = "f4:5c:89:00:00:02"
BROADCAST = "ff:ff:ff:ff:ff:ff"
OUI = {"f4:5c:89": "Apple, Inc.", "3c:22:fb": "Apple, Inc.", "00:1a:2b": "Acme Corp"}


def lookup(address: str) -> str | None:
    return OUI.get(address[:8])


def obs(interface="eth0", address=APPLE_ETH, start=0, end=60, agent="a1",
        protocol=None, address_type=None):
    protocol = protocol or ("BLE" if interface == "ble" else "Ethernet")
    return DeviceObservation(agent, interface, protocol, address,
                             T0 + timedelta(seconds=start), T0 + timedelta(seconds=end),
                             address_type)


def ble(**kw):
    return obs(interface="ble", address=kw.pop("address", APPLE_BLE),
               address_type=kw.pop("address_type", "public"), **kw)


def test_vendor_match_with_time_overlap_is_labelled_probable():
    matches = correlate([obs(start=0, end=60), ble(start=30, end=90)], lookup)
    assert len(matches) == 1
    match = matches[0]
    assert match["label"] == "probable"
    assert match["vendor"] == "Apple, Inc."
    assert {o["interface"] for o in match["observations"]} == {"eth0", "ble"}
    assert match["evidence"]["overlap_seconds"] == 30
    assert match["evidence"]["same_address"] is False


def test_different_oui_same_vendor_matches():
    matches = correlate([obs(), ble(address="3c:22:fb:00:00:09")], lookup)
    assert len(matches) == 1


def test_touching_intervals_count_as_overlap():
    assert correlate([obs(start=0, end=10), ble(start=10, end=20)], lookup)


def test_disjoint_times_do_not_match():
    assert correlate([obs(start=0, end=10), ble(start=11, end=20)], lookup) == []


def test_different_vendors_do_not_match():
    assert correlate([obs(), ble(address="00:1a:2b:00:00:01")], lookup) == []


def test_same_interface_does_not_match():
    assert correlate([obs(), obs(address="3c:22:fb:00:00:09")], lookup) == []


def test_different_agents_do_not_match():
    assert correlate([obs(agent="a1"), ble(agent="a2")], lookup) == []


def test_unknown_vendor_never_matches():
    unknown = "aa:bb:cc:00:00:01"
    assert correlate([obs(address=unknown), ble(address="aa:bb:cc:00:00:02")], lookup) == []


def test_randomized_and_multicast_addresses_get_no_vendor():
    for address in ("f6:5c:89:00:00:01", "01:5c:89:00:00:01"):  # locally administered, multicast
        assert vendor_of(obs(address=address), lookup) is None
    assert correlate([obs(address="f6:5c:89:00:00:01"), ble()], lookup) == []


def test_ble_vendor_requires_public_address_type():
    for address_type in ("random", None):
        assert vendor_of(ble(address_type=address_type), lookup) is None
    assert vendor_of(ble(address_type="public"), lookup) == "Apple, Inc."
    assert correlate([obs(), ble(address_type=None)], lookup) == []


def test_malformed_address_is_ignored():
    assert vendor_of(obs(address="not-a-mac"), lookup) is None


def test_vendor_comparison_ignores_case_and_whitespace():
    names = {"f4:5c:89": " APPLE, INC. ", "3c:22:fb": "Apple, Inc."}
    assert correlate([obs(), ble(address="3c:22:fb:00:00:09")], lambda a: names.get(a[:8]))


def test_same_address_on_both_interfaces_is_flagged_in_evidence():
    match = correlate([obs(), obs(interface="wlan0", address=APPLE_ETH.upper(),
                                  protocol="Wi-Fi")], lookup)[0]
    assert match["evidence"]["same_address"] is True


def test_original_observations_stay_distinct_and_output_is_deterministic():
    items = [obs(), ble(), obs(interface="wlan0", address="3c:22:fb:00:00:03", protocol="Wi-Fi")]
    first = correlate(items, lookup)
    assert len(first) == 3  # every cross-interface pair is reported, nothing is merged
    assert first == correlate(list(reversed(items)), lookup)


def test_scapy_vendor_resolves_known_oui_and_rejects_unknown():
    assert scapy_vendor("f4:5c:89:00:00:01") == "Apple, Inc."
    assert scapy_vendor("ff:ee:dd:00:00:01") is None


def write_pcap(path: Path, frames):
    packets = []
    for packet, offset in frames:
        packet.time = T0.timestamp() + offset
        packets.append(packet)
    wrpcap(str(path), packets)


def test_pcap_observations_cover_ethernet_and_wifi_transmitters(tmp_path):
    eth, wifi = tmp_path / "eth.pcap", tmp_path / "wifi.pcap"
    write_pcap(eth, [(Ether(src=APPLE_ETH, dst="ff:ff:ff:ff:ff:ff"), 5),
                     (Ether(src=APPLE_ETH, dst="00:1a:2b:00:00:01"), 25)])
    write_pcap(wifi, [(Dot11(addr1="ff:ff:ff:ff:ff:ff", addr2="3c:22:fb:00:00:04",
                             addr3="3c:22:fb:00:00:04"), 10)])
    [e] = pcap_observations(eth, "a1", "eth0")
    assert (e.protocol, e.address, e.first_seen, e.last_seen) == (
        "Ethernet", APPLE_ETH, T0 + timedelta(seconds=5), T0 + timedelta(seconds=25))
    [w] = pcap_observations(wifi, "a1", "wlan0")
    assert (w.protocol, w.address) == ("Wi-Fi", "3c:22:fb:00:00:04")


def write_ble_scan(root: Path, rows):
    directory = root / "ble" / str(uuid4())
    directory.mkdir(parents=True)
    lines = [json.dumps({"protocol": "BLE", "address": a, "address_type": t,
                         "time": (T0 + timedelta(seconds=s)).isoformat()}) for a, t, s in rows]
    (directory / "observations.jsonl").write_text("\n".join(lines + ["not json", "{}"]) + "\n")


def test_ble_observations_span_all_scans_and_skip_bad_lines(tmp_path):
    write_ble_scan(tmp_path, [(APPLE_BLE.upper(), "public", 20), (APPLE_BLE, "public", 40)])
    write_ble_scan(tmp_path, [(APPLE_BLE, "public", 50)])
    [o] = ble_observations(tmp_path, "a1")
    assert (o.interface, o.protocol, o.address, o.address_type) == ("ble", "BLE", APPLE_BLE, "public")
    assert (o.first_seen, o.last_seen) == (T0 + timedelta(seconds=20), T0 + timedelta(seconds=50))


def test_ble_observations_empty_without_scans(tmp_path):
    assert ble_observations(tmp_path, "a1") == []


def make_session(tmp_path, interface, frames, agent="local", expired=False):
    pcap = tmp_path / f"{uuid4()}.pcap"
    write_pcap(pcap, frames)
    return Session(id=uuid4(), interface=interface, start_time=T0, file_path=pcap,
                   stop_time=T0, agent_id=agent, artifacts_expired=expired)


def test_session_observations_skip_expired_missing_and_corrupt_captures(tmp_path):
    good = make_session(tmp_path, "eth0", [(Ether(src=APPLE_ETH, dst=BROADCAST), 0)])
    expired = make_session(tmp_path, "eth1", [(Ether(src=APPLE_ETH, dst=BROADCAST), 0)], expired=True)
    missing = SimpleNamespace(artifacts_expired=False, file_path=tmp_path / "gone.pcap")
    corrupt = tmp_path / "corrupt.pcap"
    corrupt.write_bytes(b"\x00" * 64)
    broken = SimpleNamespace(artifacts_expired=False, file_path=corrupt,
                             agent_id="local", interface="eth2")
    found = session_observations([good, expired, missing, broken])
    assert [o.interface for o in found] == ["eth0"]


def test_correlations_endpoint_matches_session_and_ble_scan(tmp_path):
    store = SessionStore(tmp_path / "sessions.db")
    session = make_session(tmp_path, "eth0", [(Ether(src=APPLE_ETH, dst=BROADCAST), 0), (Ether(src=APPLE_ETH, dst=BROADCAST), 60)])
    store.save(session, agent_id="local")
    write_ble_scan(tmp_path, [(APPLE_BLE, "public", 30), (APPLE_BLE, "public", 40)])
    client = authenticated_client(create_app(session_store=store, results_root=tmp_path))
    response = client.get("/api/v1/correlations")
    assert response.status_code == 200
    [match] = response.json()
    assert match["label"] == "probable" and match["vendor"] == "Apple, Inc."
    assert {o["interface"] for o in match["observations"]} == {"eth0", "ble"}
    assert client.get("/api/v1/correlations", params={"agent_id": "other"}).json() == []


def test_correlations_endpoint_requires_login(tmp_path):
    from fastapi.testclient import TestClient
    app = create_app(results_root=tmp_path)
    assert TestClient(app).get("/api/v1/correlations").status_code == 401
