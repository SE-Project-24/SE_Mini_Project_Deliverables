"""FR-08: policy validation and safe Wi-Fi evidence extraction."""

import json
from pathlib import Path

import pytest
from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap, wrpcap

from pps_analysis.ap_evidence import load_allowlist, write_ap_evidence
from pps_analysis.zeek_runner import run_zeek

FIXTURES = Path(__file__).parent.parent / "fixtures"


@pytest.mark.parametrize("policy", [[], {"x": []}, {"x": ["invalid"]}, {"x": "aa"},
                                    {"x" * 33: ["02:aa:00:00:00:01"]}])
def test_bad_policy_is_rejected(tmp_path, policy):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy))
    with pytest.raises((ValueError, TypeError)):
        load_allowlist(path)


def test_normalize_policy_and_preserve_fixture_evidence(tmp_path):
    policy = load_allowlist(FIXTURES / "ap_allowlist.json")
    target = tmp_path / "evidence.zeek"
    write_ap_evidence(FIXTURES / "evil_twin_beacons.pcap", target, policy)
    text = target.read_text()
    assert text.count("PPS::approve_ap(") == 1
    assert text.count("PPS::observe_ap(") == 10
    assert "1760000000.000000000" in text


def test_untrusted_ssid_cannot_inject_zeek_code(tmp_path):
    ssid = b'"; NOTICE(); #\n\\'
    packet = (RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
                               addr2="02:aa:00:00:00:01", addr3="02:aa:00:00:00:01")
              / Dot11Beacon() / Dot11Elt(ID=0, info=ssid))
    packet.time = 1760000000
    capture = tmp_path / "input.pcap"
    wrpcap(str(capture), [packet])
    target = tmp_path / "evidence.zeek"
    write_ap_evidence(capture, target, {ssid: ["02:bb:00:00:00:99"]})
    text = target.read_text()
    assert "NOTICE()" not in text
    assert text.count("PPS::observe_ap(") == 1
    assert r"\x22\x3b" in text


def test_invalid_policy_fails_analysis_before_zeek(monkeypatch, tmp_path):
    policy = tmp_path / "bad.json"
    policy.write_text('{"PES-Campus": []}')
    monkeypatch.setattr("pps_analysis.zeek_runner.subprocess.run",
                        lambda *args, **kwargs: pytest.fail("must not run with invalid policy"))
    result = run_zeek(FIXTURES / "evil_twin_beacons.pcap", tmp_path / "out",
                      mode="native", ap_allowlist=policy)
    assert not result.ok
    assert "AP evidence preparation failed" in result.stderr
