"""Statistical anomaly detector (issue #78, FR-09, SAD A-07)."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from pps_analysis.anomaly import ALERT_KIND, AnomalyConfig, bucket_counts, detect_anomalies
from pps_analysis.session_analysis import AnalysisStatus, analyze_capture
from pps_analysis.traffic import TrafficRecord, extract_traffic_from_pcap
from pps_analysis.zeek_runner import ZeekResult
from pps_contracts.alerts import SOURCE_ANOMALY

FIXTURES = Path(__file__).parents[1] / "fixtures"
START = datetime(2026, 11, 16, 9, 0, tzinfo=UTC)


def traffic(per_bucket: list[int], host="10.0.0.5", protocol="DNS", bucket=10) -> list[TrafficRecord]:
    """per_bucket[i] packets from `host` in the i-th bucket."""
    records = []
    for i, count in enumerate(per_bucket):
        for n in range(count):
            records.append(TrafficRecord(
                timestamp=START + timedelta(seconds=i * bucket + n * bucket / max(count, 1) / 2),
                protocol=protocol, src_addr=host, dst_addr="10.0.0.1"))
    return records


def test_steady_traffic_raises_no_alert():
    assert detect_anomalies(traffic([5, 6, 5, 4, 5, 6, 5, 5, 6, 5]), "a", "s") == []


def test_spike_raises_an_anomaly_alert():
    [alert] = detect_anomalies(traffic([2] * 10 + [40]), "laptop-a", "sess-1")

    assert alert.source == SOURCE_ANOMALY
    assert alert.kind == ALERT_KIND
    assert (alert.agent_id, alert.session_id, alert.src) == ("laptop-a", "sess-1", "10.0.0.5")
    assert alert.time == START + timedelta(seconds=100)
    assert "40 DNS packets from 10.0.0.5" in alert.message


def test_quiet_intervals_count_as_zero():
    # One packet at the start, nothing for a while, then a burst: the gap is part of the baseline.
    records = traffic([1]) + [r for r in traffic([0] * 9 + [8])]
    assert len(detect_anomalies(records, "a", "s")) == 1


def test_no_alert_until_enough_history():
    config = AnomalyConfig(min_history=5)
    assert detect_anomalies(traffic([1, 1, 1, 50]), "a", "s", config) == []


def test_threshold_is_configurable():
    records = traffic([5, 6, 4, 5, 6, 4, 5, 6, 4, 5, 12])  # mean 5, std about 0.8 -> floored to 1
    assert len(detect_anomalies(records, "a", "s", AnomalyConfig(threshold=3))) == 1
    assert detect_anomalies(records, "a", "s", AnomalyConfig(threshold=8)) == []


def test_baseline_is_kept_per_host_and_per_protocol():
    busy = traffic([30] * 10, host="10.0.0.9")                 # a host that is always busy
    other_protocol = traffic([30] * 10, protocol="HTTP")        # same host, another protocol
    quiet = traffic([1] * 9 + [30])                             # this one actually spikes
    alerts = detect_anomalies(busy + other_protocol + quiet, "a", "s")
    assert [(a.src, a.message.split()[1]) for a in alerts] == [("10.0.0.5", "DNS")]


def test_only_the_rolling_window_counts():
    # A long-ago busy period falls out of a 5-interval window, so the later burst stands out.
    records = traffic([50] * 3 + [1] * 10 + [20])
    assert len(detect_anomalies(records, "a", "s", AnomalyConfig(window=5))) == 1
    assert detect_anomalies(records, "a", "s", AnomalyConfig(window=30)) == []


def test_unknown_senders_are_ignored():
    records = traffic([1] * 9 + [50], host="unknown")
    assert bucket_counts(records, 10) == {}


def test_config_from_environment():
    config = AnomalyConfig.from_env({"PPS_ANOMALY_BUCKET_SECONDS": "5", "PPS_ANOMALY_WINDOW": "3",
                                     "PPS_ANOMALY_THRESHOLD": "2.5"})
    assert config == AnomalyConfig(bucket_seconds=5, window=3, threshold=2.5, min_history=3)
    assert AnomalyConfig.from_env({}) == AnomalyConfig()


@pytest.mark.parametrize("kwargs", [{"bucket_seconds": 0}, {"window": 0}, {"threshold": -1},
                                    {"window": 3, "min_history": 4}])
def test_invalid_config_is_rejected(kwargs):
    with pytest.raises(ValueError):
        AnomalyConfig(**kwargs)


def test_spike_fixture_is_detected():
    alerts = detect_anomalies(extract_traffic_from_pcap(FIXTURES / "traffic_spike.pcap"), "a", "s")
    assert [(a.src, a.kind) for a in alerts] == [("192.168.1.30", ALERT_KIND)]


def test_session_analysis_adds_anomaly_alerts_next_to_zeek_notices(tmp_path):
    notice = {"ts": 1760000180.0, "note": "Test::Notice", "msg": "zeek notice"}

    def fake_zeek(pcap, out_dir):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "notice.log").write_text(json.dumps(notice) + "\n")
        return ZeekResult(0, out_dir, {"notice": out_dir / "notice.log"}, "")

    result = analyze_capture(FIXTURES / "traffic_spike.pcap", "sess", "agent", tmp_path, fake_zeek)
    assert result.status is AnalysisStatus.SUCCEEDED
    assert sorted(a.source for a in result.alerts) == ["anomaly", "zeek"]


def test_anomaly_failure_does_not_fail_the_analysis(tmp_path, monkeypatch):
    def broken(*args, **kwargs):
        raise ValueError("bad capture")

    monkeypatch.setattr("pps_analysis.session_analysis.extract_traffic_from_pcap", broken)

    def fake_zeek(pcap, out_dir):
        out_dir.mkdir(parents=True, exist_ok=True)
        return ZeekResult(0, out_dir, {}, "")

    result = analyze_capture(FIXTURES / "traffic_spike.pcap", "sess", "agent", tmp_path, fake_zeek)
    assert result.status is AnalysisStatus.SUCCEEDED
    assert result.detail == "anomaly detection skipped: bad capture"

