
"""Unit tests for per-session Zeek analysis (issue #13)."""

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from pps_agent.at_rest import read_text
from pps_agent.analysis import SessionNotCompletedError, analyze_completed_session
from pps_agent.session import Session
from pps_analysis.session_analysis import (
    RESULT_FILE,
    AnalysisError,
    AnalysisStatus,
    analyze_capture,
    load_result,
    parse_notices,
)
from pps_analysis.zeek_runner import ZeekResult, ZeekUnavailableError
from pps_contracts.alerts import SOURCE_ZEEK, Alert

NOTICE = {
    "ts": 1760000000.5,
    "note": "HTTP::SQL_Injection_Attacker",
    "msg": "An SQL injection attacker was discovered!",
    "src": "192.168.1.66",
    "dst": "192.168.1.20",
}


def fake_runner(logs: dict[str, list[dict]], returncode: int = 0, stderr: str = ""):
    def run(pcap: Path, out_dir: Path) -> ZeekResult:
        out_dir.mkdir(parents=True, exist_ok=True)
        paths = {}

        for name, entries in logs.items():
            path = out_dir / f"{name}.log"
            path.write_text(
                "".join(json.dumps(entry) + "\n" for entry in entries)
            )
            paths[name] = path

        return ZeekResult(returncode, out_dir, paths, stderr)

    return run


def raising_runner(exc: Exception):
    def run(pcap, out_dir):
        raise exc

    return run


def test_successful_analysis_stores_logs_and_alerts(tmp_path):
    runner = fake_runner(
        {"conn": [{}], "dns": [{}], "http": [{}], "notice": [NOTICE]}
    )

    result = analyze_capture(
        tmp_path / "s.pcap",
        "sess-1",
        "agent-1",
        tmp_path,
        runner,
    )

    assert result.status is AnalysisStatus.SUCCEEDED
    assert result.logs == ["conn", "dns", "http", "notice"]
    assert result.missing_logs == []

    encrypted_log = tmp_path / "sess-1" / "zeek" / "conn.log.enc"
    assert encrypted_log.is_file()
    assert json.loads(read_text(encrypted_log).strip()) == {}

    [alert] = result.alerts
    assert (
        alert.source,
        alert.kind,
        alert.agent_id,
        alert.session_id,
    ) == (
        SOURCE_ZEEK,
        "HTTP::SQL_Injection_Attacker",
        "agent-1",
        "sess-1",
    )

    assert alert.time == datetime.fromtimestamp(NOTICE["ts"], UTC)


def test_result_is_persisted_and_reloadable(tmp_path):
    analyze_capture(
        tmp_path / "s.pcap",
        "sess-1",
        "agent-1",
        tmp_path,
        fake_runner({"notice": [NOTICE]}),
    )

    assert (tmp_path / "sess-1" / RESULT_FILE).is_file()

    loaded = load_result(tmp_path, "sess-1")
    assert loaded.status is AnalysisStatus.SUCCEEDED
    assert loaded.alerts[0].kind == "HTTP::SQL_Injection_Attacker"
    assert loaded.missing_logs == ["conn", "dns", "http"]


def test_load_result_for_unknown_session(tmp_path):
    assert load_result(tmp_path, "nope") is None


def test_no_notices_means_no_alerts(tmp_path):
    result = analyze_capture(
        tmp_path / "s.pcap",
        "s",
        "a",
        tmp_path,
        fake_runner({"conn": [{}]}),
    )

    assert result.status is AnalysisStatus.SUCCEEDED
    assert result.alerts == []
    assert "notice" in result.missing_logs


def test_zeek_error_is_recorded_as_analysis_failure(tmp_path):
    runner = fake_runner(
        {"conn": [{}]},
        returncode=1,
        stderr="fatal error: bad pcap",
    )

    result = analyze_capture(
        tmp_path / "s.pcap", "s", "a", tmp_path, runner
    )

    assert result.status is AnalysisStatus.FAILED
    assert result.error is AnalysisError.ZEEK_FAILED
    assert "bad pcap" in result.detail
    assert load_result(tmp_path, "s").error is AnalysisError.ZEEK_FAILED


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (FileNotFoundError("x"), AnalysisError.CAPTURE_MISSING),
        (ZeekUnavailableError("no zeek"), AnalysisError.ZEEK_UNAVAILABLE),
        (subprocess.TimeoutExpired("zeek", 300), AnalysisError.TIMEOUT),
    ],
)
def test_runner_exceptions_map_to_stable_codes(tmp_path, exc, code):
    result = analyze_capture(
        tmp_path / "s.pcap",
        "s",
        "a",
        tmp_path,
        raising_runner(exc),
    )

    assert result.status is AnalysisStatus.FAILED
    assert result.error is code


def test_parse_notices_skips_blank_lines_and_uses_conn_ids(tmp_path):
    log = tmp_path / "notice.log"
    entry = {
        "ts": 1.0,
        "note": "X::Y",
        "msg": "m",
        "id.orig_h": "10.0.0.1",
        "id.resp_h": "10.0.0.2",
    }

    log.write_text(json.dumps(entry) + "\n\n")
    [alert] = parse_notices(log, "a", "s")

    assert (alert.src, alert.dst) == ("10.0.0.1", "10.0.0.2")


def test_alert_round_trips_through_dict():
    alert = Alert(
        "zeek",
        "X::Y",
        "m",
        datetime(2026, 10, 20, tzinfo=UTC),
        "a",
        "s",
        "1.1.1.1",
    )

    assert Alert.from_dict(alert.to_dict()) == alert


def make_session(stopped: bool, tmp_path: Path) -> Session:
    start = datetime.now(UTC)

    return Session(
        uuid4(),
        "eth0",
        start,
        tmp_path / "c.pcapng",
        start if stopped else None,
    )


def test_agent_sends_completed_session_to_analysis(tmp_path):
    session = make_session(True, tmp_path)
    calls = []

    analyze_completed_session(
        session,
        "agent-1",
        tmp_path,
        analyze=lambda *args: calls.append(args),
    )

    assert calls == [
        (session.file_path, str(session.id), "agent-1", tmp_path)
    ]


def test_agent_refuses_to_analyze_running_session(tmp_path):
    with pytest.raises(SessionNotCompletedError):
        analyze_completed_session(
            make_session(False, tmp_path),
            "agent-1",
            tmp_path,
        )
