"""Tests for dashboard alerts and live refresh (issue #15, FR-10, FR-11)."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from pps_analysis.session_analysis import RESULT_FILE, AnalysisResult, AnalysisStatus
from pps_central.alerts import collect_alerts
from pps_central.app import STATIC_DIR, create_app
from pps_contracts.alerts import SOURCE_ANOMALY, SOURCE_ZEEK, Alert
from tests.unit.auth_helpers import authenticated_client


def write_result(root: Path, session_id: str, agent_id: str, alerts: list[Alert]) -> None:
    result = AnalysisResult(session_id, agent_id, AnalysisStatus.SUCCEEDED, datetime.now(UTC), alerts=alerts)
    (root / session_id).mkdir(parents=True)
    (root / session_id / RESULT_FILE).write_text(json.dumps(result.to_dict()))


def alert(kind: str, hour: int, agent: str = "agent-1", session: str = "s1", source: str = SOURCE_ZEEK):
    return Alert(source, kind, f"{kind} detected", datetime(2026, 10, 22, hour, tzinfo=UTC), agent, session,
                 "192.168.1.66", "192.168.1.20")


def test_collect_alerts_merges_sessions_newest_first(tmp_path):
    write_result(tmp_path, "s1", "agent-1", [alert("A", 1, session="s1"), alert("C", 3, session="s1")])
    write_result(tmp_path, "s2", "agent-2", [alert("B", 2, agent="agent-2", session="s2")])
    assert [a.kind for a in collect_alerts(tmp_path)] == ["C", "B", "A"]


def test_collect_alerts_filters_and_limits(tmp_path):
    write_result(tmp_path, "s1", "agent-1", [
        alert("A", 1), alert("Z", 2, source=SOURCE_ANOMALY), alert("C", 3)])
    write_result(tmp_path, "s2", "agent-2", [alert("B", 4, agent="agent-2", session="s2")])

    assert [a.kind for a in collect_alerts(tmp_path, agent_id="agent-2")] == ["B"]
    assert [a.kind for a in collect_alerts(tmp_path, session_id="s1")] == ["C", "Z", "A"]
    assert [a.kind for a in collect_alerts(tmp_path, source=SOURCE_ANOMALY)] == ["Z"]
    assert [a.kind for a in collect_alerts(tmp_path, limit=2)] == ["B", "C"]


def test_collect_alerts_handles_missing_root_and_unknown_session(tmp_path):
    assert collect_alerts(tmp_path / "nothing-yet") == []
    assert collect_alerts(tmp_path, session_id="unknown") == []


def test_alerts_endpoint_returns_source_and_agent_labels(tmp_path):
    write_result(tmp_path, "s1", "agent-1", [alert("HTTP::SQL_Injection_Attacker", 5)])
    response = authenticated_client(create_app(results_root=tmp_path)).get("/api/v1/alerts")

    assert response.status_code == 200
    [body] = response.json()
    assert body["source"] == "zeek"
    assert body["agent_id"] == "agent-1"
    assert body["kind"] == "HTTP::SQL_Injection_Attacker"
    assert body["time"] == "2026-10-22T05:00:00+00:00"


def test_alerts_endpoint_filters_by_agent_and_validates_limit(tmp_path):
    write_result(tmp_path, "s1", "agent-1", [alert("A", 1)])
    client = authenticated_client(create_app(results_root=tmp_path))
    assert client.get("/api/v1/alerts", params={"agent_id": "other"}).json() == []
    assert client.get("/api/v1/alerts", params={"limit": 0}).status_code == 422


def test_sessions_db_lives_under_configured_results_root(tmp_path):
    client = authenticated_client(create_app(results_root=tmp_path))
    assert client.get("/api/v1/sessions").status_code == 200
    assert (tmp_path / "sessions.db").is_file()


def test_dashboard_shows_alerts_and_refreshes_within_5_seconds():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert 'id="alerts-table"' in html
    assert "/api/v1/alerts" in html
    interval = int(re.search(r"REFRESH_MS = (\d+)", html).group(1))
    assert "setInterval(refresh, REFRESH_MS)" in html
    assert interval <= 5000


def test_dashboard_never_injects_data_as_html():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert "innerHTML" not in html


