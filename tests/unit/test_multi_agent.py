"""Multi-agent reporting and unified view (issue #18, FR-19, SEC-REQ-06)."""

import io
import json
import urllib.error
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from pps_agent import cli, reporter
from pps_agent.reporter import ReportError, build_report, send_report
from pps_agent.session import Session
from pps_agent.session_store import SessionStore
from pps_analysis.session_analysis import RESULT_FILE, AnalysisResult, AnalysisStatus
from pps_central.app import STATIC_DIR, create_app
from pps_contracts.alerts import Alert
from tests.unit.auth_helpers import authenticated_client


@pytest.fixture
def app(tmp_path):
    return create_app(results_root=tmp_path / "central")


@pytest.fixture
def admin(app):
    return authenticated_client(app)


def register(admin, name):
    return admin.post("/api/v1/agents", json={"name": name}).json()["api_key"]


def report(app, key, sessions=(), alerts=()):
    return TestClient(app).post(
        "/api/v1/agent/reports",
        headers={"Authorization": f"Bearer {key}"},
        json={"sessions": list(sessions), "alerts": list(alerts)},
    )


def session(sid, hour):
    return {"id": sid, "interface": "eth0", "start_time": f"2026-10-30T{hour:02d}:00:00+00:00"}


def alert(sid, kind, hour):
    return {"source": "zeek", "kind": kind, "message": f"{kind} seen",
            "time": f"2026-10-30T{hour:02d}:30:00+00:00", "session_id": sid,
            "src": "192.168.1.66", "dst": "192.168.1.20"}


def test_reports_from_two_agents_appear_in_one_view(app, admin):
    key_a, key_b = register(admin, "laptop-a"), register(admin, "laptop-b")
    assert report(app, key_a, [session("s-a", 9)], [alert("s-a", "HTTP::SQL_Injection_Attacker", 9)]).json() \
        == {"agent": "laptop-a", "sessions": 1, "new_alerts": 1}
    report(app, key_b, [session("s-b", 10)], [alert("s-b", "PPS::ARP_Binding_Conflict", 10)])

    alerts = admin.get("/api/v1/alerts").json()
    assert [(a["agent_id"], a["kind"]) for a in alerts] == [
        ("laptop-b", "PPS::ARP_Binding_Conflict"), ("laptop-a", "HTTP::SQL_Injection_Attacker")]
    sessions = admin.get("/api/v1/sessions").json()
    assert [(s["agent_id"], s["id"]) for s in sessions] == [("laptop-b", "s-b"), ("laptop-a", "s-a")]


def test_drill_into_a_single_agent(app, admin):
    key_a, key_b = register(admin, "laptop-a"), register(admin, "laptop-b")
    report(app, key_a, [session("s-a", 9)], [alert("s-a", "A", 9)])
    report(app, key_b, [session("s-b", 10)], [alert("s-b", "B", 10)])

    assert [a["kind"] for a in admin.get("/api/v1/alerts", params={"agent_id": "laptop-a"}).json()] == ["A"]
    assert [s["id"] for s in admin.get("/api/v1/sessions", params={"agent_id": "laptop-b"}).json()] == ["s-b"]
    assert admin.get("/api/v1/alerts", params={"source": "anomaly"}).json() == []


def test_agents_list_shows_online_state_and_counts(app, admin):
    key = register(admin, "laptop-a")
    register(admin, "laptop-b")
    report(app, key, [session("s1", 9), session("s2", 10)], [alert("s1", "A", 9)])

    agents = {a["name"]: a for a in admin.get("/api/v1/agents").json()}
    assert (agents["laptop-a"]["online"], agents["laptop-a"]["sessions"], agents["laptop-a"]["alerts"]) \
        == (True, 2, 1)
    assert (agents["laptop-b"]["online"], agents["laptop-b"]["sessions"]) == (False, 0)


def test_resending_a_report_does_not_duplicate_data(app, admin):
    key = register(admin, "laptop-a")
    payload = ([session("s1", 9)], [alert("s1", "A", 9)])
    report(app, key, *payload)
    assert report(app, key, *payload).json()["new_alerts"] == 0
    assert len(admin.get("/api/v1/alerts").json()) == 1
    assert len(admin.get("/api/v1/sessions").json()) == 1


def test_same_alert_from_different_sources_is_kept(app, admin):
    key = register(admin, "laptop-a")
    zeek = alert("s1", "Suspicious", 9)
    anomaly = {**zeek, "source": "anomaly"}
    assert report(app, key, alerts=[zeek, anomaly]).json()["new_alerts"] == 2
    assert {a["source"] for a in admin.get("/api/v1/alerts").json()} == {"zeek", "anomaly"}
    assert [a["source"] for a in admin.get("/api/v1/alerts", params={"source": "anomaly"}).json()]         == ["anomaly"]


def test_reported_sessions_are_marked_as_remote(app, admin):
    report(app, register(admin, "laptop-a"), [session("s1", 9)])
    [s] = admin.get("/api/v1/sessions").json()
    assert s["reported"] is True and "file_path" not in s


def test_agent_cannot_claim_another_identity(app, admin):
    key = register(admin, "laptop-a")
    claimed = {**alert("s1", "A", 9), "agent_id": "laptop-b"}
    assert report(app, key, alerts=[claimed]).status_code == 422  # unknown fields are rejected


@pytest.mark.parametrize("key", ["", "pps_0000000000000000.forged"])
def test_unregistered_agent_reports_are_rejected_before_parsing(app, key):
    response = TestClient(app).post(
        "/api/v1/agent/reports", headers={"Authorization": f"Bearer {key}"}, json={"bad": "body"})
    assert response.status_code == 401


def test_revoked_agent_cannot_report(app, admin):
    key = register(admin, "laptop-a")
    agent_id = admin.get("/api/v1/agents").json()[0]["agent_id"]
    admin.post(f"/api/v1/agents/{agent_id}/revoke")
    assert report(app, key, [session("s1", 9)]).status_code == 401
    assert admin.get("/api/v1/sessions").json() == []


# --- agent side ---------------------------------------------------------------------------

def make_agent_results(root: Path) -> str:
    sid = uuid4()
    root.mkdir(parents=True, exist_ok=True)
    with SessionStore(root / "sessions.db") as store:
        store.save(Session(sid, "import", datetime(2026, 10, 30, 9, tzinfo=UTC),
                           root / str(sid) / "capture.pcap", datetime(2026, 10, 30, 9, 1, tzinfo=UTC),
                           agent_id="laptop-a", packet_count=12))
    result = AnalysisResult(str(sid), "laptop-a", AnalysisStatus.SUCCEEDED, datetime.now(UTC), alerts=[
        Alert("zeek", "HTTP::SQL_Injection_Attacker", "found", datetime(2026, 10, 30, 9, tzinfo=UTC),
              "laptop-a", str(sid), "192.168.1.66", "192.168.1.20")])
    (root / str(sid)).mkdir(parents=True, exist_ok=True)
    (root / str(sid) / RESULT_FILE).write_text(json.dumps(result.to_dict()))
    return str(sid)


def test_build_report_sends_metadata_only(tmp_path):
    sid = make_agent_results(tmp_path)
    built = build_report(tmp_path)

    [s] = built["sessions"]
    assert s["id"] == sid and s["packet_count"] == 12
    assert "file_path" not in s and "agent_id" not in s
    [a] = built["alerts"]
    assert a["kind"] == "HTTP::SQL_Injection_Attacker" and "agent_id" not in a


def test_build_report_without_any_sessions(tmp_path):
    assert build_report(tmp_path / "empty") == {"sessions": [], "alerts": []}


def test_built_report_is_accepted_by_central(app, admin, tmp_path):
    make_agent_results(tmp_path / "agent")
    response = report(app, register(admin, "laptop-a"), **build_report(tmp_path / "agent"))
    assert response.status_code == 200, response.text
    assert admin.get("/api/v1/alerts").json()[0]["agent_id"] == "laptop-a"


def test_send_report_posts_with_bearer_key(monkeypatch):
    seen = {}

    class Reply(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout, context=None):
        seen.update(url=request.full_url, auth=request.get_header("Authorization"),
                    body=json.loads(request.data))
        return Reply(b'{"agent": "laptop-a", "sessions": 0, "new_alerts": 0}')

    monkeypatch.setattr(reporter.urllib.request, "urlopen", fake_urlopen)
    assert send_report("http://central:8000/", "pps_k.s", {"sessions": [], "alerts": []})["agent"] == "laptop-a"
    assert seen == {"url": "http://central:8000/api/v1/agent/reports", "auth": "Bearer pps_k.s",
                    "body": {"sessions": [], "alerts": []}}


@pytest.mark.parametrize("error", [
    urllib.error.HTTPError("u", 401, "Unauthorized", {}, io.BytesIO(b"bad key")),
    urllib.error.URLError("connection refused"),
])
def test_send_report_errors_are_reported_clearly(monkeypatch, error):
    def fail(request, timeout, context=None):
        raise error

    monkeypatch.setattr(reporter.urllib.request, "urlopen", fail)
    with pytest.raises(ReportError):
        send_report("http://central:8000", "pps_k.s", {})


def test_cli_report_requires_a_key(monkeypatch, capsys):
    monkeypatch.delenv("PPS_AGENT_KEY", raising=False)
    assert cli.main(["report"]) == 2
    assert "no API key" in capsys.readouterr().err


def test_cli_report_once(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "send_report",
                        lambda server, key, rep, **kw: {"agent": "laptop-a", "sessions": 1, "new_alerts": 2})
    assert cli.main(["report", "--key", "pps_k.s", "--results-root", str(tmp_path)]) == 0
    assert "reported 1 session(s), 2 new alert(s) as laptop-a" in capsys.readouterr().out


def test_cli_report_failure(monkeypatch, tmp_path, capsys):
    def fail(server, key, rep, **kw):
        raise ReportError("cannot reach central service")

    monkeypatch.setattr(cli, "send_report", fail)
    assert cli.main(["report", "--key", "pps_k.s", "--results-root", str(tmp_path)]) == 1
    assert "cannot reach" in capsys.readouterr().err


def test_dashboard_has_agents_table_and_filter():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert 'id="agents-table"' in html and 'id="agent-filter"' in html
    assert "/api/v1/agents" in html and "agentQuery()" in html
    assert 'session.reported ? "on agent"' in html  # remote captures are not offered as available
