"""Smoke tests for the repository skeleton and central API (issue #3, issue #14)."""

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from pps_agent import cli
from pps_agent.session import Session
from pps_agent.session_store import SessionStore
from pps_central.app import app, create_app
from pps_contracts import SCHEMA_VERSION
from tests.unit.auth_helpers import authenticated_client


def test_central_health_endpoint():
    response = TestClient(app).get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "0.1.0", "schema_version": SCHEMA_VERSION}


def test_central_serves_index_page():
    response = TestClient(app).get("/")
    assert response.status_code == 200
    assert "Pocket Packet Sniffer" in response.text
    assert "Recent Sessions (Last 50)" in response.text


def test_central_sessions_endpoints(tmp_path):
    store = SessionStore(tmp_path / "sessions.db")
    sid = uuid4()
    session = Session(
        id=sid,
        interface="eth0",
        start_time=datetime.now(UTC),
        file_path=Path("/tmp/test.pcapng"),
        agent_id="agent-test",
    )
    store.save(session)

    custom_app = create_app(session_store=store)
    client = authenticated_client(custom_app)

    # List sessions
    res = client.get("/api/v1/sessions")
    assert res.status_code == 200
    items = res.json()
    assert len(items) == 1
    assert items[0]["id"] == str(sid)
    assert items[0]["agent_id"] == "agent-test"

    # Filter by agent
    assert len(client.get("/api/v1/sessions?agent_id=other").json()) == 0
    assert len(client.get("/api/v1/sessions?agent_id=agent-test").json()) == 1

    # Get single session
    res_one = client.get(f"/api/v1/sessions/{sid}")
    assert res_one.status_code == 200
    assert res_one.json()["id"] == str(sid)

    # 404 for missing session
    assert client.get(f"/api/v1/sessions/{uuid4()}").status_code == 404


def test_agent_status_command(capsys):
    assert cli.main(["status"]) == 0
    assert "pps-agent 0.1.0" in capsys.readouterr().out


def test_agent_without_command_prints_help(capsys):
    assert cli.main([]) == 0
    assert "usage: pps-agent" in capsys.readouterr().out


