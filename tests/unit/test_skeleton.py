"""Smoke tests for the repository skeleton (issue #3)."""

from fastapi.testclient import TestClient

from pps_agent import cli
from pps_central.app import app
from pps_contracts import SCHEMA_VERSION


def test_central_health_endpoint():
    response = TestClient(app).get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "0.1.0", "schema_version": SCHEMA_VERSION}


def test_central_serves_index_page():
    response = TestClient(app).get("/")
    assert response.status_code == 200
    assert "Pocket Packet Sniffer" in response.text


def test_agent_status_command(capsys):
    assert cli.main(["status"]) == 0
    assert "pps-agent 0.1.0" in capsys.readouterr().out


def test_agent_without_command_prints_help(capsys):
    assert cli.main([]) == 0
    assert "usage: pps-agent" in capsys.readouterr().out
