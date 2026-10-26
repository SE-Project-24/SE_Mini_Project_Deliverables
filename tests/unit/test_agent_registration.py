"""Agent registration and credential checks (issue #17, FR-18, SEC-REQ-06; TC-09, STC-05)."""

import sqlite3

import pytest
from fastapi.testclient import TestClient

from pps_central.agents import AgentRegistry
from pps_central.app import create_app
from tests.unit.auth_helpers import authenticated_client


@pytest.fixture
def app(tmp_path):
    return create_app(results_root=tmp_path)


@pytest.fixture
def admin(app):
    return authenticated_client(app)


def register(admin, name="laptop-akshat"):
    response = admin.post("/api/v1/agents", json={"name": name})
    assert response.status_code == 201, response.text
    return response.json()


def heartbeat(app, key):
    headers = {"Authorization": f"Bearer {key}"} if key is not None else {}
    return TestClient(app).post("/api/v1/agent/heartbeat", headers=headers)


def test_tc09_admin_registers_agent_and_receives_key_once(app, admin):
    response = admin.post("/api/v1/agents", json={"name": "laptop-akshat"})

    assert response.status_code == 201
    assert response.headers["Cache-Control"] == "no-store"
    body = response.json()
    assert body["api_key"].startswith("pps_")
    assert body["agent"]["name"] == "laptop-akshat"
    assert body["agent"]["created_by"] == "test-admin"

    [listed] = admin.get("/api/v1/agents").json()
    assert listed["agent_id"] == body["agent"]["agent_id"]
    assert "api_key" not in listed and "secret_hash" not in listed


def test_each_agent_gets_a_unique_key(admin):
    assert register(admin, "a")["api_key"] != register(admin, "b")["api_key"]


def test_only_a_digest_of_the_key_is_stored(app, admin, tmp_path):
    key = register(admin)["api_key"]
    secret = key.partition(".")[2]
    with sqlite3.connect(tmp_path / "agents.db") as db:
        stored = " ".join(str(v) for row in db.execute("SELECT * FROM agents") for v in row)
    assert secret not in stored


def test_registered_agent_heartbeat_is_accepted_and_recorded(app, admin):
    created = register(admin)
    response = heartbeat(app, created["api_key"])

    assert response.status_code == 200
    assert response.json()["agent_id"] == created["agent"]["agent_id"]
    [listed] = admin.get("/api/v1/agents").json()
    assert listed["last_seen"] is not None


@pytest.mark.parametrize("key", [
    None,                              # no Authorization header
    "",                                # empty bearer token
    "not-a-key",                       # malformed
    "pps_.secret-without-key-id",      # malformed: empty key ID
    "pps_0000000000000000.made-up",    # unregistered key ID
])
def test_stc05_unregistered_or_malformed_agent_is_rejected(app, admin, key):
    register(admin)
    response = heartbeat(app, key)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_stc05_correct_key_id_with_wrong_secret_is_rejected(app, admin):
    key_id = register(admin)["api_key"].partition(".")[0]
    assert heartbeat(app, f"{key_id}.wrong-secret").status_code == 401


def test_non_bearer_scheme_is_rejected(app, admin):
    key = register(admin)["api_key"]
    response = TestClient(app).post("/api/v1/agent/heartbeat", headers={"Authorization": f"Basic {key}"})
    assert response.status_code == 401


def test_revoked_agent_is_rejected(app, admin):
    created = register(admin)
    agent_id = created["agent"]["agent_id"]

    assert admin.post(f"/api/v1/agents/{agent_id}/revoke").status_code == 200
    assert heartbeat(app, created["api_key"]).status_code == 401
    assert admin.get("/api/v1/agents").json()[0]["revoked"] is True


def test_revoking_unknown_agent_returns_404(admin):
    assert admin.post("/api/v1/agents/does-not-exist/revoke").status_code == 404


def test_duplicate_and_invalid_names_are_rejected(admin):
    register(admin, "laptop-akshat")
    assert admin.post("/api/v1/agents", json={"name": "laptop-akshat"}).status_code == 409
    assert admin.post("/api/v1/agents", json={"name": "   "}).status_code == 400
    assert admin.post("/api/v1/agents", json={"name": "x" * 65}).status_code == 400


def test_operators_cannot_register_or_revoke_agents(app, admin):
    agent_id = register(admin)["agent"]["agent_id"]
    app.state.auth_manager.create_user("op", "OperatorPass!123", "Operator")
    operator = TestClient(app)
    operator.post("/api/v1/auth/login", json={"username": "op", "password": "OperatorPass!123"})

    assert operator.post("/api/v1/agents", json={"name": "rogue"}).status_code == 403
    assert operator.post(f"/api/v1/agents/{agent_id}/revoke").status_code == 403
    assert operator.get("/api/v1/agents").status_code == 200


def test_agent_endpoints_require_login(app):
    client = TestClient(app)
    assert client.post("/api/v1/agents", json={"name": "x"}).status_code == 401
    assert client.get("/api/v1/agents").status_code == 401


def test_agent_key_does_not_work_as_a_user_session(app, admin):
    key = register(admin)["api_key"]
    client = TestClient(app)
    response = client.get("/api/v1/agents", headers={"Authorization": f"Bearer {key}"})
    assert response.status_code == 401


def test_registry_persists_across_restarts(tmp_path):
    first = AgentRegistry(tmp_path / "agents.db")
    _, key = first.register("laptop-akshat", "admin")
    assert AgentRegistry(tmp_path / "agents.db").authenticate(key)["name"] == "laptop-akshat"
