import sqlite3
import time

import pytest
from argon2 import Type, extract_parameters
from fastapi.testclient import TestClient

from pps_central.app import create_app
from pps_central.auth import LOCKOUT_SECONDS, AuthManager


def test_password_is_stored_as_argon2id_hash(tmp_path):
    auth = AuthManager(tmp_path / "auth.db")
    auth.create_user("alice", "CorrectPassword!123", "Operator")
    with sqlite3.connect(tmp_path / "auth.db") as db:
        stored = db.execute(
            "SELECT password_hash FROM users WHERE username='alice'"
        ).fetchone()[0]
    assert stored != "CorrectPassword!123"
    assert stored.startswith("$argon2id$")
    assert extract_parameters(stored).type == Type.ID


def test_five_failed_attempts_lock_account_for_fifteen_minutes(tmp_path):
    auth = AuthManager(tmp_path / "auth.db")
    auth.create_user("alice", "CorrectPassword!123")
    for attempt in range(5):
        with pytest.raises((PermissionError, TimeoutError)):
            auth.login("alice", "wrong-password")
    with pytest.raises(TimeoutError):
        auth.login("alice", "CorrectPassword!123")
    with sqlite3.connect(tmp_path / "auth.db") as db:
        failures, locked_until = db.execute(
            "SELECT failed_attempts, locked_until FROM users WHERE username='alice'"
        ).fetchone()
    assert failures == 5
    assert locked_until > time.time()
    assert locked_until <= time.time() + LOCKOUT_SECONDS


def test_successful_login_resets_failed_attempt_counter(tmp_path):
    auth = AuthManager(tmp_path / "auth.db")
    auth.create_user("alice", "CorrectPassword!123")
    for _ in range(2):
        with pytest.raises(PermissionError):
            auth.login("alice", "wrong-password")
    result = auth.login("alice", "CorrectPassword!123")
    assert result["role"] == "Operator"
    with sqlite3.connect(tmp_path / "auth.db") as db:
        failures, locked_until = db.execute(
            "SELECT failed_attempts, locked_until FROM users WHERE username='alice'"
        ).fetchone()
    assert failures == 0
    assert locked_until == 0


def test_protected_sessions_endpoint_requires_login(tmp_path):
    client = TestClient(create_app(results_root=tmp_path))
    assert client.get("/api/v1/sessions").status_code == 401


def test_login_sets_http_only_session_cookie(tmp_path):
    app = create_app(results_root=tmp_path)
    app.state.auth_manager.create_user("alice", "CorrectPassword!123", "Operator")
    client = TestClient(app)
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "alice", "password": "CorrectPassword!123"},
    )
    assert response.status_code == 200
    assert response.json()["role"] == "Operator"
    assert response.cookies.get("pps_session")
    assert "httponly" in response.headers["set-cookie"].lower()



def make_logged_in_client(tmp_path, username, role):
    app = create_app(results_root=tmp_path)
    app.state.auth_manager.create_user(username, "StrongPassword!123", role)
    client = TestClient(app)
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "StrongPassword!123"},
    )
    assert response.status_code == 200
    return client


def test_admin_can_create_operator(tmp_path):
    client = make_logged_in_client(tmp_path, "admin", "Admin")
    response = client.post(
        "/api/v1/auth/users",
        json={
            "username": "operator1",
            "password": "AnotherStrong!123",
            "role": "Operator",
        },
    )
    assert response.status_code == 201
    assert response.json()["role"] == "Operator"


def test_operator_cannot_create_users(tmp_path):
    client = make_logged_in_client(tmp_path, "operator", "Operator")
    response = client.post(
        "/api/v1/auth/users",
        json={
            "username": "operator2",
            "password": "AnotherStrong!123",
            "role": "Operator",
        },
    )
    assert response.status_code == 403


def test_invalid_role_is_rejected(tmp_path):
    client = make_logged_in_client(tmp_path, "admin", "Admin")
    response = client.post(
        "/api/v1/auth/users",
        json={
            "username": "badrole",
            "password": "AnotherStrong!123",
            "role": "Superuser",
        },
    )
    assert response.status_code == 400
def test_logout_invalidates_session(tmp_path):
    client = make_logged_in_client(tmp_path, "alice", "Operator")
    assert client.get("/api/v1/auth/me").status_code == 200

    response = client.post("/api/v1/auth/logout")
    assert response.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_expired_session_is_rejected(tmp_path):
    client = make_logged_in_client(tmp_path, "alice", "Operator")
    auth = client.app.state.auth_manager
    token = client.cookies.get("pps_session")
    assert token

    with sqlite3.connect(auth.db_path) as db:
        db.execute(
            "UPDATE auth_sessions SET expires_at=? WHERE token_hash=?",
            (time.time() - 1, auth._token_hash(token)),
        )

    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401


def test_expired_lockout_allows_fresh_attempts(tmp_path):
    auth = AuthManager(tmp_path / "auth.db")
    auth.create_user("alice", "CorrectPassword!123", "Operator")

    for _ in range(5):
        with pytest.raises((PermissionError, TimeoutError)):
            auth.login("alice", "wrong-password")

    with sqlite3.connect(tmp_path / "auth.db") as db:
        db.execute(
            "UPDATE users SET locked_until=?, failed_attempts=5 WHERE username=?",
            (time.time() - 1, "alice"),
        )

    with pytest.raises(PermissionError):
        auth.login("alice", "wrong-password")

    with sqlite3.connect(tmp_path / "auth.db") as db:
        failures, locked_until = db.execute(
            "SELECT failed_attempts, locked_until FROM users WHERE username='alice'"
        ).fetchone()

    assert failures == 1
    assert locked_until == 0

    result = auth.login("alice", "CorrectPassword!123")
    assert result["role"] == "Operator"
