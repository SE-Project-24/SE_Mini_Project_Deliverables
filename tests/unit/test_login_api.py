"""Login behaviour through the HTTP API (TC-10, STC-03; gaps found in the coverage report, #74)."""

import pytest
from fastapi.testclient import TestClient

from pps_central.app import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app(results_root=tmp_path)
    app.state.auth_manager.create_user("alice", "CorrectPassword!123", "Operator")
    return TestClient(app)


def login(client, username="alice", password="CorrectPassword!123"):
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


def test_stc03_locked_account_gets_423_even_with_the_right_password(client):
    for _ in range(5):
        login(client, password="wrong-password")

    response = login(client)
    assert response.status_code == 423
    assert response.json()["detail"] == "Account temporarily locked"
    assert "set-cookie" not in response.headers


def test_unknown_username_looks_the_same_as_a_wrong_password(client):
    unknown = login(client, username="mallory")
    wrong = login(client, password="wrong-password")

    # Same status and message, so the response does not reveal which usernames exist.
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json() == {"detail": "Invalid username or password"}


def test_empty_credentials_are_rejected(client):
    assert login(client, username="", password="").status_code == 401
    assert client.get("/api/v1/auth/me").status_code == 401
