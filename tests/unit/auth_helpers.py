from fastapi.testclient import TestClient


def authenticated_client(app):
    client = TestClient(app)
    auth = app.state.auth_manager
    try:
        auth.create_user("test-admin", "TestPassword!123", "Admin")
    except Exception as exc:
        # Reuse the test account if this database already contains it.
        import sqlite3
        if not isinstance(exc, sqlite3.IntegrityError):
            raise

    response = client.post(
        "/api/v1/auth/login",
        json={"username": "test-admin", "password": "TestPassword!123"},
    )
    assert response.status_code == 200, response.text
    return client
