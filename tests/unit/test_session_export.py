"""Unit tests for session export (Issue #24, FR-15, TC-08).

Verifies:
- build_session_archive produces a valid zip with the expected layout
- ExportAuditLog records exports and returns them
- The /api/v1/sessions/{id}/export endpoint returns 200 with a zip body
- The endpoint returns 404 when no session data is present
- The endpoint returns 401 when the user is not authenticated
- GET /api/v1/exports/audit returns all audit entries
- GET /api/v1/sessions/{id}/export/audit returns session-specific entries
"""

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from pps_agent.session import Session
from pps_agent.session_store import SessionStore
from pps_central.app import create_app
from pps_central.export import ExportAuditLog, build_session_archive

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_session(tmp_path: Path, session_id: str | None = None) -> tuple[str, Path]:
    """Create a minimal session directory with a capture file and zeek logs."""
    sid = session_id or str(uuid4())
    sdir = tmp_path / sid
    sdir.mkdir()
    # Minimal PCAP-NG magic bytes (not a real pcapng, but enough for zip)
    (sdir / "capture.pcapng").write_bytes(b"\x0a\x0d\x0d\x0a\x00\x00\x00\x00")
    zeek_dir = sdir / "zeek"
    zeek_dir.mkdir()
    (zeek_dir / "conn.log").write_text('{"ts":1,"id.orig_h":"1.2.3.4"}\n', encoding="utf-8")
    (zeek_dir / "notice.log").write_text('{"ts":1,"note":"Test"}\n', encoding="utf-8")
    return sid, sdir


def _app_client(tmp_path: Path, session_id: str) -> tuple[TestClient, str]:
    """Create an app with a pre-populated session store and return (client, session_id)."""
    store = SessionStore(":memory:")
    sess = Session(
        id=uuid4(),
        interface="eth0",
        start_time=datetime.now(UTC) - timedelta(minutes=5),
        stop_time=datetime.now(UTC),
        file_path=tmp_path / session_id / "capture.pcapng",
        agent_id="local",
        packet_count=42,
        byte_count=9000,
    )
    # Override id so it matches our pre-built directory
    from dataclasses import replace
    from uuid import UUID
    sess = replace(sess, id=UUID(session_id) if _is_valid_uuid(session_id) else sess.id)
    store.save(sess)

    app = create_app(session_store=store, results_root=tmp_path)
    _bootstrap_user(app)
    return TestClient(app), str(sess.id)


def _is_valid_uuid(s: str) -> bool:
    try:
        from uuid import UUID
        UUID(s)
        return True
    except ValueError:
        return False


def _bootstrap_user(app) -> None:
    """Create an admin user directly via the AuthManager."""
    from pps_central.auth import AuthManager
    auth: AuthManager = app.state.auth_manager
    import sqlite3
    try:
        auth.create_user("admin", "adminpass", "Admin")
    except sqlite3.IntegrityError:
        pass


def _login(client: TestClient) -> None:
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "adminpass"})
    assert r.status_code == 200, r.text


# ---------------------------------------------------------------------------
# ExportAuditLog tests
# ---------------------------------------------------------------------------


def test_export_audit_log_records_and_lists(tmp_path):
    log = ExportAuditLog(tmp_path / "audit.db")
    entry = log.record("sess-1", "operator", archive_bytes=1024)

    assert entry["session_id"] == "sess-1"
    assert entry["username"] == "operator"
    assert entry["archive_bytes"] == 1024
    assert entry["exported_at"] > 0

    entries = log.list_exports()
    assert len(entries) == 1
    assert entries[0]["session_id"] == "sess-1"


def test_export_audit_log_filters_by_session(tmp_path):
    log = ExportAuditLog(tmp_path / "audit.db")
    log.record("sess-A", "alice", archive_bytes=100)
    log.record("sess-B", "bob", archive_bytes=200)
    log.record("sess-A", "alice", archive_bytes=150)

    all_entries = log.list_exports()
    assert len(all_entries) == 3

    sess_a = log.list_exports(session_id="sess-A")
    assert len(sess_a) == 2
    assert all(e["session_id"] == "sess-A" for e in sess_a)

    sess_b = log.list_exports(session_id="sess-B")
    assert len(sess_b) == 1


# ---------------------------------------------------------------------------
# build_session_archive tests
# ---------------------------------------------------------------------------


def test_build_session_archive_contains_capture_and_zeek(tmp_path):
    sid, _ = _make_session(tmp_path)
    meta = {"id": sid, "interface": "eth0"}
    data = build_session_archive(tmp_path, sid, meta, "operator", 1000.0)

    assert isinstance(data, bytes)
    assert len(data) > 0

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = zf.namelist()
        assert f"{sid}/capture.pcapng" in names
        assert f"{sid}/zeek/conn.log" in names
        assert f"{sid}/zeek/notice.log" in names
        assert f"{sid}/manifest.json" in names

        manifest = json.loads(zf.read(f"{sid}/manifest.json"))
        assert manifest["session_id"] == sid
        assert manifest["exported_by"] == "operator"
        assert manifest["session"] == meta


def test_build_session_archive_raises_for_missing_session(tmp_path):
    with pytest.raises(FileNotFoundError, match="Session directory not found"):
        build_session_archive(tmp_path, "nonexistent", {}, "op", 0.0)


@pytest.mark.parametrize("session_id", ["..", "../outside", "."])
def test_build_session_archive_rejects_paths_outside_results_root(tmp_path, session_id):
    root = tmp_path / "results"
    root.mkdir()
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "capture.pcap").write_bytes(b"secret")
    with pytest.raises(FileNotFoundError, match="Session directory not found"):
        build_session_archive(root, session_id, {}, "op", 0.0)


def test_export_not_found_does_not_reveal_server_paths(tmp_path):
    app = create_app(results_root=tmp_path)
    _bootstrap_user(app)
    client = TestClient(app)
    _login(client)
    r = client.get("/api/v1/sessions/no-such-session/export")
    assert r.status_code == 404
    assert str(tmp_path) not in r.text


def test_build_session_archive_raises_when_no_capture_files(tmp_path):
    sdir = tmp_path / "empty-session"
    sdir.mkdir()
    with pytest.raises(FileNotFoundError, match="No capture or Zeek logs found"):
        build_session_archive(tmp_path, "empty-session", {}, "op", 0.0)


def test_build_session_archive_fallback_to_pcap(tmp_path):
    sid = str(uuid4())
    sdir = tmp_path / sid
    sdir.mkdir()
    (sdir / "capture.pcap").write_bytes(b"\xd4\xc3\xb2\xa1")  # libpcap magic

    meta = {"id": sid}
    data = build_session_archive(tmp_path, sid, meta, "op", 1.0)
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert f"{sid}/capture.pcap" in zf.namelist()


# ---------------------------------------------------------------------------
# API endpoint tests
# ---------------------------------------------------------------------------


def test_export_endpoint_returns_zip(tmp_path):
    sid, _ = _make_session(tmp_path)
    # Build a proper UUID for the session store (needs UUID, not arbitrary string)
    uuid_sid = str(uuid4())
    # Rename directory to use the UUID
    (tmp_path / sid).rename(tmp_path / uuid_sid)
    sid = uuid_sid

    app = create_app(results_root=tmp_path)
    _bootstrap_user(app)
    client = TestClient(app)
    _login(client)

    r = client.get(f"/api/v1/sessions/{sid}/export")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/zip"
    assert "attachment" in r.headers.get("content-disposition", "")

    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        assert f"{sid}/manifest.json" in zf.namelist()


def test_export_endpoint_401_without_login(tmp_path):
    sid, _ = _make_session(tmp_path)
    app = create_app(results_root=tmp_path)
    client = TestClient(app)
    r = client.get(f"/api/v1/sessions/{sid}/export")
    assert r.status_code == 401


def test_export_endpoint_404_missing_session(tmp_path):
    app = create_app(results_root=tmp_path)
    _bootstrap_user(app)
    client = TestClient(app)
    _login(client)

    r = client.get("/api/v1/sessions/no-such-session/export")
    assert r.status_code == 404


def test_export_audit_endpoint(tmp_path):
    sid, _ = _make_session(tmp_path)
    uuid_sid = str(uuid4())
    (tmp_path / sid).rename(tmp_path / uuid_sid)
    sid = uuid_sid

    app = create_app(results_root=tmp_path)
    _bootstrap_user(app)
    client = TestClient(app)
    _login(client)

    # Trigger an export
    r = client.get(f"/api/v1/sessions/{sid}/export")
    assert r.status_code == 200

    # Check global audit
    r2 = client.get("/api/v1/exports/audit")
    assert r2.status_code == 200
    entries = r2.json()
    assert len(entries) >= 1
    assert entries[0]["session_id"] == sid
    assert entries[0]["username"] == "admin"

    # Check session-scoped audit
    r3 = client.get(f"/api/v1/sessions/{sid}/export/audit")
    assert r3.status_code == 200
    assert len(r3.json()) >= 1


def test_security_audit_records_and_filters_events(tmp_path):
    log = ExportAuditLog(tmp_path / "audit.db")
    log.record_event("capture_started", "alice", session_id="sess-A",
                     resource="eth0", details={"mode": "ethernet"})
    log.record_event("capture_stopped", "alice", session_id="sess-A",
                     resource="eth0", details={"packet_count": 10})
    log.record_event("configuration_change", "admin", resource="agent",
                     details={"action": "agent_registered", "name": "lab-agent"})

    events = log.list_events()
    assert len(events) == 3
    assert {event["event_type"] for event in events} == {
        "capture_started", "capture_stopped", "configuration_change"
    }
    assert len(log.list_events(session_id="sess-A")) == 2
    assert events[0]["details"]


def test_security_audit_endpoint_is_admin_only(tmp_path):
    store = SessionStore(":memory:")
    app = create_app(session_store=store, results_root=tmp_path)
    _bootstrap_user(app)
    app.state.auth_manager.create_user("operator", "operatorpass", "Operator")
    client = TestClient(app)

    _login(client)
    app.state.export_audit = ExportAuditLog(tmp_path / "export_audit.db")
    app.state.export_audit.record_event(
        "capture_started", "admin", session_id="sess-1", resource="eth0",
        details={"mode": "ethernet"},
    )
    assert client.get("/api/v1/audit/events").status_code == 200

    operator = TestClient(app)
    response = operator.post(
        "/api/v1/auth/login", json={"username": "operator", "password": "operatorpass"}
    )
    assert response.status_code == 200
    assert operator.get("/api/v1/audit/events").status_code == 403


def test_build_session_archive_decrypts_protected_artifacts(tmp_path, monkeypatch):
    from pps_agent.at_rest import encrypt_file

    monkeypatch.setenv("PPS_AT_REST_KEY", "55" * 32)
    sid, session_dir = _make_session(tmp_path)
    encrypt_file(session_dir / "capture.pcapng")
    encrypt_file(session_dir / "zeek" / "conn.log")
    data = build_session_archive(tmp_path, sid, {"id": sid}, "admin", 123.0)

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert f"{sid}/capture.pcapng" in archive.namelist()
        assert archive.read(f"{sid}/capture.pcapng").startswith(b"\x0a\x0d\x0d\x0a")
        assert archive.read(f"{sid}/zeek/conn.log").startswith(b'{"ts"')


def test_capture_lifecycle_is_audited(tmp_path):
    store = SessionStore(":memory:")
    app = create_app(session_store=store, results_root=tmp_path)
    _bootstrap_user(app)

    class FakeCaptureManager:
        def start(self, interface, mode):
            return {"id": "session-123", "interface": interface, "packet_count": 0}

        def stop(self, session_id):
            return {"id": session_id, "interface": "eth0", "packet_count": 12, "byte_count": 900}

    app.state.capture_manager = FakeCaptureManager()
    client = TestClient(app)
    _login(client)
    started = client.post("/api/v1/captures", json={"interface": "eth0", "mode": "ethernet"})
    assert started.status_code == 200
    stopped = client.post("/api/v1/captures/session-123/stop")
    assert stopped.status_code == 200

    events = client.get("/api/v1/audit/events").json()
    assert {event["event_type"] for event in events} >= {"capture_started", "capture_stopped"}


def test_user_creation_is_audited_as_configuration_change(tmp_path):
    store = SessionStore(":memory:")
    app = create_app(session_store=store, results_root=tmp_path)
    _bootstrap_user(app)
    client = TestClient(app)
    _login(client)

    response = client.post(
        "/api/v1/auth/users", json={"username": "new-operator", "password": "StrongPass123!", "role": "Operator"}
    )
    assert response.status_code == 201
    events = client.get("/api/v1/audit/events").json()
    assert any(
        event["event_type"] == "configuration_change"
        and event["details"].get("action") == "user_created"
        for event in events
    )
