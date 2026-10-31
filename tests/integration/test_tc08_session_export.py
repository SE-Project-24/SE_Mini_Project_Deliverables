"""Integration test for TC-08: Export Session (SRS FR-15, SAD A-09).

Acceptance criteria:
- Single archive containing PCAPNG and Zeek logs
- Export requires login and is audit-logged
"""

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from pps_agent.session import Session
from pps_agent.session_store import SessionStore
from pps_central.app import create_app


def test_tc08_session_export_end_to_end(tmp_path: Path):
    """TC-08: Verify complete export workflow:

    1. Operator authenticates
    2. Completed session exists with PCAPNG and Zeek logs
    3. Operator requests export
    4. Response is zip archive containing capture, zeek logs, and manifest
    5. Action is recorded in export audit log
    """
    session_id = str(uuid4())
    sdir = tmp_path / session_id
    sdir.mkdir(parents=True)

    # 1. Populate capture file
    pcap_content = b"\x0a\x0d\x0d\x0a" + b"\x00" * 32
    (sdir / "capture.pcapng").write_bytes(pcap_content)

    # 2. Populate Zeek logs
    zeek_dir = sdir / "zeek"
    zeek_dir.mkdir()
    conn_data = '{"ts": 1700000000.0, "uid": "C123", "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"}\n'
    (zeek_dir / "conn.log").write_text(conn_data, encoding="utf-8")
    (zeek_dir / "notice.log").write_text("", encoding="utf-8")

    # 3. Create app and session store
    store = SessionStore(tmp_path / "sessions.db")
    session = Session(
        id=uuid4(),
        interface="eth0",
        start_time=datetime.now(UTC) - timedelta(minutes=10),
        stop_time=datetime.now(UTC),
        file_path=sdir / "capture.pcapng",
        agent_id="local",
        packet_count=150,
        byte_count=12000,
    )
    # Store session with matching id
    from dataclasses import replace
    from uuid import UUID
    session = replace(session, id=UUID(session_id))
    store.save(session)

    app = create_app(session_store=store, results_root=tmp_path)
    # Bootstrap operator user
    app.state.auth_manager.create_user("operator1", "StrongPass123!", "Operator")

    client = TestClient(app)

    # Step 1: Unauthenticated export fails with 401
    unauth_resp = client.get(f"/api/v1/sessions/{session_id}/export")
    assert unauth_resp.status_code == 401, "Unauthenticated export must be rejected"

    # Step 2: Login as operator
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operator1", "password": "StrongPass123!"},
    )
    assert login_resp.status_code == 200, f"Login failed: {login_resp.text}"

    # Step 3: Export session archive
    export_resp = client.get(f"/api/v1/sessions/{session_id}/export")
    assert export_resp.status_code == 200, f"Export failed: {export_resp.text}"
    assert export_resp.headers["content-type"] == "application/zip"
    assert f'filename="session_{session_id}.zip"' in export_resp.headers["content-disposition"]

    # Step 4: Verify archive contents
    archive_bytes = export_resp.content
    assert len(archive_bytes) > 0

    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
        namelist = zf.namelist()
        prefix = f"{session_id}/"
        assert prefix + "capture.pcapng" in namelist, "PCAPNG missing from archive"
        assert prefix + "zeek/conn.log" in namelist, "Zeek conn.log missing from archive"
        assert prefix + "zeek/notice.log" in namelist, "Zeek notice.log missing from archive"
        assert prefix + "manifest.json" in namelist, "Manifest missing from archive"

        # Check manifest
        manifest = json.loads(zf.read(prefix + "manifest.json"))
        assert manifest["session_id"] == session_id
        assert manifest["exported_by"] == "operator1"
        assert manifest["exported_at"] > 0
        assert manifest["session"]["interface"] == "eth0"

    # Step 5: Verify export audit log permissions
    operator_audit_resp = client.get(f"/api/v1/sessions/{session_id}/export/audit")
    assert operator_audit_resp.status_code == 403

    app.state.auth_manager.create_user("admin1", "StrongAdmin123!", "Admin")
    admin_login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "admin1", "password": "StrongAdmin123!"},
    )
    assert admin_login_resp.status_code == 200

    audit_resp = client.get(f"/api/v1/sessions/{session_id}/export/audit")
    assert audit_resp.status_code == 200
    audit_records = audit_resp.json()
    assert len(audit_records) == 1
    record = audit_records[0]
    assert record["session_id"] == session_id
    assert record["username"] == "operator1"
    assert record["archive_bytes"] == len(archive_bytes)
