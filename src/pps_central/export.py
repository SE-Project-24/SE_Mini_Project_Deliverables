"""Session export: bundle PCAPNG capture and Zeek logs into a single zip archive (FR-15, TC-08).

An export requires an authenticated operator session and every request is written
to an audit log so there is a record of who exported what and when.

The archive layout is::

    <session_id>/
        capture.pcapng   (or capture.pcap – whichever exists)
        zeek/
            conn.log
            notice.log
            ...
        manifest.json    (session metadata + export timestamp + actor username)
"""

from __future__ import annotations

import io
import json
import sqlite3
import time
import zipfile
from pathlib import Path

from pps_agent.at_rest import decrypt_bytes


class ExportAuditLog:
    """SQLite-backed audit log for session exports."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS export_audit (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id  TEXT NOT NULL,
                    username    TEXT NOT NULL,
                    exported_at REAL NOT NULL,
                    archive_bytes INTEGER NOT NULL DEFAULT 0
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_export_session
                ON export_audit(session_id)
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS security_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    username TEXT NOT NULL,
                    occurred_at REAL NOT NULL,
                    session_id TEXT,
                    resource TEXT,
                    details_json TEXT NOT NULL DEFAULT '{}'
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_security_audit_time
                ON security_audit(occurred_at DESC)
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def record(self, session_id: str, username: str, archive_bytes: int = 0) -> dict:
        """Write one audit entry and return it as a dict."""
        exported_at = time.time()
        with self._connect() as db:
            cur = db.execute(
                "INSERT INTO export_audit(session_id,username,exported_at,archive_bytes)"
                " VALUES(?,?,?,?)",
                (session_id, username, exported_at, archive_bytes),
            )
            row_id = cur.lastrowid
        return {
            "id": row_id,
            "session_id": session_id,
            "username": username,
            "exported_at": exported_at,
            "archive_bytes": archive_bytes,
        }

    def record_event(
        self,
        event_type: str,
        username: str,
        *,
        session_id: str | None = None,
        resource: str | None = None,
        details: dict | None = None,
    ) -> dict:
        """Record a security-relevant action (capture lifecycle/configuration)."""
        occurred_at = time.time()
        payload = json.dumps(details or {}, sort_keys=True)
        with self._connect() as db:
            cur = db.execute(
                "INSERT INTO security_audit(event_type,username,occurred_at,session_id,resource,details_json) "
                "VALUES(?,?,?,?,?,?)",
                (event_type, username, occurred_at, session_id, resource, payload),
            )
            row_id = cur.lastrowid
        return {
            "id": row_id, "event_type": event_type, "username": username,
            "occurred_at": occurred_at, "session_id": session_id,
            "resource": resource, "details": details or {},
        }

    def list_events(
        self, *, session_id: str | None = None, limit: int = 200
    ) -> list[dict]:
        """Return security audit events newest-first."""
        query = "SELECT * FROM security_audit"
        args: tuple = ()
        if session_id:
            query += " WHERE session_id=?"
            args = (session_id,)
        query += " ORDER BY occurred_at DESC, id DESC LIMIT ?"
        with self._connect() as db:
            rows = db.execute(query, (*args, limit)).fetchall()
        return [{
            "id": row["id"], "event_type": row["event_type"],
            "username": row["username"], "occurred_at": row["occurred_at"],
            "session_id": row["session_id"], "resource": row["resource"],
            "details": json.loads(row["details_json"]),
        } for row in rows]

    def list_exports(
        self,
        session_id: str | None = None,
        limit: int = 200,
    ) -> list[dict]:
        """Return audit entries newest-first, optionally filtered by session."""
        query = "SELECT * FROM export_audit"
        args: tuple = ()
        if session_id:
            query += " WHERE session_id=?"
            args = (session_id,)
        query += " ORDER BY exported_at DESC LIMIT ?"
        with self._connect() as db:
            rows = db.execute(query, (*args, limit)).fetchall()
        return [
            {
                "id": row["id"],
                "session_id": row["session_id"],
                "username": row["username"],
                "exported_at": row["exported_at"],
                "archive_bytes": row["archive_bytes"],
            }
            for row in rows
        ]


# ---------------------------------------------------------------------------
# Archive builder
# ---------------------------------------------------------------------------

_CAPTURE_NAMES = ("capture.pcapng", "capture.pcap")
_ZEEK_SUFFIXES = (".log", ".json")


def build_session_archive(
    results_root: Path | str,
    session_id: str,
    session_meta: dict,
    actor_username: str,
    exported_at: float,
) -> bytes:
    """Return the zip archive as bytes, or raise FileNotFoundError if no data exists."""
    root = Path(results_root).resolve()
    sdir = (root / session_id).resolve()
    # Only a session folder directly inside the results root can be exported; this
    # rejects IDs such as ".." and never reveals server paths in the error.
    if sdir.parent != root or not sdir.is_dir():
        raise FileNotFoundError(f"Session directory not found: {session_id}")

    buf = io.BytesIO()
    added_any = False

    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        prefix = f"{session_id}/"

        # Capture file
        for name in _CAPTURE_NAMES:
            cap = sdir / name
            encrypted_cap = sdir / f"{name}.enc"
            if cap.is_file():
                zf.write(cap, arcname=prefix + name)
                added_any = True
                break
            if encrypted_cap.is_file():
                zf.writestr(prefix + name, decrypt_bytes(encrypted_cap))
                added_any = True
                break

        # Zeek logs
        zeek_dir = sdir / "zeek"
        if zeek_dir.is_dir():
            for log_file in sorted(zeek_dir.iterdir()):
                if not log_file.is_file():
                    continue
                if log_file.suffix in _ZEEK_SUFFIXES:
                    zf.write(log_file, arcname=prefix + f"zeek/{log_file.name}")
                    added_any = True
                elif log_file.name.endswith((".log.enc", ".json.enc")):
                    original_name = log_file.name[:-4]
                    zf.writestr(prefix + f"zeek/{original_name}", decrypt_bytes(log_file))
                    added_any = True

        if not added_any:
            raise FileNotFoundError(
                f"No capture or Zeek logs found for session '{session_id}'"
            )

        # Manifest
        manifest = {
            "session_id": session_id,
            "exported_at": exported_at,
            "exported_by": actor_username,
            "session": session_meta,
        }
        zf.writestr(prefix + "manifest.json", json.dumps(manifest, indent=2))

    return buf.getvalue()
