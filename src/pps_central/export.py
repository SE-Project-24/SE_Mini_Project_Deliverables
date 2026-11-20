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

# Encrypted captures are exported as stored; they open with the same passphrase.
_CAPTURE_NAMES = ("capture.pcapng", "capture.pcap", "capture.pcapng.enc", "capture.pcap.enc")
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
            if cap.is_file():
                zf.write(cap, arcname=prefix + name)
                added_any = True
                break

        # Zeek logs
        zeek_dir = sdir / "zeek"
        if zeek_dir.is_dir():
            for log_file in sorted(zeek_dir.iterdir()):
                if log_file.is_file() and log_file.suffix in _ZEEK_SUFFIXES:
                    zf.write(log_file, arcname=prefix + f"zeek/{log_file.name}")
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
