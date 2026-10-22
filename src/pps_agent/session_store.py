"""Agent-local session metadata storage and retention (SAD D-02, SRS FR-13).

Retains metadata for at least the last 50 sessions per agent.
When session count exceeds retention, older sessions are pruned.
"""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Self
from uuid import UUID

from pps_agent.session import Session

DEFAULT_RETENTION = 50


class SessionStore:
    """Persistent SQLite store for session metadata per agent."""

    def __init__(
        self,
        db_path: Path | str = ":memory:",
        retention_limit: int = DEFAULT_RETENTION,
    ) -> None:
        self.db_path = str(db_path)
        self.retention_limit = retention_limit
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self.conn:
            self.conn.execute("PRAGMA foreign_keys = ON")
            if self.db_path != ":memory:":
                self.conn.execute("PRAGMA journal_mode = WAL")
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    interface TEXT NOT NULL,
                    start_time TEXT NOT NULL,
                    stop_time TEXT,
                    file_path TEXT NOT NULL,
                    packet_count INTEGER DEFAULT 0,
                    byte_count INTEGER DEFAULT 0,
                    artifacts_expired INTEGER DEFAULT 0,
                    status TEXT DEFAULT 'completed'
                )
                """
            )
            self.conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_sessions_agent_start
                ON sessions(agent_id, start_time DESC)
                """
            )

    def save(
        self,
        session: Session,
        agent_id: str | None = None,
        auto_prune: bool = True,
    ) -> Session:
        """Persist or update a session. Automatically prunes older sessions beyond retention."""
        effective_agent = agent_id or session.agent_id
        session.agent_id = effective_agent

        with self.conn:
            self.conn.execute(
                """
                INSERT INTO sessions (
                    id, agent_id, interface, start_time, stop_time,
                    file_path, packet_count, byte_count, artifacts_expired, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    agent_id = excluded.agent_id,
                    interface = excluded.interface,
                    start_time = excluded.start_time,
                    stop_time = excluded.stop_time,
                    file_path = excluded.file_path,
                    packet_count = excluded.packet_count,
                    byte_count = excluded.byte_count,
                    artifacts_expired = excluded.artifacts_expired,
                    status = excluded.status
                """,
                (
                    str(session.id),
                    effective_agent,
                    session.interface,
                    session.start_time.isoformat(),
                    session.stop_time.isoformat() if session.stop_time else None,
                    str(session.file_path),
                    session.packet_count,
                    session.byte_count,
                    1 if session.artifacts_expired else 0,
                    session.status,
                ),
            )

        if auto_prune:
            self.prune(effective_agent, keep_last=self.retention_limit)

        return session

    def get(self, session_id: UUID | str) -> Session | None:
        """Retrieve a session by its UUID or string representation."""
        sid_str = str(session_id)
        cur = self.conn.execute("SELECT * FROM sessions WHERE id = ?", (sid_str,))
        row = cur.fetchone()
        if not row:
            return None
        return self._row_to_session(row)

    def list_sessions(
        self,
        agent_id: str | None = None,
        limit: int = DEFAULT_RETENTION,
        offset: int = 0,
    ) -> list[Session]:
        """List sessions ordered from newest to oldest (shows at least the last 50 sessions)."""
        if agent_id:
            cur = self.conn.execute(
                """
                SELECT * FROM sessions
                WHERE agent_id = ?
                ORDER BY start_time DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (agent_id, limit, offset),
            )
        else:
            cur = self.conn.execute(
                """
                SELECT * FROM sessions
                ORDER BY start_time DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
        return [self._row_to_session(row) for row in cur.fetchall()]

    def count(self, agent_id: str | None = None) -> int:
        """Count total retained sessions for an agent or across all agents."""
        if agent_id:
            cur = self.conn.execute(
                "SELECT COUNT(*) FROM sessions WHERE agent_id = ?", (agent_id,)
            )
        else:
            cur = self.conn.execute("SELECT COUNT(*) FROM sessions")
        return cur.fetchone()[0]

    def prune(
        self,
        agent_id: str | None = None,
        keep_last: int = DEFAULT_RETENTION,
        remove_artifacts: bool = False,
    ) -> list[str]:
        """Prune older sessions beyond the retention limit.

        Returns the list of pruned session IDs.
        """
        if agent_id:
            agents = [agent_id]
        else:
            cur = self.conn.execute("SELECT DISTINCT agent_id FROM sessions")
            agents = [r[0] for r in cur.fetchall()]

        pruned_ids: list[str] = []
        for aid in agents:
            cur = self.conn.execute(
                """
                SELECT id, file_path FROM sessions
                WHERE agent_id = ?
                ORDER BY start_time DESC, id DESC
                LIMIT -1 OFFSET ?
                """,
                (aid, keep_last),
            )
            rows = cur.fetchall()
            for row in rows:
                sid = row["id"]
                pruned_ids.append(sid)
                if remove_artifacts:
                    fp = Path(row["file_path"])
                    if fp.is_file():
                        fp.unlink(missing_ok=True)
                    parent = fp.parent
                    if parent.is_dir() and parent.name == sid:
                        import shutil

                        shutil.rmtree(parent, ignore_errors=True)

            if rows:
                to_delete = [r["id"] for r in rows]
                with self.conn:
                    self.conn.executemany(
                        "DELETE FROM sessions WHERE id = ?",
                        [(sid,) for sid in to_delete],
                    )

        return pruned_ids

    def expire_artifacts(
        self,
        agent_id: str | None = None,
        keep_last: int = DEFAULT_RETENTION,
    ) -> list[str]:
        """Mark older sessions as artifacts_expired (SAD 6.5) while retaining metadata."""
        if agent_id:
            agents = [agent_id]
        else:
            cur = self.conn.execute("SELECT DISTINCT agent_id FROM sessions")
            agents = [r[0] for r in cur.fetchall()]

        expired_ids: list[str] = []
        for aid in agents:
            cur = self.conn.execute(
                """
                SELECT id, file_path FROM sessions
                WHERE agent_id = ? AND artifacts_expired = 0
                ORDER BY start_time DESC, id DESC
                LIMIT -1 OFFSET ?
                """,
                (aid, keep_last),
            )
            rows = cur.fetchall()
            for row in rows:
                sid = row["id"]
                expired_ids.append(sid)
                fp = Path(row["file_path"])
                if fp.is_file():
                    fp.unlink(missing_ok=True)

            if rows:
                with self.conn:
                    self.conn.executemany(
                        "UPDATE sessions SET artifacts_expired = 1 WHERE id = ?",
                        [(sid,) for sid in expired_ids],
                    )

        return expired_ids

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _row_to_session(self, row: sqlite3.Row) -> Session:
        start_time = datetime.fromisoformat(row["start_time"]).astimezone(UTC)
        stop_time = (
            datetime.fromisoformat(row["stop_time"]).astimezone(UTC)
            if row["stop_time"]
            else None
        )
        return Session(
            id=UUID(row["id"]),
            interface=row["interface"],
            start_time=start_time,
            file_path=Path(row["file_path"]),
            stop_time=stop_time,
            agent_id=row["agent_id"],
            packet_count=row["packet_count"],
            byte_count=row["byte_count"],
            artifacts_expired=bool(row["artifacts_expired"]),
            status=row["status"],
        )
