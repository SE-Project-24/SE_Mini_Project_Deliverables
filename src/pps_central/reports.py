"""Sessions and alerts reported by registered agents (FR-19, SAD C-05).

Every row is stored under the agent name taken from the authenticated API key,
never from the report body, so an agent cannot write data for another agent.
Re-sending the same report is harmless: sessions are upserted, duplicate
alerts are ignored. No capture files or raw logs are received.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path


class ReportStore:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS reported_sessions (
                    agent TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    start_time TEXT NOT NULL,
                    data TEXT NOT NULL,
                    received_at REAL NOT NULL,
                    PRIMARY KEY (agent, session_id)
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS reported_alerts (
                    agent TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    time TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    src TEXT NOT NULL DEFAULT '',
                    dst TEXT NOT NULL DEFAULT '',
                    data TEXT NOT NULL,
                    UNIQUE (agent, session_id, time, kind, src, dst)
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def ingest(self, agent: str, sessions: list[dict], alerts: list[dict]) -> dict:
        now = time.time()
        with self._connect() as db:
            for session in sessions:
                session = {**session, "agent_id": agent}
                db.execute(
                    "INSERT OR REPLACE INTO reported_sessions VALUES(?,?,?,?,?)",
                    (agent, session["id"], session["start_time"], json.dumps(session), now),
                )
            new_alerts = 0
            for alert in alerts:
                alert = {**alert, "agent_id": agent}
                cur = db.execute(
                    "INSERT OR IGNORE INTO reported_alerts VALUES(?,?,?,?,?,?,?)",
                    (agent, alert["session_id"], alert["time"], alert["kind"],
                     alert.get("src") or "", alert.get("dst") or "", json.dumps(alert)),
                )
                new_alerts += cur.rowcount
        return {"sessions": len(sessions), "new_alerts": new_alerts}

    def list_sessions(self, agent: str | None = None, limit: int = 50) -> list[dict]:
        query = "SELECT data FROM reported_sessions"
        args: tuple = ()
        if agent:
            query, args = query + " WHERE agent=?", (agent,)
        with self._connect() as db:
            rows = db.execute(query + " ORDER BY start_time DESC LIMIT ?", (*args, limit))
            return [json.loads(row["data"]) for row in rows]

    def list_alerts(
        self, agent: str | None = None, session_id: str | None = None,
        source: str | None = None, limit: int = 200,
    ) -> list[dict]:
        filters, args = [], []
        for column, value in (("agent", agent), ("session_id", session_id)):
            if value:
                filters.append(f"{column}=?")
                args.append(value)
        where = f" WHERE {' AND '.join(filters)}" if filters else ""
        with self._connect() as db:
            rows = db.execute(
                f"SELECT data FROM reported_alerts{where} ORDER BY time DESC", args
            ).fetchall()
        alerts = [json.loads(row["data"]) for row in rows]
        if source:
            alerts = [a for a in alerts if a.get("source") == source]
        return alerts[:limit]

    def counts(self) -> dict[str, dict]:
        """Sessions and alerts received per agent name."""
        totals: dict[str, dict] = {}
        with self._connect() as db:
            for table, key in (("reported_sessions", "sessions"), ("reported_alerts", "alerts")):
                for row in db.execute(f"SELECT agent, COUNT(*) AS n FROM {table} GROUP BY agent"):
                    totals.setdefault(row["agent"], {"sessions": 0, "alerts": 0})[key] = row["n"]
        return totals
