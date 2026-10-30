"""Agent registration and API-key verification (FR-18, SEC-REQ-06, SAD 4.4).

An API key looks like ``pps_<key_id>.<secret>``. Only the key ID and a SHA-256
digest of the 256-bit secret are stored, so the full key is shown once, at
registration, and cannot be recovered afterwards.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
import uuid
from pathlib import Path

KEY_PREFIX = "pps_"
MAX_NAME_LENGTH = 64


class AgentRegistry:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    key_id TEXT NOT NULL UNIQUE,
                    secret_hash TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    last_seen REAL,
                    revoked_at REAL
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _digest(secret: str) -> str:
        return hashlib.sha256(secret.encode()).hexdigest()

    @staticmethod
    def _public(row: sqlite3.Row) -> dict:
        return {
            "agent_id": row["agent_id"],
            "name": row["name"],
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "last_seen": row["last_seen"],
            "revoked": row["revoked_at"] is not None,
        }

    def register(self, name: str, created_by: str) -> tuple[dict, str]:
        """Create an agent and return it with its API key. The key is never stored."""
        name = name.strip()
        if not name or len(name) > MAX_NAME_LENGTH:
            raise ValueError(f"Agent name must be 1 to {MAX_NAME_LENGTH} characters")
        agent_id = str(uuid.uuid4())
        key_id = secrets.token_hex(8)
        secret = secrets.token_urlsafe(32)  # 256 bits
        with self._connect() as db:
            db.execute(
                "INSERT INTO agents(agent_id,name,key_id,secret_hash,created_by,created_at)"
                " VALUES(?,?,?,?,?,?)",
                (agent_id, name, key_id, self._digest(secret), created_by, time.time()),
            )
            row = db.execute("SELECT * FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
        return self._public(row), f"{KEY_PREFIX}{key_id}.{secret}"

    def list_agents(self) -> list[dict]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM agents ORDER BY created_at").fetchall()
        return [self._public(row) for row in rows]

    def revoke(self, agent_id: str) -> bool:
        """Revoke an agent's key. Returns False if the agent does not exist."""
        with self._connect() as db:
            db.execute(
                "UPDATE agents SET revoked_at=? WHERE agent_id=? AND revoked_at IS NULL",
                (time.time(), agent_id),
            )
            exists = db.execute("SELECT 1 FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
        return exists is not None

    def authenticate(self, api_key: str | None) -> dict | None:
        """Return the agent for a valid, unrevoked key; None for anything else."""
        if not api_key or not api_key.startswith(KEY_PREFIX) or "." not in api_key:
            return None
        key_id, _, secret = api_key[len(KEY_PREFIX):].partition(".")
        if not key_id or not secret:
            return None
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM agents WHERE key_id=? AND revoked_at IS NULL", (key_id,)
            ).fetchone()
        if row is None or not hmac.compare_digest(row["secret_hash"], self._digest(secret)):
            return None
        return self._public(row)

    def touch(self, agent_id: str) -> None:
        with self._connect() as db:
            db.execute("UPDATE agents SET last_seen=? WHERE agent_id=?", (time.time(), agent_id))
