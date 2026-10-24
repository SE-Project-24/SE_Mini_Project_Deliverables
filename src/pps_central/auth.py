"""Persistent authentication for Pocket Packet Sniffer."""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
from pathlib import Path

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerificationError, VerifyMismatchError

LOCKOUT_SECONDS = 15 * 60
MAX_FAILED_ATTEMPTS = 5
COOKIE_NAME = "pps_session"

_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    type=Type.ID,
)


class AuthManager:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._dummy_hash = _hasher.hash(secrets.token_urlsafe(24))
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('Admin','Operator')),
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL NOT NULL DEFAULT 0
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    token_hash TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    expires_at REAL NOT NULL
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def create_user(self, username: str, password: str, role: str = "Operator"):
        username = username.strip()
        if not username or not password:
            raise ValueError("Username and password are required")
        if role not in ("Admin", "Operator"):
            raise ValueError("Role must be Admin or Operator")
        password_hash = _hasher.hash(password)
        with self._connect() as db:
            db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                (username, password_hash, role),
            )

    def login(self, username: str, password: str) -> dict:
        now = time.time()
        username = username.strip()
        failure: str | None = None
        result: dict | None = None

        with self._connect() as db:
            user = db.execute(
                "SELECT * FROM users WHERE username=?", (username,)
            ).fetchone()

            if user is None:
                try:
                    _hasher.verify(self._dummy_hash, password)
                except (VerificationError, ValueError):
                    pass
                failure = "invalid"

            elif user["locked_until"] > now:
                failure = "locked"

            else:
                failed_attempts = user["failed_attempts"]
                if user["locked_until"] and user["locked_until"] <= now:
                    failed_attempts = 0
                    db.execute(
                        "UPDATE users SET failed_attempts=0, locked_until=0 WHERE username=?",
                        (username,),
                    )

                try:
                    _hasher.verify(user["password_hash"], password)
                except (VerifyMismatchError, VerificationError, ValueError):
                    failures = failed_attempts + 1
                    locked_until = (
                        now + LOCKOUT_SECONDS
                        if failures >= MAX_FAILED_ATTEMPTS
                        else 0
                    )
                    db.execute(
                        "UPDATE users SET failed_attempts=?, locked_until=? WHERE username=?",
                        (failures, locked_until, username),
                    )
                    failure = "locked" if locked_until else "invalid"
                else:
                    db.execute(
                        "UPDATE users SET failed_attempts=0, locked_until=0 WHERE username=?",
                        (username,),
                    )
                    token = secrets.token_urlsafe(32)
                    db.execute(
                        "INSERT INTO auth_sessions(token_hash,username,expires_at) VALUES(?,?,?)",
                        (self._token_hash(token), username, now + 8 * 60 * 60),
                    )
                    result = {
                        "token": token,
                        "username": username,
                        "role": user["role"],
                    }

        # Raise only after the database context has committed the counter.
        if failure == "locked":
            raise TimeoutError("Account temporarily locked")
        if failure == "invalid":
            raise PermissionError("Invalid username or password")
        assert result is not None
        return result

    def authenticate(self, token: str | None) -> dict | None:
        if not token:
            return None
        with self._connect() as db:
            row = db.execute("""
                SELECT u.username, u.role, s.expires_at
                FROM auth_sessions s JOIN users u ON u.username=s.username
                WHERE s.token_hash=?
            """, (self._token_hash(token),)).fetchone()
            if row is None:
                return None
            if row["expires_at"] <= time.time():
                db.execute("DELETE FROM auth_sessions WHERE token_hash=?", (self._token_hash(token),))
                return None
            return {"username": row["username"], "role": row["role"]}

    def logout(self, token: str | None):
        if token:
            with self._connect() as db:
                db.execute(
                    "DELETE FROM auth_sessions WHERE token_hash=?",
                    (self._token_hash(token),),
                )
