"""
SQLite-backed user database.

Drop-in replacement for :class:`~app.datastore.users.database_json.JSONDatabase`.
It implements the same :class:`~app.datastore.users.database_interface.DBProxyInterface`
so the proxy layer and analyzers require **no changes** — only the
``source_type='sqlite'`` flag in :func:`database_get_user_instance` needs to
be updated.

Concurrency model
-----------------
* SQLite is opened in **WAL** (Write-Ahead Logging) mode, which allows many
  concurrent readers and one writer without blocking reads.
* A :class:`threading.RLock` serialises writes from multiple FastAPI worker
  threads that share the same process (uvicorn uses a thread-pool for sync
  endpoints).  The lock is **re-entrant** so the same thread can acquire it
  multiple times without deadlocking.
* Connection objects are **not** shared across threads.  Each public method
  opens its own short-lived connection (``check_same_thread=False`` is set on
  the SQLite URI but we still use a single connection per call for safety).

Schema
------
::

    CREATE TABLE users (
        identifier      TEXT PRIMARY KEY COLLATE NOCASE,
        hashed_password TEXT NOT NULL,
        role            TEXT NOT NULL,
        settings        TEXT NOT NULL DEFAULT '{}'   -- JSON object
    );
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any, Generator, Optional

import pandas as pd

from app.datastore.users.database_interface import DBProxyInterface
from app.utils.incident_paths import sanitize_owner_identifier

logger = logging.getLogger(__name__)

_COLUMNS = ["identifier", "hashed_password", "role", "settings"]

_DDL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous  = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    identifier      TEXT PRIMARY KEY COLLATE NOCASE,
    hashed_password TEXT NOT NULL,
    role            TEXT NOT NULL,
    settings        TEXT NOT NULL DEFAULT '{}'
);
"""


class SQLiteDatabase(DBProxyInterface):
    """Concrete :class:`DBProxyInterface` backed by a SQLite file."""

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _conn(self) -> sqlite3.Connection:
        """Open a new connection with sensible defaults."""
        conn = sqlite3.connect(
            self._source,
            check_same_thread=False,  # we guard with _lock instead
            isolation_level=None,     # autocommit; we manage transactions manually
            timeout=10,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous  = NORMAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    @contextmanager
    def _write(self) -> Generator[sqlite3.Connection, None, None]:
        """Acquire the write lock, open a connection, run inside a transaction."""
        with self._lock:
            conn = self._conn()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                yield conn
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    @contextmanager
    def _read(self) -> Generator[sqlite3.Connection, None, None]:
        """Open a read-only connection (no lock required — WAL allows concurrent reads)."""
        conn = self._conn()
        try:
            yield conn
        finally:
            conn.close()

    @staticmethod
    def _settings_from_row(row: sqlite3.Row) -> dict[str, Any]:
        raw = row["settings"]
        try:
            return json.loads(raw) if raw else {}
        except (json.JSONDecodeError, TypeError):
            return {}

    def _normalise_id(self, identifier: str) -> str:
        return identifier.strip().casefold()

    # ------------------------------------------------------------------
    # DBProxyInterface
    # ------------------------------------------------------------------

    def connect(self, source: str) -> None:
        """Initialise the database at *source* (path to an SQLite file)."""
        self._source: str = source
        self._lock: threading.RLock = threading.RLock()

        with self._conn() as conn:
            conn.executescript(_DDL)

        logger.debug("SQLiteDatabase connected to %s", source)

    # ------------------------------------------------------------------
    # User operations
    # ------------------------------------------------------------------

    def get_user(self, identifier: str) -> pd.DataFrame:
        """Return a single-row DataFrame for *identifier*, or an empty DataFrame."""
        with self._read() as conn:
            cur = conn.execute(
                "SELECT identifier, hashed_password, role, settings FROM users WHERE identifier = ? COLLATE NOCASE;",
                (identifier.strip(),),
            )
            row = cur.fetchone()

        if row is None:
            return pd.DataFrame(columns=_COLUMNS)

        return pd.DataFrame(
            [
                {
                    "identifier": row["identifier"],
                    "hashed_password": row["hashed_password"],
                    "role": row["role"],
                    "settings": self._settings_from_row(row),
                }
            ]
        )

    def get_target_user(self, identifier: str) -> pd.DataFrame:
        """Return a single-row DataFrame for a sanitized identifier, or an empty DataFrame."""
        sanitized_identifier = sanitize_owner_identifier(identifier)
        with self._read() as conn:
            cur = conn.execute(
                "SELECT identifier, hashed_password, role, settings FROM users WHERE identifier = ? COLLATE NOCASE LIMIT 1;",
                (sanitized_identifier,),
            )
            row = cur.fetchone()

        if row is None:
            return pd.DataFrame(columns=_COLUMNS)

        return pd.DataFrame(
            [
                {
                    "identifier": row["identifier"],
                    "hashed_password": row["hashed_password"],
                    "role": row["role"],
                    "settings": self._settings_from_row(row),
                }
            ]
        )
    def get_users(self) -> pd.DataFrame:
        """Return all users as a DataFrame."""
        with self._read() as conn:
            cur = conn.execute(
                "SELECT identifier, hashed_password, role, settings FROM users ORDER BY identifier;"
            )
            rows = cur.fetchall()

        if not rows:
            return pd.DataFrame(columns=_COLUMNS)

        return pd.DataFrame(
            [
                {
                    "identifier": r["identifier"],
                    "hashed_password": r["hashed_password"],
                    "role": r["role"],
                    "settings": self._settings_from_row(r),
                }
                for r in rows
            ]
        )

    def add_user(self, identifier: str, hashed_password: str,role: str, onpremisessamaccountname: str = None) -> None:
        """Insert a new user.  Raises :class:`ValueError` if already exists."""
        with self._write() as conn:
            existing = conn.execute(
                "SELECT 1 FROM users WHERE identifier = ? COLLATE NOCASE;",
                (identifier.strip(),),
            ).fetchone()
            if existing:
                raise ValueError(f"User already exists: {identifier}")
            conn.execute(
                "INSERT INTO users (identifier, hashed_password, role, onpremisessamaccountname, settings) VALUES (?, ?, ?, ?, ?);",
                (identifier.strip(), hashed_password, role, onpremisessamaccountname, "{}"),
            )
        logger.debug("Added user: %s", identifier)

    def delete_user(self, identifier: str) -> None:
        """Remove the user identified by *identifier*.  No-op if not found."""
        with self._write() as conn:
            conn.execute(
                "DELETE FROM users WHERE identifier = ? COLLATE NOCASE;",
                (identifier.strip(),),
            )
        logger.debug("Deleted user: %s", identifier)

    def update_user_password(self, identifier: str, hashed_password: str) -> None:
        """Replace the stored hashed password for *identifier*."""
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE users SET hashed_password = ? WHERE identifier = ? COLLATE NOCASE;",
                (hashed_password, identifier.strip()),
            )
            if cur.rowcount == 0:
                raise ValueError(f"User not found: {identifier}")
        logger.debug("Updated password for user: %s", identifier)

    def update_user_role(self, identifier: str, role: str) -> None:
        """Replace the stored role for *identifier*."""
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE users SET role = ? WHERE identifier = ? COLLATE NOCASE;",
                (role, identifier.strip()),
            )
            if cur.rowcount == 0:
                raise ValueError(f"User not found: {identifier}")
        logger.debug("Updated role for user: %s", identifier)
    def update_user_onpremisessamaccountname(self, identifier: str, onpremisessamaccountname: str) -> None:
        """Replace the stored onpremisessamaccountname for *identifier*."""
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE users SET onpremisessamaccountname = ? WHERE identifier = ? COLLATE NOCASE;",
                (onpremisessamaccountname, identifier.strip()),
            )
            if cur.rowcount == 0:
                raise ValueError(f"User not found: {identifier}")
        logger.debug("Updated onpremisessamaccountname for user: %s", identifier)
    # ------------------------------------------------------------------
    # Individual setting operations
    # ------------------------------------------------------------------

    def get_user_setting(self, identifier: str, key: str) -> Optional[str]:
        """Return the value for *key* in the user's settings, or ``None``."""
        with self._read() as conn:
            cur = conn.execute(
                "SELECT settings FROM users WHERE identifier = ? COLLATE NOCASE;",
                (identifier.strip(),),
            )
            row = cur.fetchone()

        if row is None:
            return None
        settings = self._settings_from_row(row)
        return settings.get(key)

    def add_user_setting(self, identifier: str, key: str, value: str) -> Optional[str]:
        """Add or overwrite *key* in the user's settings.

        Returns the previous value, or ``None`` if absent.
        """
        with self._write() as conn:
            cur = conn.execute(
                "SELECT settings FROM users WHERE identifier = ? COLLATE NOCASE;",
                (identifier.strip(),),
            )
            row = cur.fetchone()
            if row is None:
                raise ValueError(f"User not found: {identifier}")
            settings = self._settings_from_row(row)
            previous = settings.get(key)
            settings[key] = value
            conn.execute(
                "UPDATE users SET settings = ? WHERE identifier = ? COLLATE NOCASE;",
                (json.dumps(settings), identifier.strip()),
            )
        return previous

    def delete_user_setting(self, identifier: str, key: str) -> None:
        """Remove *key* from the user's settings.  No-op if absent."""
        with self._write() as conn:
            cur = conn.execute(
                "SELECT settings FROM users WHERE identifier = ? COLLATE NOCASE;",
                (identifier.strip(),),
            )
            row = cur.fetchone()
            if row is None:
                raise ValueError(f"User not found: {identifier}")
            settings = self._settings_from_row(row)
            settings.pop(key, None)
            conn.execute(
                "UPDATE users SET settings = ? WHERE identifier = ? COLLATE NOCASE;",
                (json.dumps(settings), identifier.strip()),
            )

    # ------------------------------------------------------------------
    # Bulk settings operations
    # ------------------------------------------------------------------

    def get_user_settings(self, identifier: str) -> dict[str, str]:
        """Return all settings for *identifier* as a plain dict."""
        with self._read() as conn:
            cur = conn.execute(
                "SELECT settings FROM users WHERE identifier = ? COLLATE NOCASE;",
                (identifier.strip(),),
            )
            row = cur.fetchone()

        if row is None:
            return {}
        settings = self._settings_from_row(row)
        return {str(k): str(v) for k, v in settings.items()}

    def update_user_settings(self, identifier: str, settings: dict[str, str]) -> dict[str, str]:
        """Merge *settings* into the stored settings and return the merged result.

        Uses a transaction so concurrent updates don't overwrite each other
        (last-write-wins per key, not per row).
        """
        with self._write() as conn:
            cur = conn.execute(
                "SELECT settings FROM users WHERE identifier = ? COLLATE NOCASE;",
                (identifier.strip(),),
            )
            row = cur.fetchone()
            if row is None:
                raise ValueError(f"User not found: {identifier}")
            current: dict[str, Any] = self._settings_from_row(row)
            merged = {**current, **settings}  # incoming keys win
            conn.execute(
                "UPDATE users SET settings = ? WHERE identifier = ? COLLATE NOCASE;",
                (json.dumps(merged), identifier.strip()),
            )

        return {str(k): str(v) for k, v in merged.items()}

    def delete_user_settings(self, identifier: str) -> None:
        """Clear all settings for *identifier*."""
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE users SET settings = '{}' WHERE identifier = ? COLLATE NOCASE;",
                (identifier.strip(),),
            )
            if cur.rowcount == 0:
                raise ValueError(f"User not found: {identifier}")
