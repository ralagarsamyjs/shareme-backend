"""
JSON-backed user database.

Expected JSON format (list of user objects)::

    [
        {
            "identifier": "alice@example.com",
            "hashed_password": "$2b$12$...",
            "role": "user",
            "settings": {
                "rdkjira_api_token": "", 
                "rdkportal_rdkv_api_token": "",
                "rdkportal_rdke_api_token": "",
                "rdkjenkins_username": "",
                "rdkjenkins_rdke_api_token": "",
                "rdkjenkins_rdkv_api_token": ""
            }
        }
    ]

All write operations immediately persist back to the source file so the
in-memory state and the on-disk state stay in sync.
"""

import fcntl
import json
import logging
import os
import tempfile
import threading
from typing import Any, Optional, cast

import pandas as pd

from app.datastore.users.database_interface import DBProxyInterface
from app.utils.incident_paths import sanitize_owner_identifier

logger = logging.getLogger(__name__)

_COLUMNS = ["identifier", "hashed_password", "role", "settings"]


class JSONDatabase(DBProxyInterface):
    """Concrete :class:`DBProxyInterface` backed by a plain JSON file."""

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    _file_lock = threading.Lock()

    def _load_records(self) -> list[dict[str, Any]]:
        """Load records from disk with a shared (read) lock."""
        with open(self._source, "r", encoding="utf-8") as fh:
            fcntl.flock(fh, fcntl.LOCK_SH)
            try:
                raw_text = fh.read()
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

        if not raw_text.strip():
            return []

        loaded = json.loads(raw_text)
        return loaded if isinstance(loaded, list) else []

    def _save(self) -> None:
        """Persist records atomically: write to temp file then rename.

        Uses an exclusive file lock *and* a thread lock so concurrent
        FastAPI workers (threads) and Celery processes cannot corrupt
        the JSON file.
        """
        records = self._df.to_dict(orient="records")
        dir_name = os.path.dirname(self._source)
        with self._file_lock:
            fd, tmp_path = tempfile.mkstemp(dir=dir_name, suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fcntl.flock(fh, fcntl.LOCK_EX)
                    json.dump(records, fh, indent=2)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, self._source)
            except BaseException:
                # Clean up temp file on failure
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise

    def _normalize_dataframe(self, raw: list[dict[str, Any]]) -> pd.DataFrame:
        """Build a normalized DataFrame with all expected columns present."""
        frame = pd.DataFrame(raw) if raw else pd.DataFrame(columns=_COLUMNS)
        for col in _COLUMNS:
            if col not in frame.columns:
                frame[col] = None
        frame["settings"] = frame["settings"].apply(
            lambda value: value if isinstance(value, dict) else {}
        )
        return frame

    def _row_index(self, identifier: str) -> "pd.Series[bool]":
        """Return a boolean Series for rows matching *identifier* (case-insensitive)."""
        return self._df["identifier"].str.casefold() == identifier.strip().casefold()  # type: ignore[return-value]

    # ------------------------------------------------------------------
    # DBProxyInterface
    # ------------------------------------------------------------------

    def connect(self, source: str) -> None:
        """Load *source* (a path to a JSON file) into memory.

        The file must contain a JSON array of user objects.  If the file is
        empty or contains an empty array the database is initialised with no
        users.
        """
        self._source: str = source
        raw = self._load_records()
        self._df = self._normalize_dataframe(raw)
        logger.debug("JSONDatabase loaded %d user(s) from %s", len(self._df), source)

    # User operations
    def get_user(self, identifier: str) -> pd.DataFrame:
        """Return a single-row DataFrame for *identifier*, or an empty DataFrame."""
        mask = self._row_index(identifier)
        return self._df.loc[mask].reset_index(drop=True)

    def get_target_user(self, identifier: str,) -> pd.DataFrame:
        """Return a single-row DataFrame for a sanitized identifier, or an empty DataFrame."""
        mask = self._df["identifier"].apply(sanitize_owner_identifier).eq(identifier.strip().lower())
        return self._df.loc[mask].reset_index(drop=True)
    
    def add_user(self, identifier: str, hashed_password: str,role: str, onpremisessamaccountname: str = None) -> None:
        """Add a new user.  Raises :class:`ValueError` if the identifier already exists."""
        if bool(self._row_index(identifier).any()):
            raise ValueError(f"User already exists: {identifier}")
        new_row = pd.DataFrame(
            [{"identifier": identifier.strip(), "hashed_password": hashed_password, "role": role, "onpremisessamaccountname": onpremisessamaccountname, "settings": {}}]
        )
        self._df = pd.concat([self._df, new_row], ignore_index=True)
        self._save()
        logger.debug("Added user: %s", identifier)

    def delete_user(self, identifier: str) -> None:
        """Remove the user identified by *identifier*.  No-op if not found."""
        keep: "pd.Series[bool]" = ~self._row_index(identifier)  # type: ignore[assignment]
        self._df = self._df.loc[keep].reset_index(drop=True)
        self._save()
        logger.debug("Deleted user: %s", identifier)

    def update_user_password(self, identifier: str, hashed_password: str) -> None:
        """Replace the stored hashed password for *identifier*."""
        mask = self._row_index(identifier)
        if not bool(mask.any()):
            raise ValueError(f"User not found: {identifier}")
        self._df.loc[mask, "hashed_password"] = hashed_password
        self._save()
        logger.debug("Updated password for user: %s", identifier)

    def update_user_role(self, identifier: str, role: str) -> None:
        """Replace the stored role for *identifier*."""
        mask = self._row_index(identifier)
        if not bool(mask.any()):
            raise ValueError(f"User not found: {identifier}")
        self._df.loc[mask, "role"] = role
        self._save()
        logger.debug("Updated role for user: %s", identifier)

    def update_user_onpremisessamaccountname(self, identifier: str, onpremisessamaccountname: str) -> None:
        """Replace the stored onpremisessamaccountname for *identifier*."""
        mask = self._row_index(identifier)
        if not bool(mask.any()):
            raise ValueError(f"User not found: {identifier}")
        self._df.loc[mask, "onpremisessamaccountname"] = onpremisessamaccountname
        self._save()
        logger.debug("Updated onpremisessamaccountname for user: %s", identifier)

    def get_users(self) -> pd.DataFrame:
        """Return all users (columns: identifier, hashed_password, role, settings)."""
        return self._df.reset_index(drop=True)

    # user individual setting is stored as a dict in the "settings" column; 
    # this method returns them as a DataFrame of key-value pairs for convenience

    def get_user_setting(self, identifier: str, key: str) -> Optional[str]:
        """Return the value for *key* in the user's settings, or ``None``."""
        mask = self._row_index(identifier)
        if not bool(mask.any()):
            return None
        idx = self._df.index[mask][0]
        raw = self._df.at[idx, "settings"]
        settings: dict[str, Any] = cast(dict, raw) if isinstance(raw, dict) else {}
        return settings.get(key)

    def add_user_setting(self, identifier: str, key: str, value: str) -> Optional[str]:
        """Add or overwrite *key* in the user's settings dict.

        Returns the previous value for *key*, or ``None`` if it was absent.
        """
        mask = self._row_index(identifier)
        if not bool(mask.any()):
            raise ValueError(f"User not found: {identifier}")
        idx = self._df.index[mask][0]
        raw = self._df.at[idx, "settings"]
        settings: dict[str, Any] = cast(dict, raw) if isinstance(raw, dict) else {}
        previous = settings.get(key)
        settings[key] = value
        self._df.loc[mask, "settings"] = [settings]  # type: ignore[call-overload]
        self._save()
        return previous

    def delete_user_setting(self, identifier: str, key: str) -> None:
        """Remove *key* from the user's settings dict.  No-op if absent."""
        mask = self._row_index(identifier)
        if not bool(mask.any()):
            raise ValueError(f"User not found: {identifier}")
        idx = self._df.index[mask][0]
        raw = self._df.at[idx, "settings"]
        settings: dict[str, Any] = cast(dict, raw) if isinstance(raw, dict) else {}
        settings.pop(key, None)
        self._df.loc[mask, "settings"] = [settings]  # type: ignore[call-overload]
        self._save()

    # user settings are stored as a dict in the "settings" column

    def get_user_settings(self, identifier: str) -> dict[str, str]:
        """Return all settings for *identifier* as a plain dict."""
        mask = self._row_index(identifier)
        if not bool(mask.any()):
            return {}
        idx = self._df.index[mask][0]
        raw = self._df.at[idx, "settings"]
        settings: dict[str, Any] = cast(dict, raw) if isinstance(raw, dict) else {}
        return {str(key): str(value) for key, value in settings.items()}

    def update_user_settings(self, identifier: str, settings: dict[str, str]) -> dict[str, str]:
        """Merge *settings* into the stored settings for *identifier* and return them.

        Only persists when at least one incoming key differs from the current
        on-disk value.
        """
        raw = self._load_records()
        self._df = self._normalize_dataframe(raw)
        mask = self._row_index(identifier)
        if not bool(mask.any()):
            raise ValueError(f"User not found: {identifier}")

        idx = self._df.index[mask][0]
        raw_settings = self._df.at[idx, "settings"]
        current_settings: dict[str, Any] = dict(raw_settings) if isinstance(raw_settings, dict) else {}
        updated_settings = dict(current_settings)

        has_changes = False
        for key, value in settings.items():
            if updated_settings.get(key) != value:
                updated_settings[key] = value
                has_changes = True

        if has_changes:
            self._df.loc[mask, "settings"] = [updated_settings]  # type: ignore[call-overload]
            self._save()

        return self.get_user_settings(identifier)

    def delete_user_settings(self, identifier: str) -> None:
        """Remove all settings for *identifier*."""
        mask = self._row_index(identifier)
        if not bool(mask.any()):
            raise ValueError(f"User not found: {identifier}")
        self._df.loc[mask, "settings"] = [{}]  # type: ignore[call-overload]
        self._save()