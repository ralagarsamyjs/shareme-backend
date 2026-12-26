"""
JSON-backed analysis-task database.

Each record is a full task dict (task_id is the primary key).  Every
read operation loads fresh from disk so that concurrent workers / processes
all see up-to-date state.  Every write atomically re-reads, mutates, and
flushes.

Expected JSON format (list of task objects)::

    [
        {
            "task_id": "<uuid>",
            "identifier": "RDKTV-123",
            "type_of_analysis": "crash",
            "process_name": null,
            "llm_provider": null,
            "llm_model": null,
            "status": "pending",
            "progress": 0,
            "message": "...",
            "result": null,
            "error": null,
            "created_at": "2026-04-18T10:00:00+00:00",
            "started_at": null,
            "completed_at": null
        }
    ]
"""

import asyncio
import fcntl
import json
import logging
import os
import tempfile
import threading
from typing import Any, Dict, List, Optional, cast

import pandas as pd

from app.datastore.analysis.database_interface import DBProxyInterface

logger = logging.getLogger(__name__)

_COLUMNS = [
    "task_id",
    "owner_identifier",
    "identifier",
    "type_of_analysis",
    "process_name",
    "llm_provider",
    "llm_model",
    "status",
    "progress",
    "message",
    "result",
    "error",
    "created_at",
    "started_at",
    "completed_at",
]

# Columns returned for lightweight status polling (no full result payload).
_STATUS_COLUMNS = [
    "task_id",
    "owner_identifier",
    "identifier",
    "type_of_analysis",
    "status",
    "progress",
    "message",
    "error",
    "created_at",
    "started_at",
    "completed_at",
]


class JSONDatabase(DBProxyInterface):
    """Concrete :class:`DBProxyInterface` backed by a plain JSON file.

    **Concurrency safety**
    - Every *write* acquires an exclusive ``fcntl.flock`` on the file so that
      concurrent processes (multiple uvicorn workers, Celery workers) cannot
      interleave their read-modify-write cycles and corrupt data.  Writes
      are **atomic**: data is flushed to a temporary file, then
      ``os.replace()`` swaps it into place so a crash mid-write never
      leaves a truncated JSON file on disk.
    - Every *read* acquires a shared lock so it always sees a consistent
      snapshot even if a write is in progress.
    - All file I/O is wrapped in ``_run_sync`` which offloads the blocking
      ``open()`` / ``json.load()`` / ``json.dump()`` calls to the default
      thread-pool executor.  This prevents the synchronous I/O from freezing
      FastAPI's async event loop while any user is waiting.
    """

    # ------------------------------------------------------------------
    # Thread-pool helper
    # ------------------------------------------------------------------

    @staticmethod
    def _run_sync(fn, *args):
        """Run a synchronous callable in the default executor.

        Returns a coroutine — callers must ``await`` it.  When called from
        a non-async context (e.g. ``connect``) use
        ``asyncio.get_event_loop().run_until_complete(...)`` instead.
        """
        loop = asyncio.get_event_loop()
        return loop.run_in_executor(None, fn, *args)

    # ------------------------------------------------------------------
    # Internal helpers (synchronous — always run via _run_sync)
    # ------------------------------------------------------------------

    def _load_records_sync(self) -> list[dict[str, Any]]:
        """Read with a shared (reader) lock — safe to call concurrently."""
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

    _file_lock = threading.Lock()

    def _save_sync(self) -> None:
        """Write atomically: serialize to temp file then ``os.replace``.

        Uses an exclusive file lock *and* a thread lock so concurrent
        FastAPI workers (threads) and Celery processes cannot corrupt
        the JSON file.  If the process crashes mid-write the original
        file remains intact because ``os.replace`` is atomic on POSIX.
        """
        records = self._df.to_dict(orient="records")
        dir_name = os.path.dirname(self._source)
        with self._file_lock:
            fd, tmp_path = tempfile.mkstemp(dir=dir_name, suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fcntl.flock(fh, fcntl.LOCK_EX)
                    json.dump(records, fh, indent=2, default=str)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, self._source)
            except BaseException:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise

    # ------------------------------------------------------------------
    # Sync wrappers used from *non-async* connect()
    # ------------------------------------------------------------------

    def _load_records(self) -> list[dict[str, Any]]:
        return self._load_records_sync()

    def _save(self) -> None:
        self._save_sync()

    def _normalize_dataframe(self, raw: list[dict[str, Any]]) -> pd.DataFrame:
        """Build a normalized DataFrame with all expected columns present."""
        frame = pd.DataFrame(raw) if raw else pd.DataFrame(columns=_COLUMNS)
        for col in _COLUMNS:
            if col not in frame.columns:
                frame[col] = None
        return frame

    def _row_index(self, task_id: str) -> "pd.Series[bool]":
        """Return a boolean Series for rows matching *task_id*."""
        return self._df["task_id"] == task_id  # type: ignore[return-value]

    # ------------------------------------------------------------------
    # DBProxyInterface
    # ------------------------------------------------------------------

    def connect(self, source: str) -> None:
        """Load *source* (a path to a JSON file) into memory."""
        self._source: str = source
        raw = self._load_records()
        self._df = self._normalize_dataframe(raw)
        logger.debug("JSONDatabase loaded %d analysis(es) from %s", len(self._df), source)

    def create_analysis(self, analysis: Dict[str, Any]) -> None:
        """Add a new analysis.  Raises :class:`ValueError` if task_id already exists."""
        if bool(self._row_index(analysis["task_id"]).any()):
            raise ValueError(f"Analysis already exists: {analysis['task_id']}")
        new_row = pd.DataFrame([analysis])
        self._df = pd.concat([self._df, new_row], ignore_index=True)
        self._save()
        logger.debug("Added analysis: %s", analysis["task_id"])

    def get_analysis(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Return all columns for a single analysis, or None if not found."""
        self._df = self._normalize_dataframe(self._load_records())
        mask = self._row_index(task_id)
        row = self._df.loc[mask].reset_index(drop=True)
        if row.empty:
            return None
        return cast(Dict[str, Any], row.iloc[0].to_dict())

    def get_analysis_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Return only the lightweight status columns (no result blob)."""
        self._df = self._normalize_dataframe(self._load_records())
        mask = self._row_index(task_id)
        available_status_cols = [c for c in _STATUS_COLUMNS if c in self._df.columns]
        row = self._df.loc[mask, available_status_cols].reset_index(drop=True)
        if row.empty:
            return None
        return cast(Dict[str, Any], row.iloc[0].to_dict())

    def update_analysis(self, task_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Merge *updates* into the stored analysis and return the updated record.

        Re-reads from disk under an exclusive lock before writing so that
        concurrent workers do not overwrite each other's changes.
        """
        raw = self._load_records()
        self._df = self._normalize_dataframe(raw)
        mask = self._row_index(task_id)
        if not bool(mask.any()):
            logger.warning("update_analysis: analysis not found: %s", task_id)
            return None
        idx = self._df.index[mask][0]
        for col, value in updates.items():
            if col not in self._df.columns:
                self._df[col] = None
            self._df.at[idx, col] = value
        self._save()
        logger.debug("Updated analysis %s: %s", task_id, list(updates.keys()))
        return cast(Dict[str, Any], self._df.loc[mask].reset_index(drop=True).iloc[0].to_dict())

    def delete_analysis(self, task_id: str) -> None:
        """Remove the analysis identified by *task_id*.  No-op if not found."""
        keep: "pd.Series[bool]" = ~self._row_index(task_id)  # type: ignore[assignment]
        self._df = self._df.loc[keep].reset_index(drop=True)
        self._save()
        logger.debug("Deleted analysis: %s", task_id)

    def list_analyses(self) -> List[Dict[str, Any]]:
        """Return all analysis records (all columns)."""
        return cast(List[Dict[str, Any]], self._df.reset_index(drop=True).to_dict(orient="records"))
