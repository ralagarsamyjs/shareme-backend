import fcntl
import json
import logging
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.datastore.feedback.database_interface import FeedbackDBProxyInterface

logger = logging.getLogger(__name__)

_COLUMNS = ["feedback_id", "owner_identifier", "message", "created_at"]


class JSONFeedbackDatabase(FeedbackDBProxyInterface):
    """Concrete feedback datastore backed by a JSON file."""

    def connect(self, source: str) -> None:
        self._source = str(Path(source))
        source_path = Path(self._source)
        source_path.parent.mkdir(parents=True, exist_ok=True)
        source_path.touch(exist_ok=True)
        self._lock_source = f"{self._source}.lock"
        Path(self._lock_source).touch(exist_ok=True)

        # Initialize an empty file as a valid JSON list. Existing non-empty
        # files are validated by _load_records so malformed data is not hidden.
        with self._locked(exclusive=True):
            if not source_path.read_text(encoding="utf-8").strip():
                self._write_records_sync([])
            else:
                self._load_records_sync()
        logger.info("Loaded feedback datastore from %s", self._source)

    @contextmanager
    def _locked(self, exclusive: bool = False):
        """Lock a stable sidecar file shared by all writers/readers."""
        with open(self._lock_source, "a+", encoding="utf-8") as handle:
            fcntl.flock(
                handle.fileno(),
                fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH,
            )
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _load_records_sync(self) -> List[Dict[str, Any]]:
        with open(self._source, "r", encoding="utf-8") as handle:
            raw_text = handle.read()
        if not raw_text.strip():
            return []
        records = json.loads(raw_text)
        if not isinstance(records, list):
            raise ValueError(f"Feedback JSON must contain a list: {self._source}")
        if any(not isinstance(record, dict) for record in records):
            raise ValueError(f"Every feedback record must be a JSON object: {self._source}")
        return records

    def _write_records_sync(self, records: List[Dict[str, Any]]) -> None:
        directory = os.path.dirname(os.path.abspath(self._source))
        fd, temp_path = tempfile.mkstemp(prefix="feedback-", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(records, handle, indent=2, ensure_ascii=False, default=str)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, self._source)
        except BaseException:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise

    def create_feedback(self, feedback: Dict[str, Any]) -> None:
        missing = [field for field in _COLUMNS if field not in feedback]
        if missing:
            raise ValueError(f"Missing required feedback field(s): {', '.join(missing)}")
        feedback_id = str(feedback["feedback_id"]).strip()
        if not feedback_id:
            raise ValueError("feedback_id cannot be empty")

        with self._locked(exclusive=True):
            records = self._load_records_sync()
            if any(str(record.get("feedback_id")) == feedback_id for record in records):
                raise ValueError(f"Feedback already exists: {feedback_id}")
            records.append({field: feedback.get(field) for field in _COLUMNS})
            self._write_records_sync(records)
        logger.info("Created feedback record %s", feedback_id)

    def get_feedback(self, feedback_id: str) -> Optional[Dict[str, Any]]:
        with self._locked(exclusive=False):
            records = self._load_records_sync()
        for record in records:
            if str(record.get("feedback_id")) == feedback_id:
                return record
        return None

    def delete_feedback(self, feedback_id: str) -> bool:
        with self._locked(exclusive=True):
            records = self._load_records_sync()
            remaining = [
                record for record in records
                if str(record.get("feedback_id")) != feedback_id
            ]
            deleted = len(remaining) != len(records)
            if deleted:
                self._write_records_sync(remaining)
        if deleted:
            logger.info("Deleted feedback record %s", feedback_id)
        else:
            logger.info("Feedback record not found for deletion: %s", feedback_id)
        return deleted

    def list_feedback(self) -> List[Dict[str, Any]]:
        with self._locked(exclusive=False):
            records = self._load_records_sync()
        # Most recent entries first. Missing timestamps sort to the bottom.
        return sorted(
            records,
            key=lambda record: str(record.get("created_at") or ""),
            reverse=True,
        )