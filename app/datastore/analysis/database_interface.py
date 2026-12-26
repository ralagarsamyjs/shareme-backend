from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional


class DBProxyInterface(ABC):
    """Interface for an analysis-task datastore.

    Each analysis is a plain dict whose shape matches the analysis record created in
    ``aiassitant_analyzer``.  The ``task_id`` field is the primary key.
    """

    @abstractmethod
    def connect(self, source: str) -> None:
        """Open / initialise the backing store at *source*."""

    # ------------------------------------------------------------------
    # Analysis CRUD
    # ------------------------------------------------------------------

    @abstractmethod
    def create_analysis(self, analysis: Dict[str, Any]) -> None:
        """Persist a new analysis record.  Raises ValueError if task_id already exists."""

    @abstractmethod
    def get_analysis(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Return the analysis dict for *task_id*, or None if not found."""

    @abstractmethod
    def get_analysis_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Return only lightweight status columns for *task_id* (no result blob)."""

    @abstractmethod
    def update_analysis(self, task_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Merge *updates* into the stored analysis and return the updated record.
        Returns None if *task_id* does not exist.
        """

    @abstractmethod
    def delete_analysis(self, task_id: str) -> None:
        """Remove the analysis record.  No-op if not found."""

    @abstractmethod
    def list_analyses(self) -> List[Dict[str, Any]]:
        """Return all analysis records as a list of dicts."""