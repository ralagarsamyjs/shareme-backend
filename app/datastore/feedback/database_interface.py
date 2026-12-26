from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional


class FeedbackDBProxyInterface(ABC):
    """Interface for the feedback datastore.

    Each feedback record is a plain dictionary whose ``feedback_id`` is the
    primary key.
    """

    @abstractmethod
    def connect(self, source: str) -> None:
        """Open or initialize the backing store at *source*."""

    @abstractmethod
    def create_feedback(self, feedback: Dict[str, Any]) -> None:
        """Persist a feedback record; raise ValueError for a duplicate ID."""

    @abstractmethod
    def get_feedback(self, feedback_id: str) -> Optional[Dict[str, Any]]:
        """Return a feedback record, or None if it does not exist."""

    @abstractmethod
    def delete_feedback(self, feedback_id: str) -> bool:
        """Delete a feedback record; return True if a record was removed."""

    @abstractmethod
    def list_feedback(self) -> List[Dict[str, Any]]:
        """Return all feedback records."""