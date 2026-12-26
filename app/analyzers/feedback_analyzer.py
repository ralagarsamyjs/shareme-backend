from __future__ import annotations

import threading
from typing import Any, Dict, Optional
from pathlib import Path
from app.config import get_settings

from app.datastore.feedback.database_proxy import feedback_get_instance, feedback_create, feedback_get, feedback_delete, feedback_list


import logging
logger = logging.getLogger(__name__)


class FeedbackAnalyzer:

    def __init__(self) -> None:
        settings = get_settings()

        self.feedback_db_name = settings.app_feedback_db_name
        self.feedback_db_path = Path(settings.app_feedback_db_path)

        self.feedback_db = feedback_get_instance(
                              source_type='json',
                              feedback_db_name=self.feedback_db_name,
                              feedback_db_path=self.feedback_db_path
                              ) 

    def add_feedback(self, feedback_data: Dict[str, Any]) -> None:
        logger.info("Adding feedback of the user: %s", feedback_data.get("owner_identifier"))
        feedback_create(self.feedback_db, feedback_data) 

    def get_feedback(self, feedback_id: str) -> Optional[Dict[str, Any]]:
        logger.info("Retrieving feedback with ID: %s", feedback_id)
        return feedback_get(self.feedback_db, feedback_id)

    def delete_feedback(self, feedback_id: str) -> None:
        logger.info("Deleting feedback with ID: %s", feedback_id)
        feedback_delete(self.feedback_db, feedback_id)
        logger.info("Feedback with ID: %s has been deleted", feedback_id) 

    def list_feedback(self) -> list[Dict[str, Any]]:
        logger.info("Listing all feedback entries")
        return feedback_list(self.feedback_db)


_feedback_analyzer: Optional[FeedbackAnalyzer] = None
_init_lock = threading.Lock()

def get_feedback_analyzer() -> FeedbackAnalyzer:
    logger.info("Retrieving feedback analyzer instance")
    global _feedback_analyzer
    if _feedback_analyzer is None:
        with _init_lock:
            if _feedback_analyzer is None:
                _feedback_analyzer = FeedbackAnalyzer()
    return _feedback_analyzer