import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.datastore.feedback.database_interface import FeedbackDBProxyInterface
from app.datastore.feedback.database_json import JSONFeedbackDatabase

logger = logging.getLogger(__name__)


def feedback_get_instance(source_type: str, feedback_db_name: str, feedback_db_path: Path) -> FeedbackDBProxyInterface:
    """Create and connect the configured feedback datastore instance."""
    feedback_db_file = feedback_db_path / feedback_db_name
    feedback_db_path.mkdir(parents=True, exist_ok=True)
    feedback_db_file.touch(exist_ok=True)

    if source_type == "json":
        instance = JSONFeedbackDatabase()
        instance.connect(str(feedback_db_file))
    else:
        raise ValueError(f"Unsupported feedback source type: {source_type}")
    return instance


def feedback_create(db_instance: FeedbackDBProxyInterface, feedback: Dict[str, Any]) -> None:
    logger.info("Proxy create_feedback called for feedback_id: %s", feedback.get("feedback_id"))
    db_instance.create_feedback(feedback)


def feedback_get(db_instance: FeedbackDBProxyInterface, feedback_id: str) -> Optional[Dict[str, Any]]:
    logger.info("Proxy get_feedback called for feedback_id: %s", feedback_id)
    return db_instance.get_feedback(feedback_id)


def feedback_delete(db_instance: FeedbackDBProxyInterface, feedback_id: str) -> bool:
    logger.info("Proxy delete_feedback called for feedback_id: %s", feedback_id)
    return db_instance.delete_feedback(feedback_id)


def feedback_list(db_instance: FeedbackDBProxyInterface) -> List[Dict[str, Any]]:
    logger.info("Proxy list_feedback called")
    return db_instance.list_feedback()
