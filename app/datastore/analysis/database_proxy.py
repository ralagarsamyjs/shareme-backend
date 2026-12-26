import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.datastore.analysis.database_interface import DBProxyInterface
from app.datastore.analysis.database_json import JSONDatabase

import logging
logger = logging.getLogger(__name__)


def database_get_analysis_instance(
        source_type: str,
        analysis_db_name: str,
        analysis_db_path: Path) -> DBProxyInterface:
    analysis_db_file = analysis_db_path / analysis_db_name
    if not analysis_db_file.exists():
        os.makedirs(analysis_db_path, exist_ok=True)
        analysis_db_file.touch()

    if source_type == "json":
        db_instance = JSONDatabase()
        db_instance.connect(str(analysis_db_file))
    else:
        raise ValueError(f"Unsupported source type: {source_type}")
    return db_instance


# ------------------------------------------------------------------
# Task operations
# ------------------------------------------------------------------

def database_create_analysis(db_instance: DBProxyInterface, analysis: Dict[str, Any]) -> None:
    logger.info("Proxy create_analysis called for task_id: %s", analysis.get("task_id"))
    db_instance.create_analysis(analysis)


def database_get_analysis(
    db_instance: DBProxyInterface, task_id: str
) -> Optional[Dict[str, Any]]:
    logger.info("Proxy get_analysis called for task_id: %s", task_id)
    analysis_data = db_instance.get_analysis(task_id)
    logger.debug("Proxy get_analysis result for task_id %s: %s", task_id, analysis_data)
    return analysis_data

def database_update_analysis(
    db_instance: DBProxyInterface,
    task_id: str,
    updates: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    logger.info("Proxy update_analysis called for task_id: %s", task_id)
    result = db_instance.update_analysis(task_id, updates)
    logger.debug("Proxy update_analysis result for task_id %s: %s", task_id, result)
    return result


def database_delete_analysis(db_instance: DBProxyInterface, task_id: str) -> None:
    logger.info("Proxy delete_analysis called for task_id: %s", task_id)
    db_instance.delete_analysis(task_id)


def database_list_analyses(db_instance: DBProxyInterface) -> List[Dict[str, Any]]:
    logger.info("Proxy list_analyses called")
    return db_instance.list_analyses()