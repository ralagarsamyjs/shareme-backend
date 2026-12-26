from typing import Any, List, Optional, Dict
from pathlib import Path

# models
from app.models.user import userInfo

# business logic
from app.workers.github_worker import (
    github_worker_download_sourcecode_start, 
    github_worker_download_sourcecode_status, 
    github_worker_download_sourcecode_cancel,
    github_worker_indexing_sourcecode_start,
    github_worker_indexing_sourcecode_status,
    github_worker_indexing_sourcecode_cancel
)

# logger
import logging

from app.utils.user_helpers import owner_identifier_from_user
logger = logging.getLogger(__name__)


async def github_analyzer_download_sourcecode_start(
    identifier: str, 
    components: List[str],
    rdktype: str,
    rootfs_manifest_file: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to start a GitHub download task.")
    
    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to check status.")
    
    logger.info(f"Starting GitHub download for identifier={identifier} and owner_identifier={owner_identifier}")
    result = github_worker_download_sourcecode_start(
        identifier=identifier,
        components=components,
        rdktype=rdktype,
        rootfs_manifest_file=rootfs_manifest_file,
        owner_identifier=owner_identifier,
    )
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id")),
    }


async def github_analyzer_download_sourcecode_status(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to check status.")
    
    owner_identifier = owner_identifier_from_user(current_user)

    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to check status.")
    
    logger.info(f"Checking GitHub download status for task_id={task_id} and owner_identifier={owner_identifier}")

    result = github_worker_download_sourcecode_status(
        task_id=task_id, 
        owner_identifier=owner_identifier
    )
    logger.info(f"GitHub download status for task_id={task_id}: {result}")

    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "progress": result.get("progress", 0)
    }

async def github_analyzer_download_sourcecode_cancel(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    
    if current_user is None:
        raise PermissionError("Authenticated user is required to cancel a task.")
    
    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to cancel a task.")
    
    result = github_worker_download_sourcecode_cancel(
        task_id=task_id, 
        owner_identifier=owner_identifier
    )
    return {
        "status": str(result.get("status") or "unknown"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
    }


async def github_analyzer_indexing_sourcecode_start(
    identifier: str,
    components: List[str],
    force_reindex: bool = False,
    current_user: Optional[userInfo] = None,
):
    if current_user is None:
        raise PermissionError("Authenticated user is required to start indexing.")
    
    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to start indexing.")
    
    logger.info(f"Starting GitHub indexing for identifier={identifier} and owner_identifier={owner_identifier}")
    result = github_worker_indexing_sourcecode_start(
        identifier=identifier,
        components=components,
        force_reindex=force_reindex,
        owner_identifier=owner_identifier,
    )
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id")),
    }


async def github_analyzer_indexing_sourcecode_status(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to check status.")
    
    owner_identifier = owner_identifier_from_user(current_user)

    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to check status.")
    
    logger.info(f"Checking GitHub indexing status for task_id={task_id} and owner_identifier={owner_identifier}")

    result = github_worker_indexing_sourcecode_status(
        task_id=task_id, 
        owner_identifier=owner_identifier
    )
    logger.info(f"GitHub indexing status for task_id={task_id}: {result}")

    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "progress": result.get("progress", 0)
    }

async def github_analyzer_indexing_sourcecode_cancel(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    
    if current_user is None:
        raise PermissionError("Authenticated user is required to cancel a task.")
    
    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to cancel a task.")
    
    result = github_worker_indexing_sourcecode_cancel(
        task_id=task_id, 
        owner_identifier=owner_identifier
    )
    return {
        "status": str(result.get("status") or "unknown"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
    }
