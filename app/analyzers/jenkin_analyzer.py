# app/analyzers/jenkin_analyzer.py
from typing import Optional, Any, Dict
from pathlib import Path

# models
from app.models.user import userInfo
from app.utils.user_helpers import owner_identifier_from_user, require_owner_identifier_from_user

# downloader functions
from app.core.rdkjenkins.downloader import (
    portal_downloader_download_rootfs, 
    portal_downloader_download_rootfs_manifest
)
from app.workers.rootfs_worker import (
    rootfs_worker_download_cancel,
    rootfs_worker_download_delete,
    rootfs_worker_download_start,
    rootfs_worker_download_status,
)
from app.workers.jenkins_worker import (
    jenkins_worker_download_rootfs_manifest_cancel,
    jenkins_worker_download_rootfs_manifest_delete,
    jenkins_worker_download_rootfs_manifest_start,
    jenkins_worker_download_rootfs_manifest_status,
)

# logger
import logging
logger = logging.getLogger(__name__)


async def jenkins_analyzer_download_rootfs(
    rdktype: str,
    imagename: str,
    current_user: Optional[userInfo]
)-> Dict[str, Any] | None:
    result = portal_downloader_download_rootfs(
        rdktype=rdktype,
        imagename=imagename,
        current_user=current_user,
        coordination_owner=owner_identifier_from_user(current_user),
    )
    if result is None:
        logger.warning(f"No rootfs found for rdktype={rdktype}, imagename={imagename}")
        return None
    rootfs_file_name = Path(result).name if result else None
    rootfs_path = Path(result).parent if result else None
    return {
        "status": "success",
        "message": "Rootfs downloaded successfully",
        "rootfs_file": rootfs_file_name,
        "rootfs_path": rootfs_path,
    }


async def jenkins_analyzer_download_rootfs_start(
    rdktype: str,
    imagename: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to start a rootfs download task.")
    result = rootfs_worker_download_start(
        rdktype=rdktype,
        imagename=imagename,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id")),
    }


async def jenkins_analyzer_download_rootfs_status(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to check rootfs download status.")
    result = rootfs_worker_download_status(task_id=task_id, owner_identifier=require_owner_identifier_from_user(current_user))
    rootfs_path = result.get("rootfs_path")
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "rootfs_file": result.get("rootfs_file"),
        "rootfs_path": Path(rootfs_path) if rootfs_path else None,
        "error": result.get("error"),
    }


async def jenkins_analyzer_download_rootfs_cancel(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to cancel a rootfs download task.")
    result = rootfs_worker_download_cancel(task_id=task_id, owner_identifier=require_owner_identifier_from_user(current_user))
    return {
        "status": str(result.get("status") or "canceled"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "error": result.get("error"),
    }


async def jenkins_analyzer_download_rootfs_delete(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to delete a rootfs download task.")
    result = rootfs_worker_download_delete(task_id=task_id, owner_identifier=require_owner_identifier_from_user(current_user))
    return {
        "status": str(result.get("status") or "deleted"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "error": result.get("error"),
    }


async def jenkins_analyzer_download_rootfs_manifest(
    rdktype: str,
    imagename: str,
    current_user: Optional[userInfo]
)-> Dict[str, Any] | None:
    result = portal_downloader_download_rootfs_manifest(
        rdktype=rdktype,
        imagename=imagename,
        current_user=current_user,
        coordination_owner=owner_identifier_from_user(current_user),
    )

    if result is None:
        logger.warning(f"No rootfs manifest found for rdktype={rdktype}, imagename={imagename}")
        return None
    
    rootfs_manifest_file_name = Path(result).name if result else None
    rootfs_manifest_path = Path(result).parent if result else None
    return {
        "status": "success",
        "message": "Rootfs manifest downloaded successfully",
        "rootfs_manifest_file": rootfs_manifest_file_name,
        "rootfs_manifest_path": rootfs_manifest_path,
    }


async def jenkins_analyzer_download_rootfs_manifest_start(
    rdktype: str,
    imagename: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to start a rootfs manifest download task.")
    result = jenkins_worker_download_rootfs_manifest_start(
        rdktype=rdktype,
        imagename=imagename,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id")),
    }


async def jenkins_analyzer_download_rootfs_manifest_status(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to check rootfs manifest download status.")
    result = jenkins_worker_download_rootfs_manifest_status(task_id=task_id, owner_identifier=require_owner_identifier_from_user(current_user))
    rootfs_manifest_path = result.get("rootfs_path") or result.get("rootfs_manifest_path")
    rootfs_manifest_file = result.get("rootfs_file") or result.get("rootfs_manifest_file")
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "progress": result.get("progress", 0),
        "rootfs_manifest_file": rootfs_manifest_file,
        "rootfs_manifest_path": Path(rootfs_manifest_path) if rootfs_manifest_path else None,
        "error": result.get("error"),
    }


async def jenkins_analyzer_download_rootfs_manifest_cancel(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to cancel a rootfs manifest download task.")
    result = jenkins_worker_download_rootfs_manifest_cancel(task_id=task_id, owner_identifier=require_owner_identifier_from_user(current_user))
    return {
        "status": str(result.get("status") or "canceled"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "error": result.get("error"),
    }


async def jenkins_analyzer_download_rootfs_manifest_delete(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to delete a rootfs manifest download task.")
    result = jenkins_worker_download_rootfs_manifest_delete(task_id=task_id, owner_identifier=require_owner_identifier_from_user(current_user))
    return {
        "status": str(result.get("status") or "deleted"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "error": result.get("error"),
    }