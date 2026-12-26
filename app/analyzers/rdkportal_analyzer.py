# app/analyzers/rdkportal_analyzer.py
from typing import Optional, Any, Dict
# models
from app.models.user import userInfo
from app.models.rdkportal import (
    rdkportalGetImageMetadataResponse,
    rdkportalDownloadManifestStartResponse,
    rdkportalDownloadManifestStatusResponse,
    rdkportalDownloadRootfsStartResponse,
    rdkportalDownloadRootfsStatusResponse,
)
from fastapi import UploadFile
from app.core.rdkportal.downloader import (
    portal_downloader_get_image_metadata,
    portal_downloader_upload_rootfs,
    portal_downloader_upload_rootfsmanifest,
    portal_downloader_resolve_rootfs_destination,
    portal_downloader_rootfsmanifest_details_resource,
    portal_downloader_rootfsmanifest_override,
)
from app.utils.user_helpers import require_owner_identifier_from_user
from app.workers.rdkportal_worker import (
    rdkportal_worker_download_manifest_start,
    rdkportal_worker_download_manifest_status,
    rdkportal_worker_download_manifest_cancel,
    rdkportal_worker_download_manifest_delete,
    rdkportal_worker_download_rootfs_start,
    rdkportal_worker_download_rootfs_status,
    rdkportal_worker_download_rootfs_cancel,
    rdkportal_worker_download_rootfs_delete,
)

import logging
logger = logging.getLogger(__name__)


_STREAM_CHUNK_SIZE = 1024 * 1024  # 1 MiB


async def rdkportal_analyzer_upload_rootfs_stream(
    identifier: str,
    filename: str,
    file: UploadFile,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    """Write an uploaded rootfs archive to disk in 1 MiB chunks to avoid
    buffering the entire file content in process memory."""
    if current_user is None:
        raise PermissionError("Authenticated user is required to upload a rootfs file.")
    logger.info("Received rootfs stream upload: identifier=%s, filename=%s", identifier, filename)

    dest_info = portal_downloader_resolve_rootfs_destination(filename)
    output_file = dest_info["output_file"]

    if dest_info["skip"]:
        logger.info("Rootfs already valid at %s – skipping write", output_file)
        return {
            "status": "success",
            "message": dest_info["message"],
            "rootfs_file": output_file.name,
        }

    try:
        with open(output_file, "wb") as out:
            while True:
                chunk = await file.read(_STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                out.write(chunk)
        logger.info("Successfully saved rootfs stream to: %s", output_file)
        return {
            "status": "success",
            "message": f"Rootfs file '{filename}' uploaded successfully.",
            "rootfs_file": output_file.name,
        }
    except Exception as exc:
        logger.error("Failed to save rootfs stream: %s", exc)
        output_file.unlink(missing_ok=True)
        raise


async def rdkportal_analyzer_upload_rootfs(
    identifier: str,
    filename: str,
    content: bytes,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to upload a rootfs file.")
    logger.info(f"Received rootfs upload: identifier={identifier}, filename={filename}")

    result = portal_downloader_upload_rootfs(
        identifier=identifier,
        filename=filename,
        content=content,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    if result.get("status") != "success":
        logger.error(f"Failed to upload rootfs file: {result.get('message')}")
        raise Exception(f"Rootfs upload failed: {result.get('message')}")

    return {
        "status": "success",
        "message": f"Rootfs file '{filename}' uploaded successfully with identifier '{identifier}'.",
        "rootfs_file": filename,
    }


async def rdkportal_analyzer_get_image_metadata(
    rdktype: str,
    imagename: str,
) -> Optional[rdkportalGetImageMetadataResponse]:
    
    # find the debug rootfs in Jenkins for the given parameters
    logger.info(f"rdkportal_analyzer_get_image_metadata called with rdktype={rdktype}, imagename={imagename}")
    results = portal_downloader_get_image_metadata(
        rdktype=rdktype,
        imagename=imagename,
    )
    if results is None:
        logger.info(f"No metadata found for rdktype={rdktype}, imagename={imagename}")
        return None
    logger.info(f"rdkportal_analyzer_get_image_metadata results: {results}")
    return rdkportalGetImageMetadataResponse.model_validate(results)


async def rdkportal_analyzer_rootfsmanifest_details(
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to get rootfs manifest details.")
    result = portal_downloader_rootfsmanifest_details_resource()

    return {
        "status": "success",
        "message": "Rootfs manifest resource details resolved successfully",
        "rootfs_manifest_file": result.get("rootfs_manifest_file"),
    }


async def rdkportal_analyzer_rootfsmanifest_override(
    image_name: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to override rootfs manifest.")

    result = portal_downloader_rootfsmanifest_override(image_name)
    return {
        "status": "success",
        "message": "Rootfs manifest override copied successfully",
        "updated_rootfs_manifest_file": result.get("updated_rootfs_manifest_file"),
        "source_rootfs_manifest_file": result.get("source_rootfs_manifest_file"),
    }


async def rdkportal_analyzer_download_rootfsmanifest_start(
    rdktype: str,
    imagename: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to start a manifest download task.")
    result = rdkportal_worker_download_manifest_start(
        rdktype=rdktype,
        imagename=imagename,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id")),
    }


async def rdkportal_analyzer_download_rootfsmanifest_status(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to check manifest download status.")
    result = rdkportal_worker_download_manifest_status(
        task_id=task_id,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "progress": result.get("progress", 0),
        "rootfs_manifest_file": result.get("rootfs_manifest_file"),
        "error": result.get("error"),
    }


async def rdkportal_analyzer_download_rootfsmanifest_cancel(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to cancel a manifest download task.")
    result = rdkportal_worker_download_manifest_cancel(
        task_id=task_id,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    return {
        "status": str(result.get("status") or "canceled"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "error": result.get("error"),
    }


async def rdkportal_analyzer_download_rootfsmanifest_delete(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to delete a manifest download task.")
    result = rdkportal_worker_download_manifest_delete(
        task_id=task_id,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    return {
        "status": str(result.get("status") or "deleted"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "error": result.get("error"),
    }


async def rdkportal_analyzer_download_rootfs_start(
    rdktype: str,
    imagename: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to start a rootfs download task.")
    result = rdkportal_worker_download_rootfs_start(
        rdktype=rdktype,
        imagename=imagename,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id")),
    }


async def rdkportal_analyzer_download_rootfs_status(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to check rootfs download status.")
    result = rdkportal_worker_download_rootfs_status(
        task_id=task_id,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    logger.info(f"rdkportal_analyzer_download_rootfs_status for task_id={task_id} returned: {result}")
    return {
        "status": str(result.get("status") or "pending"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "progress": result.get("progress", 0),
        "rootfs_file": result.get("rootfs_file"),
        "error": result.get("error"),
    }


async def rdkportal_analyzer_download_rootfs_cancel(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to cancel a rootfs download task.")
    result = rdkportal_worker_download_rootfs_cancel(
        task_id=task_id,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    return {
        "status": str(result.get("status") or "canceled"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "error": result.get("error"),
    }


async def rdkportal_analyzer_download_rootfs_delete(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to delete a rootfs download task.")
    result = rdkportal_worker_download_rootfs_delete(
        task_id=task_id,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    return {
        "status": str(result.get("status") or "deleted"),
        "message": result.get("message"),
        "task_id": str(result.get("task_id") or task_id),
        "error": result.get("error"),
    }    


async def rdkportal_analyzer_upload_rootfsmanifest(
    identifier: str,
    filename: str,
    content: bytes,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    """Upload a rootfs manifest file from the user's desktop."""
    if current_user is None:
        raise PermissionError("Authenticated user is required to upload a rootfs manifest file.")
    logger.info(f"Received rootfs manifest upload: identifier={identifier}, filename={filename}")

    result = portal_downloader_upload_rootfsmanifest(
        identifier=identifier,
        filename=filename,
        content=content,
        owner_identifier=require_owner_identifier_from_user(current_user),
    )
    
    if result.get("status") != "success":
        logger.error(f"Failed to upload rootfs manifest file: {result.get('message')}")
        raise Exception(f"Rootfs manifest upload failed: {result.get('message')}")

    return {
        "status": "success",
        "message": f"Rootfs manifest file '{filename}' uploaded successfully with identifier '{identifier}'.",
        "rootfs_manifest_file": result.get("rootfs_manifest_file", filename),
    }
