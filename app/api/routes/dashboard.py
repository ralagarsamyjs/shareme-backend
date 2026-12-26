from dataclasses import dataclass
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from datetime import datetime
import mimetypes
import errno
import os, shutil
import time
import gc
from pathlib import Path
import zipfile, tempfile, tarfile
from starlette.background import BackgroundTask
import json
import secrets
from pydantic import BaseModel

# models
from app.models.dashboard import (
    dashboardDeleteResponse,
    dashboardFileDetailsResponse,
    dashboardFileListResponse,
    dashboardQueryParams, 
    dashboardResponseItem, 
    dashboardResponse,
    adminIncidentItem,
    adminUserIncidents,
    adminIncidentsResponse,
    IncidentBundleRequest,
    IncidentBundleResponse,
)
from app.models.user import userInfo

# analyzers
from app.analyzers.user_analyzer import get_current_user,require_admin
from app.utils.user_helpers import owner_identifier_from_user
from app.utils.task_coordination import get_redis_client

# config
from app.config import get_settings
from app.utils.incident_paths import get_user_scoped_root,sanitize_owner_identifier

# logger
import logging
logger = logging.getLogger(__name__)
router = APIRouter(tags=["Dashboard"]) 

import re

DASHBOARD_EXPOSED_FILE_RULES = [
    {"relative_dir": ".", "file_name": "analysis*.md", "file_type": "analysis"},
    {"relative_dir": ".", "file_name": "prompt.md", "file_type": "prompt"},
    {"relative_dir": "minidumps/dumps/callstacks", "file_name": "*.stack.txt", "file_type": "callstack"},
    {"relative_dir": "jira", "file_name": "steps_to_reproduce.json", "file_type": "steps_to_reproduce"},
    {"relative_dir": "jira", "file_name": "summary.json", "file_type": "summary"},
    {"relative_dir": "logs", "file_name": "events*.txt", "file_type": "logs"},
    {"relative_dir": "logs", "file_name": "timebound.json", "file_type": "timebound"},
]

DOWNLOAD_TICKET_PREFIX = "clearticket:download"
DOWNLOAD_TICKET_TTL_SECONDS = 15*60


class DashboardDownloadTicketRequest(BaseModel):
    file_name: str


def dashboard_store_download_ticket(payload: dict) -> str:
    redis_client = get_redis_client()

    for _ in range(3):
        ticket = secrets.token_urlsafe(32)
        key = f"{DOWNLOAD_TICKET_PREFIX}:{ticket}"

        stored = redis_client.set(key, json.dumps(payload), ex=DOWNLOAD_TICKET_TTL_SECONDS, nx=True,)

        if stored:
            return ticket

    raise HTTPException(status_code=503, detail="Unable to create download ticket. Please retry.",)


def dashboard_consume_download_ticket(ticket: str) -> dict | None:
    if not ticket or len(ticket) > 256:
        return None

    redis_client = get_redis_client()
    key = f"{DOWNLOAD_TICKET_PREFIX}:{ticket}"

    stored = redis_client.get(key)
    if not stored:
        return None
    if isinstance(stored, bytes):
        stored = stored.decode("utf-8")

    try:
        payload = json.loads(stored)
    except (TypeError, ValueError):
        return None

    return payload if isinstance(payload, dict) else None


def dashboard_clear_chroma_system_cache() -> None:
    """Best-effort reset of Chroma system cache to release sqlite handles."""
    try:
        from chromadb.api.shared_system_client import SharedSystemClient

        clear_method = getattr(SharedSystemClient, "clear_system_cache", None)
        if callable(clear_method):
            clear_method()
    except Exception as exc:
        logger.debug("Unable to clear Chroma system cache before delete: %s", exc)


def dashboard_cleanup_nfs_stubs(incident_path: Path) -> None:
    """Best-effort cleanup for NFS temporary files created from open handles."""
    try:
        for nfs_stub in incident_path.rglob(".nfs*"):
            try:
                nfs_stub.unlink()
            except FileNotFoundError:
                continue
            except OSError as exc:
                logger.debug("Unable to remove NFS stub during delete (%s): %s", nfs_stub, exc)
    except Exception as exc:
        logger.debug("Unable to scan incident path for NFS stubs before delete: %s", exc)


def dashboard_delete_incident_path(incident_path: Path, max_attempts: int = 4) -> None:
    """Delete incident directory with retries for transient NFS/handle races."""
    retryable_errno = {errno.ENOTEMPTY, errno.EBUSY, errno.EPERM}
    last_error: OSError | None = None

    for attempt in range(1, max_attempts + 1):
        try:
            shutil.rmtree(incident_path)
            return
        except FileNotFoundError:
            return
        except OSError as exc:
            last_error = exc
            if exc.errno not in retryable_errno:
                raise

            logger.warning(
                "Delete retry %s/%s for incident path %s due to errno=%s: %s",
                attempt,
                max_attempts,
                incident_path,
                exc.errno,
                exc,
            )

            dashboard_clear_chroma_system_cache()
            gc.collect()
            dashboard_cleanup_nfs_stubs(incident_path)

            if attempt < max_attempts:
                time.sleep(0.25 * attempt)

    if last_error is not None:
        raise last_error


def dashboard_get_exposed_files(incident_path: Path) -> list[tuple[Path, str]]:
    incident_root = incident_path.resolve()
    exposed_files: list[tuple[Path, str]] = []
    seen_paths: set[str] = set()

    for rule in DASHBOARD_EXPOSED_FILE_RULES:

        relative_dir = str(rule.get("relative_dir", ".")).strip() or "."
        file_name_pattern = str(rule.get("file_name", "*")).strip() or "*"
        file_type = str(rule.get("file_type", "file")).strip() or "file"

        base_dir = (incident_path / relative_dir).resolve() if relative_dir != "." else incident_root
        if base_dir != incident_root and incident_root not in base_dir.parents:
            continue
        if not base_dir.exists() or not base_dir.is_dir():
            continue

        has_wildcard = any(ch in file_name_pattern for ch in "*?[]")
        if not has_wildcard:
            candidate = (base_dir / file_name_pattern).resolve()
            if candidate.is_file() and (candidate == incident_root or incident_root in candidate.parents):
                candidate_key = str(candidate)
                if candidate_key not in seen_paths:
                    seen_paths.add(candidate_key)
                    exposed_files.append((candidate, file_type))
            continue

        for candidate in base_dir.rglob(file_name_pattern):
            if not candidate.is_file():
                continue

            candidate_key = str(candidate.resolve())
            if candidate_key in seen_paths:
                continue

            seen_paths.add(candidate_key)
            exposed_files.append((candidate, file_type))

    return exposed_files


def dashboard_get_source_path(current_user: userInfo) -> Path:
    config = PortalConfig.from_settings()
    incidents_path = config.incidents_path
    if not incidents_path:
        raise HTTPException(status_code=500, detail="DASHBOARD_INCIDENTS_PATH not configured")

    source_path = get_user_scoped_root(config.incidents_path, owner_identifier_from_user(current_user))
    if not source_path.exists():
        raise HTTPException(status_code=404, detail="Incidents directory not found")

    return source_path


def dashboard_resolve_incident_file_path(incident_path: Path, file_path: str) -> Path:
    clean_file_path = file_path.strip()
    if not clean_file_path:
        raise HTTPException(status_code=400, detail="file_path is required")

    incident_root = incident_path.resolve()
    requested_file = (incident_path / clean_file_path).resolve()
    if requested_file == incident_root or incident_root not in requested_file.parents:
        raise HTTPException(status_code=400, detail="Invalid file_path")

    return requested_file

@router.get(
    "/query",
    response_model=dashboardResponse,
    summary="List dashboard incidents",
    description="Return dashboard incidents discovered from the configured incidents directory, ordered by newest first.",
)
def dashboard_query(
    params: dashboardQueryParams = Depends(),
    current_user: userInfo = Depends(get_current_user)):
    logger.info(f"Received dashboard query with params: {params}")

    # Read the configuration for incidents directory
    config = PortalConfig.from_settings()
    incidents_path = config.incidents_path
    if not incidents_path:
        logger.error("ERROR: DASHBOARD_INCIDENTS_PATH must be configured to get incidents path.")
        return dashboardDeleteResponse(status="failure", message="DASHBOARD_INCIDENTS_PATH not configured")
    
    # Ensure the incidents directory exists
    source_path = get_user_scoped_root(config.incidents_path, owner_identifier_from_user(current_user))
    if not source_path.exists():
        logger.error(f"Incidents directory not found: {incidents_path}")
        return dashboardDeleteResponse(status="failure", message="Incidents directory not found")
    
    items = []
    # 1. Get all folder names
    folders = [f for f in os.listdir(source_path) if os.path.isdir(os.path.join(source_path, f))]
    # 2. Sort folders by creation time (newest first)
    # Using os.path.getctime for creation time or os.path.getmtime for modification time
    folders.sort(key=lambda f: os.path.getctime(os.path.join(source_path, f)), reverse=True)
    for folder in folders:
        full_path = os.path.join(source_path, folder)
        # Convert the timestamp to an ISO string for your response model
        ctime = datetime.fromtimestamp(os.path.getctime(full_path)).isoformat() + "Z"
        
        items.append(dashboardResponseItem(
            incident_id=folder,
            analyzed=True,
            current_status="succeeded",
            feedback="Spot on",
            platforms=[params.project] if params.project else ["ProjectX"],
            created_at=ctime,
            last_activity_datetime=ctime,
            last_updated_at=ctime
        ))
    
    # Apply limit
    limited_items = items[:params.limit]
    
    return dashboardResponse(items=limited_items)

@router.get(
    "/admin/incidents",
    response_model=adminIncidentsResponse,
    summary="List dashboard incidents grouped by user",
    description="Return incidents for all user-scoped dashboard directories. Admin access required.",
)
def dashboard_admin_incidents(
    current_user: userInfo = Depends(require_admin),
):
    config = PortalConfig.from_settings()
    incidents_path = config.incidents_path

    if not incidents_path:
        raise HTTPException(status_code=500, detail="DASHBOARD_INCIDENTS_PATH not configured",)

    users_root = Path(incidents_path) / "users"

    if not users_root.exists():
        raise HTTPException(status_code=404, detail="User incidents directory not found")

    users = []
    admin_username = owner_identifier_from_user(current_user)
    admin_username = sanitize_owner_identifier(admin_username)
    
    for user_dir in sorted(users_root.iterdir()):
        if not user_dir.is_dir():
            continue

        if user_dir.name == admin_username:
            continue

        incidents = []
        folders = [folder for folder in user_dir.iterdir() if folder.is_dir()]
        folders.sort(key=lambda folder: folder.stat().st_ctime, reverse=True,)
        for folder in folders:
            ctime = datetime.fromtimestamp(folder.stat().st_ctime).isoformat() + "Z"

            incidents.append(
                adminIncidentItem(
                    incident_id=folder.name,
                    analyzed=True,
                    current_status="succeeded",
                    created_at=ctime,
                    last_activity_datetime=ctime,
                    last_updated_at=ctime,
                )
            )

        users.append(
            adminUserIncidents(
                user=user_dir.name,
                incidents=incidents,
            )
        )

    return adminIncidentsResponse(
        users=users
    )


@router.delete(
    "/incident/{incident_id}",
    response_model=dashboardDeleteResponse,
    summary="Delete a dashboard incident",
    description="Remove an incident folder and all of its stored analysis artifacts from the dashboard data store.",
)
def dashboard_delete(incident_id: str, current_user: userInfo=Depends(get_current_user)):
    logger.info(f"Received request to delete incident: {incident_id}")

    config = PortalConfig.from_settings()
    incidents_path = config.incidents_path
    if not incidents_path:
        logger.error("ERROR: DASHBOARD_INCIDENTS_PATH must be configured to get incidents path.")
        raise HTTPException(status_code=500, detail="DASHBOARD_INCIDENTS_PATH not configured")
    
    # Ensure the incidents directory exists
    source_path = get_user_scoped_root(config.incidents_path, owner_identifier_from_user(current_user))
    if not source_path.exists():
        logger.error(f"Incidents directory not found: {incidents_path}")
        raise HTTPException(status_code=404, detail="Incidents directory not found")

    incident_path = source_path / incident_id
    if not incident_path.is_dir():
        logger.error(f"Incident folder does not exist: {incident_path}")
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    try:
        dashboard_delete_incident_path(incident_path)
        logger.info(f"Incident folder deleted: {incident_path}")
        return dashboardDeleteResponse(status="success", message=f"Incident {incident_id} deleted")
    except Exception as e:
        logger.error(f"Failed to delete incident {incident_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to delete incident: {e}")

@router.delete(
    "/admin/incident/{username}/{incident_id}",
    response_model=dashboardDeleteResponse,
    summary="Delete a dashboard incident for a user",
    description="Remove an incident folder and all of its stored analysis artifacts for a specified user. Admin access required.",
)
def dashboard_admin_delete(
    username: str,
    incident_id: str,
    current_user: userInfo = Depends(require_admin),
):
    logger.info("Admin delete request received: username=%s, incident_id=%s", username, incident_id,)
    config = PortalConfig.from_settings()

    if not config.incidents_path:
        raise HTTPException(status_code=500, detail="DASHBOARD_INCIDENTS_PATH not configured",)

    user_root = get_user_scoped_root(config.incidents_path, username,)

    if not user_root.is_dir():
        raise HTTPException(status_code=404, detail=f"User incidents directory not found: {username}",)

    incident_path = user_root / incident_id

    if not incident_path.is_dir():
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found for user {username}",)

    try:
        dashboard_delete_incident_path(incident_path)

        if user_root.is_dir() and not any(user_root.iterdir()):
            user_root.rmdir()
            logger.info("Removed empty user incidents directory: username=%s",username,)

        logger.info("Admin deleted incident: username=%s, incident_id=%s", username, incident_id,)

        return dashboardDeleteResponse(status="success",message=f"Incident {incident_id} deleted for user {username}",)

    except Exception as exc:
        logger.error("Failed to delete admin incident: username=%s, incident_id=%s: %s",username,incident_id,exc,exc_info=True,)
        raise HTTPException(status_code=500,detail=f"Failed to delete incident: {exc}",)

@router.get(
    "/incident/{incident_id}/list",
    response_model=dashboardFileListResponse,
    summary="List dashboard incident files",
    description="Return metadata for files located under the specified incident directory.",
)
def dashboard_incident_list(
    incident_id: str,
    current_user: userInfo = Depends(get_current_user),
) -> dashboardFileListResponse:
    source_path = dashboard_get_source_path(current_user)
    incident_path = source_path / incident_id
    if not incident_path.is_dir():
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")

    files = []
    for item, matched_file_type in dashboard_get_exposed_files(incident_path):
        item_stats = item.stat()
        item_mime_type = mimetypes.guess_type(str(item))[0] or "application/octet-stream"
        files.append(
            dashboardFileDetailsResponse(
                file_type=matched_file_type,
                file_name=item.name,
                mime_type=item_mime_type,
                size_bytes=item_stats.st_size,
                created_at=datetime.fromtimestamp(item_stats.st_ctime).isoformat() + "Z",
                last_modified_at=datetime.fromtimestamp(item_stats.st_mtime).isoformat() + "Z",
            )
        )

    files.sort(key=lambda file: file.file_name)
    return dashboardFileListResponse(
        incident_id=incident_id,
        files=files,
    )

@router.post(
    "/incident/{incident_id}/download-bundle-ticket",
    response_model=IncidentBundleResponse,
    summary="Create a download ticket for an incident bundle",
    description="Validate selected incident files and create a temporary bundle download ticket.",
)
def dashboard_incident_create_bundle_download_ticket(
    incident_id: str,
    request: IncidentBundleRequest,
    current_user: userInfo = Depends(get_current_user),
) -> IncidentBundleResponse:

    logger.info("Bundle download ticket requested: incident_id=%s, file_count=%s, format=%s", incident_id, len(request.file_names), request.archive_format,)
    requested_names = []

    for name in request.file_names:
        if not name or not name.strip():
            raise HTTPException(status_code=400, detail="Filenames must not be empty",)

        clean_name = name.strip()

        if "/" in clean_name or "\\" in clean_name:
            raise HTTPException(status_code=400, detail=f"Invalid filename: {name}",)

        requested_names.append(clean_name)

    if len(requested_names) != len(set(requested_names)):
        raise HTTPException(status_code=400, detail="Duplicate filenames are not allowed",)

    # Resolve the user's incident directory.
    source_path = dashboard_get_source_path(current_user)
    source_root = source_path.resolve()
    incident_path = (source_root / incident_id).resolve()

    if source_root not in incident_path.parents:
        raise HTTPException(status_code=400, detail="Invalid incident_id",)

    if not incident_path.is_dir():
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found",)

    # Get files exposed through the dashboard.
    exposed_files = dashboard_get_exposed_files(incident_path)

    # Validate every requested file.
    for requested_name in requested_names:
        matches = [item for item, _ in exposed_files if item.name == requested_name]

        if not matches:
            raise HTTPException(status_code=404, detail=f"File not found or not exposed: {requested_name}",)

        if len(matches) > 1:
            raise HTTPException(status_code=409, detail=f"Multiple files found with the name {requested_name}.", )

    # Create the download ticket.
    owner_id = owner_identifier_from_user(current_user)

    ticket = dashboard_store_download_ticket(
        {
            "download_type": "bundle",
            "owner_id": owner_id,
            "incident_id": incident_id,
            "file_names": requested_names,
            "archive_format": request.archive_format,
        }
    )

    return IncidentBundleResponse(
        ticket=ticket,
        expires_in=DOWNLOAD_TICKET_TTL_SECONDS,
    )

@router.get(
    "/download-bundle-ticket/{ticket}",
    summary="Download an incident bundle using a ticket",
    description="Generate and download an incident archive using a temporary ticket.",
)
def dashboard_download_bundle_with_ticket(ticket: str,) -> FileResponse:

    logger.info("Bundle download requested using ticket")

    # Retrieve the ticket from Redis.
    payload = dashboard_consume_download_ticket(ticket)

    if payload is None or payload.get("download_type") != "bundle":
        raise HTTPException(status_code=404, detail="Download ticket is invalid or expired.",)

    owner_id = payload.get("owner_id")
    incident_id = payload.get("incident_id")
    file_names = payload.get("file_names")
    archive_format = payload.get("archive_format")

    # Validate ticket payload.
    if (
        not isinstance(owner_id, str)
        or not owner_id
        or not isinstance(incident_id, str)
        or not incident_id
        or not isinstance(file_names, list)
        or not file_names
        or not all(isinstance(name, str) and name.strip() for name in file_names)
        or archive_format not in ("zip", "tar")
    ):
        raise HTTPException(status_code=404, detail="Invalid download ticket",)

    if len(file_names) != len(set(file_names)):
        raise HTTPException(status_code=404, detail="Invalid download ticket",)

    # Resolve the user's incident directory.
    config = PortalConfig.from_settings()

    if not config.incidents_path:
        raise HTTPException(status_code=500, detail="DASHBOARD_INCIDENTS_PATH not configured",)

    user_root = get_user_scoped_root(config.incidents_path,owner_id,).resolve()
    incident_path = (user_root / incident_id).resolve()

    if user_root not in incident_path.parents or not incident_path.is_dir():
        raise HTTPException(status_code=404, detail="Incident not found",) 

    # Resolve and revalidate selected files.
    exposed_files = dashboard_get_exposed_files(incident_path)
    selected_files = []

    for requested_name in file_names:
        if "/" in requested_name or "\\" in requested_name:
            raise HTTPException(status_code=404, detail="Invalid download ticket",)

        matches = [item for item, _ in exposed_files if item.name == requested_name]

        if not matches:
            raise HTTPException(status_code=404, detail=f"File not found: {requested_name}",)

        if len(matches) > 1:
            raise HTTPException(status_code=409, detail=f"Multiple files found with the name {requested_name}.",)

        selected_files.append(matches[0])

    # Create a temporary archive
    suffix = ".zip" if archive_format == "zip" else ".tar"

    fd, archive_path = tempfile.mkstemp(suffix=suffix)
    os.close(fd)

    try:
        if archive_format == "zip":
            with zipfile.ZipFile(archive_path, mode="w", compression=zipfile.ZIP_DEFLATED, ) as archive:
                for file_path in selected_files:
                    relative_path = file_path.relative_to(incident_path).as_posix()
                    archive.write(file_path, arcname=relative_path,)

        else:
            with tarfile.open(archive_path, mode="w") as archive:
                for file_path in selected_files:
                    relative_path = file_path.relative_to(incident_path).as_posix()
                    archive.add(file_path, arcname=relative_path, recursive=False,)

        logger.info("Incident bundle created: incident_id=%s, file_count=%s", incident_id, len(selected_files),)

        return FileResponse(
            path=archive_path,
            media_type=("application/zip" if archive_format == "zip" else "application/x-tar"),
            filename=f"{incident_id}_files{suffix}",
            headers={"Cache-Control": "no-store"},
            background=BackgroundTask(os.unlink, archive_path),
        )

    except Exception:
        # Remove the temporary archive if creation fails
        try:
            os.unlink(archive_path)
        except OSError:
            logger.warning("Unable to remove temporary archive: %s", archive_path,)
        raise

@router.get(
    "/admin/incident/{username}/{incident_id}/list",
    response_model=dashboardFileListResponse,
    summary="List dashboard incident files for a user",
    description="Return metadata for files located under a specified user's incident directory. Admin access required.",
)
def dashboard_admin_incident_list(
    username: str,
    incident_id: str,
    current_user: userInfo = Depends(require_admin),
) -> dashboardFileListResponse:

    config = PortalConfig.from_settings()

    if not config.incidents_path:
        raise HTTPException(status_code=500,detail="DASHBOARD_INCIDENTS_PATH not configured",)

    # Resolve the requested user's incidents directory.
    user_root = get_user_scoped_root(config.incidents_path,username,)

    if not user_root.is_dir():
        raise HTTPException(status_code=404,detail=f"User incidents directory not found: {username}",)

    incident_path = user_root / incident_id

    if not incident_path.is_dir():
        raise HTTPException(status_code=404,detail=f"Incident {incident_id} not found for user {username}",)

    files = []

    for item, matched_file_type in dashboard_get_exposed_files(incident_path):
        item_stats = item.stat()
        item_mime_type = (
            mimetypes.guess_type(str(item))[0]
            or "application/octet-stream"
        )

        files.append(
            dashboardFileDetailsResponse(
                file_type=matched_file_type,
                file_name=item.name,
                mime_type=item_mime_type,
                size_bytes=item_stats.st_size,
                created_at=datetime.fromtimestamp(
                    item_stats.st_ctime
                ).isoformat() + "Z",
                last_modified_at=datetime.fromtimestamp(
                    item_stats.st_mtime
                ).isoformat() + "Z",
            )
        )

    files.sort(key=lambda file: file.file_name)

    return dashboardFileListResponse(
        incident_id=incident_id,
        files=files,
    )


@router.get(
    "/incident/{incident_id}/download/{file_name}",
    summary="Download dashboard incident file",
    description="Download a file stored under the specified incident directory.",
)
def dashboard_incident_file_download(
    incident_id: str,
    file_name: str,
    current_user: userInfo = Depends(get_current_user),
) -> FileResponse:
    logger.info("Dashboard download request received: incident_id=%s, file_name=%s", incident_id, file_name)

    source_path = dashboard_get_source_path(current_user)
    incident_path = source_path / incident_id
    if not incident_path.is_dir():
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")

    clean_file_name = file_name.strip()
    if not clean_file_name or "/" in clean_file_name or "\\" in clean_file_name:
        raise HTTPException(status_code=400, detail="Invalid file_name")

    matching_files = []
    for item, matched_file_type in dashboard_get_exposed_files(incident_path):
        if item.name == clean_file_name:
            matching_files.append(item)

    if not matching_files:
        raise HTTPException(status_code=404, detail="File not found")

    if len(matching_files) > 1:
        raise HTTPException(status_code=409, detail="Multiple files found with the same name. Use a unique file name.")

    target_file = matching_files[0]
    target_relative_path = target_file.relative_to(incident_path).as_posix()
    logger.info(
        "Dashboard download resolved: incident_id=%s, file_name=%s, relative_path=%s, absolute_path=%s",
        incident_id,
        target_file.name,
        target_relative_path,
        str(target_file),
    )

    mime_type = mimetypes.guess_type(str(target_file))[0] or "application/octet-stream"
    return FileResponse(
        path=str(target_file),
        media_type=mime_type,
        filename=target_file.name,
    )

@router.get(
    "/admin/incident/{username}/{incident_id}/download/{file_name}",
    summary="Download dashboard incident file for a user",
    description="Download a file from a specified user's incident directory. Admin access required.",
)
def dashboard_admin_incident_file_download(
    username: str,
    incident_id: str,
    file_name: str,
    current_user: userInfo = Depends(require_admin),
) -> FileResponse:
    logger.info("Admin dashboard download request received: username=%s, incident_id=%s, file_name=%s",username, incident_id, file_name,)

    config = PortalConfig.from_settings()
    if not config.incidents_path:
        raise HTTPException(status_code=500, detail="DASHBOARD_INCIDENTS_PATH not configured",)

    # Resolve the requested user's incidents directory.
    user_root = get_user_scoped_root(config.incidents_path,username,)
    if not user_root.is_dir():
        raise HTTPException(status_code=404, detail=f"User incidents directory not found: {username}",)
    incident_path = user_root / incident_id
    if not incident_path.is_dir():
        raise HTTPException(status_code=404,detail=f"Incident {incident_id} not found for user {username}",)
    clean_file_name = file_name.strip()

    if not clean_file_name or "/" in clean_file_name or "\\" in clean_file_name :
        raise HTTPException(status_code=400, detail="Invalid file_name",)

    matching_files = []

    for item, matched_file_type in dashboard_get_exposed_files(incident_path):
        if item.name == clean_file_name:
            matching_files.append(item)

    if not matching_files:
        raise HTTPException(status_code=404,detail="File not found",)

    if len(matching_files) > 1:
        raise HTTPException(status_code=409,detail="Multiple files found with the same name. Use a unique file name.",)

    target_file = matching_files[0]
    target_relative_path = target_file.relative_to(incident_path).as_posix()

    logger.info("Admin dashboard download resolved: username=%s, incident_id=%s, file_name=%s, relative_path=%s, absolute_path=%s", username, incident_id,clean_file_name, target_relative_path, str(target_file),)

    mime_type = mimetypes.guess_type(str(target_file))[0] or "application/octet-stream"

    return FileResponse(
        path=str(target_file),
        media_type=mime_type,
        filename=target_file.name,
    )


@dataclass
class PortalConfig:
    # Configuration for Portal API access
    incidents_path: str
    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            incidents_path=str(settings.dashboard_incidents_path).rstrip("/"),
        )

    def validate(self) -> None:
        if not self.incidents_path:
            raise ValueError("DASHBOARD_INCIDENTS_PATH is required")

@router.post(
    "/incident/{incident_id}/download-ticket",
    summary="Create a one-time ticket for downloading an incident file",
)
def dashboard_incident_create_download_ticket(
    incident_id: str,
    request: DashboardDownloadTicketRequest,
    current_user: userInfo = Depends(get_current_user),
) -> IncidentBundleResponse:

    file_name = request.file_name.strip()

    if not file_name or "/" in file_name or "\\" in file_name:
        raise HTTPException(status_code=400, detail="Invalid file_name")

    source_path = dashboard_get_source_path(current_user)
    source_root = source_path.resolve()
    incident_path = (source_root / incident_id).resolve()

    # Prevent incident_id from escaping the user's incident directory.
    if source_root not in incident_path.parents:
        raise HTTPException(status_code=400, detail="Invalid incident_id")

    if not incident_path.is_dir():
        raise HTTPException(status_code=404, detail="Incident not found")

    matches = [item for item, _ in dashboard_get_exposed_files(incident_path) if item.name == file_name]

    if not matches:
        raise HTTPException(status_code=404, detail="File not found")

    if len(matches) > 1:
        raise HTTPException(status_code=409, detail="Multiple files found with the same name.",)

    owner_id = owner_identifier_from_user(current_user)

    ticket = dashboard_store_download_ticket(
        {
            "owner_id": owner_id,
            "incident_id": incident_id,
            "file_name": file_name,
        }
    )

    return IncidentBundleResponse(
        ticket=ticket,
        expires_in=DOWNLOAD_TICKET_TTL_SECONDS,
    )


@router.post(
    "/admin/incident/{username}/{incident_id}/download-ticket",
    summary="Create a download ticket for an admin file download",
    description="Create a temporary ticket for an admin to download a user's incident file.",
)
def dashboard_admin_create_download_ticket(
    username: str,
    incident_id: str,
    request: DashboardDownloadTicketRequest,
    current_user: userInfo = Depends(require_admin),
) -> IncidentBundleResponse:

    logger.info("Admin download ticket requested: username=%s, incident_id=%s, file_name=%s", username, incident_id, request.file_name,)

    file_name = request.file_name.strip()
    if not file_name or "/" in file_name or "\\" in file_name:
        raise HTTPException(status_code=400, detail="Invalid file_name",)

    config = PortalConfig.from_settings()
    if not config.incidents_path:
        raise HTTPException(status_code=500, detail="DASHBOARD_INCIDENTS_PATH not configured",)

    # Resolve the requested user's directory.
    incidents_root = Path(config.incidents_path).resolve()
    user_root = get_user_scoped_root(config.incidents_path,username,).resolve()

    # Prevent the requested user directory from escaping incidents root.
    if incidents_root not in user_root.parents:
        raise HTTPException(status_code=400, detail="Invalid username",)
    if not user_root.is_dir():
        raise HTTPException(status_code=404, detail=f"User incidents directory not found: {username}",)

    # Resolve and validate the incident directory.
    incident_path = (user_root / incident_id).resolve()
    if user_root not in incident_path.parents:
        raise HTTPException(status_code=400, detail="Invalid incident_id",)

    if not incident_path.is_dir():
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found for user {username}",)

    # Validate that the requested file is exposed.
    matches = [item for item, _ in dashboard_get_exposed_files(incident_path) if item.name == file_name]
    if not matches:
        raise HTTPException(status_code=404, detail="File not found",)

    if len(matches) > 1:
        raise HTTPException(status_code=409, detail="Multiple files found with the same name.",)

    # Store the TARGET USER's owner ID, not the admin's owner ID.
    ticket = dashboard_store_download_ticket(
        {
            "owner_id": username,
            "incident_id": incident_id,
            "file_name": file_name,
        }
    )

    return IncidentBundleResponse(
        ticket=ticket,
        expires_in=DOWNLOAD_TICKET_TTL_SECONDS,
    )


@router.get(
    "/download-ticket/{ticket}",
    summary="Download a file using a one-time ticket",
)
def dashboard_download_with_ticket(ticket: str) -> FileResponse:

    payload = dashboard_consume_download_ticket(ticket)

    if payload is None:
        raise HTTPException(status_code=404, detail="Download ticket is invalid, expired, or already used.",)

    owner_id = payload.get("owner_id")
    incident_id = payload.get("incident_id")
    file_name = payload.get("file_name")

    if not all(isinstance(value, str) and value for value in (owner_id, incident_id, file_name)):
        raise HTTPException(status_code=404, detail="Invalid download ticket")

    if "/" in file_name or "\\" in file_name:
        raise HTTPException(status_code=404, detail="Invalid download ticket")

    config = PortalConfig.from_settings()
    if not config.incidents_path:
        raise HTTPException(status_code=500, detail="DASHBOARD_INCIDENTS_PATH not configured",)

    user_root = get_user_scoped_root(config.incidents_path, owner_id).resolve()
    incident_path = (user_root / incident_id).resolve()

    if user_root not in incident_path.parents or not incident_path.is_dir():
        raise HTTPException(status_code=404, detail="Incident not found")

    matches = [item for item, _ in dashboard_get_exposed_files(incident_path) if item.name == file_name]

    if not matches:
        raise HTTPException(status_code=404, detail="File not found")

    if len(matches) > 1:
        raise HTTPException(status_code=409, detail="Multiple files found with the same name.",)

    target_file = matches[0]
    mime_type = (mimetypes.guess_type(str(target_file))[0] or "application/octet-stream")

    return FileResponse(
        path=str(target_file),
        media_type=mime_type,
        filename=target_file.name,
        headers={"Cache-Control": "no-store"},
    )