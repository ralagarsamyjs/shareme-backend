from typing import Optional
from unittest import result
from fastapi import APIRouter, Depends, params, HTTPException, Body

# models
from app.models.user import userInfo
from app.models.jenkins import (
    jenkinsGetRootfsQuery,
    jenkinsGetRootfsStartResponse,
    jenkinsGetRootfsStatusQuery,
    jenkinsGetRootfsStatusResponse,
    jenkinsGetRootfsTaskActionResponse,
    jenkinsGetRootfsManifestQuery,
    jenkinsGetRootfsManifestStatusQuery,
    jenkinsGetRootfsManifestStartResponse,
    jenkinsGetRootfsManifestStatusResponse,
    jenkinsGetRootfsManifestTaskActionResponse,
)
# analyzers
from app.analyzers.jenkin_analyzer import (
    jenkins_analyzer_download_rootfs_cancel,
    jenkins_analyzer_download_rootfs_delete,
    jenkins_analyzer_download_rootfs_start,
    jenkins_analyzer_download_rootfs_status,
    jenkins_analyzer_download_rootfs_manifest_cancel,
    jenkins_analyzer_download_rootfs_manifest_delete,
    jenkins_analyzer_download_rootfs_manifest_start,
    jenkins_analyzer_download_rootfs_manifest_status,
)
from app.analyzers.user_analyzer import get_current_user

from app.api.route_helpers import safe_route

# logger
import logging
logger = logging.getLogger(__name__)


router = APIRouter(tags=["Jenkins"])

@router.post(
    "/rootfs/download/start",
    summary="Start rootfs download",
    description="Queue a rootfs download job for the requested RDK type and image name.",
)
@safe_route(route_name="api_jenkins_download_rootfs_start")
async def api_jenkins_download_rootfs_start(
    payload: jenkinsGetRootfsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> jenkinsGetRootfsStartResponse:
    logger.info("api_jenkins_download_rootfs_start called with params: %s", payload)
    result = await jenkins_analyzer_download_rootfs_start(
        rdktype=payload.rdktype,
        imagename=payload.imagename,
        current_user=current_user,
    )
    return jenkinsGetRootfsStartResponse.model_validate(result)


@router.get(
    "/rootfs/download/status",
    summary="Get rootfs download status",
    description="Return the status of a previously queued rootfs download job.",
)
@safe_route(route_name="api_jenkins_download_rootfs_status")
async def api_jenkins_download_rootfs_status(
    params: jenkinsGetRootfsStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> jenkinsGetRootfsStatusResponse:
    logger.info("api_jenkins_download_rootfs_status called with task_id: %s", params.task_id)
    result = await jenkins_analyzer_download_rootfs_status(
        task_id=params.task_id,
        current_user=current_user,
    )
    return jenkinsGetRootfsStatusResponse.model_validate(result)


@router.post(
    "/rootfs/download/cancel",
    summary="Cancel rootfs download",
    description="Cancel a queued or running rootfs download job.",
)
@safe_route(route_name="api_jenkins_download_rootfs_cancel")
async def api_jenkins_download_rootfs_cancel(
    payload: jenkinsGetRootfsStatusQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> jenkinsGetRootfsTaskActionResponse:
    logger.info("api_jenkins_download_rootfs_cancel called with task_id: %s", payload.task_id)
    result = await jenkins_analyzer_download_rootfs_cancel(
        task_id=payload.task_id,
        current_user=current_user,
    )
    if result["status"] in {"success", "failed"}:
        raise HTTPException(status_code=409, detail=result.get("error") or "Task is already finished.")
    return jenkinsGetRootfsTaskActionResponse.model_validate(result)


@router.delete(
    "/rootfs/download/delete",
    summary="Delete rootfs download task",
    description="Delete a terminal rootfs download task from the Celery backend.",
)
@safe_route(route_name="api_jenkins_download_rootfs_delete")
async def api_jenkins_download_rootfs_delete(
    payload: jenkinsGetRootfsStatusQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> jenkinsGetRootfsTaskActionResponse:
    logger.info("api_jenkins_download_rootfs_delete called with task_id: %s", payload.task_id)
    result = await jenkins_analyzer_download_rootfs_delete(
        task_id=payload.task_id,
        current_user=current_user,
    )
    if result["status"] in {"pending", "progress"}:
        raise HTTPException(status_code=409, detail=result.get("error") or "Task is still active.")
    return jenkinsGetRootfsTaskActionResponse.model_validate(result)

#-------------------------------------------------------------------------------
# Rootfs manifest endpoints
#-------------------------------------------------------------------------------

@router.post(
    "/rootfsmanifest/download/start",
    summary="Start rootfs manifest download",
    description="Queue a rootfs manifest download job for the requested RDK type and image name.",
)
@safe_route(route_name="api_jenkins_download_rootfs_manifest_start")
async def api_jenkins_download_rootfs_manifest_start(
    payload: jenkinsGetRootfsManifestQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> jenkinsGetRootfsManifestStartResponse:
    logger.info("api_jenkins_download_rootfs_manifest_start called with params: %s", payload)
    result = await jenkins_analyzer_download_rootfs_manifest_start(
        rdktype=payload.rdktype,
        imagename=payload.imagename,
        current_user=current_user,
    )
    return jenkinsGetRootfsManifestStartResponse.model_validate(result)


@router.get(
    "/rootfsmanifest/download/status",
    summary="Get rootfs manifest download status",
    description="Return the status of a previously queued rootfs manifest download job.",
)
@safe_route(route_name="api_jenkins_download_rootfs_manifest_status")
async def api_jenkins_download_rootfs_manifest_status(
    params: jenkinsGetRootfsManifestStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> jenkinsGetRootfsManifestStatusResponse:
    logger.info("api_jenkins_download_rootfs_manifest_status called with task_id: %s", params.task_id)
    result = await jenkins_analyzer_download_rootfs_manifest_status(
        task_id=params.task_id,
        current_user=current_user,
    )
    return jenkinsGetRootfsManifestStatusResponse.model_validate(result)


@router.post(
    "/rootfsmanifest/download/cancel",
    summary="Cancel rootfs manifest download",
    description="Cancel a queued or running rootfs manifest download job.",
)
@safe_route(route_name="api_jenkins_download_rootfs_manifest_cancel")
async def api_jenkins_download_rootfs_manifest_cancel(
    payload: jenkinsGetRootfsManifestStatusQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> jenkinsGetRootfsManifestTaskActionResponse:
    logger.info("api_jenkins_download_rootfs_manifest_cancel called with task_id: %s", payload.task_id)
    result = await jenkins_analyzer_download_rootfs_manifest_cancel(
        task_id=payload.task_id,
        current_user=current_user,
    )
    if result["status"] in {"success", "failed"}:
        raise HTTPException(status_code=409, detail=result.get("error") or "Task is already finished.")
    return jenkinsGetRootfsManifestTaskActionResponse.model_validate(result)


@router.delete(
    "/rootfsmanifest/download",
    summary="Delete rootfs manifest download task",
    description="Delete a terminal rootfs manifest download task from the Celery backend.",
)
@safe_route(route_name="api_jenkins_download_rootfs_manifest_delete")
async def api_jenkins_download_rootfs_manifest_delete(
    payload: jenkinsGetRootfsManifestStatusQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> jenkinsGetRootfsManifestTaskActionResponse:
    logger.info("api_jenkins_download_rootfs_manifest_delete called with task_id: %s", payload.task_id)
    result = await jenkins_analyzer_download_rootfs_manifest_delete(
        task_id=payload.task_id,
        current_user=current_user,
    )
    if result["status"] in {"pending", "progress"}:
        raise HTTPException(status_code=409, detail=result.get("error") or "Task is still active.")
    return jenkinsGetRootfsManifestTaskActionResponse.model_validate(result)
