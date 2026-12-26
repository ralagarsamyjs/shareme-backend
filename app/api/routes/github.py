from app.analyzers.github_analyzer import (
    github_analyzer_download_sourcecode_start,
    github_analyzer_download_sourcecode_status,
    github_analyzer_download_sourcecode_cancel,
    github_analyzer_indexing_sourcecode_start,
    github_analyzer_indexing_sourcecode_status,
    github_analyzer_indexing_sourcecode_cancel,
)
from app.api.route_helpers import safe_route
from fastapi import APIRouter, Body, Depends, HTTPException
from pathlib import Path

# models
from app.models.user import userInfo
from app.models.github import (
    gitHubDownloadSrcQuery,
    gitHubDownloadSrcResponse,
    gitHubDownloadSrcStatusQuery,
    gitHubDownloadSrcStatusResponse,
    gitHubIndexingComponentQuery,
    gitHubIndexingComponentResponse,
    gitHubIndexingComponentStatusQuery,
    gitHubIndexingComponentStatusResponse
)

# analyzers
from app.analyzers.user_analyzer import get_current_user

# api error
from app.utils.upstream_errors import raise_if_upstream_error

# logger
import logging
logger = logging.getLogger(__name__)

router = APIRouter(tags=["GitHub"])


@router.post(
    "/source/download/start",
    summary="Download source code from GitHub",
    description="Download the GitHub-hosted source code for the requested build, image, and device identifier.",
)
async def api_github_download_sourcecode_start(
    payload: gitHubDownloadSrcQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> gitHubDownloadSrcResponse:
    logger.info("api_github_download_sourcecode_start called with params: %s", payload)
    
    try:
        result = await github_analyzer_download_sourcecode_start(
            identifier=payload.identifier,
            components=payload.components,
            rdktype=payload.build_type,
            rootfs_manifest_file=payload.rootfs_manifest_file,
            current_user=current_user,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Source code not found")
        
        logger.info("api_github_download_source_start result: %s", result)
        return gitHubDownloadSrcResponse.model_validate(result)

    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_github_download_source_start: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")

@router.get(
    "/source/download/status",
    summary="Check GitHub source download status",
    description="Check the status of a GitHub source download task.",
)
async def api_github_download_sourcecode_status(
    query: gitHubDownloadSrcStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> gitHubDownloadSrcStatusResponse:
    logger.info("api_github_download_sourcecode_status called with task_id: %s", query.task_id)

    task_id = query.task_id
    logger.info(f"Checking GitHub download status for task_id={task_id} and user={current_user}")
    
    try:
        result = await github_analyzer_download_sourcecode_status(
            task_id=task_id,
            current_user=current_user,
        )
        return gitHubDownloadSrcStatusResponse.model_validate(result)
    
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_github_download_source_status: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/source/download/cancel",
    summary="Cancel GitHub source download",
    description="Cancel a queued or running GitHub source download job.",
)
@safe_route(route_name="api_github_download_source_cancel")
async def api_github_download_sourcecode_cancel(
    payload: gitHubDownloadSrcStatusQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> gitHubDownloadSrcStatusResponse:
    logger.info("api_github_download_sourcecode_cancel called with task_id: %s", payload.task_id)
    result = await github_analyzer_download_sourcecode_cancel(
        task_id=payload.task_id,
        current_user=current_user,
    )
    if result["status"] in {"success", "failed"}:
        raise HTTPException(status_code=409, detail=result.get("error") or "Task is already finished.")
    return gitHubDownloadSrcStatusResponse.model_validate(result)


@router.post(
    "/source/indexing/start",
    summary="Start GitHub source indexing",
    description="Start indexing the GitHub-hosted source code for the requested build, image, and device identifier.",
)
async def api_github_indexing_sourcecode_start(
    payload: gitHubIndexingComponentQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> gitHubIndexingComponentResponse:
    logger.info("api_github_indexing_sourcecode_start called with params: %s", payload)
    
    try:
        result = await github_analyzer_indexing_sourcecode_start(
            identifier=payload.identifier,
            components=payload.components,
            force_reindex=payload.force_reindex,
            current_user=current_user,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Source code not found")
        
        logger.info("api_github_indexing_sourcecode_start result: %s", result)
        return gitHubIndexingComponentResponse.model_validate(result)

    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_github_indexing_sourcecode_start: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")

@router.get(
    "/source/indexing/status",
    summary="Check GitHub source indexing status",
    description="Check the status of a GitHub source indexing task.",
)
async def api_github_indexing_sourcecode_status(
    query: gitHubIndexingComponentStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> gitHubIndexingComponentStatusResponse:
    logger.info("api_github_indexing_sourcecode_status called with task_id: %s", query.task_id)

    task_id = query.task_id
    logger.info(f"Checking GitHub indexing status for task_id={task_id} and user={current_user}")
    
    try:
        result = await github_analyzer_indexing_sourcecode_status(
            task_id=task_id,
            current_user=current_user,
        )
        return gitHubIndexingComponentStatusResponse.model_validate(result)
    
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_github_indexing_component_status: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/source/indexing/cancel",
    summary="Cancel GitHub source indexing",
    description="Cancel a queued or running GitHub source indexing job.",
)
@safe_route(route_name="api_github_indexing_sourcecode_cancel")
async def api_github_indexing_sourcecode_cancel(
    payload: gitHubIndexingComponentStatusQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> gitHubIndexingComponentStatusResponse:
    logger.info("api_github_indexing_sourcecode_cancel called with task_id: %s", payload.task_id)
    result = await github_analyzer_indexing_sourcecode_cancel(
        task_id=payload.task_id,
        current_user=current_user,
    )
    if result["status"] in {"success", "failed"}:
        raise HTTPException(status_code=409, detail=result.get("error") or "Task is already finished.")
    return gitHubIndexingComponentStatusResponse.model_validate(result)
