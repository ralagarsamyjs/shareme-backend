import base64
from fastapi import APIRouter, Depends, Body, Form, HTTPException, UploadFile, File

# models
from app.models.user import userInfo
from app.models.rdkportal import (
    rdkportalUploadRootfsQuery,
    rdkportalUploadRootfsResponse,
    rdkportalUploadRootfsStreamResponse,
    rdkportalGetImageMetadataQuery,
    rdkportalGetImageMetadataResponse,
    rdkportalDownloadManifestQuery,
    rdkportalDownloadManifestStartResponse,
    rdkportalDownloadManifestStatusQuery,
    rdkportalDownloadManifestStatusResponse,
    rdkportalDownloadRootfsQuery,
    rdkportalDownloadRootfsStartResponse,
    rdkportalDownloadRootfsStatusQuery,
    rdkportalDownloadRootfsStatusResponse,
    rdkportalUploadRootfsManifestQuery,    
    rdkportalUploadRootfsManifestResponse,
    rdkportalRootfsManifestResourceDetailsResponse,
    rdkportalRootfsManifestOverrideQuery,
    rdkportalRootfsManifestOverrideResponse,
)

# analyzers
from app.analyzers.user_analyzer import get_current_user
from app.analyzers.rdkportal_analyzer import (
    rdkportal_analyzer_get_image_metadata,
    rdkportal_analyzer_download_rootfsmanifest_start,
    rdkportal_analyzer_download_rootfsmanifest_status,
    rdkportal_analyzer_download_rootfsmanifest_cancel,
    rdkportal_analyzer_download_rootfsmanifest_delete,
    rdkportal_analyzer_download_rootfs_start,
    rdkportal_analyzer_download_rootfs_status,
    rdkportal_analyzer_download_rootfs_cancel,
    rdkportal_analyzer_download_rootfs_delete,
    rdkportal_analyzer_upload_rootfs,
    rdkportal_analyzer_upload_rootfs_stream,
    rdkportal_analyzer_upload_rootfsmanifest,
    rdkportal_analyzer_rootfsmanifest_details,
    rdkportal_analyzer_rootfsmanifest_override,
)

# api error
from app.utils.upstream_errors import raise_if_upstream_error

# logger
import logging
logger = logging.getLogger(__name__)

router = APIRouter(tags=["RDKPortal"])

@router.get(
    "/metadata/download",
    summary="Get image metadata",
    description="Look up metadata for an image by RDK type and image name from the configured portal source.",
)
async def api_rdkportal_download_metadata(
    params: rdkportalGetImageMetadataQuery = Depends(),
    current_user: userInfo = Depends(get_current_user))->rdkportalGetImageMetadataResponse:

    logger.info("api_rdkportal_download_metadata called with params: %s", params)
    try:
        result= await rdkportal_analyzer_get_image_metadata(
            rdktype=params.rdktype,
            imagename=params.imagename,
        )
        
        if result is None:
            raise HTTPException(status_code=404, detail="Image metadata not found")
        
        logger.info("api_rdkportal_download_metadata result: %s", result)
        return rdkportalGetImageMetadataResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_rdkportal_download_metadata: %s", e, exc_info=True)
        raise


@router.post(
    "/upload/rootfs",
    summary="Upload rootfs file from desktop",
    description="Upload a base64-encoded rootfs archive from the user's desktop and associate it with an identifier.",
)
async def api_rdkportal_upload_rootfs(
    payload: rdkportalUploadRootfsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> rdkportalUploadRootfsResponse:

    logger.info("api_rdkportal_upload_rootfs called: identifier=%s, filename=%s", payload.identifier, payload.filename)
    try:
        decoded_content = base64.b64decode(payload.content)
        result = await rdkportal_analyzer_upload_rootfs(
            identifier=payload.identifier,
            filename=payload.filename,
            content=decoded_content,
            current_user=current_user,
        )
        return rdkportalUploadRootfsResponse.model_validate(result)
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_rdkportal_upload_rootfs: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/upload/rootfs/stream",
    summary="Upload rootfs file via multipart form",
    description=(
        "Accept a rootfs archive as a multipart/form-data upload. "
        "Fields: `file` (binary), `identifier` (str), `mime` (str, optional)."
    ),
    response_model=rdkportalUploadRootfsStreamResponse,
)
async def api_rdkportal_upload_rootfs_stream(
    file: UploadFile = File(..., description="Rootfs archive binary"),
    identifier: str = Form(..., description="Unique identifier to associate the rootfs with"),
    mime: str = Form("application/octet-stream", description="MIME type of the archive"),
    current_user: userInfo = Depends(get_current_user),
) -> rdkportalUploadRootfsStreamResponse:
    logger.info(
        "api_rdkportal_upload_rootfs_stream called: identifier=%s, filename=%s, mime=%s",
        identifier,
        file.filename,
        mime,
    )
    try:
        result = await rdkportal_analyzer_upload_rootfs_stream(
            identifier=identifier,
            filename=file.filename or "rootfs.tar.gz",
            file=file,
            current_user=current_user,
        )
        return rdkportalUploadRootfsStreamResponse.model_validate(result)
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_rdkportal_upload_rootfs_stream: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/rootfsmanifest/download/start",
    summary="Start rootfs manifest download",
    description="Queue a Celery task to download the rootfs manifest for the given image from the portal.",
    response_model=rdkportalDownloadManifestStartResponse,
)
async def api_rdkportal_download_rootfsmanifest_start(
    params: rdkportalDownloadManifestQuery,
    current_user: userInfo = Depends(get_current_user),
) -> rdkportalDownloadManifestStartResponse:
    try:
        result = await rdkportal_analyzer_download_rootfsmanifest_start(
            rdktype=params.rdktype,
            imagename=params.imagename,
            current_user=current_user,
        )
        return rdkportalDownloadManifestStartResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_rdkportal_download_rootfsmanifest_start: %s", e, exc_info=True)
        raise


@router.get(
    "/rootfsmanifest/download/status",
    summary="Get rootfs manifest download status",
    description="Poll the status of a queued rootfs manifest download task.",
    response_model=rdkportalDownloadManifestStatusResponse,
)
async def api_rdkportal_download_rootfsmanifest_status(
    params: rdkportalDownloadManifestStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user),
) -> rdkportalDownloadManifestStatusResponse:
    try:
        result = await rdkportal_analyzer_download_rootfsmanifest_status(
            task_id=params.task_id,
            current_user=current_user,
        )
        return rdkportalDownloadManifestStatusResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_rdkportal_download_rootfsmanifest_status: %s", e, exc_info=True)
        raise


@router.post(
    "/rootfsmanifest/download/cancel",
    summary="Cancel rootfs manifest download",
    description="Cancel a queued or running rootfs manifest download task.",
)
async def api_rdkportal_download_rootfsmanifest_cancel(
    params: rdkportalDownloadManifestStatusQuery,
    current_user: userInfo = Depends(get_current_user),
) -> dict:
    try:
        return await rdkportal_analyzer_download_rootfsmanifest_cancel(
            task_id=params.task_id,
            current_user=current_user,
        )
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_rdkportal_download_rootfsmanifest_cancel: %s", e, exc_info=True)
        raise


@router.delete(
    "/rootfsmanifest/download/delete",
    summary="Delete rootfs manifest download task",
    description="Delete a completed or failed rootfs manifest download task from the result backend.",
)
async def api_rdkportal_download_rootfsmanifest_delete(
    params: rdkportalDownloadManifestStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user),
) -> dict:
    try:
        return await rdkportal_analyzer_download_rootfsmanifest_delete(
            task_id=params.task_id,
            current_user=current_user,
        )
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_rdkportal_download_rootfsmanifest_delete: %s", e, exc_info=True)
        raise


@router.post(
    "/rootfs/download/start",
    summary="Start debug rootfs download",
    description="Queue a Celery task to download the debug rootfs for the given image from the portal.",
    response_model=rdkportalDownloadRootfsStartResponse,
)
async def api_rdkportal_download_rootfs_start(
    params: rdkportalDownloadRootfsQuery,
    current_user: userInfo = Depends(get_current_user),
) -> rdkportalDownloadRootfsStartResponse:
    try:
        result = await rdkportal_analyzer_download_rootfs_start(
            rdktype=params.rdktype,
            imagename=params.imagename,
            current_user=current_user,
        )
        return rdkportalDownloadRootfsStartResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_rdkportal_download_rootfs_start: %s", e, exc_info=True)
        raise


@router.get(
    "/rootfs/download/status",
    summary="Get debug rootfs download status",
    description="Poll the status of a queued debug rootfs download task.",
    response_model=rdkportalDownloadRootfsStatusResponse,
)
async def api_rdkportal_download_rootfs_status(
    params: rdkportalDownloadRootfsStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user),
) -> rdkportalDownloadRootfsStatusResponse:
    try:
        result = await rdkportal_analyzer_download_rootfs_status(
            task_id=params.task_id,
            current_user=current_user,
        )
        return rdkportalDownloadRootfsStatusResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_rdkportal_download_rootfs_status: %s", e, exc_info=True)
        raise


@router.post(
    "/rootfs/download/cancel",
    summary="Cancel debug rootfs download",
    description="Cancel a queued or running debug rootfs download task.",
)
async def api_rdkportal_download_rootfs_cancel(
    params: rdkportalDownloadRootfsStatusQuery,
    current_user: userInfo = Depends(get_current_user),
) -> dict:
    try:
        return await rdkportal_analyzer_download_rootfs_cancel(
            task_id=params.task_id,
            current_user=current_user,
        )
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_rdkportal_download_rootfs_cancel: %s", e, exc_info=True)
        raise


@router.delete(
    "/rootfs/download/delete",
    summary="Delete debug rootfs download task",
    description="Delete a completed or failed debug rootfs download task from the result backend.",
)
async def api_rdkportal_download_rootfs_delete(
    params: rdkportalDownloadRootfsStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user),
) -> dict:
    try:
        return await rdkportal_analyzer_download_rootfs_delete(
            task_id=params.task_id,
            current_user=current_user,
        )
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_rdkportal_download_rootfs_delete: %s", e, exc_info=True)
        raise


@router.post(
    "/upload/rootfsmanifest",
    response_model=rdkportalUploadRootfsManifestResponse,
    summary="Upload rootfs manifest file from desktop",
    description="Upload a base64-encoded rootfs manifest file from the user's desktop and associate it with an identifier.",
)
async def api_rdkportal_upload_rootfsmanifest(
    payload: rdkportalUploadRootfsManifestQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> rdkportalUploadRootfsManifestResponse:

    logger.info("api_rdkportal_upload_rootfsmanifest called: identifier=%s, filename=%s", payload.identifier, payload.filename)
    try:
        decoded_content = base64.b64decode(payload.content)
        logger.info("Decoded manifest content length: %d bytes", len(decoded_content))
        
        result = await rdkportal_analyzer_upload_rootfsmanifest(
            identifier=payload.identifier,
            filename=payload.filename,
            content=decoded_content,
            current_user=current_user,
        )
        
        logger.info("api_rdkportal_upload_rootfsmanifest result: %s", result)
        return rdkportalUploadRootfsManifestResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_rdkportal_upload_rootfsmanifest: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.get(
    "/rootfsmanifest/resource/details",
    response_model=rdkportalRootfsManifestResourceDetailsResponse,
    summary="Get rootfs manifest resource details",
    description="Read and parse the single manifest file from the resource manifest directory.",
)
async def api_rdkportal_rootfsmanifest_details_resource(
    current_user: userInfo = Depends(get_current_user),
) -> rdkportalRootfsManifestResourceDetailsResponse:
    try:
        result = await rdkportal_analyzer_rootfsmanifest_details(
            current_user=current_user,
        )
        return rdkportalRootfsManifestResourceDetailsResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_rdkportal_rootfsmanifest_details_resource: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/rootfsmanifest/resource/override",
    response_model=rdkportalRootfsManifestOverrideResponse,
    summary="Override output manifest from resource",
    description="Copy the single parsed resource manifest into the output location for a target image name.",
)
async def api_rdkportal_rootfsmanifest_override(
    payload: rdkportalRootfsManifestOverrideQuery,
    current_user: userInfo = Depends(get_current_user),
) -> rdkportalRootfsManifestOverrideResponse:
    try:
        result = await rdkportal_analyzer_rootfsmanifest_override(
            image_name=payload.imagename,
            current_user=current_user,
        )
        return rdkportalRootfsManifestOverrideResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_rdkportal_rootfsmanifest_override: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal Server Error")
