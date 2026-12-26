from fastapi import APIRouter, Depends, Form, File, UploadFile, HTTPException
from typing import Dict, Any

# models
from app.models.user import userInfo
from app.models.incident import (
    AnalysisStartRequest, 
    AnalysisStatusResponse,
    JiraFetchRequest,
    JiraFetchResponse,
    JiraFileUploadResponse,
)

# analyzers
from app.analyzers.incident_analyzer import (
    analysis_pipeline_start,
    analysis_pipeline_status,
    fetch_jira_ticket,
)
from app.analyzers.user_analyzer import get_current_user
from app.analyzers.jira_analyzer import jira_analyzer_upload_file

# logger
import logging
logger = logging.getLogger(__name__)

router = APIRouter(tags=["Incident"])


@router.post(
    "/analysis/start",
    response_model=Dict[str, Any],
    status_code=202,
    summary="Start incident analysis",
    description="Queue the end-to-end incident analysis pipeline for the supplied Jira issue.",
)
async def analysis_start(payload: AnalysisStartRequest, current_user: userInfo = Depends(get_current_user)):
    """Start a new analysis for the given JIRA issue.
    
    Args:
        payload: Request body containing jira_id
        
    Returns:
        Analysis status with 202 Accepted status code
    """
    jira_id = payload.jira_id
    logger.info("analysis_start called with jira_id: %s", jira_id)
    return await analysis_pipeline_start(jira_id, current_user,verification_data=payload.verification_data)
   

@router.get(
    "/analysis/status/{jira_id}",
    response_model=AnalysisStatusResponse,
    summary="Get incident analysis status",
    description="Return the current status and any available results for a previously started incident analysis.",
)
def api_analysis_status(jira_id: str, current_user: userInfo = Depends(get_current_user)):
    logger.info("api_analysis_status called with jira_id: %s", jira_id)
    return analysis_pipeline_status(jira_id, current_user)


@router.post(
    "/analysis/jira/fetch",
    response_model=JiraFetchResponse,
    status_code=200,
    summary="Fetch JIRA ticket details",
)
async def api_analysis_jira_fetch(
    payload: JiraFetchRequest,
    current_user: userInfo = Depends(get_current_user),
):
    logger.info(
        "api_analysis_jira_fetch called with jira_id: %s",
        payload.jira_id,
    )

    return await fetch_jira_ticket(
        payload.jira_id,
        current_user,
    )

@router.post(
    "/upload/files",
    response_model=JiraFileUploadResponse,
    status_code=200,
    summary="Upload JIRA analysis artifact",
    description="Upload a log or minidump file required for JIRA incident analysis.",
)
async def api_jira_upload_file(
    jira_id: str = Form(...),
    file_type: str = Form(...),
    file: UploadFile = File(...),
    current_user: userInfo = Depends(get_current_user),
):
    logger.info("api_jira_upload_file called: jira_id=%s, file_type=%s, filename=%s",jira_id,file_type,file.filename,)

    if file_type not in ("logs", "minidumps"):
        raise HTTPException( status_code=400, detail="file_type must be either 'logs' or 'minidump'",)

    if not file.filename:
        raise HTTPException(status_code=400, detail="Uploaded file must have a filename",)

    try:
        content = await file.read()
        if not content:
            raise HTTPException( status_code=400,detail="Uploaded file is empty",)

        result = await jira_analyzer_upload_file(
            jira_id=jira_id,
            filename=file.filename,
            content=content,
            file_type=file_type,
            current_user=current_user,
        )

        if not result:
            raise HTTPException(status_code=500,detail="Failed to upload file",)

        return JiraFileUploadResponse.model_validate(result)

    except HTTPException:
        raise

    except Exception as e:
        logger.error("Error uploading JIRA file: %s",e,)

        raise HTTPException(status_code=500,detail="Internal Server Error",)