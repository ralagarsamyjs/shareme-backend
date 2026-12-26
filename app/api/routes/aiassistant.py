from fastapi import APIRouter, Depends, HTTPException, Body

# models
from app.models.user import userInfo
from app.models.aiassistant import (
    aiassistantAnalysisStartQuery, 
    aiassistantAnalysisStartResponse, 
    aiassistantAnalysisStatusResponse, 
    aiassistantAnalysisStatusQuery,
    aiassistantAnalysisCancelQuery,
    aiassistantAnalysisCancelResponse,
    aiassistantAnalysisDeleteQuery,
    aiassistantAnalysisDeleteResponse,
)

# analyzers
from app.analyzers.aiassitant_analyzer import AiAssistantAnalyzer, get_ai_analyzer
from app.analyzers.user_analyzer import get_current_user
from app.utils.user_helpers import owner_identifier_from_user
from app.api.route_helpers import safe_route

# logger
import logging
logger = logging.getLogger(__name__)


router = APIRouter(tags=["AI Assistant"])


@router.post(
    "/analysis/start",
    summary="Start incident analysis task",
    description="Queue a background incident analysis task and return a task identifier for polling.",
)
async def api_aiassistant_anlysis_start(
    payload: aiassistantAnalysisStartQuery = Body(...),
    analyzer: AiAssistantAnalyzer = Depends(get_ai_analyzer),
    current_user: userInfo = Depends(get_current_user))-> aiassistantAnalysisStartResponse:
    logger.info("Received incident analysis request: %s", payload)
    result = await analyzer.start_analysis_task(
        identifier=payload.identifier,
        type_of_analysis=payload.type_of_analysis,
        llm_account="",
        llm_provider="",
        llm_model="",
        process_name=payload.process_name,
        owner_identifier=owner_identifier_from_user(current_user),
    )

    if result.get("status") == "failed" and result.get("progress") == 100:
        raise HTTPException(
            status_code=500,
            detail=result.get("error") or "Failed to start analyzer task.",
        )

    return aiassistantAnalysisStartResponse(
        status=result["status"],
        message=result["message"],
        task_id=result["task_id"],
    )


@router.get(
    "/analysis/status",
    summary="Get incident analysis job status",
    description="Return the current state, result, and any error for a previously submitted incident analysis job.",
)
async def api_aiassistant_anlysis_status(
    payload: aiassistantAnalysisStatusQuery = Depends(),
    analyzer: AiAssistantAnalyzer = Depends(get_ai_analyzer),
    current_user: userInfo = Depends(get_current_user))-> aiassistantAnalysisStatusResponse:
    """
    Returns the status and result (if available) of a previously submitted
    incident analysis job.
    """
    logger.info("Received request for incident status: %s", payload)
    try:
        job = await analyzer.get_analysis_status(payload.task_id, owner_identifier=owner_identifier_from_user(current_user))
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    if job.get("status") == "not_found":
        raise HTTPException(
            status_code=404,
            detail="Job not found."
        )
    return aiassistantAnalysisStatusResponse(
        status=job["status"],
        message=job["message"],
        task_id=job["task_id"],
        progress=job.get("progress", 0),
        analysis_report=job.get("result"),
    )



@router.post(
    "/analysis/cancel",
    summary="Cancel incident analysis job",
    description="Revoke a queued or running incident analysis task and mark it as canceled.",
)
async def api_aiassistant_anlysis_cancel(
    payload: aiassistantAnalysisCancelQuery = Body(...),
    analyzer: AiAssistantAnalyzer = Depends(get_ai_analyzer),
    current_user: userInfo = Depends(get_current_user)):
    """Cancel a previously submitted incident analysis job."""
    logger.info("Received request to cancel incident analysis: %s", payload)
    try:
        result = await analyzer.cancel_analysis_task(payload.task_id, owner_identifier=owner_identifier_from_user(current_user))
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    if result.get("status") == "not_found":
        raise HTTPException(
            status_code=404,
            detail="Job not found."
        )
    if result.get("status") in {"completed", "failed"}:
        raise HTTPException(
            status_code=409,
            detail=result.get("error") or "Job is already finished and cannot be canceled.",
        )
    if result.get("status") == "cancel_failed":
        raise HTTPException(
            status_code=500,
            detail=result.get("error") or "Failed to cancel job.",
        )
    return aiassistantAnalysisCancelResponse(
        status=result["status"],
        message=result["message"],
        task_id=result["task_id"],
        analysis_report=result.get("result"),
    )


@router.delete(
    "/analysis/delete",
    summary="Delete incident analysis job",
    description="Delete a completed, failed, or canceled incident analysis task from the shared datastore.",
)
async def api_aiassistant_anlysis_delete(
    payload: aiassistantAnalysisDeleteQuery = Body(...),
    analyzer: AiAssistantAnalyzer = Depends(get_ai_analyzer),
    current_user: userInfo = Depends(get_current_user)):
    """Delete a terminal incident analysis job."""
    logger.info("Received request to delete incident analysis: %s", payload)
    try:
        result = await analyzer.delete_analysis_task(payload.task_id, owner_identifier=owner_identifier_from_user(current_user))
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    if result.get("status") == "not_found":
        raise HTTPException(
            status_code=404,
            detail="Job not found."
        )
    if result.get("status") in {"pending", "running"}:
        raise HTTPException(
            status_code=409,
            detail=result.get("error") or "Job is still active and cannot be deleted.",
        )
    if result.get("status") == "delete_failed":
        raise HTTPException(
            status_code=500,
            detail=result.get("error") or "Failed to delete job.",
        )
    return aiassistantAnalysisDeleteResponse(
        status=result["status"],
        message=result["message"],
        task_id=result["task_id"],
        analysis_report=result.get("result"),
    )