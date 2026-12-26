from fastapi import APIRouter, Body, HTTPException, Depends
import base64
import requests

# models
from app.models.user import userInfo
from app.models.logs import (
    MCPlogsDownloadSelectedFileQuery,
    MCPlogsDownloadSelectedFileResponse,
    logsDownloadSelectedFileQuery,
    logsDownloadSelectedFileResponse,
    logsParseAppMigrationLogQuery,
    logsParseAppMigrationLogResponse,
    logsSaveConsolidatedAnalysisQuery,
    logsSaveConsolidatedAnalysisResponse,
    logsListFilesQuery,
    logsListFilesResponse,
    logsUploadFilesQuery,
    logsUploadFilesResponse,  
    logsUploadCommentsQuery,
    logsUploadCommentsResponse, 
    logsUploadSelectedComponentsQuery,
    logsUploadSelectedComponentsResponse,
    logsUploadSelectedFunctionalitiesQuery,
    logsUploadSelectedFunctionalitiesResponse,
    logsUploadStepsToReproduceQuery,
    logsUploadStepsToReproduceResponse,
    logsUploadTimeBoundQuery,
    logsUploadTimeBoundResponse,       
    logsGenerateEventsQuery,
    logsGenerateEventsResponse,
    logsGeneratedEventsDetailsQuery,
    logsGeneratedEventsDetailsResponse,    
    logsGenerateEventsStartQuery,
    logsGenerateEventsStartResponse,
    logsGenerateEventsStatusQuery,
    logsGenerateEventsStatusResponse,
    logsAnalysisStartQuery,
    logsAnalysisStartResponse,
    logsAnalysisStatusQuery,
    logsAnalysisStatusResponse,
    logsFindCrashLogssetQuery,
    logsFindCrashLogssetResponse,
    logsGenerateEventsCancelQuery,
    logsGenerateEventsCancelResponse,
)

# analyzer 
from app.analyzers.logs_analyzer import (
    logs_analyzer_list_logs,
    logs_analyzer_download_logs,
    logs_analyzer_upload_logs,
    logs_analyzer_upload_comments,
    logs_analyzer_upload_selected_components,
    logs_analyzer_upload_selected_functionalities,
    logs_analyzer_upload_steps_to_reproduce,
    logs_analyzer_upload_timebound,
    logs_analyzer_generate_events,    
    logs_analyzer_generated_events_details, 
    logs_analyzer_generate_events_start,
    logs_analyzer_generate_events_status,
    logs_analyzer_generate_events_cancel,
    logs_analyzer_analysis_start,
    logs_analyzer_analysis_status,
    logs_analyzer_find_crash_logsset,
    logs_analyzer_parse_app_migration_log,
    logs_analyzer_save_consolidated_analysis,
    mcp_logs_analyzer_download_logs,
)
from app.analyzers.user_analyzer import get_current_user

# api error
from app.utils.upstream_errors import raise_if_upstream_error
from app.api.route_helpers import safe_route

# logger
import logging
logger = logging.getLogger(__name__)


router = APIRouter(tags=["Logs"])

@router.post(
    "/list/files",
    response_model=logsListFilesResponse,
    summary="List logs by MAC address",
    description="Locate and return log bundle metadata for the specified device MAC address.",
)
async def api_logs_list_files( payload: logsListFilesQuery, current_user: userInfo = Depends(get_current_user) ) -> logsListFilesResponse:
    logger.info("Listing logs for MAC: %s from %s to %s", payload.mac, payload.start_datetime, payload.end_datetime)
    try:
        result = await logs_analyzer_list_logs(payload.mac, payload.start_datetime, payload.end_datetime)
    except requests.exceptions.HTTPError as e:
        status = e.response.status_code if e.response is not None else None
        logger.warning("Log listing failed for MAC %s with upstream status %s", payload.mac, status)
        if status in (502, 503, 504):
            raise HTTPException(
                status_code=504,
                detail="The log service did not respond in time for this MAC. Please retry later.",
            )
        raise HTTPException(status_code=502, detail=f"Log service returned an error (HTTP {status}).")
    return logsListFilesResponse.model_validate(result)


@router.post(
    "/download/files",
    response_model=logsDownloadSelectedFileResponse,
    summary="Download logs by filename",
    description="Locate and return log bundle metadata for the specified log filename.",
)
async def api_logs_download_files( payload: logsDownloadSelectedFileQuery, 
                        current_user: userInfo = Depends(get_current_user) ) -> logsDownloadSelectedFileResponse:
    logger.info("Downloading logs for filename: %s", payload.filename)
    result = await logs_analyzer_download_logs(
        identifier=payload.filename,
        logs_tar_file_url=payload.filename,
        current_user=current_user,
    )
    return logsDownloadSelectedFileResponse.model_validate(result)

@router.post(
    "/mcp/download/files",
    response_model=MCPlogsDownloadSelectedFileResponse,
    summary="Download logs by filename",
    description="Locate and return MCP log bundle metadata for the specified log filename.",
)
async def api_logs_mcp_download_files(
    payload: MCPlogsDownloadSelectedFileQuery, 
    current_user: userInfo = Depends(get_current_user)
) -> MCPlogsDownloadSelectedFileResponse:
    logger.info("Downloading MCP logs for filename: %s", payload.filename)
    result = await mcp_logs_analyzer_download_logs(
        identifier=payload.identifier,
        logs_tar_file_url=payload.filename,
        current_user=current_user,
    )
    return MCPlogsDownloadSelectedFileResponse.model_validate(result)

@router.post(
    "/parse/app-migration-log",
    response_model=logsParseAppMigrationLogResponse,
    summary="Parse app migration log",
    description="Parse the specified app migration log file and return its contents in JSON format.",
)
async def api_logs_parse_app_migration_log(
    payload: logsParseAppMigrationLogQuery = Body(...), 
    current_user: userInfo = Depends(get_current_user)
) -> logsParseAppMigrationLogResponse:
    logger.info("Parsing app migration log for file: %s", payload.file_path)
    res = await logs_analyzer_parse_app_migration_log(file_path=payload.file_path)
    if res is not None:
        result = {
            "status": "success",
            "message": "App migration log parsed successfully",
            "parsed_content": res
        }
    else:
        result = {
            "status": "error",
            "message": "Failed to parse app migration log",
            "parsed_content": None
        }
    return logsParseAppMigrationLogResponse.model_validate(result)

@router.post(
    "/save/consolidated-analysis",
    response_model=logsSaveConsolidatedAnalysisResponse,
    summary="Save consolidated app migration analysis",
    description="Save the analyses of all archives of a MAC for a time range as one dashboard analysis file.",
)
async def api_logs_save_consolidated_analysis(
    payload: logsSaveConsolidatedAnalysisQuery = Body(...),
    current_user: userInfo = Depends(get_current_user),
) -> logsSaveConsolidatedAnalysisResponse:
    logger.info("Saving consolidated analysis for %s (%d archives)", payload.identifier, len(payload.archives))
    result = await logs_analyzer_save_consolidated_analysis(
        identifier=payload.identifier,
        mac=payload.mac,
        start_datetime=payload.start_datetime,
        end_datetime=payload.end_datetime,
        archives=[archive.model_dump(mode="json") for archive in payload.archives],
        current_user=current_user,
    )
    if result.get("status") != "success":
        raise HTTPException(status_code=500, detail=result.get("message", "Failed to save consolidated analysis"))
    return logsSaveConsolidatedAnalysisResponse.model_validate(result)

@router.post(
    "/upload/files",
    response_model=logsUploadFilesResponse,
    summary="Upload a log file",
    description="Upload a base64-encoded log artifact and associate it with an analysis session.",
)
async def api_logs_upload_files(
    payload: logsUploadFilesQuery = Body(...), 
    current_user: userInfo = Depends(get_current_user)) -> logsUploadFilesResponse:

    logger.info("api_logs_upload_files called with payload: %s", payload)
    try:
        # The content is expected to be a base64-encoded string, we need to decode it before saving
        decoded_content = base64.b64decode(payload.content)
        logger.info("Decoded content length: %d bytes", len(decoded_content))
        
        result = await logs_analyzer_upload_logs(
            identifier=payload.identifier,
            filename=payload.filename,
            mime=payload.mime,
            content=decoded_content,
            metadata=payload.metadata,
            selected_logs_path=payload.selected_logs_path,
            current_user=current_user,
        )
        
        if result is None:
            raise HTTPException(status_code=404, detail="Logs not found")
        
        logger.info("api_logs_upload result: %s", result)
        return logsUploadFilesResponse.model_validate(result)  # normal JSON body, not a file
    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_logs_upload: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/upload/comments",
    response_model=logsUploadCommentsResponse,
    summary="Upload analyst comments",
    description="Attach free-form analyst comments to an existing log analysis session.",
)
async def api_logs_upload_comments(
    payload: logsUploadCommentsQuery = Body(...), 
    current_user: userInfo = Depends(get_current_user)) -> logsUploadCommentsResponse:

    identifier = payload.identifier
    comments = payload.comments
    if identifier and comments:
        logger.info("Received comments for identifier %s: %s", identifier, comments)
        result= await logs_analyzer_upload_comments(
            identifier=identifier,
            comments=comments,
            current_user=current_user,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Logs not found")
            
        logger.info("api_logs_upload_comments result: %s", result)
        return logsUploadCommentsResponse.model_validate(result)
    else:
        raise HTTPException(status_code=400, detail="Missing identifier or comments in the request")


@router.post(
    "/upload/steps_to_reproduce",
    response_model=logsUploadStepsToReproduceResponse,
    summary="Upload reproduction steps",
    description="Store the user-provided steps to reproduce for a log analysis session.",
)
async def api_logs_upload_steps_to_reproduce(
    payload: logsUploadStepsToReproduceQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> logsUploadStepsToReproduceResponse:
    identifier = payload.identifier
    steps_to_reproduce = payload.steps_to_reproduce
    if identifier and steps_to_reproduce:
        logger.info("Received steps to reproduce for identifier %s: %s", identifier, steps_to_reproduce)
        result = await logs_analyzer_upload_steps_to_reproduce(
            identifier=identifier,
            steps_to_reproduce=steps_to_reproduce,
            current_user=current_user,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Logs not found")
            
        logger.info("api_logs_upload_steps_to_reproduce result: %s", result)
        return logsUploadStepsToReproduceResponse.model_validate(result)
    else:
        raise HTTPException(status_code=400, detail="Missing identifier or steps_to_reproduce in the request")


@router.post(
    "/upload/selected_components",
    response_model=logsUploadSelectedComponentsResponse,
    summary="Upload selected components",
    description="Persist the component selections that should guide log analysis.",
)
async def api_logs_upload_selected_components(
    payload: logsUploadSelectedComponentsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> logsUploadSelectedComponentsResponse:
    identifier = payload.identifier
    selected_components = payload.selected_components
    if identifier and selected_components:
        logger.info("Received selected components for identifier %s: %s", identifier, selected_components)
        result = await logs_analyzer_upload_selected_components(
            identifier=identifier,
            selected_components=selected_components,
            current_user=current_user,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Logs not found")
            
        logger.info("api_logs_upload_selected_components result: %s", result)
        return logsUploadSelectedComponentsResponse.model_validate(result)
    else:
        raise HTTPException(status_code=400, detail="Missing identifier or selected_components in the request")


@router.post(
    "/upload/selected_functionalities",
    response_model=logsUploadSelectedFunctionalitiesResponse,
    summary="Upload selected functionalities",
    description="Persist the functionality selections that should guide log analysis.",
)
async def api_logs_upload_selected_functionalities(
    payload: logsUploadSelectedFunctionalitiesQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> logsUploadSelectedFunctionalitiesResponse:
    identifier = payload.identifier
    selected_functionalities = payload.selected_functionalities
    if identifier and selected_functionalities:
        logger.info("Received selected functionalities for identifier %s: %s", identifier, selected_functionalities)
        result= await logs_analyzer_upload_selected_functionalities(
            identifier=identifier,
            selected_functionalities=selected_functionalities,
            current_user=current_user,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Logs not found")
            
        logger.info("api_logs_upload_selected_functionalities result: %s", result)
        return logsUploadSelectedFunctionalitiesResponse.model_validate(result)
    else:
        raise HTTPException(status_code=400, detail="Missing identifier or selected_functionalities in the request")


@router.post(
    "/upload/timebound",
    response_model=logsUploadTimeBoundResponse,
    summary="Upload log time bounds",
    description="Store the time window that should be used to scope the log analysis.",
)
async def api_logs_upload_timebound(
    payload: logsUploadTimeBoundQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> logsUploadTimeBoundResponse:
    identifier = payload.identifier
    logs_starttime = payload.logs_starttime
    logs_endtime = payload.logs_endtime
    if identifier and logs_starttime and logs_endtime:
        logger.info("Received timebound logs for identifier %s: starttime=%s, endtime=%s", identifier, logs_starttime, logs_endtime)
        result = await logs_analyzer_upload_timebound(
            identifier=identifier,
            logs_starttime=logs_starttime,
            logs_endtime=logs_endtime,
            current_user=current_user,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Logs not found")
            
        logger.info("api_logs_upload_timebound result: %s", result)
        return logsUploadTimeBoundResponse.model_validate(result)
    else:
        raise HTTPException(status_code=400, detail="Missing identifier or logs_starttime/logs_endtime in the request")


@router.post(
    "/generate/events",
    response_model=logsGenerateEventsResponse,
    summary="Generate log events for analysis",
    description="Generate log events from the uploaded log artifacts before starting analysis.",
)
async def api_logs_generate_events(
    payload: logsGenerateEventsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> logsGenerateEventsResponse:

    logger.info("api_logs_generate_events called with payload: %s", payload.identifier)
    result = await logs_analyzer_generate_events(
        identifier=payload.identifier,
        logs_tar_file=payload.logs_tar_file,
        logs_path=payload.logs_path,
        current_user=current_user,
    )
    
    if result is None:
        raise HTTPException(status_code=404, detail="Logs not found")
    
    logger.info("api_logs_generate_events result: %s", result)
    return logsGenerateEventsResponse(
        status="success",
        message="Events generated successfully",
        events_file=result.get("events_file"),
        events_path=result.get("events_path")
    )


@router.get(
    "/generated/events/details",
    response_model=logsGeneratedEventsDetailsResponse,
    summary="Get generated events info",
    description="Retrieve information about the generated events from the uploaded log artifacts.",
)
async def api_logs_generated_events_details(
    query: logsGeneratedEventsDetailsQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> logsGeneratedEventsDetailsResponse:

    logger.info("api_logs_generated_events_details called with payload: %s", query.identifier)
    result = await logs_analyzer_generated_events_details(
        identifier=query.identifier,
        events_file=query.events_file,
        events_path=query.events_path,
        current_user=current_user,
    )
    
    if result is None:
        raise HTTPException(status_code=404, detail="Logs not found")

    if result.get("status") == "error":
        raise HTTPException(status_code=404, detail=result.get("message") or "Failed to extract events details from logs")

    logger.info("api_logs_generated_events_details result: %s", result)
    return logsGeneratedEventsDetailsResponse.model_validate(result)


#-----------------------------------------------------------------
# Blow APIs are non-blocking calls
# API consumer should get the referenced task_id in response 
# can use task_id to query for status or cancel the task 
#-----------------------------------------------------------------

@router.post(
    "/analysis/start",
    response_model=logsAnalysisStartResponse,
    summary="Start log analysis",
    description="Start asynchronous log analysis for a prepared session using the selected provider and model.",
)
async def api_logs_analysis_start(
    payload: logsAnalysisStartQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> logsAnalysisStartResponse:
    logger.info(
        "api_logs_analysis_start called with payload: identifier=%s analysis_mode=%s llm_account=%s llm_model=%s llm_provider=%s",
        payload.identifier,
        payload.analysis_mode,
        payload.llm_account,
        payload.llm_model,
        payload.llm_provider,
    )
    if payload.identifier and payload.analysis_mode:
        logger.info("Starting analysis for identifier %s with LLM model %s and analysis mode %s", payload.identifier, payload.llm_model, payload.analysis_mode)
    else:
        raise HTTPException(status_code=400, detail="Missing identifier, llm_model or analysis_mode in the request")
    
    result = await logs_analyzer_analysis_start(
        identifier=payload.identifier,
        analysis_mode=payload.analysis_mode,
        llm_account=payload.llm_account,
        llm_provider=payload.llm_provider,
        llm_model=payload.llm_model,
        prompt_name=payload.prompt_name,
        current_user=current_user,
    )
    
    if result is None:
        raise HTTPException(status_code=404, detail="Logs not found")
    
    logger.info("api_logs_analysis_start result: %s", result)
    return logsAnalysisStartResponse.model_validate(result)

@router.get(
    "/analysis/status",
    response_model=logsAnalysisStatusResponse,
    summary="Get log analysis status",
    description="Return the current state and results for a log analysis session.",
)
async def api_logs_analysis_status(
    payload: logsAnalysisStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> logsAnalysisStatusResponse:
    logger.info("api_logs_analysis_status called with payload: %s", payload.task_id)
    try:
        result = await logs_analyzer_analysis_status(
            task_id=payload.task_id,
            current_user=current_user,
        )
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    
    if result is None:
        raise HTTPException(status_code=404, detail="Logs not found")
    
    logger.info("api_logs_analysis_status result: %s", result)
    return logsAnalysisStatusResponse.model_validate(result)


@router.post(
    "/generate/events/start",
    response_model=logsGenerateEventsStartResponse,
    summary="Start generate events analysis",
    description="Start asynchronous generate events analysis for a prepared session using the selected provider and model.",
)
async def api_generate_events_start(
    payload: logsGenerateEventsStartQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> logsGenerateEventsStartResponse:
    logger.info(
        "api_generate_events_start called with identifier=%s logs_tar_file=%s logs_set=%s process_name=%s",
        payload.identifier,
        payload.logs_tar_file,
        payload.logs_set,
        payload.process_name,
    )
    if payload.identifier:
        logger.info("Starting generate events analysis for identifier %s", payload.identifier)
    else:
        raise HTTPException(status_code=400, detail="Missing identifier in the request")
    
    result = await logs_analyzer_generate_events_start(
        identifier=payload.identifier,
        logs_tar_file=payload.logs_tar_file,
        logs_set=payload.logs_set,
        process_name=payload.process_name,
        current_user=current_user,
    )
    
    if result is None:
        raise HTTPException(status_code=404, detail="Logs not found")
    
    logger.info("api_generate_events_start result: %s", result)
    return logsGenerateEventsStartResponse.model_validate(result)


@router.get(
    "/generate/events/status",
    response_model=logsGenerateEventsStatusResponse,
    summary="Get generate events analysis status",
    description="Get the current status of an asynchronous generate events analysis for a prepared session.",
)
async def api_generate_events_status(
    query: logsGenerateEventsStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> logsGenerateEventsStatusResponse:
    logger.info("api_generate_events_status called with payload: %s", query.task_id)
    if query.task_id:
        logger.info("Getting generate events analysis status for task_id %s", query.task_id)
    else:
        raise HTTPException(status_code=400, detail="Missing task_id in the request")
    
    result = await logs_analyzer_generate_events_status(
        task_id=query.task_id,
        current_user=current_user,
    )
    
    if result is None:
        raise HTTPException(status_code=404, detail="Logs not found")
    
    logger.info("api_generate_events_status result: %s", result)
    return logsGenerateEventsStatusResponse.model_validate(result)

@router.post(
    "/generate/events/cancel",
    response_model=logsGenerateEventsCancelResponse,
    summary="Cancel generate events analysis",
    description="Cancel an ongoing asynchronous generate events analysis for a prepared session.",
)
@safe_route(route_name="api_generate_events_cancel")
async def api_generate_events_cancel(
    query: logsGenerateEventsCancelQuery,
    current_user: userInfo = Depends(get_current_user),
) -> logsGenerateEventsCancelResponse:
    logger.info("api_generate_events_cancel called with payload: %s", query.task_id)
    if query.task_id:
        logger.info("Cancelling generate events analysis for task_id %s", query.task_id)
    else:
        raise HTTPException(status_code=400, detail="Missing task_id in the request")

    result = await logs_analyzer_generate_events_cancel(
        task_id=query.task_id,
        current_user=current_user,
    )

    if result is None:
        raise HTTPException(status_code=404, detail="Logs not found")

    logger.info("api_generate_events_cancel result: %s", result)
    return logsGenerateEventsCancelResponse.model_validate(result)

@router.get(
    "/find/crash/logsset",
    response_model=logsFindCrashLogssetResponse,
    summary="Find crash log set by timestamp",
    description=(
        "Identify the correct log-set folder within the uploaded log archive "
        "by grepping for the crash timestamp. Returns the relative folder path "
        "that should be passed to the events-generation step."
    ),
)
async def api_logs_find_crash_logsset(
    query: logsFindCrashLogssetQuery = Depends(),
    current_user: userInfo = Depends(get_current_user),
) -> logsFindCrashLogssetResponse:
    logger.info(
        "api_logs_find_crash_logsset called: identifier=%s crash_timestamp=%d",
        query.identifier,
        query.crash_timestamp,
    )
    if not query.identifier or not query.crash_timestamp:
        raise HTTPException(
            status_code=400,
            detail="Missing identifier or crash_timestamp in the request",
        )

    result = await logs_analyzer_find_crash_logsset(
        identifier=query.identifier,
        crash_timestamp=query.crash_timestamp,
        current_user=current_user,
    )

    if result is None:
        raise HTTPException(status_code=404, detail="Logs not found")

    logger.info("api_logs_find_crash_logsset result: %s", result)
    return logsFindCrashLogssetResponse.model_validate(result)
