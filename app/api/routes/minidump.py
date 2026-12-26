from typing import Dict

from fastapi import APIRouter, Depends, Body,HTTPException
import base64
from pathlib import Path

# models
from app.core.aiassistant.incidents.ai_assistant import aiassistant_create_prompt
from app.models.user import userInfo
from app.models.minidump import (
    minidumpGeneratePromptsQuery,
    minidumpGeneratePromptsResponse,
    minidumpListDumpsQuery,
    minidumpListDumpsResponse,
    minidumpDownloadDumpsQuery,
    minidumpDownloadDumpsResponse,
    minidumpUpdatePromptsQuery,
    minidumpUpdatePromptsResponse,
    minidumpUploadDumpsQuery,
    minidumpUploadDumpsResponse,
    minidumpImpactedComponentsQuery,
    minidumpImpactedComponentsResponse,
    minidumpGenerateSymbolsQuery,
    minidumpResolveSymbolsQuery,
    minidumpGenerateSymbolsResponse,
    minidumpResolveSymbolsResponse,
    minidumpGenerateSymbolsStartQuery,
    minidumpGenerateSymbolsStartResponse,
    minidumpGenerateSymbolsStatusQuery,
    minidumpGenerateSymbolsStatusResponse,
    minidumpGenerateSymbolsCancelQuery,
    minidumpGenerateSymbolsDeleteQuery,
    minidumpGenerateSymbolsTaskActionResponse,
    minidumpResolveSymbolsStartQuery,
    minidumpResolveSymbolsStartResponse,
    minidumpResolveSymbolsStatusQuery,
    minidumpResolveSymbolsStatusResponse,
    minidumpResolveSymbolsCancelQuery,
    minidumpResolveSymbolsDeleteQuery,
    minidumpResolveSymbolsTaskActionResponse,
    minidumpAnalysisStartQuery,
    minidumpAnalysisStartResponse,
    minidumpAnalysisStatusQuery,
    minidumpAnalysisStatusResponse,
    minidumpStackwalkDmpQuery,
    minidumpStackwalkDmpResponse,
    minidumpPreResolvedCallstackQuery,
    minidumpPreResolvedCallstackResponse,
    minidumpSaveCrashMetadataQuery,
    minidumpSaveCrashMetadataResponse,
)

# analyzers
from app.analyzers.user_analyzer import get_current_user,get_target_user_admin
from app.analyzers.minidump_analyzer import (
    minidump_analyzer_generate_prompts,
    minidump_analyzer_update_prompts,
    minidump_analyzer_impacted_components,
    minidump_analyzer_list_dumps,
    minidump_analyzer_download_dumps,
    minidump_analyzer_resolve_symbols,
    minidump_analyzer_upload_dumps,
    minidump_analyzer_generate_symbols,
    minidump_analyzer_generate_symbols_start,
    minidump_analyzer_generate_symbols_status,
    minidump_analyzer_generate_symbols_cancel,
    minidump_analyzer_generate_symbols_delete,
    minidump_analyzer_resolve_symbols_start,
    minidump_analyzer_resolve_symbols_status,
    minidump_analyzer_resolve_symbols_cancel,
    minidump_analyzer_resolve_symbols_delete,
    minidump_analyzer_analysis_start,
    minidump_analyzer_analysis_status,
    minidump_analyzer_analysis_cancel,
    minidump_analyzer_analysis_delete,
    minidump_analyzer_stackwalk_dmp,
    minidump_analyzer_write_pre_resolved_callstack,
    minidump_analyzer_save_crash_metadata,
)

# api error
from app.utils.upstream_errors import raise_if_upstream_error

# logger
import logging
logger = logging.getLogger(__name__)


router = APIRouter(tags=["Minidump"])

#-------------------------------------------------------
# Blow APIs are blocking calls
# API consumer should expect some delay in response and 
# should set appropriate timeout when calling these APIs
#-------------------------------------------------------

@router.get(
    "/list/dumps",
    summary="List dumps",
    description="Return dump summaries for a MAC and time range from the configured NA Stack Portal endpoint.",
)
async def api_minidump_list_dumps(
    params: minidumpListDumpsQuery = Depends(), 
    current_user: userInfo = Depends(get_current_user))-> minidumpListDumpsResponse:

    logger.info("api_minidump_list_dumps called with params: %s", params)
    try:
        result = await minidump_analyzer_list_dumps(
            mac=params.mac,
            startDateTime=params.startDateTime,
            endDateTime=params.endDateTime)
        
        if result is None:
            raise HTTPException(status_code=404, detail="Dumps not found")
        
        return minidumpListDumpsResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_list_dumps: %s", e)
        raise


@router.post(
    "/download/dumps",
    summary="Download dump artifacts",
    description="Download a base64-encoded minidump artifact associated with a fingerprint.",
)
async def api_minidump_download_dumps(
    payload: minidumpDownloadDumpsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpDownloadDumpsResponse:

    logger.info("api_minidump_download called with playload: identifier=%s, dmp_json_url=%s, dmp_txt_url=%s, dmp_tar_url=%s", payload.identifier, payload.dmp_json_url, payload.dmp_txt_url, payload.dmp_tar_url)
    try:
        result = await minidump_analyzer_download_dumps(
            identifier=payload.identifier,
            dmp_json_url=payload.dmp_json_url,
            dmp_txt_url=payload.dmp_txt_url,
            dmp_tar_url=payload.dmp_tar_url,
            current_user=current_user,
            )
        
        if result is None:
            raise HTTPException(status_code=404, detail="Minidump not found")
        
        logger.info("api_minidump_download result: %s", result)
        return minidumpDownloadDumpsResponse.model_validate(result)

    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_minidump_download: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/upload/dumps",
    summary="Upload dump artifacts",
    description="Upload a base64-encoded minidump artifact and associate it with a fingerprint.",
)
async def api_minidump_upload_dumps(
    payload: minidumpUploadDumpsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpUploadDumpsResponse:

    logger.info("api_minidump_upload called with playload: filename=%s, mime=%s, metadata=%s", payload.filename, payload.mime, payload.metadata)
    
    try:
        logger.info("Received content length: %d characters", len(payload.content))
        # The content is expected to be a base64-encoded string, we need to decode it before saving
        decoded_content = base64.b64decode(payload.content)
        logger.info("Decoded content length: %d bytes", len(decoded_content))
        
        result = await minidump_analyzer_upload_dumps(
            identifier=payload.identifier,
            dump_id=payload.dump_id,
            filename=payload.filename,
            mime=payload.mime,
            content=decoded_content,
            metadata=payload.metadata,
            current_user=current_user)
        
        if result is None:
            raise HTTPException(status_code=404, detail="Minidump not found")
        
        logger.info("api_minidump_upload result: %s", result)
        return minidumpUploadDumpsResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_minidump_upload: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.get(
    "/generate/impactedcomponents",
    summary="Impacted source components from dump artifacts",
    description="Identify the impacted source components from the provided dump artifacts",
)
async def api_minidump_generate_impacted_components(
    query: minidumpImpactedComponentsQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> minidumpImpactedComponentsResponse:

    logger.info("api_minidump_generate_impactedcomponents called with playload: identifier=%s", query.identifier)
    
    try:
        result = await minidump_analyzer_impacted_components(
            identifier=query.identifier,
            current_user=current_user)

        if result is None:
            raise HTTPException(status_code=404, detail="Minidump not found")


        logger.info("api_minidump_generate_impactedcomponents result: %s", result)
        return minidumpImpactedComponentsResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_minidump_generate_impactedcomponents: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.get(
    "/stackwalk/dmp",
    summary="Run stackwalk on uploaded DMP archive",
    description="Extract the .dmp from the uploaded .dmp.tgz and run minidump_stackwalk to generate a "
                "human-readable txt file. Returns the txt content, callstack lines, and whether symbols "
                "appear to be resolved.",
)
async def api_minidump_stackwalk_dmp(
    query: minidumpStackwalkDmpQuery = Depends(),
    current_user: userInfo = Depends(get_current_user),
) -> minidumpStackwalkDmpResponse:
    logger.info("api_minidump_stackwalk_dmp called with identifier=%s", query.identifier)
    try:
        result = await minidump_analyzer_stackwalk_dmp(
            identifier=query.identifier,
            current_user=current_user,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Dump not found")
        return minidumpStackwalkDmpResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_minidump_stackwalk_dmp: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/pre-resolved/callstack",
    summary="Write pre-resolved crashed-thread callstack",
    description="When the uploaded .txt or .json already contains resolved symbols, extract the "
                "crashed thread frames and persist them as a .pre_resolved.callstack.txt file. "
                "The prompt builder will prefer this over the unresolved stackwalk registers output.",
)
async def api_minidump_write_pre_resolved_callstack(
    payload: minidumpPreResolvedCallstackQuery = Body(...),
    current_user: userInfo = Depends(get_current_user),
) -> minidumpPreResolvedCallstackResponse:
    logger.info(
        "api_minidump_write_pre_resolved_callstack called: identifier=%s",
        payload.identifier,
    )
    try:
        result = await minidump_analyzer_write_pre_resolved_callstack(
            identifier=payload.identifier,
            current_user=current_user,
        )
        return minidumpPreResolvedCallstackResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_minidump_write_pre_resolved_callstack: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/save/crash-metadata",
    summary="Save crash metadata to workspace",
    description="Persist crash timestamp, process name, PID, thread ID and crash classifier "
                "to crash_metadata.json in the incident workspace so the AI prompt includes them.",
)
async def api_minidump_save_crash_metadata(
    payload: minidumpSaveCrashMetadataQuery = Body(...),
    current_user: userInfo = Depends(get_current_user),
) -> minidumpSaveCrashMetadataResponse:
    logger.info(
        "api_minidump_save_crash_metadata: identifier=%s crash_timestamp=%s process=%s",
        payload.identifier, payload.crash_timestamp, payload.process_name,
    )
    try:
        result = await minidump_analyzer_save_crash_metadata(
            identifier=payload.identifier,
            crash_timestamp=payload.crash_timestamp,
            process_name=payload.process_name,
            process_crashed_id=payload.process_crashed_id,
            thread_id=payload.thread_id,
            crash_classifier=payload.crash_classifier,
            current_user=current_user,
        )
        return minidumpSaveCrashMetadataResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error in api_minidump_save_crash_metadata: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/generate/symbols",
    summary="Generate symbols from RootFS",
    description="Generate symbols from the specified RootFS for the given RDK type and image name.",
)
async def api_minidump_generate_symbols(
    payload: minidumpGenerateSymbolsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpGenerateSymbolsResponse:
    logger.info("api_minidump_generate_symbols called with identifier: %s, rootfs_file: %s, rootfs_path: %s", payload.identifier, payload.rootfs_file, payload.rootfs_path)

    try:
        result = await minidump_analyzer_generate_symbols(
                                    identifier=payload.identifier,
                                    rootfs_file=payload.rootfs_file, 
                                    rootfs_path=payload.rootfs_path, 
                                    current_user=current_user)
        if result is None:
            raise HTTPException(status_code=404, detail="RootFS not found")
        
        return minidumpGenerateSymbolsResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_generate_symbols: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/resolve/symbols",
    summary="Resolve symbols from RootFS",
    description="Resolve symbols for the specified identifier using the provided RootFS archive.",
)
async def api_minidump_dumps_resolve_symbols(
    payload: minidumpResolveSymbolsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpResolveSymbolsResponse:
    logger.info("api_minidump_dumps_resolve_symbols called with identifier: %s, symbols_path: %s", payload.identifier, payload.symbols_path)

    try:
        result = await minidump_analyzer_resolve_symbols(
            identifier=payload.identifier,
            symbols_path=payload.symbols_path,
            current_user=current_user,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Failed to resolve symbols")
        return minidumpResolveSymbolsResponse.model_validate(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_dumps_resolve_symbols: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/generate/prompts",
    summary="Generate AI assistant prompts from dump artifacts",
    description="Generate AI assistant prompts based on the specified identifier and mode, optionally filtered by component name.",
)
async def api_minidump_generate_prompts(
    payload: minidumpGeneratePromptsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)
) -> minidumpGeneratePromptsResponse:
    logger.info("api_minidump_generate_prompts called with identifier: %s, mode: %s, component_name: %s", payload.identifier, payload.mode, payload.component_name)
    try:
        prompt_details = await minidump_analyzer_generate_prompts(
            identifier=payload.identifier,
            mode=payload.mode,
            component_name=payload.component_name,
            llm_provider=payload.llm_provider,
            llm_model=payload.llm_model,
            prompt_name=payload.prompt_name,
            current_user=current_user
        )
        return minidumpGeneratePromptsResponse.model_validate(prompt_details)
    except Exception as e:
        logger.error("Error in api_minidump_generate_prompts: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/update/prompts",
    summary="Update AI assistant prompts",
    description="Update AI assistant prompts based on the specified identifier and mode, optionally filtered by component name.",
)
async def api_minidump_update_prompts(
    payload: minidumpUpdatePromptsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpUpdatePromptsResponse:
    logger.info("api_minidump_update_prompts called with identifier: %s", payload.identifier)
    try:
        prompt_details = await minidump_analyzer_update_prompts(
            identifier=payload.identifier,
            system_prompt=payload.system_prompt,
            user_prompt=payload.user_prompt,
            current_user=current_user
        )
        return minidumpUpdatePromptsResponse.model_validate(prompt_details)
    except Exception as e:
        logger.error("Error in api_minidump_update_prompts: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


#-----------------------------------------------------------------
# Blow APIs are non-blocking calls
# API consumer should get the referenced task_id in response 
# can use task_id to query for status or cancel the task 
#-----------------------------------------------------------------


@router.post(
    "/generate/symbols/start",
    summary="Start background symbol generation",
    description="Queue symbol generation from a RootFS and return the task identifier.",
)
async def api_minidump_generate_symbols_start(
    payload: minidumpGenerateSymbolsStartQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpGenerateSymbolsStartResponse:
    logger.info("api_minidump_generate_symbols_start called with identifier: %s", payload.identifier)
    try:
        result = await minidump_analyzer_generate_symbols_start(
            identifier=payload.identifier,
            rootfs_file=payload.rootfs_file,
            current_user=current_user,
        )
        return minidumpGenerateSymbolsStartResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_minidump_generate_symbols_start: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.get(
    "/generate/symbols/status",
    summary="Get symbol generation status",
    description="Return the status of a queued symbol generation task.",
)
async def api_minidump_generate_symbols_status(
    params: minidumpGenerateSymbolsStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> minidumpGenerateSymbolsStatusResponse:
    logger.info("api_minidump_generate_symbols_status called with task_id: %s", params.task_id)
    try:
        result = await minidump_analyzer_generate_symbols_status(
            task_id=params.task_id,
            current_user=current_user,
        )
        symbols_path_raw = result.get("symbols_path")
        return minidumpGenerateSymbolsStatusResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_minidump_generate_symbols_status: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/generate/symbols/cancel",
    summary="Cancel symbol generation",
    description="Cancel a queued or running symbol generation task.",
)
async def api_minidump_generate_symbols_cancel(
    payload: minidumpGenerateSymbolsCancelQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpGenerateSymbolsTaskActionResponse:
    logger.info("api_minidump_generate_symbols_cancel called with task_id: %s", payload.task_id)
    try:
        result = await minidump_analyzer_generate_symbols_cancel(
            task_id=payload.task_id,
            current_user=current_user,
        )
        if result.get("status") in {"success", "failed"}:
            raise HTTPException(status_code=409, detail=result.get("error") or "Task is already finished.")
        return minidumpGenerateSymbolsTaskActionResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_generate_symbols_cancel: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.delete(
    "/generate/symbols/delete",
    summary="Delete symbol generation task",
    description="Delete a terminal symbol generation task from the Celery backend.",
)
async def api_minidump_generate_symbols_delete(
    params: minidumpGenerateSymbolsDeleteQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> minidumpGenerateSymbolsTaskActionResponse:
    logger.info("api_minidump_generate_symbols_delete called with task_id: %s", params.task_id)
    try:
        result = await minidump_analyzer_generate_symbols_delete(
            task_id=params.task_id,
            current_user=current_user,
        )
        if result.get("status") in {"pending", "progress"}:
            raise HTTPException(status_code=409, detail=result.get("error") or "Task is still active.")
        return minidumpGenerateSymbolsTaskActionResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_generate_symbols_delete: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/resolve/symbols/start",
    summary="Start background symbol resolution",
    description="Queue symbol resolution for a fingerprint using the existing dump files and return the task identifier.",
)
async def api_minidump_resolve_symbols_start(
    payload: minidumpResolveSymbolsStartQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpResolveSymbolsStartResponse:
    logger.info("api_minidump_resolve_symbols_start called with identifier: %s", payload.identifier)
    try:
        result = await minidump_analyzer_resolve_symbols_start(
            identifier=payload.identifier,
            symbols_path=payload.symbols_path,
            current_user=current_user,
        )
        return minidumpResolveSymbolsStartResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_minidump_resolve_symbols_start: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.get(
    "/resolve/symbols/status",
    summary="Get symbol resolution status",
    description="Return the status and any completed output for a symbol resolution task.",
)
async def api_minidump_resolve_symbols_status(
    params: minidumpResolveSymbolsStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> minidumpResolveSymbolsStatusResponse:
    logger.info("api_minidump_resolve_symbols_status called with task_id: %s", params.task_id)
    try:
        result = await minidump_analyzer_resolve_symbols_status(
            task_id=params.task_id,
            current_user=current_user,
        )
        return minidumpResolveSymbolsStatusResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        logger.error("Error in api_minidump_resolve_symbols_status: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/resolve/symbols/cancel",
    summary="Cancel symbol resolution",
    description="Cancel a queued or running symbol resolution task.",
)
async def api_minidump_resolve_symbols_cancel(
    payload: minidumpResolveSymbolsCancelQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpResolveSymbolsTaskActionResponse:
    logger.info("api_minidump_resolve_symbols_cancel called with task_id: %s", payload.task_id)
    try:
        result = await minidump_analyzer_resolve_symbols_cancel(
            task_id=payload.task_id,
            current_user=current_user,
        )
        if result.get("status") in {"success", "failed"}:
            raise HTTPException(status_code=409, detail=result.get("error") or "Task is already finished.")
        return minidumpResolveSymbolsTaskActionResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_resolve_symbols_cancel: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.delete(
    "/resolve/symbols/delete",
    summary="Delete symbol resolution task",
    description="Delete a terminal symbol resolution task from the Celery backend.",
)
async def api_minidump_resolve_symbols_delete(
    params: minidumpResolveSymbolsDeleteQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> minidumpResolveSymbolsTaskActionResponse:
    logger.info("api_minidump_resolve_symbols_delete called with task_id: %s", params.task_id)
    try:
        result = await minidump_analyzer_resolve_symbols_delete(
            task_id=params.task_id,
            current_user=current_user,
        )
        if result.get("status") in {"pending", "progress"}:
            raise HTTPException(status_code=409, detail=result.get("error") or "Task is still active.")
        return minidumpResolveSymbolsTaskActionResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_resolve_symbols_delete: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.post(
    "/analysis/start",
    summary="Start analysis",
    description="Start analysis for the specified RootFS for the given RDK type and image name.",
)
async def api_minidump_analysis_start(
    payload: minidumpAnalysisStartQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) ->minidumpAnalysisStartResponse:
    logger.info("api_minidump_analysis_start called with identifier: %s", payload.identifier)

    try:
        result = await minidump_analyzer_analysis_start(
                                    identifier=payload.identifier,
                                    type_of_analysis=payload.type_of_analysis,
                                    llm_account=payload.llm_account,
                                    llm_provider=payload.llm_provider,
                                    llm_model=payload.llm_model,
                                    prompt_name=payload.prompt_name,
                                    process_name=payload.process_name,
                                    current_user=current_user)
        if result is None:
            raise HTTPException(status_code=404, detail="analysis result not found")
        return minidumpAnalysisStartResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_analysis_start: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")

@router.post(
    "/admin/analysis/{username}/start",
    summary="Start analysis for a user's incident",
    description="Start analysis for a specified user's incident. Admin access required.",
)
async def api_minidump_admin_analysis_start(
    username: str,
    payload: minidumpAnalysisStartQuery = Body(...),
    target_user: userInfo = Depends(get_target_user_admin),
) -> minidumpAnalysisStartResponse:
    logger.info("api_minidump_admin_analysis_start called: username=%s, incident_id=%s", username,payload.identifier,)

    try:
        result = await minidump_analyzer_analysis_start(
                                    identifier=payload.identifier,
                                    type_of_analysis=payload.type_of_analysis,
                                    llm_account=payload.llm_account,
                                    llm_provider=payload.llm_provider,
                                    llm_model=payload.llm_model,
                                    prompt_name=payload.prompt_name,
                                    process_name=payload.process_name,
                                    current_user=target_user,
                                )

        if result is None:
            raise HTTPException(status_code=404, detail="analysis result not found",)
        return minidumpAnalysisStartResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_admin_analysis_start: %s", e,exc_info=True,)
        raise HTTPException(status_code=500, detail="Internal Server Error",)

@router.get(
    "/analysis/status",
    summary="Get analysis status",
    description="Get the status of the analysis for the specified RootFS for the given RDK type and image name.",
)
async def api_minidump_analysis_status(
    params: minidumpAnalysisStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> minidumpAnalysisStatusResponse:
    logger.info("api_minidump_analysis_status called with task_id: %s", params.task_id)

    try:
        result = await minidump_analyzer_analysis_status(
                                    task_id=params.task_id,
                                    current_user=current_user)
        if result is None:
            raise HTTPException(status_code=404, detail="Analysis result not found")
        return minidumpAnalysisStatusResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_analysis_status: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")

@router.get(
    "/admin/analysis/{username}/status",
    summary="Get analysis status for a user's incident",
    description="Get analysis status for a specified user's analysis task. Admin access required.",
)
async def api_minidump_admin_analysis_status(
    username: str,
    params: minidumpAnalysisStatusQuery = Depends(),
    target_user: userInfo = Depends(get_target_user_admin)) -> minidumpAnalysisStatusResponse:
    logger.info("api_minidump_admin_analysis_status called: username=%s, task_id=%s",username,params.task_id,)

    try:
        result = await minidump_analyzer_analysis_status(
                                task_id=params.task_id,
                                current_user=target_user,
                            )
        if result is None:
            raise HTTPException(status_code=404, detail="Analysis result not found",)
        return minidumpAnalysisStatusResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_admin_analysis_status: %s",e,exc_info=True,)
        raise HTTPException(status_code=500, detail="Internal Server Error",)

@router.post(
    "/analysis/cancel",
    summary="Cancel analysis",
    description="Cancel the analysis for the specified RootFS for the given RDK type and image name.",
)
async def api_minidump_analysis_cancel(
    payload: minidumpAnalysisStatusQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> minidumpAnalysisStatusResponse:
    logger.info("api_minidump_analysis_cancel called with task_id: %s", payload.task_id)

    try:
        result = await minidump_analyzer_analysis_cancel(
                                    task_id=payload.task_id,
                                    current_user=current_user)
        if result is None:
            raise HTTPException(status_code=404, detail="Analysis result not found")
        return minidumpAnalysisStatusResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_analysis_cancel: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")

@router.post(
    "/admin/analysis/{username}/cancel",
    summary="Cancel analysis for a user's incident",
    description="Cancel a specified user's analysis task. Admin access required.",
)
async def api_minidump_admin_analysis_cancel(
    username: str,
    payload: minidumpAnalysisStatusQuery = Body(...),
    target_user: userInfo = Depends(get_target_user_admin)) -> minidumpAnalysisStatusResponse:
    logger.info("api_minidump_admin_analysis_cancel called:username=%s, task_id=%s", username,payload.task_id,)
    try:
        result = await minidump_analyzer_analysis_cancel(
                                task_id=payload.task_id,
                                current_user=target_user,
                            )
        if result is None:
            raise HTTPException(status_code=404, detail="Analysis result not found",)
        return minidumpAnalysisStatusResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403,detail=str(e),)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_admin_analysis_cancel: %s", e, exc_info=True,)
        raise HTTPException(status_code=500,detail="Internal Server Error",)

@router.delete(
    "/analysis/delete",
    summary="Delete analysis",
    description="Delete the analysis task and its associated results for the given task ID.",
)
async def api_minidump_analysis_delete(
    params: minidumpAnalysisStatusQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> minidumpAnalysisStatusResponse:
    logger.info("api_minidump_analysis_delete called with task_id: %s", params.task_id)

    try:
        result = await minidump_analyzer_analysis_delete(
                                    task_id=params.task_id,
                                    current_user=current_user)
        if result is None:
            raise HTTPException(status_code=404, detail="Analysis result not found")
        return minidumpAnalysisStatusResponse.model_validate(result)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error in api_minidump_analysis_delete: %s", e)
        raise HTTPException(status_code=500, detail="Internal Server Error")
