import asyncio
from datetime import datetime
from email.mime import message
from importlib import import_module
import threading
from typing import Any, Dict, List, Optional
from pathlib import Path

# models
from app.core.aiassistant.incidents.ai_assistant import aiassistant_calculate_prompt_tokens, aiassistant_create_prompt
from app.models.user import userInfo

# analyzers
from app.analyzers.aiassitant_analyzer import get_ai_analyzer

# api token client
from app.utils.apitoken import TokenClient

# downloader functions
from app.core.rdkstackportal.downloader import (
    portal_downloader_get_crashes,
    portal_downloader_get_dumps,
    portal_downloader_download_dumps,
    portal_downloader_get_impacted_components,
    portal_downloader_upload_dumps,
    portal_downloader_extract_callstack_from_dmp_txt,
    portal_downloader_dumps_details,
    portal_downloader_generate_symbols,
    portal_downloader_get_symbol_quality,
    portal_downloader_run_stackwalk_on_dmp_tgz,
    portal_downloader_write_pre_resolved_callstack,
    portal_downloader_save_crash_metadata,
)

# app error handling
from app.utils.upstream_errors import raise_if_upstream_error
from app.utils.user_helpers import owner_identifier_from_user as _owner_identifier
from app.utils.user_helpers import owner_identifier_from_user

from app.analyzers.analysis_facade import analysis_facade_start

# logger setup
import logging
logger = logging.getLogger(__name__)


_minidump_worker_module: Any = None
_minidump_worker_lock = threading.Lock()


def get_minidump_worker() -> Any:
    global _minidump_worker_module
    if _minidump_worker_module is None:
        with _minidump_worker_lock:
            if _minidump_worker_module is None:
                _minidump_worker_module = import_module("app.workers.minidump_worker")
    return _minidump_worker_module


async def minidump_analyzer_list_dumps(
    mac: str,
    startDateTime: datetime,
    endDateTime: datetime,
) -> dict:
    # generate SAT token for rdkstack portal API access
    token_client = TokenClient()  # reads env automatically
    codebig_token = await token_client.get_token(envtype="production")
    codebig_eu_token = await token_client.get_eu_token()
    logger.info(f"input to get_minidump: mac={mac}, startDateTime={startDateTime}, endDateTime={endDateTime}")
    
    # For now, this is the same as download_dump, but we can add extra processing here if needed
    callstack_infos = await portal_downloader_get_crashes(
        authtoken=codebig_token,
        eu_authtoken=codebig_eu_token,
        mac=mac,
        startDateTime=startDateTime.isoformat(),
        endDateTime=endDateTime.isoformat(),
    )
    status_code = callstack_infos.get("status", 0)
    if status_code != 200:
        logger.error(f"Failed to get crashes from stackportal for mac={mac}, status_code={status_code}, message={callstack_infos.get('message', '')}")
        return {
            "status": str(status_code),
            "message": callstack_infos.get("message", "Failed to get crashes from stackportal"),
            "items": []
        }
    else:
        return {
            "status": "success",
            "message": callstack_infos.get("message", ""),
            "items": callstack_infos.get("items", [])
        }


async def minidump_analyzer_get_dumps_callstack(
    mac: str,
    startDateTime: datetime,
    endDateTime: datetime,
    imagename: str,
    processname: str,
) -> Dict[str, Any]|None:
    # generate SAT token for rdkstack portal API access
    token_client = TokenClient()  # reads env automatically
    codebig_token = await token_client.get_token(envtype="production")
    codebig_eu_token = await token_client.get_eu_token()
    logger.info(f"input to get_minidump: mac={mac}, startDateTime={startDateTime}, endDateTime={endDateTime}, imagename={imagename}, processname={processname}")

    # download minidump using the token
    minidump_txt_file_fullpath = portal_downloader_get_dumps(
        authtoken=codebig_token,
        mac=mac,
        startDateTime=startDateTime.isoformat(),
        endDateTime=endDateTime.isoformat(),
        imagename=imagename,
        processname=processname,
        eu_authtoken=codebig_eu_token,
    )
    if not minidump_txt_file_fullpath or not isinstance(minidump_txt_file_fullpath, Path):
        return None  # or handle error appropriately
    
    minidump_txt_file = minidump_txt_file_fullpath.name
    minidump_txt_path = minidump_txt_file_fullpath.parent
    
    crashed_thread_callstack = await portal_downloader_extract_callstack_from_dmp_txt(minidump_txt_file, minidump_txt_path)
    if not crashed_thread_callstack:
        logger.error(f"Failed to extract callstack from minidump text file: {minidump_txt_file_fullpath}")
        crashed_thread_callstack = []

    return {
        "summary": "Minidump retrieved successfully",
        "crashed_thread": "\n".join(crashed_thread_callstack),
        "minidump_path": minidump_txt_path
    }


async def minidump_analyzer_download_dumps(
    identifier: str,
    dmp_txt_url:str,
    dmp_json_url:str,
    dmp_tar_url: str, 
    current_user: Optional[userInfo] = None,
) -> Dict[str, Any]|None:
    logger.info(f"minidump_analyzer_download_dumps identifier={identifier}, dmp_txt_url={dmp_txt_url}, dmp_json_url={dmp_json_url}, dmp_tar_url={dmp_tar_url}")
    # check whether this identifier data is downloaded from the portal
    owner_identifier = _owner_identifier(current_user)
    downloaded_dumps_details = portal_downloader_dumps_details(identifier, owner_identifier)    
    if not downloaded_dumps_details:
        logger.info(f"Is minidump data for identifier {identifier} downloaded? No")
        # generate SAT token for rdkstack portal API access
        token_client = TokenClient()  # reads env automatically
        codebig_token = await token_client.get_token(envtype="production")  
        codebig_eu_token = await token_client.get_eu_token()
        path_to_dmps = await portal_downloader_download_dumps(
            authtoken=codebig_token,
            eu_authtoken=codebig_eu_token,
            identifier=identifier,
            dmp_txt_url=dmp_txt_url,
            dmp_json_url=dmp_json_url,
            dmp_tar_url=dmp_tar_url,
            owner_identifier=owner_identifier)
        if not path_to_dmps:
            logger.error("Failed to download and extract minidump files.")
            return {
                "status": "error",
                "message": "Failed to download and extract minidump files.",
                "identifier": identifier,
                "dmp_json_file": None,
                "dmp_txt_file": None,
                "dmp_tar_file": None,
                "dumps_path": None
            }
        downloaded_dumps_details = portal_downloader_dumps_details(identifier, owner_identifier)
        if not downloaded_dumps_details:
            logger.error(f"Failed to get downloaded dumps details for identifier {identifier} after downloading.")
            return {
                "status": "error",
                "message": f"Failed to get downloaded dumps details for identifier {identifier} after downloading.",
                "identifier": identifier,
                "dmp_json_file": None,
                "dmp_txt_file": None,
                "dmp_tar_file": None,
                "dumps_path": None
            }
        logger.info(f"Downloaded and extracted minidump files for identifier {identifier} to: {downloaded_dumps_details}")
        return {
            "status": "success",
            "message": "Minidump files downloaded and extracted successfully.",
            "identifier": identifier,
            "dmp_json_file": downloaded_dumps_details.get("dmp_json_file", None),
            "dmp_txt_file": downloaded_dumps_details.get("dmp_txt_file", None),
            "dmp_tar_file": downloaded_dumps_details.get("dmp_tar_file", None),
            "dumps_path": downloaded_dumps_details.get("dumps_path", None)
        }
    logger.info(f"dumps are already downloaded for identifier {identifier}, dumps details: {downloaded_dumps_details}")
    return {
        "status": "success",
        "message": "Minidump files already downloaded.",
        "identifier": identifier,
        "dmp_json_file": downloaded_dumps_details.get("dmp_json_file", None),
        "dmp_txt_file": downloaded_dumps_details.get("dmp_txt_file", None),
        "dmp_tar_file": downloaded_dumps_details.get("dmp_tar_file", None),
        "dumps_path": downloaded_dumps_details.get("dumps_path", None)
    }
 

async def minidump_analyzer_upload_dumps(
    identifier: Optional[str],
    dump_id: Optional[str],
    filename: str,
    mime: str,
    content: bytes,
    metadata: Dict[str, Any]|None,
    current_user: Optional[userInfo] = None
) -> Dict[str, Any]|None:
    # This function would contain the logic to handle uploaded minidump files,
    # save them to a temporary location, and then process them as needed.
    logger.info(f"Received file upload: identifier={identifier}, dump_id={dump_id}, filename={filename}, mime={mime}, metadata={metadata}")
    dumps_uploaded_path = portal_downloader_upload_dumps(
        identifier,
        dump_id,
        filename,
        content,
        metadata,
        owner_identifier=_owner_identifier(current_user),
    )
    if dumps_uploaded_path:
        return {
            "status": "success",
            "message": "Minidump uploaded successfully",
            "file_url": f"{dumps_uploaded_path}/{filename}"
        }
    else:        
        logger.error(f"Failed to upload minidump for identifier {identifier}, dump_id {dump_id}, filename {filename}")
        return {
            "status": "error",
            "message": f"Failed to upload minidump for identifier {identifier}, dump_id {dump_id}, filename {filename}",
            "file_url": None
        }


async def minidump_analyzer_get_threads_callstack(
    dmp_txt_file: str,
    dumps_path: Path
) -> List[str]|None:
    dmp_txt_fullpath = dumps_path / dmp_txt_file
    if not dmp_txt_fullpath.exists():
        logger.error(f"Minidump text file not found at expected location: {dmp_txt_fullpath}")
        return []
    crashed_thread_callstack = await portal_downloader_extract_callstack_from_dmp_txt(dmp_txt_file, dumps_path)
    return crashed_thread_callstack if crashed_thread_callstack else []


def minidump_analyzer_get_dumps_details(
    identifier: str,
    current_user: Optional[userInfo] = None,
) -> Optional[Dict[str, Any]]:
    dumps_details = portal_downloader_dumps_details(identifier, _owner_identifier(current_user))
    logger.info(f"Minidump dumps details for identifier {identifier}: {dumps_details}")
    return dumps_details


async def minidump_analyzer_stackwalk_dmp(
    identifier: str,
    current_user: Optional[userInfo] = None,
) -> Dict[str, Any]:
    """Run minidump_stackwalk on the uploaded .dmp.tgz and return txt content + symbol quality."""
    logger.info(f"Running stackwalk on uploaded dmp.tgz for identifier: {identifier}")
    dumps_details = await asyncio.to_thread(
        portal_downloader_dumps_details, identifier, _owner_identifier(current_user)
    )
    if not dumps_details:
        return {
            "status": "failed",
            "message": f"No dumps found for identifier {identifier}",
            "txt_content": None,
            "txt_filename": None,
            "callstack": None,
            "symbols_resolved": None,
            "error": None,
        }

    dmp_tar_file = dumps_details.get("dmp_tar_file")
    dumps_path = dumps_details.get("dumps_path")

    if not dmp_tar_file:
        return {
            "status": "failed",
            "message": "No .dmp.tgz file found for this identifier",
            "txt_content": None,
            "txt_filename": None,
            "callstack": None,
            "symbols_resolved": None,
            "error": None,
        }

    if not dumps_path:
        return {
            "status": "failed",
            "message": "Dumps path not found for this identifier",
            "txt_content": None,
            "txt_filename": None,
            "callstack": None,
            "symbols_resolved": None,
            "error": None,
        }

    result = await asyncio.to_thread(
        portal_downloader_run_stackwalk_on_dmp_tgz,
        identifier,
        Path(dumps_path),
        dmp_tar_file,
    )
    return result


async def minidump_analyzer_write_pre_resolved_callstack(
    identifier: str,
    current_user: Optional[userInfo] = None,
) -> Dict[str, Any]:
    """
    Write a pre-resolved crashed-thread callstack file.
    """
    logger.info(
        "minidump_analyzer_write_pre_resolved_callstack called: identifier=%s",
        identifier,
    )
    result_path = await asyncio.to_thread(
        portal_downloader_write_pre_resolved_callstack,
        identifier,
        _owner_identifier(current_user),
    )
    if result_path is None:
        return {
            "status": "failed",
            "message": "Could not able to write pre-resolved callstack",
            "pre_resolved_callstack_file": None,
            "error": "write failed",
        }
    return {
        "status": "success",
        "message": f"Pre-resolved callstack written: {result_path.name}",
        "pre_resolved_callstack_file": result_path.name,
        "error": None,
    }


async def minidump_analyzer_save_crash_metadata(
    identifier: str,
    crash_timestamp: Optional[str],
    process_name: Optional[str],
    process_crashed_id: Optional[str],
    thread_id: Optional[str],
    crash_classifier: Optional[str],
    current_user: Optional[userInfo] = None,
) -> Dict[str, Any]:
    """Persist crash metadata to crash_metadata.json via the portal downloader."""
    logger.info(
        "minidump_analyzer_save_crash_metadata: identifier=%s crash_timestamp=%s process=%s",
        identifier, crash_timestamp, process_name,
    )
    success = await asyncio.to_thread(
        portal_downloader_save_crash_metadata,
        identifier,
        crash_timestamp,
        process_name,
        process_crashed_id,
        thread_id,
        crash_classifier,
        _owner_identifier(current_user),
    )
    if success:
        return {"status": "success", "message": "Crash metadata saved successfully.", "error": None}
    return {"status": "failed", "message": "Failed to save crash metadata.", "error": "write_failed"}


async def minidump_analyzer_impacted_components(
    identifier: str,
    current_user: Optional[userInfo] = None,
) -> Dict[str, Any]:    
    logger.info(f"Identifying impacted components for identifier: {identifier}")
    # portal_downloader_dumps_details is synchronous (filesystem I/O); run in a thread
    # so we don't block the FastAPI event loop while concurrent requests are waiting.
    dumps_details = await asyncio.to_thread(
        portal_downloader_dumps_details, identifier, _owner_identifier(current_user)
    )
    if not dumps_details:
        logger.error(f"No dumps details found for identifier {identifier}")
        return {
            "status": "error",
            "message": f"No dumps details found for identifier {identifier}",
            "components": [],
            "components_file": None
        }
    
    dmp_txt_file = dumps_details.get("dmp_txt_file")
    dumps_path = dumps_details.get("dumps_path")
    if not dmp_txt_file or not dumps_path:
        logger.error(f"Missing dmp_txt_file or dumps_path in dumps details for identifier {identifier}")
        return {
            "status": "error",
            "message": f"Missing dmp_txt_file or dumps_path in dumps details for identifier {identifier}",
            "components": [],
            "components_file": None
        }

    result = await portal_downloader_get_impacted_components(
        identifier, dmp_txt_file, dumps_path, _owner_identifier(current_user)
    )

    if not result:
        return {
            "status": "error",
            "message": f"No impacted components could be extracted for identifier {identifier}",
            "components": [],
            "components_file": None,
        }
    
    # Convert components dict to list of keys for API compatibility
    components_dict = result.get("components", {})
    components_list = list(components_dict.keys()) if isinstance(components_dict, dict) else []
    return {
        "status": "success",
        "message": "Impacted components identified successfully",
        "components": components_list,
        "components_file": result.get("components_file"),
    }


async def minidump_analyzer_is_symbols_resolved(
    callstack_info: List[str],
) -> bool:
    # Accept list input, but only process if list
    if not isinstance(callstack_info, list):
        logger.error(f"minidump_analyzer_is_symbols_resolved: Expected list, got {type(callstack_info)}")
        return False
    result = portal_downloader_get_symbol_quality(callstack_info)
    logger.info(f"Symbol quality analysis result: {result}")
    if result and isinstance(result, dict):
        score = result.get("score", 0)
        good_frames = result.get("good_frames", 0)
        # Define your own thresholds for determining if symbols are resolved
        if score >= 0.60 and good_frames >= 5:
            return True
    return False  # or return True if symbols are resolved


async def minidump_analyzer_generate_symbols(
    identifier: str,
    rootfs_file: str,
    rootfs_path: Path,
    current_user: Optional[userInfo]
) -> Optional[Dict[str, Any]]:
    logger.info(f"minidump_analyzer_generate_symbols called with rootfs_file: {rootfs_file}, rootfs_path: {rootfs_path} and identifier: {identifier}")

    dumps_details = portal_downloader_dumps_details(identifier, _owner_identifier(current_user))
    if not dumps_details:
        logger.error(f"No dumps details found for identifier {identifier}")
        return None
    dumps_path = dumps_details.get("dumps_path", "")
    dmp_txt_file = dumps_details.get("dmp_txt_file", "")

    try:
        symbols_path = await portal_downloader_generate_symbols(
                                                    dmp_txt_file = dmp_txt_file, 
                                                    dumps_path = dumps_path, 
                                                    rootfs_file = rootfs_file, 
                                                    current_user = current_user)
        
        if symbols_path is None:
            logger.error("Failed to generate the symbols")
            return None
        
        symbols_result = {
            "status": "success",
            "message": "Symbols are generated successfully",
            "symbols_path": symbols_path,
        }
        return symbols_result
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error(f"Error in minidump_analyzer_generate_symbols: {e}")
        return None


async def minidump_analyzer_generate_prompts(
    identifier: str,
    mode: str,
    component_name: str | None,
    llm_provider: str,
    llm_model: str,
    prompt_name: str | None = None,
    current_user: Optional[userInfo] = None
) -> Dict[str, str]:
    logger.info(f"minidump_analyzer_generate_prompts called with identifier: {identifier}, mode: {mode}, component_name: {component_name}")

    def prompt_error_response(message: str) -> Dict[str, str]:
        return {
            "status": "error",
            "message": message,
            "system_prompt": "",
            "user_prompt": "",
            "tokens": "0",
        }

    if llm_model is None:
        logger.error("LLM model is required to generate prompts")
        return prompt_error_response("LLM model is required to generate prompts")

    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to cancel a task.")
    
    try:

        prompt_details = await aiassistant_create_prompt(
            identifier=identifier,
            mode=mode,
            component_name=component_name,
            owner_identifier=owner_identifier,
            prompt_name=prompt_name
        )
        if not prompt_details:
            logger.error(f"Failed to generate prompts for identifier {identifier}, mode {mode}, component_name {component_name}")
            return prompt_error_response("Failed to generate prompts")
        
        prompts = prompt_details.get("system_prompt", "") + prompt_details.get("user_prompt", "")
        tokens = aiassistant_calculate_prompt_tokens(prompts, model_name=llm_model)
        if tokens is None:
            logger.error(f"Failed to calculate prompt tokens for identifier {identifier}, mode {mode}, component_name {component_name}")
            return prompt_error_response("Failed to calculate prompt tokens")

        return {
            "status": "success",
            "message": "Prompts generated successfully",
            "system_prompt": prompt_details.get("system_prompt", ""),
            "user_prompt": prompt_details.get("user_prompt", ""),
            "tokens": str(tokens)
        }
    except Exception as e:
        logger.error(f"Error in minidump_analyzer_generate_prompts: {e}")
        return prompt_error_response(str(e))


async def minidump_analyzer_update_prompts(
    identifier: str,
    system_prompt: str,
    user_prompt: str,
    current_user: Optional[userInfo] = None
) -> Dict[str, str]:
    logger.info(f"Updating prompts for identifier: {identifier}")
    return {
        "status": "error",
        "message": "Prompt update logic is not implemented yet",
    }


async def minidump_analyzer_resolve_symbols(
    identifier: str,
    symbols_path: Path,
    current_user: Optional[userInfo] = None
) -> Dict[str, Any]:
    # This function would contain the logic to resolve symbols for the given minidump file
    logger.info(f"Resolving symbols for minidump files: identifier: {identifier}, symbols path: {symbols_path}")
    return {
        "status": "error",
        "message": "Symbol resolution logic is not implemented yet",
    }


async def minidump_analyzer_analysis_start(
    identifier: str,
    type_of_analysis: str,
    llm_account: str,
    llm_provider: str,
    llm_model: str,
    current_user: Optional[userInfo],
    process_name: Optional[str] = None,
    prompt_name: Optional[str] = None,
) -> Dict[str, Any]:
    llm_provider = llm_provider.lower()
    llm_model = llm_model.lower()
    logger.info(f"Starting analysis for identifier: {identifier}, type_of_analysis: {type_of_analysis}, llm_provider: {llm_provider}, llm_model: {llm_model}, prompt_name: {prompt_name}, process_name: {process_name}")
    return await analysis_facade_start(
        identifier=identifier,
        type_of_analysis=type_of_analysis,
        llm_account=llm_account,
        llm_provider=llm_provider,
        llm_model=llm_model,
        process_name=process_name,
        prompt_name=prompt_name,
        current_user=current_user,
        caller="minidump",
    )


async def minidump_analyzer_analysis_status(
    task_id: str,
    current_user: Optional[userInfo]
) -> Dict[str, Any]:
    from app.analyzers.analysis_facade import analysis_facade_status
    return await analysis_facade_status(task_id=task_id, current_user=current_user, caller="minidump")


async def minidump_analyzer_analysis_cancel(task_id: str, current_user: Optional[userInfo]) -> Dict[str, Any]:
    from app.analyzers.analysis_facade import analysis_facade_cancel
    return await analysis_facade_cancel(task_id=task_id, current_user=current_user, caller="minidump")


async def minidump_analyzer_analysis_delete(task_id: str, current_user: Optional[userInfo]) -> Dict[str, Any]:
    from app.analyzers.analysis_facade import analysis_facade_delete
    return await analysis_facade_delete(task_id=task_id, current_user=current_user, caller="minidump")


async def minidump_analyzer_generate_symbols_start(
    identifier: str,
    rootfs_file: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to start symbol generation.")
    logger.info(f"minidump_analyzer_generate_symbols_start called with identifier: {identifier}, rootfs_file: {rootfs_file}")
    result = await asyncio.to_thread(
        get_minidump_worker().minidump_worker_generate_symbols_start,
        identifier,
        rootfs_file,
        owner_identifier_from_user(current_user),
    )
    return result


async def minidump_analyzer_generate_symbols_status(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to check symbol generation status.")
    result = await asyncio.to_thread(
        get_minidump_worker().minidump_worker_generate_symbols_status,
        task_id,
        owner_identifier_from_user(current_user),
    )
    return result


async def minidump_analyzer_generate_symbols_cancel(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to cancel symbol generation.")
    result = await asyncio.to_thread(
        get_minidump_worker().minidump_worker_generate_symbols_cancel,
        task_id,
        owner_identifier_from_user(current_user),
    )
    return result


async def minidump_analyzer_generate_symbols_delete(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to delete symbol generation state.")
    result = await asyncio.to_thread(
        get_minidump_worker().minidump_worker_generate_symbols_delete,
        task_id,
        owner_identifier_from_user(current_user),
    )
    return result


async def minidump_analyzer_resolve_symbols_start(
    identifier: str,
    symbols_path: Path,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to start symbol resolution.")
    result = await asyncio.to_thread(
        get_minidump_worker().minidump_worker_resolve_symbols_start,
        identifier,
        str(symbols_path),
        owner_identifier_from_user(current_user),
    )
    return result


async def minidump_analyzer_resolve_symbols_status(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to check symbol resolution status.")
    result = await asyncio.to_thread(
        get_minidump_worker().minidump_worker_resolve_symbols_status,
        task_id,
        owner_identifier_from_user(current_user),
    )
    # When the task succeeded, read the stack text file and extract the callstack
    if result.get("status") == "success":
        stack_file = result.get("stack_file") or ""
        stack_path = result.get("stack_path") or ""
        if stack_file and stack_path:
            callstack = await portal_downloader_extract_callstack_from_dmp_txt(
                dmp_txt_file=stack_file,
                dmp_path=Path(stack_path),
            ) or []
            result["callstack"] = callstack
    return result


async def minidump_analyzer_resolve_symbols_cancel(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to cancel symbol resolution.")
    result = await asyncio.to_thread(
        get_minidump_worker().minidump_worker_resolve_symbols_cancel,
        task_id,
        owner_identifier_from_user(current_user),
    )
    return result


async def minidump_analyzer_resolve_symbols_delete(
    task_id: str,
    current_user: Optional[userInfo],
) -> Dict[str, Any]:
    if current_user is None:
        raise PermissionError("Authenticated user is required to delete symbol resolution state.")
    result = await asyncio.to_thread(
        get_minidump_worker().minidump_worker_resolve_symbols_delete,
        task_id,
        owner_identifier_from_user(current_user),
    )
    return result
