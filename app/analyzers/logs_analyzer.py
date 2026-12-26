from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
import asyncio, threading
from importlib import import_module
from pathlib import Path
from app.config import get_settings

# models
from app.models.user import userInfo

# analyzers
from app.core.aiassistant.logs.ai_assistant import (
    aiassistant_logs_find_right_attached_logs
)
from app.analyzers.aiassitant_analyzer import get_ai_analyzer

# business logic
from app.core.logevents.plaso.logs_events_generator import (
    logevents_generate_events_from_logs,
)
from app.core.rdkanalyticsportal.downloader import (
    portal_downloader_get_selected_logs_path,
    portal_downloader_list_logs,
    portal_downloader_download_logs,
    mcp_portal_downloader_download_logs,
    portal_downloader_upload_logs,    
    portal_downloader_upload_comments,
    portal_downloader_upload_steps_to_reproduce,
    portal_downloader_upload_selected_components,
    portal_downloader_upload_selected_functionalities,
    portal_downloader_upload_timebound,
    portal_downloader_get_events_details,
    portal_downloader_get_sessionid_logs_path,
    portal_downloader_parse_app_migration_log,
    portal_downloader_save_consolidated_analysis,
)
from app.core.rdkanalyticsportal.search_handler import searchLogsHandler

# api token
from app.utils.apitoken import TokenClient
from app.utils.user_helpers import owner_identifier_from_user as _owner_identifier
from app.utils.user_helpers import owner_identifier_from_user

# logger
import logging
logger = logging.getLogger(__name__)

_events_worker_module: Any = None
_events_worker_lock = threading.Lock()

def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)

def get_events_worker() -> Any:
    global _events_worker_module
    if _events_worker_module is None:
        with _events_worker_lock:
            if _events_worker_module is None:
                _events_worker_module = import_module("app.workers.events_worker")
    return _events_worker_module


async def logs_analyzer_list_logs(mac: str, start_datetime: datetime, end_datetime: datetime,)-> dict[str, Any]:
    logger.info(f"Listing logs for MAC from {start_datetime} to {end_datetime}: {mac}")
    start_datetime = as_utc(start_datetime)
    end_datetime = as_utc(end_datetime)
    # generate SAT token for rdkstack portal API access
    token_client = TokenClient()
    codebig_token = await token_client.get_token(envtype="development")

    response = await asyncio.to_thread(
        portal_downloader_list_logs,
        mac=mac,
        iscurrenttimestamp=True,
        api_token=codebig_token,
    )
    
    if isinstance(response, dict):
        logs = response.get("logs", [])
    elif isinstance(response, list):
        logs = response
    else:
        logs = []

    filtered_logs = [] 
    for log in logs:
        if not isinstance(log, dict):
            continue 

        try:
            uploaded_at = as_utc(datetime.fromisoformat(log["upload_hour"]))

            if start_datetime <= uploaded_at <= end_datetime:
                filtered_logs.append(log)
        except (KeyError, ValueError):
            logger.warning(f"Failed to process log: {log.get('filename')}")
            continue
    logger.info("Found %d logs; %d matched the requested time range", len(logs), len(filtered_logs),)
    return {
        "status": "success",
        "message": f"Found {len(filtered_logs)} logs for MAC {mac}.",
        "available_logs": filtered_logs
    }


async def mcp_logs_analyzer_download_logs(
        identifier: str, logs_tar_file_url: str, current_user: Optional[userInfo] = None) -> dict:
    logger.info(f"Downloading log file for identifier: {identifier}, log_file: {logs_tar_file_url}")
    # generate SAT token for rdkstack portal API access
    token_client = TokenClient()  # reads env automatically
    codebig_token = await token_client.get_token(envtype="development")
    # download the log file from the given URL and save it to the output path
    result = mcp_portal_downloader_download_logs(
        identifier=identifier,
        logs_tar_file=logs_tar_file_url,
        api_token=codebig_token,
        owner_identifier=_owner_identifier(current_user)
    )
    return result

async def logs_analyzer_download_logs(
        identifier: str, logs_tar_file_url: str, current_user: Optional[userInfo] = None) -> dict:
    logger.info(f"Downloading log file for identifier: {identifier}, log_file: {logs_tar_file_url}")
    # generate SAT token for rdkstack portal API access
    token_client = TokenClient()  # reads env automatically
    codebig_token = await token_client.get_token(envtype="development")
    # download the log file from the given URL and save it to the output path
    result = portal_downloader_download_logs(
        identifier=identifier,
        logs_tar_file=logs_tar_file_url,
        api_token=codebig_token,
        owner_identifier=_owner_identifier(current_user)
    )
    return result

async def logs_analyzer_parse_app_migration_log(file_path: str ) -> Dict[str, Any]:
    result = portal_downloader_parse_app_migration_log(file_path=file_path)
    return result

async def logs_analyzer_save_consolidated_analysis(
    identifier: str,
    mac: str,
    start_datetime: datetime,
    end_datetime: datetime,
    archives: List[Dict[str, Any]],
    current_user: Optional[userInfo] = None,
) -> Dict[str, Any]:
    logger.info("Saving consolidated analysis: identifier=%s archives=%d", identifier, len(archives))
    return await asyncio.to_thread(
        portal_downloader_save_consolidated_analysis,
        identifier=identifier,
        mac=mac,
        start=start_datetime,
        end=end_datetime,
        archives=archives,
        owner_identifier=_owner_identifier(current_user),
    )

async def logs_analyzer_upload_logs(
    identifier: str,    
    filename: str,
    mime: str,
    content: bytes,
    metadata: Dict[str, Any]|None,
    selected_logs_path: Optional[Path],
    current_user: Optional[userInfo] = None,
) -> dict:
    # This function would contain the logic to handle uploaded logs files,
    logger.info(f"Received file upload: identifier={identifier}, filename={filename}, mime={mime}, metadata={metadata} selected_logs_path={selected_logs_path}")
    uploaded_result = portal_downloader_upload_logs(
        identifier,
        filename,
        content,
        selected_logs_path=selected_logs_path,
        owner_identifier=_owner_identifier(current_user),
    )
    status = uploaded_result.get("status", "error") if isinstance(uploaded_result, dict) else "error"
    message = uploaded_result.get("message", "Unknown error during log upload.") if isinstance(uploaded_result, dict) else "Unknown error during log upload."
    logs_uploaded_path = uploaded_result.get("logs_uploaded_path") if isinstance(uploaded_result, dict) else None
    return {
        "status": status,
        "message": message,
        "logs_tar_file": filename,
        "logs_uploaded_path": logs_uploaded_path
    }

async def logs_analyzer_upload_comments(identifier: str, comments: Dict[str, Any], current_user: Optional[userInfo] = None) -> dict:
    logger.info(f"Received comments upload: identifier={identifier}, comments={comments}")
    result = portal_downloader_upload_comments(
        identifier,
        comments,
        owner_identifier=_owner_identifier(current_user),
    )
    status = result.get("status", "error") if isinstance(result, dict) else "error"
    message = result.get("message", "Unknown error during comments upload.") if isinstance(result, dict) else "Unknown error during comments upload."
    uploaded_path = result.get("uploaded_path") if isinstance(result, dict) else None
    return {
        "status": status,
        "message": message,
        "uploaded_path": uploaded_path
    }

async def logs_analyzer_upload_steps_to_reproduce(identifier: str, steps_to_reproduce: Dict[str, Any], current_user: Optional[userInfo] = None) -> dict:
    logger.info(f"Received steps to reproduce upload: identifier={identifier}, steps={steps_to_reproduce}")
    result = portal_downloader_upload_steps_to_reproduce(
        identifier,
        steps_to_reproduce,
        owner_identifier=_owner_identifier(current_user),
    )
    status = result.get("status", "error") if isinstance(result, dict) else "error"
    message = result.get("message", "Unknown error during steps to reproduce upload.") if isinstance(result, dict) else "Unknown error during steps to reproduce upload."
    uploaded_path = result.get("uploaded_path") if isinstance(result, dict) else None
    return {
        "status": status,
        "message": message,
        "uploaded_path": uploaded_path
    }

async def logs_analyzer_upload_selected_components(identifier: str, selected_components: Dict[str, Any], current_user: Optional[userInfo] = None) -> dict:
    logger.info(f"Received selected components upload: identifier={identifier}, components={selected_components}")
    result = portal_downloader_upload_selected_components(
        identifier,
        selected_components,
        owner_identifier=_owner_identifier(current_user),
    )
    status = result.get("status", "error") if isinstance(result, dict) else "error"
    message = result.get("message", "Unknown error during selected components upload.") if isinstance(result, dict) else "Unknown error during selected components upload."
    uploaded_path = result.get("uploaded_path") if isinstance(result, dict) else None
    return {
        "status": status,
        "message": message,
        "uploaded_path": uploaded_path
    }

async def logs_analyzer_upload_selected_functionalities(identifier: str, selected_functionalities: Dict[str, Any], current_user: Optional[userInfo] = None) -> dict:
    logger.info(f"Received selected functionalities upload: identifier={identifier}, functionalities={selected_functionalities}")
    result = portal_downloader_upload_selected_functionalities(
        identifier,
        selected_functionalities,
        owner_identifier=_owner_identifier(current_user),
    )
    status = result.get("status", "error") if isinstance(result, dict) else "error"
    message = result.get("message", "Unknown error during selected functionalities upload.") if isinstance(result, dict) else "Unknown error during selected functionalities upload."
    uploaded_path = result.get("uploaded_path") if isinstance(result, dict) else None
    return {
        "status": status,
        "message": message,
        "uploaded_path": uploaded_path
    }

async def logs_analyzer_upload_timebound(identifier: str, logs_starttime: datetime, logs_endtime: datetime, current_user: Optional[userInfo] = None) -> dict:
    logger.info(f"Received timebound upload: identifier={identifier}, starttime={logs_starttime}, endtime={logs_endtime}")
    result = portal_downloader_upload_timebound(
        identifier,
        logs_starttime,
        logs_endtime,
        owner_identifier=_owner_identifier(current_user),
    )
    status = result.get("status", "error") if isinstance(result, dict) else "error"
    message = result.get("message", "Unknown error during timebound upload.") if isinstance(result, dict) else "Unknown error during timebound upload."
    uploaded_path = result.get("uploaded_path") if isinstance(result, dict) else None
    return {
        "status": status,
        "message": message,
        "uploaded_path": uploaded_path
    }


async def logs_analyzer_generate_events(identifier: str, logs_tar_file: str, logs_path: Path, current_user: Optional[userInfo] = None):
    logger.info(f"Generating events from {logs_tar_file} log files...")
    # check whether selected log file is valid and can be processed, 
    # also extract the log file if it's in compressed format, and get the extracted log file path
    selected_logs_path = portal_downloader_get_selected_logs_path(
        identifier=identifier, 
        owner_identifier=_owner_identifier(current_user),
    )
    if not selected_logs_path:
        selected_logs_path = Path("opt/logs")
    logger.info(f"Selected log file {logs_tar_file} for identifier {identifier} is located at {selected_logs_path}")


    events_path = await asyncio.to_thread(
        logevents_generate_events_from_logs,
        identifier=identifier,
        logs_tar_file=logs_tar_file,
        logs_path=logs_path,
        selected_logs_path=selected_logs_path,
        owner_identifier=_owner_identifier(current_user),
    )
    if not events_path:
        logger.error(f"Failed to generate events from logs for identifier {identifier} with log file {logs_tar_file}")
        return {
            "status": "error",
            "message": f"Failed to generate events from logs for identifier {identifier}",
            "events_file": "unknown",
            "events_path": None
        }
    return {
        "status": "success",
        "message": f"Events generated successfully from logs for identifier {identifier}",
        "events_file": events_path.get("events_file", "events.json") if isinstance(events_path, dict) else "events.json",
        "events_path": events_path.get("events_path", "") if isinstance(events_path, dict) else str(events_path)
    }
    

async def logs_analyzer_generated_events_details(identifier: str, events_file: str, events_path: Path = Path("."), current_user: Optional[userInfo] = None) -> dict:
    logger.info(f"Getting events details from events file at {events_file}...")

    owner_id = _owner_identifier(current_user)
    result = await asyncio.to_thread(
        portal_downloader_get_events_details,
        identifier=identifier,
        events_file=events_file,
        events_path=events_path,
        owner_identifier=owner_id,
    )

    logs_starttime = result["starttime"]
    logs_endtime = result["endtime"]
    component_list = result["component_list"]
    events_per_hour = result.get("events_per_hour", [])

    logger.info(f"Events details for {identifier}: starttime={logs_starttime}, endtime={logs_endtime}, components={component_list}")

    if not logs_starttime or not logs_endtime:
        return {
            "status": "error",
            "message": f"Failed to extract events details from logs for identifier: {identifier}",
            "logs_starttime": None,
            "logs_endtime": None,
            "component_list": None,
            "events_per_hour": [],
        }
    return {
        "status": "success",
        "message": f"Logs preparation completed for identifier: {identifier}",
        "logs_starttime": logs_starttime,
        "logs_endtime": logs_endtime,
        "component_list": component_list,
        "events_per_hour": events_per_hour,
    }


#-----------------------------------------------------------------
# Blow APIs are called by other analyzers and are non-blocking calls
#-----------------------------------------------------------------


# for incident analyzer
async def logs_analyzer_find_right_attached_logs(
    issue_timestamp: str, 
    logs_out: List[str],
    device_mac: Optional[str] = None,
    image_name: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    logger.info(f"Starting logs analysis for issue timestamp: {issue_timestamp}")
    logger.info(f"Analyzing {len(logs_out)} log files...")
    logger.info(f"MAC Address: {device_mac}, Image Name: {image_name}")
    result = await aiassistant_logs_find_right_attached_logs(
        issue_timestamp=issue_timestamp,
        logs_out=logs_out,
        device_mac=device_mac,
        image_name=image_name
    )
    if result is not None:
        return result
    return None


async def logs_analyzer_find_build_type(
    logs_out: List[str],
) -> Optional[Dict[str, Any]]:
    logger.info(f"Starting build type analysis for {len(logs_out)} log files...")
    return None


#-----------------------------------------------------------------
# Blow APIs are non-blocking calls
# API consumer should get the referenced task_id in response 
# can use task_id to query for status or cancel the task 
#-----------------------------------------------------------------


async def logs_analyzer_generate_events_start(
    identifier: str,
    logs_tar_file: Optional[str] = None,
    current_user: Optional[userInfo] = None,
    logs_set: Optional[str] = None,
    process_name: Optional[str] = None,
    ) -> dict:

    # Persist the selected logsset so the Celery worker can pick up the correct
    # subdirectory when it calls portal_downloader_get_selected_logs_path.
    if logs_set:
        owner = owner_identifier_from_user(current_user)
        logs_path = portal_downloader_get_sessionid_logs_path(identifier, owner)
        if logs_path:
            logs_path.mkdir(parents=True, exist_ok=True)
            selected_file = logs_path / "selected_logs_path.txt"
            selected_file.write_text(str(logs_set), encoding="utf-8")
            logger.info("Wrote selected_logs_path.txt for %s: %s", identifier, logs_set)
        else:
            logger.warning("Could not resolve logs path to write selected_logs_path.txt for %s", identifier)

    logger.info(
        "Starting logs events generation for identifier=%s logs_tar_file=%s logs_set=%s process_name=%s",
        identifier,
        logs_tar_file,
        logs_set,
        process_name,
    )
    result = get_events_worker().events_worker_generate_start(
        identifier=identifier,
        logs_tar_file=logs_tar_file,
        logs_set=logs_set,
        process_name=process_name,
        owner_identifier=owner_identifier_from_user(current_user),
    )
    if result:
        logger.info(f"Logs events generation result for identifier {identifier}: {result}")
        return {
            "status": result.get("status", "success"),
            "message": result.get("message", f"Logs events generation started for identifier: {identifier}"),
            "task_id": result.get("task_id", "unknown")
        }
    else:
        logger.error(f"Failed to start logs events generation for identifier {identifier}.")
        return {
            "status": "error",
            "message": "Failed to start logs events generation.",
            "task_id": "unknown"
        }


async def logs_analyzer_generate_events_status(
        task_id: str, 
        current_user: Optional[userInfo] = None,
        ) -> dict:
    logger.info(f"Starting logs events generation for task_id: {task_id}")
    result = get_events_worker().events_worker_generate_status(
        task_id=task_id,
        owner_identifier=owner_identifier_from_user(current_user),
    )
    if not result:
        logger.error(f"Failed to start logs events generation for task_id {task_id}.")
        return {
            "status": "error",
            "message": "Failed to start logs events generation.",
            "task_id": "unknown",
            "progress": 0,
            "events_file": "",
            "events_path": str(Path("")),
            "error": "Unknown error"
        }
    logger.info(f"Logs events generation result for task_id {task_id}: {result}")
    return {
        "status": result.get("status", "success"),
        "message": result.get("message", f"Logs events generation started for task_id: {task_id}"),
        "task_id": result.get("task_id", "unknown"),
        "progress": result.get("progress", 0),
        "events_file": result.get("events_file", ""),
        "events_path": str(result.get("events_path", Path(""))),
        "error": result.get("error", None)
    }

async def logs_analyzer_generate_events_cancel(
        task_id: str,
        current_user: Optional[userInfo] = None,
    ) -> dict:
    logger.info(f"Cancelling logs events generation for task_id: {task_id}")
    result = get_events_worker().events_worker_generate_cancel(
        task_id=task_id,
        owner_identifier=owner_identifier_from_user(current_user),
    )
    if not result:
        logger.error(f"Failed to cancel logs events generation for task_id {task_id}.")
        return {
            "status": "error",
            "message": "Failed to cancel logs events generation.",
            "task_id": "unknown"
        }
    logger.info(f"Logs events generation cancellation result for task_id {task_id}: {result}")
    return {
        "status": result.get("status", "success"),
        "message": result.get("message", f"Logs events generation cancelled for task_id: {task_id}"),
        "task_id": result.get("task_id", "unknown")
    }

async def logs_analyzer_find_crash_logsset(
        identifier: str,
        crash_timestamp: int,
        current_user: Optional[userInfo] = None,
    ) -> dict:
    """Identify the log-set folder inside the uploaded archive that contains
    log entries matching *crash_timestamp* (epoch seconds)."""

    logger.info(
        "Finding crash log set for identifier=%s crash_timestamp=%d",
        identifier,
        crash_timestamp,
    )

    # 1. Locate the identifier's logs directory on disk.
    logs_path = portal_downloader_get_sessionid_logs_path(
        identifier, _owner_identifier(current_user)
    )
    if not logs_path:
        logger.error("Logs directory not found for identifier: %s", identifier)
        return {
            "status": "error",
            "message": "No logs directory found for this session. Please upload a log file first.",
            "logsset": None,
            "logs_tar_file": None,
        }

    # 2. Find the first log archive file in the directory.
    log_tar_path: Optional[Path] = None
    for pattern in ["*.tgz", "*.tar.gz", "*.tar", "*.zip"]:
        matches = list(logs_path.glob(pattern))
        if matches:
            log_tar_path = matches[0]
            break

    if not log_tar_path:
        logger.error("No log archive found in: %s", logs_path)
        return {
            "status": "error",
            "message": "No log archive file found for this session.",
            "logsset": None,
            "logs_tar_file": None,
        }

    # 3. Convert epoch to a human-readable string that appears in log files.
    #    Using minute precision to match typical syslog / journald formats.
    crash_dt = datetime.fromtimestamp(crash_timestamp, tz=timezone.utc)
    issue_timestamp_str = crash_dt.strftime("%Y-%m-%dT%H:%M")
    issue_timestamp_str_alt = crash_dt.strftime("%Y-%m-%d %H:%M")
    logger.info(
        "Converted crash_timestamp %d -> '%s' (alt: '%s') for grepping in %s",
        crash_timestamp,
        issue_timestamp_str,
        issue_timestamp_str_alt,
        log_tar_path,
    )

    # 4. Search the archive for the timestamp string.
    #    Try ISO 8601 format (with T) first — used by core_log.txt and similar.
    #    Fall back to space-separated format used by other RDK log files.
    result = await searchLogsHandler().handler_find_log_folder_by_timestamp(
        issue_timestamp=issue_timestamp_str,
        log_file_path=str(log_tar_path),
    )
    if not result:
        logger.info(
            "Timestamp '%s' not found; retrying with space-separated format '%s'",
            issue_timestamp_str,
            issue_timestamp_str_alt,
        )
        result = await searchLogsHandler().handler_find_log_folder_by_timestamp(
            issue_timestamp=issue_timestamp_str_alt,
            log_file_path=str(log_tar_path),
        )
        if result:
            issue_timestamp_str = issue_timestamp_str_alt

    if not result:
        logger.warning(
            "Could not identify crash log set for identifier %s with timestamp %s",
            identifier,
            issue_timestamp_str,
        )
        return {
            "status": "error",
            "message": (
                f"Could not find a log set matching crash timestamp {crash_timestamp} "
                f"(searched for '{issue_timestamp_str}' and '{issue_timestamp_str_alt}' in {log_tar_path.name})."
            ),
            "logsset": None,
            "logs_tar_file": log_tar_path.name,
        }

    log_folder = result.get("log_folder", "")
    logger.info(
        "Found crash log set '%s' for identifier %s", log_folder, identifier
    )
    return {
        "status": "success",
        "message": f"Crash log set identified: '{log_folder}'",
        "logsset": log_folder,
        "logs_tar_file": log_tar_path.name,
    }


async def logs_analyzer_analysis_start(
        identifier: str, 
        analysis_mode: str, 
        llm_account: Optional[str] = None,
        llm_provider: Optional[str] = None,
        llm_model: Optional[str] = None, 
        prompt_name: Optional[str] = None,
        current_user: Optional[userInfo] = None,
        ) -> dict:
    from app.analyzers.analysis_facade import analysis_facade_start

    return await analysis_facade_start(
        identifier=identifier,
        type_of_analysis=analysis_mode,
        prompt_name=prompt_name,
        llm_account=llm_account,
        llm_provider=str(llm_provider or ""),
        llm_model=str(llm_model or ""),
        current_user=current_user,
        caller="logs",
    )


async def logs_analyzer_analysis_status(task_id: str, current_user: Optional[userInfo] = None) -> dict:
    from app.analyzers.analysis_facade import analysis_facade_status
    return await analysis_facade_status(task_id=task_id, current_user=current_user, caller="logs")
