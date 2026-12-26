from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Optional
import tarfile, tempfile, os, re, json, shutil
from collections import defaultdict

from requests.exceptions import RequestException


from app.config import get_settings
from app.utils.incident_paths import (
    get_user_scoped_identifier_path,
    resolve_identifier_path,
)

# datastore
from app.datastore.logs.database_proxy import (
    logs_events_get_component_list,
    logs_events_get_db_instance,
    logs_events_get_events,
    logs_events_get_events_per_hour,
    logs_events_get_starttime,
    logs_events_get_endtime,
)

from app.core.shared.http_client import (
    build_session,
    headers_with_auth,
)

from app.utils.incident_paths import get_user_scoped_root

from app.core.rdkanalyticsportal.app_migration_log_parser import parse_app_migration_log, parse_app_migration_log_json
# logger
import logging
logger = logging.getLogger(__name__)



#-------------------------------------------------------------------------------
#
#
#-------------------------------------------------------------------------------

TIME_DIFF_SECONDS = 30 * 60  # 30 minutes
TIME_DIFF_SECONDS_24HRS = 24 * 60 * 60  # 24 hours
TIME_DIFF_SECONDS_12HRS = 12 * 60 * 60  # 12 hours

SEEKING_LOGS_ON_TIMESTAMP = False
SEEKING_LOGS_ON_DATE_12HRS = True
SEEKING_LOGS_ON_DATE_24HRS = False

def extract_logs(logs_file_path: str, extract_to: str) -> None:
    """
    Extract log files from tar.gz archive to a directory.
    
    Args:
        logs_file_path: Path to the compressed log file (tar.gz)
        extract_to: Directory to extract files to
    """
    logger.info(f"Extracting {logs_file_path} to {extract_to}...")

    # Ensure the log file exists
    if not os.path.exists(logs_file_path):
        raise FileNotFoundError(f"Log file not found: {logs_file_path}")
    
    # Create extraction directory if it doesn't exist
    os.makedirs(extract_to, exist_ok=True)
    
    # Extract based on file type
    if logs_file_path.endswith('.tar.gz') or logs_file_path.endswith('.tgz'):
        with tarfile.open(logs_file_path, 'r:gz') as tar:
            tar.extractall(path=extract_to)
            logger.info(f"Extracted {len(tar.getmembers())} files")
    elif logs_file_path.endswith('.tar'):
        with tarfile.open(logs_file_path, 'r') as tar:
            tar.extractall(path=extract_to)
            logger.info(f"Extracted {len(tar.getmembers())} files")
    else:
        # If it's not an archive, just copy the file
        shutil.copy2(logs_file_path, extract_to)
        logger.info(f"Copied single log file to {extract_to}")


def downloader_extract_timestamp(filename):
    match = re.search(r'(\d{2}-\d{2}-\d{2}-\d{2}-\d{2}[AP]M)', filename)
    if match:
        ts_str = match.group(1)
        # Example format: 01-28-26-01-31PM
        dt = datetime.strptime(ts_str, "%m-%d-%y-%I-%M%p")
        return dt
    return None


def downloader_find_closest_logs_on_timestamp(crash_timestamp: int, logs: list) -> int:
    """
    Given a crash timestamp (epoch seconds) and a list of log dicts (with 'filename'),
    return the filename whose timestamp (parsed from filename) is closest to the crash timestamp.
    """
    crash_dt = datetime.fromtimestamp(crash_timestamp, tz=timezone.utc)
    min_diff = TIME_DIFF_SECONDS
    logger.info(f"Finding closest log file to crash timestamp: {crash_dt} (epoch: {crash_timestamp}) min_diff: {min_diff}")
    index = 0
    for log in logs:
        filename = log.get('filename')
        log_dt = downloader_extract_timestamp(filename)
        if log_dt:
            # Make log_dt timezone-aware (UTC) if it is naive
            if log_dt.tzinfo is None:
                log_dt = log_dt.replace(tzinfo=timezone.utc)
            diff = abs((log_dt - crash_dt).total_seconds())
            logger.info(f"Comparing log file {filename} with timestamp {log_dt} to crash timestamp {crash_dt}, difference in seconds: {diff}")
            if diff < min_diff:
                min_diff = diff
                break
        index += 1
    return index

def downloader_find_closest_logs_on_date(crash_date: datetime, logs: list) -> list[Dict[str, Any]]:
    """
    Given a crash timestamp (epoch seconds) and a list of log dicts (with 'filename'),
    return the filename whose timestamp (parsed from filename) is closest to the crash timestamp.
    """
    logs_on_date = []
    min_diff = TIME_DIFF_SECONDS_24HRS
    logger.info(f"Finding closest log file to crash timestamp: {crash_date} (epoch: {int(crash_date.timestamp())})")
    index = 0
    for log in logs:
        filename = log.get('filename')
        log_dt = downloader_extract_timestamp(filename)
        if log_dt:
            # Make log_dt timezone-aware (UTC) if it is naive
            if log_dt.tzinfo is None:
                log_dt = log_dt.replace(tzinfo=timezone.utc)
            diff = abs((log_dt - crash_date).total_seconds())
            logger.info(f"Comparing log file {filename} with timestamp {log_dt} to crash timestamp {crash_date}, difference in seconds: {diff}")
            if diff < min_diff:
                min_diff = diff
                logs_on_date.append(log)
        index += 1
    return logs_on_date


def downloader_extract_timestamp_from_logs(log_file: str) -> Optional[datetime]:
    # Implement logic to extract a representative timestamp from the log file content
    # For example, you could read the first few lines of the log file and look for timestamps
    # that match a known format, then return the most relevant one for comparison with the issue timestamp.
    try:
        with open(log_file, "r", errors="ignore") as f:
            for _ in range(10):  # Check the first 10 lines for a timestamp
                line = f.readline()
                if not line:
                    break
                # Example regex to match a timestamp (adjust as needed)
                match = re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", line)
                if match:
                    return datetime.strptime(match.group(), "%Y-%m-%dT%H:%M:%S")
    except Exception as e:
        logger.error(f"Error extracting timestamp from log file {log_file}: {e}")
    return None

async def downloader_find_build_type(log_file_path: str) -> Optional[str]:
    logger.info(f"Finding build type from log file: {log_file_path}")
    # untar the log file if it's a tar.gz and read the version.txt or similar file to extract build type information
    if log_file_path.endswith(".tar.gz") or log_file_path.endswith(".tgz"):
        try:
            with tarfile.open(log_file_path, "r:gz") as tar:
                # Create a temporary directory for extraction
                temp_dir = tempfile.mkdtemp(prefix="devices_logs_")
                extract_logs(log_file_path, temp_dir)
                # Assuming version.txt is at the root of the tarball
                version_file_path = os.path.join(temp_dir, "opt", "logs")
                version_file = os.path.join(version_file_path, "version.txt")
                logger.info(f"Looking for version.txt at: {version_file}")
                if os.path.exists(version_file):
                    with open(version_file, "r", errors="ignore") as vf:
                        for line in vf:
                            if "FW_CLASS=" in line:
                                build_type = line.split("FW_CLASS=")[-1].strip()
                                logger.info(f"Extracted build type from version.txt: {build_type}")
                                return build_type
                else:
                    logger.info(f"version.txt not found in extracted logs at {version_file}")
                    #list all files in the extracted directory for debugging
                    for root, dirs, files in os.walk(temp_dir):
                        for name in files:
                            logger.info(f"Extracted file: {os.path.join(root, name)}")
        except Exception as e:
            logger.error(f"Error extracting build type from tar.gz log file {log_file_path}: {e}")
    logger.info("Build type not found in log file.")
    return None


def downloader_get_logs_details(logs_path:Path) -> Dict[str, Any]:
    logger.info("Getting logs details from -logs file: %s", logs_path)
    # Find files
    # files are expected to be in the format of:
    # 03-11-26-01-09PM-core_log.txt
    # 03-11-26-01-09PM-version.txt
    extracted_core_log_files = list(Path(logs_path).rglob("*core_log.txt"))

    # Read core_log.txt and extract process name and crash timestamp
    process_crashed = None
    crash_timestamp = None
    process_crashed_id = None
    thread_id = None
    crash_classifier = None

    if extracted_core_log_files:
        core_log_file = extracted_core_log_files[0]
        logger.info("Extracted core log file: %s", core_log_file)
        core_log_info = core_log_file.read_text(encoding="utf-8")
        # 2026-03-11T11:13:02.239Z process crashed = WPEWebProcess
        # 2026-03-11T11:13:02.263Z signal causing dump = 8
        # 2026-03-11T11:13:02.276Z time of dump = 1773227581
        # 2026-03-11T11:13:02.290Z Process ID = 39
        # 2026-03-11T11:13:02.303Z Thread ID within process = 39

        process_crashed_match = re.search(r"process crashed\s*[=:]\s*(\S+)", core_log_info)
        if process_crashed_match:
            process_crashed = process_crashed_match.group(1)
            logger.info("Extracted process crashed: %s", process_crashed)
                    
        ts_match = re.search(r"time of dump =\s*[=:]?\s*(\d+)", core_log_info)
        if ts_match:
            crash_timestamp = ts_match.group(1)
            logger.info("Extracted crash timestamp: %s", crash_timestamp)
        process_crashed_id_match = re.search(r"Process ID\s*[=:]?\s*(\d+)", core_log_info)
        if process_crashed_id_match:
            process_crashed_id = process_crashed_id_match.group(1)
            logger.info("Extracted process crashed ID: %s", process_crashed_id)
        thread_id_match = re.search(r"Thread ID within process\s*[=:]?\s*(\d+)", core_log_info)
        if thread_id_match:
            thread_id = thread_id_match.group(1)
            logger.info("Extracted thread ID: %s", thread_id)
        crash_classifier_match = re.search(r"signal causing dump\s*[=:]?\s*(\d+)", core_log_info)
        if crash_classifier_match:
            crash_classifier = crash_classifier_match.group(1)
            logger.info("Extracted crash classifier: %s", crash_classifier)
    results = {
        "process_crashed": process_crashed,
        "crash_timestamp": crash_timestamp,
        "process_crashed_id": process_crashed_id,
        "thread_id": thread_id,
        "crash_classifier": crash_classifier,
    }
    return results


def downloader_extract_logs_tar( logs_tar_file:str,
                                 logs_path:Path) -> Path | None:
    logger.info("Extracting logs with -tar file: %s logs_path: %s", logs_tar_file, logs_path)
    logs_file_fullpath = Path(logs_path, logs_tar_file)
    if logs_file_fullpath.is_file():
        #extract the tgz file in extracted directory and 
        # get the details of the .dmp file and callstack file if available
        # temp_dir = tempfile.mkdtemp(prefix="dmp_details_")
        extracted_logs_path = logs_path / "extracted"
        os.makedirs(extracted_logs_path, exist_ok=True)
        with tarfile.open(logs_file_fullpath, mode="r:*") as t:
            t.extractall(path=extracted_logs_path)

        return extracted_logs_path
    else:
        logger.error("Logs tar file %s does not exist.", logs_file_fullpath)
        return None


def downloader_download_logs(logs_tar_file: str, output_path: Path, api_token: str) -> Dict[str, Any]| None:
    logger.info(f"Downloading logs from {logs_tar_file} to {output_path}")
    config = PortalConfig.from_settings()
    session = build_session(retries=config.http_retries, backoff=0.5)
    headers = headers_with_auth(
        bearer=api_token,
        content_type="application/json", 
        accept="application/json"
    )
    verify_ssl = not config.insecure_tls

    endpoint = config.download_url.rstrip("/")
    full_url = f"{endpoint}?filename={logs_tar_file}"
    output_file = output_path / logs_tar_file

    try:
        r = session.get(
            full_url,
            headers=headers,
            timeout=config.http_timeout,
            verify=verify_ssl,
            stream=True
        )
        r.raise_for_status()
        with output_file.open("wb") as f:
            for chunk in r.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)
        logger.info("Log file downloaded successfully to %s", output_file)
        return {
            "logs_tar_file": logs_tar_file,
            "logs_path": str(output_path)
        }
    except Exception as e:
        logger.error("Error downloading log file from %s: %s", logs_tar_file, e)
        return None


def downloader_resolve_events_db(
    identifier: str,
    events_file: str,
    events_path: Path,
    owner_identifier: Optional[str] = None,
) -> Optional[Any]:
    """
    Resolve the user-scoped events DB path and return a connected DB instance.

    Each call returns a **new** instance with its own in-memory DataFrame,
    so concurrent callers from different users are fully isolated.

    Path resolution order (first match wins):
    1. sessionid_path/<owner>/<identifier>/logs
    2. plasolog2timeline_output_dir/<owner>/<identifier>/logs
    3. caller-supplied events_path  (legacy / fallback)
    """
    db_name = events_file if events_file else f"events_{identifier}.json"

    def _try_path(candidate: Optional[Path]) -> Optional[Any]:
        if not candidate or not candidate.is_dir():
            return None
        try:
            return logs_events_get_db_instance(
                source_type="json",
                logs_events_db_name=db_name,
                logs_events_db_path=candidate,
            )
        except FileNotFoundError:
            return None

    # 1. sessionid path
    sessionid_path = portal_downloader_get_sessionid_logs_path(identifier, owner_identifier)
    plaso_logs_path: Optional[Path] = None
    db = _try_path(sessionid_path)
    if db:
        logger.info("Resolved events DB via sessionid_path for %s: %s", identifier, sessionid_path)
        return db

    # 2. plasolog2timeline output dir
    plaso_output_dir = get_settings().plasolog2timeline_output_dir
    plaso_logs_path = get_user_scoped_root(plaso_output_dir, owner_identifier) / identifier / "logs"
    db = _try_path(plaso_logs_path)
    if db:
        logger.info("Resolved events DB via plasolog2timeline_output_dir for %s: %s", identifier, plaso_logs_path)
        return db

    # 3. caller-supplied path (last resort)
    if events_path and str(events_path) not in (".", ""):
        db = _try_path(events_path)
        if db:
            logger.info("Resolved events DB via caller-supplied events_path for %s: %s", identifier, events_path)
            return db

    logger.error(
        "Failed to connect to logs events database for identifier %s "
        "(tried sessionid_path=%s, plaso_path=%s, events_path=%s, file=%s)",
        identifier, sessionid_path, plaso_logs_path, events_path, db_name,
    )
    return None


def downloader_resolve_events_file_path(
    identifier: str,
    events_file: str,
    events_path: Path,
    owner_identifier: Optional[str] = None,
) -> Optional[Path]:
    """Resolve and return the full events JSON file path for an identifier."""
    db_name = events_file if events_file else f"events_{identifier}.json"

    sessionid_path = portal_downloader_get_sessionid_logs_path(identifier, owner_identifier)
    plaso_logs_path: Optional[Path] = None

    if sessionid_path and sessionid_path.is_dir():
        candidate = sessionid_path / db_name
        if candidate.is_file():
            logger.info("Resolved events file via sessionid_path for %s: %s", identifier, candidate)
            return candidate

    plaso_output_dir = get_settings().plasolog2timeline_output_dir
    from app.utils.incident_paths import get_user_scoped_root
    plaso_logs_path = get_user_scoped_root(plaso_output_dir, owner_identifier) / identifier / "logs"
    if plaso_logs_path.is_dir():
        candidate = plaso_logs_path / db_name
        if candidate.is_file():
            logger.info("Resolved events file via plasolog2timeline_output_dir for %s: %s", identifier, candidate)
            return candidate

    if events_path and str(events_path) not in (".", ""):
        candidate = events_path / db_name
        if candidate.is_file():
            logger.info("Resolved events file via caller-supplied events_path for %s: %s", identifier, candidate)
            return candidate

    logger.error(
        "Failed to resolve events file path for identifier %s "
        "(tried sessionid_path=%s, plaso_path=%s, events_path=%s, file=%s)",
        identifier, sessionid_path, plaso_logs_path, events_path, db_name,
    )
    return None


def downloader_iter_json_array_items(file_path: Path):
    """Yield one object at a time from a top-level JSON array file."""
    decoder = json.JSONDecoder()
    buffer = ""
    in_array = False

    with file_path.open("r", encoding="utf-8") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            is_eof = chunk == ""
            if not is_eof:
                buffer += chunk

            idx = 0
            while True:
                while idx < len(buffer) and buffer[idx].isspace():
                    idx += 1

                if not in_array:
                    if idx >= len(buffer):
                        break
                    if buffer[idx] != "[":
                        raise ValueError(f"Unexpected JSON format in {file_path}; top-level array expected")
                    in_array = True
                    idx += 1
                    continue

                while idx < len(buffer) and buffer[idx].isspace():
                    idx += 1

                if idx >= len(buffer):
                    break

                if buffer[idx] == "]":
                    return
                # Consume the comma separator before decoding the next item.
                if buffer[idx] == ",":
                    idx += 1
                    while idx < len(buffer) and buffer[idx].isspace():
                        idx += 1
                    if idx >= len(buffer):
                        break
                    if buffer[idx] == "]":
                        return

                try:
                    item, end_idx = decoder.raw_decode(buffer, idx)
                except ValueError:
                    if is_eof:
                        raise
                    break

                yield item
                idx = end_idx

            buffer = buffer[idx:]

            if is_eof:
                if buffer.strip():
                    raise ValueError(f"Incomplete JSON in {file_path}")
                return


def downloader_get_events_details_streaming(events_file_path: Path) -> Dict[str, Any]:
    """Compute event details with constant-memory streaming over a large JSON array."""
    starttime = None
    endtime = None
    component_set = set()
    events_per_hour_count = defaultdict(int)

    for item in downloader_iter_json_array_items(events_file_path):
        if not isinstance(item, dict):
            continue

        process_name = item.get("process_name")
        if process_name is not None and str(process_name) != "":
            component_set.add(str(process_name))

        timestamp_values = (
            item.get("date_time", {})
                .get("time_elements_tuple")
        )

        if not timestamp_values or len(timestamp_values) < 6:
            continue

        try:
            current_dt = datetime(
                int(timestamp_values[0]),
                int(timestamp_values[1]),
                int(timestamp_values[2]),
                int(timestamp_values[3]),
                int(timestamp_values[4]),
                int(timestamp_values[5]),
                int(timestamp_values[6]) if len(timestamp_values) > 6 else 0,
            )
        except (TypeError, ValueError):
            continue

        # current_dt is already constructed from timestamp_values, no need to convert from timestamp_us

        if starttime is None or current_dt < starttime:
            starttime = current_dt
        if endtime is None or current_dt > endtime:
            endtime = current_dt

        hour_dt = current_dt.replace(minute=0, second=0, microsecond=0)
        events_per_hour_count[hour_dt] += 1

    events_per_hour = [
        {
            "hour": hour_dt.strftime("%Y-%m-%dT%H:00:00Z"),
            "count": int(events_per_hour_count[hour_dt]),
        }
        for hour_dt in sorted(events_per_hour_count.keys())
    ]

    return {
        "ok": True,
        "starttime": starttime,
        "endtime": endtime,
        "component_list": sorted(component_set),
        "events_per_hour": events_per_hour,
    }


def portal_downloader_list_logs(
    mac: str,
    iscurrenttimestamp: bool,
    api_token: str,
)->dict | list:
    logger.info("Download logs for MAC: %s, immediate: %s", mac, iscurrenttimestamp)
    config = PortalConfig.from_settings()
    endpoint = config.endpoint.rstrip("/")
    full_url = f"{endpoint}?search_input={mac}&search_by=mac&immediate={iscurrenttimestamp}"

    # connect to the Portal API to get the image metadata
    session = build_session(retries=config.http_retries, backoff=0.5)
    headers = headers_with_auth(
        bearer=api_token,
        content_type="application/json",
        accept="application/json",
    )
    resp = session.get(
        full_url,
        headers=headers,
        timeout=config.http_timeout,
        verify=not config.insecure_tls,
    )
    if resp.status_code == 404:
        logger.warning("No logs found (404) for MAC %s: %s", mac, resp.text[:300])
        return []
    resp.raise_for_status()
    response = resp.json()

    return response


def portal_downloader_list_logs_timestamp(
    mac: str,
    iscurrenttimestamp: bool,
    timestamp: datetime,
    api_token: str,
)->dict | list:
    logger.info("portal_downloader_list_logs_timestamp MAC: %s, immediate: %s timestamp: %s", mac, iscurrenttimestamp, timestamp)

    response = portal_downloader_list_logs(mac, iscurrenttimestamp, api_token)

    if isinstance(response, dict):
        logs = response.get("logs", [])
    elif isinstance(response, list):
        logs = response
    else:
        logs = []

    logger.info(f"logs download response: {logs}")
    matched_log = None
    downloaded_path = None
    is_matched = False

    if len(logs) > 0:
        logger.info(f"Found {len(logs)} logs for MAC {mac} with issue timestamp {timestamp}.")
        crash_timestamp = int(timestamp.timestamp())
        if SEEKING_LOGS_ON_DATE_12HRS:
            logs_on_date = downloader_find_closest_logs_on_date(timestamp, logs)
            logger.info(f"Found {len(logs_on_date)} logs within 12 hours of crash timestamp for MAC {mac}.")
            log_index = 0
            for log in logs_on_date:
                log_file_name = log.get("filename")
                logger.info(f"Log file: {log_file_name} index : {log_index}")
                
                # download the log file from the portal using the log file URL 
                # in temp directory and return the path for event generation
                if log_file_name:
                    temp_dir = tempfile.mkdtemp(prefix="portal_logs_")
                    is_downloaded =  downloader_download_logs( logs_tar_file=log_file_name,
                                                                output_path=Path(temp_dir),
                                                                api_token=api_token)
                    if is_downloaded:                        
                        logger.info(f"Log file {log_file_name} downloaded successfully to {temp_dir}")
                        downloaded_path = temp_dir
                        extracted_path = downloader_extract_logs_tar( logs_tar_file = log_file_name, 
                                                                      logs_path= Path(temp_dir))    
                        if extracted_path:
                            logger.info(f"Log file {log_file_name} extracted successfully in {extracted_path}")
                            core_log_details = downloader_get_logs_details(extracted_path)
                            logger.info(f"Extracted core log details: {core_log_details}")
                            if core_log_details:
                                if "crash_timestamp" in core_log_details:
                                    core_log_crash_timestamp = core_log_details["crash_timestamp"]
                                    if isinstance(core_log_crash_timestamp, str):
                                        core_log_crash_timestamp = int(core_log_crash_timestamp)
                                        logger.info(f"Core log crash timestamp: {core_log_crash_timestamp}") 
                                    logger.info(f"Comparing core log crash timestamp {core_log_crash_timestamp} with issue timestamp {crash_timestamp}")   
                                    if core_log_crash_timestamp == crash_timestamp:
                                        logger.info(f"Found matching log file {log_file_name} for MAC {mac} with issue timestamp {timestamp}.")
                                        is_matched = True
                                        break
                                    else:
                                        logger.info(f"Log file {log_file_name} crash timestamp {core_log_crash_timestamp} does not match issue timestamp {timestamp}.")
                                        # cleanup the downloaded and extracted logs for this log file before moving to the next one
                                        shutil.rmtree(temp_dir)
                                        logger.info(f"Cleaned up downloaded and extracted logs for log file {log_file_name} at {temp_dir}")
                                        downloaded_path = None
                                        extracted_path = None
                                else:
                                    logger.info(f"Crash timestamp not found in core log details for log file {log_file_name}.")
                            else:
                                logger.info(f"Failed to extract core log details from log file {log_file_name}.")
                        else:
                            logger.info(f"Failed to extract log file {log_file_name}.")
                    else:
                        logger.info(f"Failed to download log file {log_file_name} for MAC {mac}.")
                else:
                    logger.info(f"Log file name not found in log details for MAC {mac}.")
                log_index += 1

            logger.info(f"Finished processing log file index now at : {log_index}")
            if log_index < len(logs):
                logger.info(f"Matched log file based on timestamp proximity: {logs[log_index].get('filename')}")
                matched_log = logs[log_index]
            else:                
                logger.info(f"Matched log index {log_index} is out of bounds for logs list of length {len(logs)}.")
                matched_log = None

        elif SEEKING_LOGS_ON_DATE_24HRS:
            logs_on_date = downloader_find_closest_logs_on_date(timestamp, logs)
            logger.info(f"Found {len(logs_on_date)} logs within 24 hours of crash timestamp for MAC {mac}.")
            for log in logs_on_date:
                logger.info(f"Log file: {log.get('filename')}")

        elif SEEKING_LOGS_ON_TIMESTAMP:
            matched_log_index = downloader_find_closest_logs_on_timestamp(crash_timestamp, logs)
            if matched_log_index is not None:
                if matched_log_index < len(logs):
                    logger.info(f"Matched log file based on timestamp proximity: {logs[matched_log_index].get('filename')}")
                    matched_log = logs[matched_log_index]
                else:                
                    logger.info(f"Matched log index {matched_log_index} is out of bounds for logs list of length {len(logs)}.")
                    matched_log = None
            else:
                logger.info(f"No log files have a valid timestamp in the filename for MAC {mac} with issue timestamp {timestamp}.")
                matched_log = None
        else:
            logger.info(f"Seeking logs based on timestamp is disabled. No logs will be matched for MAC {mac} with issue timestamp {timestamp}.")
            matched_log = None
    else:
        logger.info(f"No logs found for MAC {mac} with issue timestamp {timestamp}.")
        matched_log = None

    result = {
            "is_matched": is_matched,
            "mac": mac, 
            "log": matched_log, 
            "downloaded_info": {
                "filename": matched_log.get("filename") if matched_log else None,
                "file_path": downloaded_path
            } if matched_log else None
    }
    return result

def timestamp_key(member_name: str):
    parsed = downloader_extract_timestamp(Path(member_name).name)
    return (
        parsed.timestamp() if parsed else float("-inf"),
        member_name.lower(),
    )

def downloader_extract_latest_required_logs(archive_path: Path, output_dir: Path,) -> Dict[str, Any]:
    """
    Extract only appmigration.log and boottypescript.log.

    Preserve the original filenames from the archive.
    Prefer matches in the primary/current directory. If a log is absent
    there, search backup subdirectories. If multiple matches exist at
    the selected level, choose the newest timestamp from the filename.
    """
    required_logs = ("appmigration.log", )
    output_dir.mkdir(parents=True, exist_ok=True)

    result: Dict[str, Any] = {
        "extracted_logs": [],
        "missing_logs": [],
    }

    try:
        with tarfile.open(archive_path, mode="r:*") as archive:
            members = [member for member in archive.getmembers() if member.isfile()]

            for target in required_logs:

                matches = [member for member in members if Path(member.name).name.lower().endswith(target.lower())]

                if not matches:
                    result["missing_logs"].append(target)
                    logger.warning("Required log %s not found in %s", target, archive_path)
                    continue

                # Prefer the shallowest matching directory.
                primary_depth = min(len(Path(member.name).parts[:-1]) for member in matches )

                primary_matches = [member for member in matches if len(Path(member.name).parts[:-1]) == primary_depth]

                # Select the newest filename timestamp at that level.
                selected = max(primary_matches, key=lambda member: timestamp_key(member.name),)

                source = archive.extractfile(selected)
                if source is None:
                    result["missing_logs"].append(target)
                    logger.warning("Could not read archive member %s", selected.name,)
                    continue
                # Preserve the original filename, including its timestamp.
                actual_filename = Path(selected.name).name
                destination = output_dir / actual_filename

                with source, destination.open("wb") as output:
                    shutil.copyfileobj(source, output)

                result["extracted_logs"].append(target)
                logger.info("Selected %s from archive member %s", target, selected.name)

    except (tarfile.TarError, OSError) as exc:
        logger.exception("Failed to extract required logs from %s", archive_path,)
        result["error"] = str(exc)

    return result

def portal_downloader_download_logs(
    identifier: str,
    logs_tar_file: str,
    api_token: str,
    owner_identifier: Optional[str] = None) -> dict:

    logger.info("Downloading log file for identifier: %s , %s", identifier, logs_tar_file)
    parts = identifier.split("_")
    identifier = parts[0] if parts else identifier.split(".")[0].strip()
    identifier_date = parts[2].removesuffix(".tgz") if parts and len(parts) > 2 else None
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to upload files.")
        return {
            "status": "error",
            "message": "sessionid_path is not configured. Please contact support.",
            "logs_tar_file": logs_tar_file,
            "logs_path": None
        }

    download_path = get_user_scoped_identifier_path(
        config.sessionid_path,
        str(identifier),
        owner_identifier,
    ) / "logs"/ identifier_date if identifier_date else ""
    download_path.mkdir(parents=True, exist_ok=True)
    logger.info("Downloading logs to location: %s", download_path)
    
    session = build_session(retries=config.http_retries, backoff=0.5)
    headers = headers_with_auth(
        bearer=api_token,
        content_type="application/json", 
        accept="application/json"
    )
    verify_ssl = not config.insecure_tls
    # form the endpoint URL for downloading the log file, 
    # which is the log_file_url provided in the logs metadata from the portal, 
    # and download the log file to the output path
    endpoint = config.download_url.rstrip("/")
    full_url = f"{endpoint}?filename={logs_tar_file}"
    output_file = download_path / logs_tar_file

    try:
        r = session.get(
            full_url,
            headers=headers,
            timeout=config.http_timeout,
            verify=verify_ssl,
            stream=True
        )
        r.raise_for_status()
        with output_file.open("wb") as f:
            for chunk in r.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)
        logger.info("Log file downloaded successfully to %s", output_file)

        extraction = downloader_extract_latest_required_logs(archive_path=output_file, output_dir=download_path,)
        extracted = extraction.get("extracted_logs", [])
        missing = extraction.get("missing_logs", [])

        if missing or extraction.get("error"):
            # Nothing useful was extracted, so the archive is not needed any more.
            delete_downloaded_file(output_file)

        if extraction.get("error"):
            return {
                "status": "error",
                "message": f"Archive downloaded, but extracting the required logs failed: {extraction['error']}",
                "extracted_logs": extracted,
                "missing_logs": missing,
                "logs_tar_file": logs_tar_file,
                "logs_path": str(download_path),
            }

        message = "Log archive downloaded successfully."
        if extracted:
            message += "The following logs were extracted: " + ", ".join(extracted) + "."
        if missing:
            message += " The following logs were not found: " + ", ".join(missing) + "."

        return {
            "status": "success",
            "message": message,
            "extracted_logs": extracted,
            "missing_logs": missing,
            "logs_tar_file": logs_tar_file,
            "logs_path": str(download_path)
        }
    except Exception as e:
        logger.error("Error downloading log file from %s: %s", logs_tar_file, e)
        return {
            "status": "error",
            "message": f"Error downloading log file: {e}",
            "extracted_logs": [],
            "missing_logs": [],
            "logs_tar_file": logs_tar_file,
            "logs_path": None
        }


_FLAT_LOG_FILENAME_RE = re.compile(
    r"^(\d{2}-\d{2}-\d{2}-\d{2}-\d{2}(?:AM|PM))-(bak(\d+)_)?(.+)$"
)
_VERSION_FILENAME_RE = re.compile(r"^(bak\d+_)?version\.txt$")


def downloader_extract_mcp_log_archive(
    archive_path: Path,
    extraction_path: Path,
) -> Dict[str, Any]:
    """Safely extract an MCP archive and build the selectable log sets shown by Logs.py."""
    extraction_root = extraction_path.resolve()
    extraction_root.mkdir(parents=True, exist_ok=True)

    with tarfile.open(archive_path, mode="r:*") as archive:
        members = archive.getmembers()
        if not members:
            raise ValueError("Archive is empty")
        for member in members:
            member_path = PurePosixPath(member.name)
            parts = member_path.parts
            if (
                member_path.is_absolute()
                or ".." in parts
                or "\\" in member.name
                or (parts and ":" in parts[0])
            ):
                logger.warning("Ignoring unsafe archive path while extracting logs: %s", member.name)
                continue

            target = extraction_root.joinpath(*parts)
            if not target.resolve().is_relative_to(extraction_root):
                logger.warning("Ignoring archive path outside extraction directory: %s", member.name)
                continue

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    logger.warning("Could not read archive member %s", member.name)
                    continue
                with source, target.open("wb") as output:
                    shutil.copyfileobj(source, output)

    root_files = [path for path in extraction_root.iterdir() if path.is_file()]
    matching_flat_files = [
        path for path in root_files if _FLAT_LOG_FILENAME_RE.match(path.name)
    ]
    flat_threshold = max(1, (len(root_files) * 7 + 9) // 10)
    is_flat_format = bool(root_files) and len(matching_flat_files) >= flat_threshold

    available_log_sets: list[Dict[str, str]] = []
    if is_flat_format:
        backup_paths: Dict[str, Path] = {}
        for file_path in matching_flat_files:
            match = _FLAT_LOG_FILENAME_RE.match(file_path.name)
            if match is None:
                continue
            backup_name = f"backup{match.group(3)}" if match.group(3) else "current"
            backup_path = extraction_root / backup_name
            backup_path.mkdir(exist_ok=True)
            backup_paths[backup_name] = backup_path
            file_path.replace(backup_path / match.group(4))

        def backup_sort_key(name: str) -> tuple[int, int]:
            if name == "current":
                return (0, 0)
            match = re.match(r"^backup(\d+)$", name)
            return (1, int(match.group(1))) if match else (2, 0)

        for backup_name in sorted(backup_paths, key=backup_sort_key):
            label = (
                "📂 Root Logs (most recent)"
                if backup_name == "current"
                else f"⏪ Backup: {backup_name}"
            )
            available_log_sets.append(
                {
                    "label": label,
                    "path": backup_paths[backup_name].relative_to(extraction_root).as_posix(),
                }
            )
    else:
        root_logs_path: Optional[Path] = None
        previous_logs_paths: list[Path] = []
        date_range_backups: Dict[str, list[Path]] = {}

        for version_file in extraction_root.rglob("*version.txt"):
            if not _VERSION_FILENAME_RE.match(version_file.name):
                continue

            parent_path = version_file.parent
            parts = parent_path.relative_to(extraction_root).parts
            date_folder = next(
                (part for part in parts if re.search(r"\d{2}-\d{2}-\d{2}", part)),
                None,
            )
            if date_folder:
                paths = date_range_backups.setdefault(date_folder, [])
                if parent_path not in paths:
                    paths.append(parent_path)
            elif "PreviousLogs" in parts:
                if parent_path not in previous_logs_paths:
                    previous_logs_paths.append(parent_path)
            else:
                root_logs_path = parent_path

        if root_logs_path is not None:
            relative_path = root_logs_path.relative_to(extraction_root).as_posix()
            available_log_sets.append(
                {
                    "label": f"📂 Root Logs ({relative_path})",
                    "path": relative_path,
                }
            )
        for previous_path in previous_logs_paths:
            relative_path = previous_path.relative_to(extraction_root).as_posix()
            available_log_sets.append(
                {
                    "label": f"⏪ Previous ({relative_path})",
                    "path": relative_path,
                }
            )
        for paths in date_range_backups.values():
            for backup_path in paths:
                relative_path = backup_path.relative_to(extraction_root).as_posix()
                available_log_sets.append(
                    {
                        "label": f"📅 Backup: {relative_path}",
                        "path": relative_path,
                    }
                )

    discovered_log_structures = sorted(
        path.relative_to(extraction_root).as_posix()
        for path in extraction_root.rglob("*")
        if path.is_dir()
    )
    return {
        "available_log_sets": available_log_sets,
        "discovered_log_structures": discovered_log_structures,
    }


def mcp_portal_downloader_download_logs(
    identifier: str,
    logs_tar_file: str,
    api_token: str,
    owner_identifier: Optional[str] = None,
) -> Dict[str, Any]:
    logger.info("Downloading MCP log file for identifier: %s, %s", identifier, logs_tar_file)
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        message = "sessionid_path is not configured. Please contact support."
        logger.error(message)
        return {
            "status": "error",
            "message": message,
            "discovered_log_structures": [],
            "logs_tar_file": logs_tar_file,
        }

    download_path = get_user_scoped_identifier_path(
        config.sessionid_path,
        identifier,
        owner_identifier,
    ) / "logs"
    download_path.mkdir(parents=True, exist_ok=True)
    output_file = download_path / logs_tar_file

    session = build_session(retries=config.http_retries, backoff=0.5)
    headers = headers_with_auth(
        bearer=api_token,
        content_type="application/json",
        accept="application/json",
    )
    endpoint = config.download_url.rstrip("/")
    full_url = f"{endpoint}?filename={logs_tar_file}"

    extraction_path: Optional[Path] = None
    try:
        response = session.get(
            full_url,
            headers=headers,
            timeout=config.http_timeout,
            verify=not config.insecure_tls,
            stream=True,
        )
        response.raise_for_status()
        with output_file.open("wb") as downloaded_file:
            for chunk in response.iter_content(chunk_size=8192):
                if chunk:
                    downloaded_file.write(chunk)

        extraction_path = download_path / f"{output_file.name}.extracted"
        if extraction_path.exists():
            shutil.rmtree(extraction_path)
        extraction = downloader_extract_mcp_log_archive(output_file, extraction_path)
        return {
            "status": "success",
            "message": "Log archive downloaded successfully.",
            **extraction,
            "extracted_path": str(extraction_path),
            "logs_tar_file": logs_tar_file,
        }
    except (RequestException, OSError, tarfile.TarError, ValueError, EOFError) as exc:
        logger.exception("Error downloading or inspecting MCP log archive %s", logs_tar_file)
        if extraction_path is not None and extraction_path.exists():
            try:
                shutil.rmtree(extraction_path)
            except OSError:
                logger.exception("Failed to clean up partial log extraction at %s", extraction_path)
        return {
            "status": "error",
            "message": f"Error downloading log file: {exc}",
            "discovered_log_structures": [],
            "available_log_sets": [],
            "extracted_path": None,
            "logs_tar_file": logs_tar_file,
        }


def portal_downloader_parse_app_migration_log(file_path: str) -> Dict[str, Any]:
    log_dir = Path(file_path)

    matches = [path for path in log_dir.iterdir() if path.is_file() and path.name.lower().endswith("appmigration.log")]

    if not matches:
        for tar_path in log_dir.iterdir():
            if tar_path.is_file() and tar_path.name.lower().endswith((".tgz", ".tar.gz", ".tar")):
                delete_downloaded_file(tar_path)
        # The extracted log is deleted after the first parse; return the saved analysis.
        saved_analyses = sorted(log_dir.glob("analysis_*appmigration.md"), key=lambda path: timestamp_key(path.name))
        for saved_analysis in reversed(saved_analyses):
            previous = read_previous_analysis(saved_analysis)
            if previous:
                logger.info("appmigration.log already removed; returning saved analysis %s", saved_analysis)
                return previous
        raise FileNotFoundError(f"appmigration.log not found in {log_dir}")

    tar_files = [ path for path in log_dir.iterdir() if path.is_file() and (path.name.lower().endswith(".tgz") or path.name.lower().endswith(".tar.gz") or path.name.lower().endswith(".tar"))]

    log_file_path = max(
        matches,
        key=lambda path: timestamp_key(path.name),
    )
    analysis_file = log_dir/f"analysis_{log_file_path.stem}.md"

    tar_file = tar_files[0] if tar_files else None
    if tar_file:
        mac = tar_file.name[:12]
        log_tar_filename = tar_file.name
    else:
        # The archive is deleted after the first parse; reuse the metadata saved then.
        previous = read_previous_analysis(analysis_file)
        if not previous:
            raise FileNotFoundError(f"No .tar file found in {log_dir}")
        mac = previous["mac"]
        log_tar_filename = previous["log_tar_filename"]

    result =  parse_app_migration_log(file_path=str(log_file_path))
    result["mac"] = mac
    result["log_tar_filename"] = log_tar_filename
    with open(analysis_file, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=2, ensure_ascii=False)
    logger.info("Analysis file created at: %s", analysis_file)

    # The parsed result is persisted in the analysis file, so the raw logs are no longer needed.
    for downloaded_file in [*tar_files, *matches]:
        delete_downloaded_file(downloaded_file)
    return result


def consolidated_analysis_filename(start: datetime, end: datetime) -> str:
    """e.g. analysis_6nov-10nov-consolidated.md (analysis_6nov-consolidated.md for one day)."""
    def short(value: datetime) -> str:
        label = f"{value.day}{value.strftime('%b').lower()}"
        return label if start.year == end.year else f"{label}{value.year}"
    first, last = short(start), short(end)
    span = first if first == last else f"{first}-{last}"
    return f"analysis_{span}-consolidated.md"


def portal_downloader_save_consolidated_analysis(
    identifier: str,
    mac: str,
    start: datetime,
    end: datetime,
    archives: list[Dict[str, Any]],
    owner_identifier: Optional[str] = None,
) -> Dict[str, Any]:
    """Save every archive analysis of one MAC for a time range as a single dashboard analysis file."""
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to save the consolidated analysis.")
        return {"status": "error", "message": "sessionid_path is not configured. Please contact support."}

    incident_path = get_user_scoped_identifier_path(config.sessionid_path, identifier, owner_identifier)
    file_name = consolidated_analysis_filename(start, end)
    target = incident_path / file_name

    status_counts: Dict[str, int] = defaultdict(int)
    for archive in archives:
        status_counts[archive["status"]] += 1

    document = {
        "report_type": "app_migration_consolidated",
        "mac": mac,
        "identifier": identifier,
        "start_datetime": start.isoformat(),
        "end_datetime": end.isoformat(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {"total_archives": len(archives), "by_status": dict(status_counts)},
        "archives": archives,
    }

    try:
        incident_path.mkdir(parents=True, exist_ok=True)
        temp_file = target.with_name(f"{file_name}.tmp")
        temp_file.write_text(json.dumps(document, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        temp_file.replace(target)
    except OSError as exc:
        logger.exception("Failed to save consolidated analysis to %s", target)
        return {"status": "error", "message": f"Failed to save consolidated analysis: {exc}"}

    logger.info("Consolidated analysis saved at: %s", target)
    return {
        "status": "success",
        "message": f"Consolidated analysis saved as {file_name}.",
        "identifier": identifier,
        "file_name": file_name,
    }


def read_previous_analysis(analysis_file: Path) -> Optional[Dict[str, Any]]:
    try:
        previous = json.loads(analysis_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(previous, dict) and previous.get("mac") and previous.get("log_tar_filename"):
        return previous
    return None


def delete_downloaded_file(file_path: Path) -> None:
    """Delete a downloaded/extracted log file to free disk space.

    Only files under the configured sessionid_path are removed, since the
    parse API accepts a caller-supplied directory.
    """
    sessionid_path = PortalConfig.from_settings().sessionid_path
    if not sessionid_path:
        return
    try:
        resolved = file_path.resolve()
        if not resolved.is_relative_to(Path(sessionid_path).resolve()):
            logger.warning("Not deleting file outside sessionid_path: %s", file_path)
            return
        resolved.unlink()
        logger.info("Deleted log file after parsing: %s", file_path)
    except OSError as exc:
        logger.warning("Failed to delete log file %s: %s", file_path, exc)

def portal_downloader_upload_logs(
        identifier: str,
        filename: str,
        content: bytes,
    selected_logs_path: Optional[Path],
    owner_identifier: Optional[str] = None) -> Dict[str, Any]:
    
    logger.info("portal_downloader_upload_logs called with identifier: %s, filename: %s, content length: %d bytes, selected_logs_path: %s", identifier, filename, len(content), selected_logs_path)
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to upload files.")
        return {
            "status": "error",
            "message": "sessionid_path is not configured. Please contact support.",
            "logs_tar_file": filename,
            "logs_uploaded_path": None
        }
    upload_path = get_user_scoped_identifier_path(
        config.sessionid_path,
        str(identifier),
        owner_identifier,
    ) / "logs"
    upload_path.mkdir(parents=True, exist_ok=True)
    logger.info("Uploading logs for location: %s", upload_path)

    try:
        if filename.endswith(".tgz")              \
                or filename.endswith(".tar.gz")  \
                or filename.endswith(".tar") \
                or filename.endswith(".zip") :
            # copy the input file to upload path too for further processing
            upload_file_fullpath = upload_path / filename
            # Always persist selected_logs_path first (even if the tar was already
            # uploaded) so the events worker picks up the rotation choice made by
            # the user in a subsequent step.
            if selected_logs_path:
                logger.info("Selected logs path for upload: %s", selected_logs_path)
                selected_logs_analyse = upload_path / "selected_logs_path.txt"
                with open(selected_logs_analyse, "w", encoding="utf-8") as f:
                    f.write(str(selected_logs_path))
                logger.info("Created selected logs path file: %s with content: %s", selected_logs_analyse, selected_logs_path)
            else:
                logger.info("No selected logs path provided for upload.")

            # verify if the file already exists, if yes skip writing to avoid duplicates
            if upload_file_fullpath.is_file():
                logger.info("File already exists, skipping upload: %s", upload_file_fullpath)
                return {
                    "status": "success",
                    "message": "File already exists, skipping upload.",
                    "logs_tar_file": filename,
                    "logs_uploaded_path": str(upload_path)
                }
            with open(upload_file_fullpath, "wb") as f:
                f.write(content)

            logger.info("Uploaded file %s to %s", filename, upload_file_fullpath)
            return {
                "status": "success",
                "message": "File uploaded successfully.",
                "logs_tar_file": filename,
                "logs_uploaded_path": str(upload_path)
            }
        else:
            logger.error("Unsupported file type for upload: %s. Only .tgz, .tar.gz, .tar, .zip are supported.", filename)
            return {
                "status": "error",
                "message": f"Unsupported file type for upload: {filename}. Only .tgz, .tar.gz, .tar, .zip are supported.",
                "logs_tar_file": filename,
                "logs_uploaded_path": None
            }
    except Exception as e:
        logger.error("Error uploading file %s: %s", filename, e)
        return {
            "status": "error",
            "message": f"Error uploading file {filename}: {e}",
            "logs_tar_file": filename,
            "logs_uploaded_path": None
        }


def portal_downloader_upload_comments(
        identifier: str,
    comments: Dict[str, Any],
    owner_identifier: Optional[str] = None) -> Dict[str, Any]:
    logger.info("portal_downloader_upload_comments called with identifier: %s, comments: %s", identifier, comments)
    jira_path = portal_downloader_get_sessionid_jira_path(identifier, owner_identifier)
    if jira_path is None:
        jira_path = portal_downloader_create_sessionid_jira_path(identifier, owner_identifier)

    if jira_path:
        comments_file = jira_path / "comments.json"
        if comments_file.is_file():
            logger.info("Comments file already exists, it will be overwritten: %s", comments_file)
        comments_file.write_text(json.dumps(comments, indent=2), encoding="utf-8")
        logger.info("Uploaded comments for identifier %s to %s", identifier, comments_file)
        return {
            "status": "success",
            "message": f"Comments uploaded successfully for identifier {identifier}.",
            "uploaded_path": str(jira_path)
        }
    else:        
        logger.error("Failed to upload comments for identifier %s because jira path does not exist.", identifier)
        return {
            "status": "error",
            "message": f"Failed to upload comments for identifier {identifier} because jira path does not exist.",
            "uploaded_path": None
        }


def portal_downloader_upload_steps_to_reproduce(
        identifier: str,
    steps_to_reproduce: Dict[str, Any],
    owner_identifier: Optional[str] = None) -> Dict[str, Any]:
    logger.info("portal_downloader_upload_steps_to_reproduce called with identifier: %s, steps_to_reproduce: %s", identifier, steps_to_reproduce)
    jira_path = portal_downloader_get_sessionid_jira_path(identifier, owner_identifier)
    if jira_path is None:
        jira_path = portal_downloader_create_sessionid_jira_path(identifier, owner_identifier)

    if jira_path:
        os.makedirs(jira_path, exist_ok=True)
        steps_file = jira_path / "steps_to_reproduce.json"
        if steps_file.is_file():
            logger.info("Steps to reproduce file already exists, it will be overwritten: %s", steps_file)
        steps_file.write_text(json.dumps(steps_to_reproduce, indent=2), encoding="utf-8")
        logger.info("Uploaded steps to reproduce for identifier %s to %s", identifier, steps_file)
        return {
            "status": "success",
            "message": f"Steps to reproduce uploaded successfully for identifier {identifier}.",
            "uploaded_path": str(jira_path)
        }
    else:        
        logger.error("Failed to upload steps to reproduce for identifier %s because jira path does not exist.", identifier)
        return {
            "status": "error",
            "message": f"Failed to upload steps to reproduce for identifier {identifier} because jira path does not exist.",
            "uploaded_path": None
        }


def portal_downloader_upload_timebound(
        identifier: str,
        logs_starttime: datetime,
    logs_endtime: datetime,
    owner_identifier: Optional[str] = None) -> Dict[str, Any]:
    logger.info("portal_downloader_upload_timebound called with identifier: %s, logs_starttime: %s, logs_endtime: %s", identifier, logs_starttime, logs_endtime)
    logs_path = portal_downloader_get_sessionid_logs_path(identifier, owner_identifier)
    if logs_path is None:
        logs_path = portal_downloader_create_sessionid_logs_path(identifier, owner_identifier)
    if logs_path:
        timebound_file = logs_path / "timebound.json"
        if timebound_file.is_file():
            logger.info("Timebound file already exists, it will be overwritten: %s", timebound_file)
        data = {
            "logs_starttime": logs_starttime.isoformat(),
            "logs_endtime": logs_endtime.isoformat()
        }
        with open(timebound_file, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, indent=2))
        logger.info("Uploaded timebound logs for identifier %s to %s", identifier, timebound_file)
        return {
            "status": "success",
            "message": f"Timebound logs uploaded successfully for identifier {identifier}.",
            "uploaded_path": str(logs_path)
        }
    else:
        logger.error("Failed to upload timebound logs for identifier %s because logs path does not exist.", identifier)
        return {
            "status": "error",
            "message": f"Failed to upload timebound logs for identifier {identifier} because logs path does not exist.",
            "uploaded_path": None
        }


def portal_downloader_upload_selected_components(
        identifier: str,
    selected_components: Dict[str, Any],
    owner_identifier: Optional[str] = None) -> Dict[str, Any]:
    logger.info("portal_downloader_upload_selected_components called with identifier: %s, selected_components: %s", identifier, selected_components)
    logs_path = portal_downloader_get_sessionid_logs_path(identifier, owner_identifier)
    if logs_path is None:
        logs_path = portal_downloader_create_sessionid_logs_path(identifier, owner_identifier)
    if logs_path:
        components_file = logs_path / "selected_components.json"
        if components_file.is_file():
            logger.info("Selected components file already exists, it will be overwritten: %s", components_file)
        components_file.write_text(json.dumps(selected_components, indent=2), encoding="utf-8")
        logger.info("Uploaded selected components for identifier %s to %s", identifier, components_file)
        return {
            "status": "success",
            "message": f"Selected components uploaded successfully for identifier {identifier}.",
            "uploaded_path": str(logs_path)
        }
    else:        
        logger.error("Failed to upload selected components for identifier %s because logs path does not exist.", identifier)
        return {
            "status": "error",
            "message": f"Failed to upload selected components for identifier {identifier} because logs path does not exist.",
            "uploaded_path": None
        }


def portal_downloader_upload_selected_functionalities(
        identifier: str,
    selected_functionalities: Dict[str, Any],
    owner_identifier: Optional[str] = None) -> Dict[str, Any]:
    logger.info("portal_downloader_upload_selected_functionalities called with identifier: %s, selected_functionalities: %s", identifier, selected_functionalities)
    logs_path = portal_downloader_get_sessionid_logs_path(identifier, owner_identifier)
    if logs_path is None:
        logs_path = portal_downloader_create_sessionid_logs_path(identifier, owner_identifier)
    if logs_path:
        functionalities_file = logs_path / "selected_functionalities.json"
        if functionalities_file.is_file():
            logger.info("Selected functionalities file already exists, it will be overwritten: %s", functionalities_file)
        functionalities_file.write_text(json.dumps(selected_functionalities, indent=2), encoding="utf-8")
        logger.info("Uploaded selected functionalities for identifier %s to %s", identifier, functionalities_file)
        return {
            "status": "success",
            "message": f"Selected functionalities uploaded successfully for identifier {identifier}.",
            "uploaded_path": str(logs_path)
        }
    else:        
        logger.error("Failed to upload selected functionalities for identifier %s because logs path does not exist.", identifier)
        return {
            "status": "error",
            "message": f"Failed to upload selected functionalities for identifier {identifier} because logs path does not exist.",
            "uploaded_path": None
        }


def portal_downloader_prepare_logs_analysis(
    identifier: str,
    owner_identifier: Optional[str] = None) -> Dict[str, Any]:
    
    logger.info("portal_downloader_prepare_logs_analysis called with identifier: %s", identifier)
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to upload files.")
        return {
            "status": "error",
            "message": "sessionid_path is not configured. Please contact support.",
            "logs_uploaded_path": None
        }
    logs_sessionid_path = get_user_scoped_identifier_path(
        config.sessionid_path,
        identifier,
        owner_identifier,
    ) / "logs"
    logs_sessionid_path.mkdir(parents=True, exist_ok=True)
    logger.info("Preparing logs analysis for location: %s", logs_sessionid_path)

    return {
        "status": "success",
        "message": f"Logs preparation completed for identifier: {identifier}",
        "logs_starttime": None,
        "logs_endtime": None,
        "component_list": None
    }

def portal_downloader_get_selected_logs_path(
        identifier:str, 
        owner_identifier: Optional[str] = None) -> Path|None:
    logger.info("portal_downloader_get_selected_logs_path called with identifier: %s", identifier)
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to upload files.")
        return None
    logs_sessionid_path = get_user_scoped_identifier_path(
        config.sessionid_path,
        identifier,
        owner_identifier,
    ) / "logs"

    selected_logs_path_file = logs_sessionid_path / "selected_logs_path.txt"
    if selected_logs_path_file.is_file():
        selected_logs_path = selected_logs_path_file.read_text(encoding="utf-8").strip()
        logger.info("Read selected logs path from file: %s", selected_logs_path)
        if selected_logs_path:
            return Path(selected_logs_path)
        else:
            logger.info("Selected logs path file is empty.")
    else:
        logger.info("Selected logs path file does not exist: %s", selected_logs_path_file)
    return None

# read the events from json file in a streaming way to compute the starttime, endtime, 
# component list and events per hour without loading the entire file into memory, 
# and return these details in a dict
def portal_downloader_get_events_details(
    identifier: str,
    events_file: str,
    events_path: Path,
    owner_identifier: Optional[str] = None,
) -> Dict[str, Any]:
    """Return starttime, endtime, and component list for the events DB."""
    events_file_path = downloader_resolve_events_file_path(
        identifier=identifier,
        events_file=events_file,
        events_path=events_path,
        owner_identifier=owner_identifier,
    )
    if not events_file_path:
        return {"ok": False, "starttime": None, "endtime": None, "component_list": None}

    try:
        return downloader_get_events_details_streaming(events_file_path)
    except Exception as exc:
        logger.exception("Failed to read events details from %s: %s", events_file_path, exc)
        return {
            "ok": False,
            "starttime": None,
            "endtime": None,
            "component_list": None,
            "events_per_hour": [],
        }


def portal_downloader_get_events_details_from_db(
    identifier: str,
    events_file: str,
    events_path: Path,
    owner_identifier: Optional[str] = None,
) -> Dict[str, Any]:
    """Return starttime, endtime, and component list for the events DB."""
    db = downloader_resolve_events_db(identifier, events_file, events_path, owner_identifier)
    if not db:
        return {"ok": False, "starttime": None, "endtime": None, "component_list": None}

    return {
        "ok": True,
        "starttime": logs_events_get_starttime(db),
        "endtime": logs_events_get_endtime(db),
        "component_list": logs_events_get_component_list(db),
        "events_per_hour": logs_events_get_events_per_hour(db),
    }


def portal_downloader_get_events(
    identifier: str,
    events_file: str,
    events_path: Path,
    starttime: datetime,
    endtime: datetime,
    owner_identifier: Optional[str] = None,
) -> Optional[list]:
    """Return raw log messages in [starttime, endtime] for the given identifier."""
    db = downloader_resolve_events_db(identifier, events_file, events_path, owner_identifier)
    if db is None:
        return None
    return logs_events_get_events(db, starttime, endtime)


def portal_downloader_get_sessionid_logs_path(identifier: str, owner_identifier: Optional[str] = None) -> Optional[Path]:
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to get sessionid path.")
        return None
    source_path = resolve_identifier_path(
        config.sessionid_path,
        identifier,
        owner_identifier,
    ) / "logs"
    if not source_path.is_dir():
        logger.error("Source path for identifier %s does not exist: %s", identifier, source_path)
        return None
    return source_path


def portal_downloader_create_sessionid_logs_path(identifier: str, owner_identifier: Optional[str] = None) -> Optional[Path]:
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to get sessionid path.")
        return None
    source_path = get_user_scoped_identifier_path(
        config.sessionid_path,
        identifier,
        owner_identifier,
    ) / "logs"
    if not source_path.is_dir():
        os.makedirs(source_path, exist_ok=True)
        logger.info("Created source path for identifier %s: %s", identifier, source_path)
    return source_path


def portal_downloader_get_sessionid_jira_path(identifier: str, owner_identifier: Optional[str] = None) -> Optional[Path]:
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to get sessionid path.")
        return None
    source_path = resolve_identifier_path(
        config.sessionid_path,
        identifier,
        owner_identifier,
    ) / "jira"
    if not source_path.is_dir():
        logger.error("Source path for identifier %s does not exist: %s", identifier, source_path)
        return None
    return source_path


def portal_downloader_create_sessionid_jira_path(identifier: str, owner_identifier: Optional[str] = None) -> Optional[Path]:
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to get sessionid path.")
        return None
    source_path = get_user_scoped_identifier_path(
        config.sessionid_path,
        identifier,
        owner_identifier,
    ) / "jira"
    if not source_path.is_dir():
        os.makedirs(source_path, exist_ok=True)
        logger.info("Created source path for identifier %s: %s", identifier, source_path)
    return source_path

def portal_downloader_logs_details(identifier: str, owner_identifier: Optional[str] = None) -> Dict[str, Any] | None:
    """Return details about downloaded log files for *identifier*.

    Looks in the ``sessionid_path / <identifier> / logs`` directory (the same
    location that :func:`portal_downloader_download_logs` writes to) and
    returns a dict with ``logs_path``, ``logs_tar_file`` and
    ``is_extracted_folder``, or ``None`` when nothing is found.
    """
    logger.info(f"Getting logs details for identifier: {identifier}")
    config = PortalConfig.from_settings()
    if not config.sessionid_path:
        logger.error("ERROR: sessionid_path must be configured to check downloaded logs.")
        return None

    logs_tar_file = None
    is_extracted = False

    logs_path = resolve_identifier_path(
        config.sessionid_path,
        identifier,
        owner_identifier,
    ) / "logs"
    logger.info(f"Looking for logs in path: {logs_path}")
    if not logs_path.exists():
        return None

    existing_items = list(logs_path.iterdir())
    for item in existing_items:
        if item.is_file():
            if item.name.endswith(".tar.gz") or item.suffix in (".gz", ".tgz"):
                logs_tar_file = item.name
                logger.info(f"Found logs archive for identifier {identifier}: {logs_tar_file}")
        elif item.is_dir() and item.name == "extracted":
            is_extracted = True

    if not existing_items:
        return None

    logger.info(f"Found files for identifier {identifier} in {logs_path}: {[i.name for i in existing_items]}")
    return {
        "logs_path": logs_path,
        "logs_tar_file": logs_tar_file,
        "is_extracted_folder": is_extracted,
    }


@dataclass
class PortalConfig:
    # Configuration for Portal API access
    endpoint: str
    base_url: str
    http_timeout: int
    http_retries: int
    insecure_tls: bool
    download_url: str
    sessionid_path: Optional[str] = None

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            endpoint=str(settings.rdkanalyticsportal_endpoint).rstrip("/"),
            base_url=str(settings.rdkanalyticsportal_base_url).rstrip("/"),
            http_timeout=settings.rdkanalyticsportal_http_timeout,
            http_retries=settings.rdkanalyticsportal_http_retries,
            insecure_tls=settings.rdkanalyticsportal_insecure_tls,
            download_url=str(settings.rdkanalyticsportal_download_endpoint).rstrip("/"),
            sessionid_path=str(settings.rdkanalyticsportal_logs_sessionid_path).rstrip("/") if settings.rdkanalyticsportal_logs_sessionid_path else None
        )

    def validate(self) -> None:
        if not self.endpoint:
            raise ValueError("RDKANALYTICSPORTAL_ENDPOINT is required")
        if not self.base_url:
            raise ValueError("RDKANALYTICSPORTAL_BASE_URL is required")
        if not self.download_url:
            raise ValueError("RDKANALYTICSPORTAL_DOWNLOAD_ENDPOINT is required")
        if not self.sessionid_path:
            raise ValueError("RDKANALYTICSPORTAL_LOGS_SESSIONID_PATH is required")