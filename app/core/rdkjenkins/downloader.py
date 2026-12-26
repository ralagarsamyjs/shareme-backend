from dataclasses import dataclass
import re
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from tqdm import tqdm
import time
from http.client import IncompleteRead

# models
from app.models.user import userInfo

# rdkportal business logic
from app.core.rdkportal.downloader import portal_downloader_get_image_metadata

# app config
from app.config import get_settings
from app.utils.task_coordination import (
    cleanup_partial_artifact_if_owner,
    coordinated_artifact_access,
)

# logger
import logging
logger = logging.getLogger(__name__)

_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$")

# ----------------------------
# HTTP session with retries
# ----------------------------
def build_session(
    retries: int = 3,
    backoff: float = 0.5,
    status_forcelist: Tuple[int, ...] = (429, 500, 502, 503, 504),
) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=retries,
        read=retries,
        connect=retries,
        status=retries,
        backoff_factor=backoff,
        status_forcelist=status_forcelist,
        allowed_methods=frozenset(["HEAD", "GET", "OPTIONS"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=10)  # type: ignore[arg-type]  # stubs narrow max_retries to int but HTTPAdapter accepts Retry at runtime
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session

def parse_basic_auth(basic: Optional[str]) -> Optional[Tuple[str, str]]:
    if not basic:
        return None
    if ":" not in basic:
        return None
    user, pwd = basic.split(":", 1)
    return (user, pwd)


def headers_with_auth(bearer: Optional[str]) -> Dict[str, str]:
    headers = {"User-Agent": "log-fetcher/3.1"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    return headers



def get_image_type(imagename: str) -> str:
    # Extract image type from imagename, e.g., "DEV" from "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1-dbg.rootfs.tar.gz"
    parts = imagename.split("_")
    if len(parts) < 2:
        return "unknown"
    # Scan all parts for the type
    for part in parts:
        base = part.split(".")[0]
        if base in ("DEV", "DEV-signed"):
            logger.info("Extracted image type from imagename: %s", base)
            return "dbg"
        elif base in ("PROD", "PROD-signed"):
            logger.info("Extracted image type from imagename: %s", base)
            return "prod"
        elif base in ("PRODLOG", "PRODLOG-signed"):
            logger.info("Extracted image type from imagename: %s", base)
            return "prodlog"
    logger.info("Extracted image type from imagename: unknown")
    return "unknown"


def normalize_rootfs_imagename(imagename: str) -> str:
    if "signed" in imagename:
        return imagename.replace("-signed", "")
    return imagename

def find_existing_rootfs(jenkins_url, job_name, rootfs_pattern, username, api_token):
    session = build_session()
    job_api = f"{jenkins_url}/job/{job_name}/api/json?tree=builds[number,url]"
    logger.info("Searching for existing rootfs artifacts in Jenkins job %s with pattern %s ...", job_api, rootfs_pattern)
    resp = session.get(job_api, auth=(username, api_token))
    if resp.status_code != 200:
        logger.error("Failed to fetch builds: %s %s", resp.status_code, resp.text)
        return None
    try:
        builds = resp.json().get('builds', [])
    except Exception as e:
        logger.error("JSON decode error: %s, response: %s", e, resp.text)
        return None
    for build in builds:
        build_api = f"{build['url']}api/json"
        build_resp = session.get(build_api, auth=(username, api_token))
        if build_resp.status_code != 200:
            continue
        try:
            build_info = build_resp.json()
        except Exception as e:
            continue
        for artifact in build_info.get('artifacts', []):
            if rootfs_pattern in artifact['fileName']:
                return {
                    'build_number': build['number'],
                    'artifact_url': build['url'] + 'artifact/' + artifact['relativePath']
                }
    return None


def downloader_emit_download_progress(message: str, pct: int, progress_callback: Optional[Callable[[str, int], None]]) -> None:
    if progress_callback is None:
        return
    try:
        progress_callback(message, pct)
    except Exception as callback_exc:
        logger.debug("download progress callback failed: %s", callback_exc)


def download_rootfs_file(
    url: str,
    username: str,
    api_token: str,
    output_path: Path,
    timeout: int = 300,
    insecure_tls: bool = False,
    retries: int = 3,
    progress_callback: Optional[Callable[[str, int], None]] = None,
) -> Path:
    """
    Download a rootfs file from Jenkins with authentication.

    Equivalent to:
    curl -L <url> --user username:token -i -H "Content-Type: application/x-gzip" --output file.tar.gz

    Args:
        url: Full URL to the file (e.g., https://jenkins.example.com/.../rootfs.tar.gz)
        username: Jenkins username
        api_token: Jenkins API token
        output_path: Local path where file should be saved
        timeout: Request timeout in seconds
        insecure_tls: If True, skip SSL verification
        retries: Number of retry attempts
        progress_callback: Optional callable invoked as ``(step, message, pct)``
            during streaming download. If omitted, behavior is unchanged.

    Returns:
        Path to the downloaded file
    """

    def _total_bytes_expected(response: requests.Response, resumed_from: int) -> int:
        content_range = response.headers.get("Content-Range", "")
        if response.status_code == 206 and content_range:
            match = _CONTENT_RANGE_RE.match(content_range.strip())
            if match:
                range_start = int(match.group(1))
                total_value = match.group(3)
                if range_start != resumed_from:
                    logger.warning(
                        "[Resume] Server resumed %s from byte %s instead of requested %s.",
                        output_path.name,
                        range_start,
                        resumed_from,
                    )
                if total_value != "*":
                    return int(total_value)
            logger.warning(
                "[Resume] Could not parse Content-Range %r for %s; using fallback sizing.",
                content_range,
                output_path.name,
            )

        content_length = int(response.headers.get("Content-Length", "0") or "0")
        if response.status_code == 206:
            if content_range:
                return resumed_from + content_length if content_length > 0 else 0
            logger.warning(
                "[Resume] 206 response for %s missing Content-Range; disabling exact size validation for this attempt.",
                output_path.name,
            )
            return 0
        return content_length

    downloader_emit_download_progress(f"Starting download of rootfs from Jenkins: {url}", 0, progress_callback)

    session = build_session(retries=retries)
    auth = (username, api_token)
    verify_ssl = not insecure_tls

    tmp_path = output_path.with_suffix(output_path.suffix + ".part")

    logger.info("Downloading %s", url)
    logger.info("Output: %s", output_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    attempt = 0
    while attempt < retries:
        try:
            headers = {
                "User-Agent": "log-fetcher/3.1",
                "Content-Type": "application/x-gzip",
            }
            resume_byte_pos = tmp_path.stat().st_size if tmp_path.exists() else 0
            if resume_byte_pos > 0:
                headers["Range"] = f"bytes={resume_byte_pos}-"
                logger.info(
                    "Resuming %s from byte %s (attempt %s/%s)",
                    output_path.name,
                    resume_byte_pos,
                    attempt + 1,
                    retries,
                )
                downloader_emit_download_progress(
                    f"Resuming download of {output_path.name} from byte {resume_byte_pos}",
                    min(99, max(1, (attempt * 100) // retries)),
                    progress_callback,
                )
            with session.get(
                url,
                headers=headers,
                auth=auth,
                timeout=timeout,
                verify=verify_ssl,
                stream=True,
                allow_redirects=True
            ) as r:
                r.raise_for_status()
                # Only resume if server acknowledged the Range header (206 Partial Content).
                # If the server returned 200 it sent the full file again — start fresh to
                # avoid appending a full stream onto a partial one (corrupt multi-stream gzip).
                server_resumed = (r.status_code == 206)
                if resume_byte_pos > 0 and not server_resumed:
                    logger.warning("[Resume] Server returned %s (not 206); restarting download from scratch.", r.status_code)
                    resume_byte_pos = 0
                    headers.pop("Range", None)
                total_bytes_expected = _total_bytes_expected(r, resume_byte_pos)
                bytes_written = resume_byte_pos if server_resumed else 0
                mode = "ab" if server_resumed else "wb"
                last_reported_pct = -1
                with open(tmp_path, mode) as f, tqdm(
                    total=total_bytes_expected if total_bytes_expected > 0 else None,
                    unit="B",
                    unit_scale=True,
                    desc=f"Downloading {output_path.name}",
                    leave=True
                ) as pbar:
                    if server_resumed:
                        pbar.update(resume_byte_pos)
                    if total_bytes_expected > 0 and bytes_written > 0:
                        last_reported_pct = min(100, (bytes_written * 100) // total_bytes_expected)
                        downloader_emit_download_progress(
                            f"Downloading {output_path.name}: {last_reported_pct}%",
                            last_reported_pct,
                            progress_callback
                        )
                    for chunk in r.iter_content(chunk_size=1024 * 1024):
                        if chunk:
                            if total_bytes_expected > 0:
                                remaining = total_bytes_expected - bytes_written
                                if remaining <= 0:
                                    break
                                if len(chunk) > remaining:
                                    chunk = chunk[:remaining]
                            f.write(chunk)
                            bytes_written += len(chunk)
                            pbar.update(len(chunk))
                            if total_bytes_expected > 0:
                                current_pct = min(100, (bytes_written * 100) // total_bytes_expected)
                                report_pct = (current_pct // 5) * 5
                                if report_pct > last_reported_pct:
                                    last_reported_pct = report_pct
                                    downloader_emit_download_progress(
                                        f"Downloading {output_path.name}: {report_pct}%",
                                        report_pct,
                                        progress_callback
                                    )
                            else:
                                # Unknown total size: emit a heartbeat every 10 MB
                                mb_10 = bytes_written // (10 * 1024 * 1024)
                                if mb_10 > last_reported_pct:
                                    last_reported_pct = mb_10
                                    mb_written = bytes_written // (1024 * 1024)
                                    downloader_emit_download_progress(
                                        f"Downloading {output_path.name}: {mb_written} MB received",
                                        min(99, mb_10),
                                        progress_callback,
                                    )
                            if total_bytes_expected > 0 and bytes_written >= total_bytes_expected:
                                break
                if total_bytes_expected > 0 and bytes_written != total_bytes_expected:
                    raise RuntimeError(
                        f"Download incomplete for {output_path.name}: expected {total_bytes_expected} bytes, got {bytes_written} bytes."
                    )
                tmp_path.replace(output_path)
                downloader_emit_download_progress(
                    f"Downloading {output_path.name}: 100%",
                    100,
                    progress_callback
                )
                logger.info("Successfully downloaded to: %s", output_path)
            return output_path
        except IncompleteRead as e:
            attempt += 1
            logger.warning("[Retry %d/%d] IncompleteRead: %s. Retrying in 3 seconds...", attempt, retries, e)
            time.sleep(3)
        except Exception as e:
            attempt += 1
            logger.warning("[Retry %d/%d] Download error: %s. Retrying in 3 seconds...", attempt, retries, e)
            time.sleep(3)
    raise RuntimeError(f"Failed to download {url} after {retries} attempts.")


def get_artifacts_list(
    endpoint: str,
    username: str,
    api_token: str,
) -> requests.Response:

    config = PortalConfig.from_settings()
    session = build_session(retries=config.retries, backoff=0.5)
    
    # Basic authentication
    auth = (username, api_token)
    logger.info("Connecting to Portal API at %s with auth %s", endpoint, auth)
    
    # Headers
    headers = {
        "User-Agent": "log-fetcher/3.1",
        "Content-Type": "application/json"
    }
    verify_ssl = not config.insecure_tls

    r = session.get(endpoint, headers=headers, auth=auth, timeout=config.timeout, verify=verify_ssl)
    r.raise_for_status()
    return r


def jenkins_trigger_job(
    full_url: str,
    params: Dict[str, Any],
    username: str,
    api_token: str,
    poll_interval: int = 5,
    timeout: int = 120,
) -> int:

    config = PortalConfig.from_settings()
    session = build_session(retries=config.retries, backoff=0.5)
    auth = (username, api_token)
    headers = {"User-Agent": "log-fetcher/3.1"}
    verify_ssl = not config.insecure_tls

    logger.info("Triggering Jenkins job at %s with params %s", full_url, params)
    r = session.post(
        full_url,
        params=params,
        headers=headers,
        auth=auth,
        timeout=config.timeout,
        verify=verify_ssl,
    )
    r.raise_for_status()

    queue_url = r.headers.get("Location")
    if not queue_url:
        raise RuntimeError("Queue location not found in Jenkins response headers.")
    queue_url = queue_url.rstrip("/") + "/"

    # Poll until Jenkins assigns a build number
    start_time = time.time()
    while time.time() - start_time < timeout:
        qi = session.get(
            queue_url + "api/json",
            auth=auth,
            timeout=config.timeout,
            verify=verify_ssl,
        )
        if qi.status_code == 200:
            data = qi.json()
            executable = data.get("executable") or {}
            build_number = executable.get("number")
            if build_number is not None:
                logger.info("Jenkins job queued as build #%s", build_number)
                return int(build_number)
        time.sleep(poll_interval)

    raise RuntimeError(
        f"Build number not assigned within {timeout}s for job {full_url}"
    )

def jenkins_trigger_job_status(
    full_url: str,
    build_number: int,
    username: str,
    api_token: str,
    poll_interval: int = 10,
    timeout: int = 3600,
    artifact_name_contains: str = "rootfs",
    artifact_name_endswith: str = ".tar.gz",
) -> str:

    config = PortalConfig.from_settings()
    session = build_session(retries=config.retries, backoff=0.5)
    auth = (username, api_token)
    headers = {"User-Agent": "log-fetcher/3.1"}
    verify_ssl = not config.insecure_tls

    build_url = f"{full_url.rstrip('/')}/{build_number}/"
    api_url = build_url + "api/json"
    logger.info("Polling Jenkins build status at %s", api_url)

    start_time = time.time()
    while time.time() - start_time < timeout:
        resp = session.get(
            api_url,
            auth=auth,
            headers=headers,
            timeout=config.timeout,
            verify=verify_ssl,
        )
        if resp.status_code != 200:
            logger.warning("Build API returned %s, retrying...", resp.status_code)
            time.sleep(poll_interval)
            continue

        build_info = resp.json()
        if build_info.get("building", True):
            elapsed = int(time.time() - start_time)
            logger.info("Build #%s still running (%ds elapsed)...", build_number, elapsed)
            time.sleep(poll_interval)
            continue

        # Build finished
        result = build_info.get("result")
        if result != "SUCCESS":
            raise RuntimeError(
                f"Jenkins build #{build_number} finished with result: {result}"
            )

        # Find the requested artifact URL
        for artifact in build_info.get("artifacts", []):
            fname = artifact.get("fileName", "")
            if artifact_name_contains in fname and fname.endswith(artifact_name_endswith):
                artifact_url = build_url + "artifact/" + artifact["relativePath"]
                logger.info("Found Jenkins artifact: %s", artifact_url)
                return artifact_url

        raise RuntimeError(
            f"Jenkins build #{build_number} succeeded but no matching artifact was found."
        )

    raise RuntimeError(
        f"Jenkins build #{build_number} did not complete within {timeout}s."
    )

def portal_downloader_trigger_jenkins_job(
        rdktype: str, imagename: str, rootfs_flag: bool, manifest_flag: bool, current_user: Optional[userInfo]) -> int | None:
    logger.info("portal_downloader_trigger_jenkins_job called with rdktype=%s, imagename=%s", rdktype, imagename)

    config = PortalConfig.from_settings()
    username = config.username
    token = config.rdke_rootfs_api_token
    rootfs_imagename = normalize_rootfs_imagename(imagename)
    # Get jobname and jobnumber from image metadata
    result = portal_downloader_get_image_metadata(rdktype=rdktype, imagename=imagename)
    job_name = result.get("job_name")
    job_number = result.get("build_number")

    logger.info("Found jobname=%s, jobnumber=%s for imagename=%s", job_name, job_number, imagename)

    # trigger the jenkins job to download the rootfs file, and return the local path to the downloaded file
    rootfs_download_endpoint = config.rdke_rootfs_endpoint.rstrip("/")
    full_url = f"{rootfs_download_endpoint}/buildWithParameters"
    params = {
    "JOB_NAME": f"{job_name}",
    "JOB_NUMBER": f"{job_number}",
    "IMAGE": f"{rootfs_imagename}",
    "ROOTFS": rootfs_flag,
    "MANIFEST": manifest_flag
    }
    logger.info("Constructed artifact URL: %s", full_url)

    response = jenkins_trigger_job(
        full_url=full_url,
        params=params,
        username=username, 
        api_token=token,
        poll_interval=10, 
        timeout=config.timeout
    )
    if not response:
        logger.error("Failed to trigger Jenkins job for %s", imagename)
        return None
    logger.info("Jenkins job triggered successfully, build number: %s", response)
    return response

def portal_downloader_trigger_jenkins_job_status(
    rdktype: str,
    build_number:int,
    current_user: Optional[userInfo],
    artifact_name_contains: str = "rootfs",
    artifact_name_endswith: str = ".tar.gz",
) -> str | None:
    config = PortalConfig.from_settings()
    rdktype = rdktype.lower()
    logger.info("portal_downloader_trigger_jenkins_job_status called with rdktype=%s, build_number=%s", rdktype, build_number)
    # Determine configuration based on RDK type
    if rdktype == "rdke":
        endpoint = config.rdke_endpoint
        token = config.rdke_api_token
    elif rdktype == "rdkv":
        endpoint = config.rdkv_endpoint
        token = config.rdkv_api_token
    else:
        raise ValueError("Invalid RDK type. Must be 'rdke' or 'rdkv'.")
    
    username = config.username

    # trigger the jenkins job to download the rootfs file, and return the local path to the downloaded file
    rootfs_download_endpoint = config.rdke_rootfs_endpoint.rstrip("/")
    logger.info("Polling Jenkins build %s under %s", build_number, rootfs_download_endpoint)

    response = jenkins_trigger_job_status(
        full_url=rootfs_download_endpoint,
        build_number=build_number,
        username=username, 
        api_token=token,
        poll_interval=10, 
        timeout=config.timeout,
        artifact_name_contains=artifact_name_contains,
        artifact_name_endswith=artifact_name_endswith,
    )
    if not response:
        logger.error("Failed to trigger Jenkins job for build number %s", build_number)
        return None
    logger.info("Jenkins job triggered successfully, build number: %s", response)
    return response


def portal_downloader_get_rootfs_output_path(imagename: str) -> Path:
    config = PortalConfig.from_settings()
    image_type = get_image_type(imagename)
    rootfs_imagename = normalize_rootfs_imagename(imagename)
    expected_rootfs_filename = rootfs_imagename + "-dbg.rootfs.tar.gz"
    return Path(config.output_path) / f"{imagename}" / f"{image_type}" / expected_rootfs_filename


def portal_downloader_get_rootfs_manifest_output_path(imagename: str) -> Path:
    config = PortalConfig.from_settings()
    image_type = get_image_type(imagename)
    rootfs_imagename = normalize_rootfs_imagename(imagename)
    expected_manifest_filename = rootfs_imagename + ".rootfs.manifest"
    return Path(config.output_path) / f"{imagename}" / f"{image_type}" / expected_manifest_filename


def portal_downloader_cleanup_partial_rootfs(imagename: str, task_id: Optional[str] = None) -> Optional[Path]:
    rootfs_file = portal_downloader_get_rootfs_output_path(imagename)
    if task_id is not None:
        part_file = cleanup_partial_artifact_if_owner(task_id, "rootfs", rootfs_file)
        if part_file is None:
            return None
        logger.info("Removed partial rootfs download: %s", part_file)
        return part_file
    part_file = rootfs_file.with_suffix(rootfs_file.suffix + ".part")
    if not part_file.exists():
        return None
    part_file.unlink()
    logger.info("Removed partial rootfs download: %s", part_file)
    return part_file


def portal_downloader_cleanup_partial_rootfs_manifest(imagename: str, task_id: Optional[str] = None) -> Optional[Path]:
    manifest_file = portal_downloader_get_rootfs_manifest_output_path(imagename)
    if task_id is not None:
        part_file = cleanup_partial_artifact_if_owner(task_id, "rootfs_manifest", manifest_file)
        if part_file is None:
            return None
        logger.info("Removed partial rootfs manifest download: %s", part_file)
        return part_file
    part_file = manifest_file.with_suffix(manifest_file.suffix + ".part")
    if not part_file.exists():
        return None
    part_file.unlink()
    logger.info("Removed partial rootfs manifest download: %s", part_file)
    return part_file

def portal_downloader_download_rootfs(
        rdktype: str,
        imagename: str,
        current_user: Optional[userInfo],
        progress_callback: Optional[Callable[[str, str, int], None]] = None,
    coordination_owner: Optional[str] = None,
    coordination_task_id: Optional[str] = None,
) -> Path | None:
    """
    Download the rootfs tarball for the given image.

    Args:
        rdktype: RDK platform type ("rdke" / "rdkv").
        imagename: Full image name string.
        current_user: Authenticated user info (may be None from Celery workers).
        progress_callback: Optional callable invoked at each major step with
            ``(step: str, message: str, progress_pct: int)``.  Use this to
            push intermediate state to a Celery task or any other progress
            channel without coupling the downloader to a specific transport.
    """
    def _emit(step: str, message: str, pct: int) -> None:
        if progress_callback is not None:
            try:
                progress_callback(step, message, pct)
            except Exception as _cb_exc:  # never let a callback kill the download
                logger.debug("progress_callback raised (ignored): %s", _cb_exc)

    def _emit_download_progress(message: str, pct: int) -> None:
        scaled_pct = min(99, 60 + int((pct / 100) * 39))
        _emit("downloading", message, scaled_pct)

    config = PortalConfig.from_settings()
    rdktype = rdktype.lower()
    logger.info("portal_downloader_download_rootfs called with rdktype=%s, imagename=%s", rdktype, imagename)

    username = config.username
    token = config.rdke_rootfs_api_token
    rootfs_jobname = config.rdke_rootfs_jobname
    rootfs_base_url = config.rdke_rootfs_base_url

    rootfs_file = portal_downloader_get_rootfs_output_path(imagename)
    expected_rootfs_filename = rootfs_file.name
    with coordinated_artifact_access(
        artifact_kind="rootfs",
        output_path=rootfs_file,
        owner_token=coordination_owner,
        task_id=coordination_task_id,
        progress_callback=_emit,
        progress_pct=15,
    ):
        _emit("checking_cache", f"Checking for cached rootfs: {expected_rootfs_filename}", 5)
        if rootfs_file.exists():
            logger.info("Rootfs file already exists at %s, skipping download.", rootfs_file)
            _emit("cached", f"Rootfs already cached at {rootfs_file}", 100)
            return rootfs_file

        _emit("searching_artifacts", f"Searching Jenkins job {rootfs_jobname} for existing artifact {expected_rootfs_filename}", 10)
        try:
            existing_rootfs = find_existing_rootfs(
                jenkins_url=rootfs_base_url,
                job_name=rootfs_jobname,
                rootfs_pattern=expected_rootfs_filename,
                username=username,
                api_token=token
            )
        except Exception as e:
            logger.error("Error while checking existing rootfs artifact: %s", e)
            _emit("error", f"Failed to search Jenkins artifacts: {e}", 10)
            return None

        if not existing_rootfs:
            logger.info(
                "No existing rootfs artifact found for pattern %s in Jenkins job %s; triggering Jenkins build.",
                expected_rootfs_filename,
                rootfs_jobname,
            )
            _emit("triggering_build", f"No existing artifact found; triggering Jenkins build for {imagename}", 20)
            build_number = portal_downloader_trigger_jenkins_job(
                rdktype=rdktype,
                imagename=imagename,
                rootfs_flag=True,
                manifest_flag=False,
                current_user=current_user,
            )
            if build_number is None:
                _emit("error", "Failed to trigger Jenkins build.", 20)
                return None
            _emit("polling_build", f"Jenkins build #{build_number} queued; waiting for artifact", 35)
            artifact_url = portal_downloader_trigger_jenkins_job_status(
                rdktype=rdktype,
                build_number=build_number,
                current_user=current_user,
                artifact_name_contains="rootfs",
                artifact_name_endswith=".tar.gz",
            )
            if artifact_url is None:
                _emit("error", f"Jenkins build #{build_number} did not produce a rootfs artifact.", 35)
                return None
            _emit("downloading", f"Jenkins build #{build_number} succeeded; downloading rootfs artifact", 60)
            download_rootfs_file(
                url=artifact_url,
                username=username,
                api_token=token,
                output_path=rootfs_file,
                timeout=30000,
                progress_callback=_emit_download_progress,
            )
            _emit("complete", f"Rootfs downloaded successfully to {rootfs_file}", 100)
            return rootfs_file

        logger.info("Found existing rootfs artifact at %s, downloading...", existing_rootfs['artifact_url'])
        _emit("downloading", f"Found existing artifact; downloading rootfs for {imagename}", 60)
        download_rootfs_file(
            url=existing_rootfs['artifact_url'],
            username=username,
            api_token=token,
            output_path=rootfs_file,
            timeout=30000,
            progress_callback=_emit_download_progress,
        )
        _emit("complete", f"Rootfs downloaded successfully to {rootfs_file}", 100)
        return rootfs_file


def portal_downloader_download_rootfs_manifest(
    rdktype: str,
    imagename: str,
    current_user: Optional[userInfo],
    progress_callback: Optional[Callable[[str, str, int], None]] = None,
    coordination_owner: Optional[str] = None,
    coordination_task_id: Optional[str] = None,
) -> Path | None:

    def _emit(step: str, message: str, pct: int) -> None:
        if progress_callback is not None:
            try:
                progress_callback(step, message, pct)
            except Exception as _cb_exc:
                logger.debug("progress_callback raised (ignored): %s", _cb_exc)

    def _emit_download_progress(message: str, pct: int) -> None:
        scaled_pct = min(99, 60 + int((pct / 100) * 39))
        _emit("downloading", message, scaled_pct)

    rootfs_manifest = None
    config = PortalConfig.from_settings()
    rdktype = rdktype.lower()
    logger.info("portal_downloader_download_rootfs_manifest called with rdktype=%s, imagename=%s", rdktype, imagename)

    username = config.username
    token = config.rdke_rootfs_api_token
    rootfs_jobname = config.rdke_rootfs_jobname
    rootfs_base_url = config.rdke_rootfs_base_url

    rootfs_file = portal_downloader_get_rootfs_manifest_output_path(imagename)
    expected_rootfs_filename = rootfs_file.name
    with coordinated_artifact_access(
        artifact_kind="rootfs_manifest",
        output_path=rootfs_file,
        owner_token=coordination_owner,
        task_id=coordination_task_id,
        progress_callback=_emit,
        progress_pct=15,
    ):
        _emit("checking_cache", f"Checking for cached rootfs manifest: {expected_rootfs_filename}", 5)
        if rootfs_file.exists():
            logger.info("Rootfs manifest file already exists at %s, skipping download.", rootfs_file)
            _emit("cached", f"Rootfs manifest already cached at {rootfs_file}", 100)
            return rootfs_file

        _emit("searching_artifacts", f"Searching Jenkins job {rootfs_jobname} for existing artifact {expected_rootfs_filename}", 10)
        try:
            logger.info("Checking for existing rootfs manifest artifact in Jenkins job %s with pattern %s ...", rootfs_jobname, expected_rootfs_filename)
            rootfs_manifest = find_existing_rootfs(
                jenkins_url=rootfs_base_url,
                job_name=rootfs_jobname,
                rootfs_pattern=expected_rootfs_filename,
                username=username,
                api_token=token
            )
        except Exception as e:
            logger.error("Error while checking existing rootfs artifact: %s", e)
            _emit("error", f"Failed to search Jenkins artifacts: {e}", 10)
            return None

        if not rootfs_manifest:
            logger.info(
                "No existing rootfs manifest found for pattern %s in Jenkins job %s; triggering Jenkins build.",
                expected_rootfs_filename,
                rootfs_jobname,
            )
            _emit("triggering_build", f"No existing manifest found; triggering Jenkins build for {imagename}", 20)
            build_number = portal_downloader_trigger_jenkins_job(
                rdktype=rdktype,
                imagename=imagename,
                rootfs_flag=False,
                manifest_flag=True,
                current_user=current_user,
            )
            if build_number is None:
                _emit("error", "Failed to trigger Jenkins build.", 20)
                return None
            _emit("polling_build", f"Jenkins build #{build_number} queued; waiting for manifest artifact", 35)
            artifact_url = portal_downloader_trigger_jenkins_job_status(
                rdktype=rdktype,
                build_number=build_number,
                current_user=current_user,
                artifact_name_contains="rootfs",
                artifact_name_endswith=".manifest",
            )
            if artifact_url is None:
                _emit("error", f"Jenkins build #{build_number} did not produce a manifest artifact.", 35)
                return None
            _emit("downloading", f"Jenkins build #{build_number} succeeded; downloading rootfs manifest", 60)
            download_rootfs_file(
                url=artifact_url,
                username=username,
                api_token=token,
                output_path=rootfs_file,
                timeout=config.timeout,
                retries=config.retries,
                progress_callback=_emit_download_progress,
            )
            _emit("complete", f"Rootfs manifest downloaded successfully to {rootfs_file}", 100)
            return rootfs_file

        logger.info("Found existing rootfs artifact at %s, downloading...", rootfs_manifest['artifact_url'])
        _emit("downloading", f"Found existing artifact; downloading rootfs manifest for {imagename}", 60)
        download_rootfs_file(
            url=rootfs_manifest['artifact_url'],
            username=username,
            api_token=token,
            output_path=rootfs_file,
            timeout=config.timeout,
            retries=config.retries,
            progress_callback=_emit_download_progress,
        )
        _emit("complete", f"Rootfs manifest downloaded successfully to {rootfs_file}", 100)
        return rootfs_file


@dataclass
class PortalConfig:
    # Configuration for Portal API access
    rdke_endpoint: str
    rdke_base_url: str
    rdkv_endpoint: str
    rdkv_base_url: str
    rdke_api_token: str
    rdkv_api_token: str
    output_path: str
    username: str
    retries: int = 3
    timeout: int = 60
    insecure_tls: bool = False
    rdke_rootfs_endpoint: str = ""
    rdke_rootfs_base_url: str = ""
    rdke_rootfs_jobname: str = ""
    rdke_rootfs_api_token: str = ""
    
    @property
    def rdke_basic_auth(self) -> str:
        """Construct basic auth string for RDKE from username and token"""
        return f"{self.username}:{self.rdke_api_token}"
    
    @property
    def rdkv_basic_auth(self) -> str:
        """Construct basic auth string for RDKV from username and token"""
        return f"{self.username}:{self.rdkv_api_token}"

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            rdke_endpoint=str(settings.rdkjenkins_rdke_endpoint).rstrip("/"),
            rdke_rootfs_endpoint=str(settings.rdkjenkins_rdke_rootfs_endpoint).rstrip("/"),
            rdke_rootfs_base_url=str(settings.rdkjenkins_rdke_rootfs_base_url).rstrip("/"),
            rdke_rootfs_jobname=str(settings.rdkjenkins_rdke_rootfs_jobname),
            rdke_rootfs_api_token=str(settings.rdkjenkins_rdke_rootfs_api_token),
            rdke_base_url=str(settings.rdkjenkins_rdke_base_url).rstrip("/"),
            rdke_api_token=str(settings.rdkjenkins_rdke_api_token),
            rdkv_endpoint=str(settings.rdkjenkins_rdkv_endpoint).rstrip("/"),
            rdkv_base_url=str(settings.rdkjenkins_rdkv_base_url).rstrip("/"),
            rdkv_api_token=str(settings.rdkjenkins_rdkv_api_token),
            username=str(settings.rdkjenkins_username),
            retries=int(settings.rdkjenkins_http_retries),
            timeout=int(settings.rdkjenkins_http_timeout),
            insecure_tls=bool(settings.rdkjenkins_insecure_tls),
            # artifact_path=str(settings.rdkjenkins_artifact_path),
            output_path=str(settings.rdkjenkins_output_path)
        )


    def validate(self) -> None:
        if not self.rdke_endpoint:
            raise ValueError("RDKJENKINS_RDKE_ENDPOINT is required")
        if not self.rdkv_endpoint:
            raise ValueError("RDKJENKINS_RDKV_ENDPOINT is required")
