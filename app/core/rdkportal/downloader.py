from dataclasses import dataclass

from urllib3 import Retry
from app.config import get_settings
from urllib.parse import urlparse, parse_qs

from requests.adapters import HTTPAdapter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from http.client import IncompleteRead
from tqdm import tqdm
import time, re, requests, tarfile
import shutil


import logging
logger = logging.getLogger(__name__)

_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$")

ROOTFS_MANIFEST_SUFFIX = ".rootfs.manifest"
ROOTFS_MANIFEST_DEV_FORMAT_RE = re.compile(
    r"^(?P<model>[^_]+)_(?P<dev_prod>DEV|PROD|PRODLOG)_(?P<branch>[^_]+)_(?P<date>\d{14})(?:_(?P<optional>[^_]+))?$"
)
ROOTFS_MANIFEST_RELEASE_FORMAT_RE = re.compile(
    r"^(?P<model>[^_]+)_(?P<version>[^_]+)_(?P<dev_prod>(?:DEV|PROD|PRODLOG)-dbg)$"
)

RESOURCE_ROOTFS_MANIFEST_PATH = Path(__file__).parents[2] / "datastore" / "rootfs_manifest"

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
    adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=10)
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


def headers_with_auth(bearer: Optional[str], content_type: str,accept: str) -> Dict[str, str]:
    headers = {"User-Agent": "log-fetcher/3.1"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    if content_type:
        headers["Content-Type"] = content_type
    if accept:
        headers["Accept"] = accept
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


def downloader_get_rootfs_details_from_file(filename: str) -> Dict[str, Any]:
    # Extract imagename from filename, e.g. "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1-dbg.rootfs.tar.gz" → "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1"
    if not filename.endswith("-dbg.rootfs.tar.gz"):
        logger.warning("Filename does not match expected debug rootfs pattern: %s", filename)
        imagename = filename.rsplit(".rootfs.tar.gz", 1)[0]
    else:
        imagename = filename.rsplit("-dbg.rootfs.tar.gz", 1)[0]

    config = PortalConfig.from_settings()
    image_type = get_image_type(imagename)


    rootfs_path = Path(config.output_path) / f"{imagename}" / f"{image_type}"

    return {
        "imagename": imagename,
        "image_type": image_type,
        "rootfs_file": filename,
        "rootfs_path": rootfs_path,
    }


def downloader_get_rootfs_output_path(imagename: str) -> Dict[str, Any]:
    config = PortalConfig.from_settings()
    image_type = get_image_type(imagename)
    rootfs_imagename = normalize_rootfs_imagename(imagename)
    expected_rootfs_filename = rootfs_imagename + "-dbg.rootfs.tar.gz"
    return {
        "imagename": imagename,
        "rootfs_file": expected_rootfs_filename,
        "rootfs_path": Path(config.output_path) / f"{rootfs_imagename}" / f"{image_type}",
    }


def downloader_get_rootfs_manifest_output_path(imagename: str) -> Dict[str, Any]:
    config = PortalConfig.from_settings()
    image_type = get_image_type(imagename)
    rootfs_imagename = normalize_rootfs_imagename(imagename)
    expected_manifest_filename = rootfs_imagename + ".rootfs.manifest"
    return {
        "imagename": imagename,
        "rootfs_manifest_file": expected_manifest_filename,
        "rootfs_manifest_path": Path(config.output_path) / f"{rootfs_imagename}" / f"{image_type}",
    }


def downloader_get_image_metadata(full_url: str, username: str, api_token: str):
    """
    Connect to the Portal API to get the image metadata.
    """
    config = PortalConfig.from_settings()
    session = build_session(retries=config.retries, backoff=0.5)
    
    # Basic authentication
    if username and api_token:
        auth = (username, api_token)
    else:
        auth = None

    logger.info("Connecting to Portal API at %s", full_url)
    logger.info("Using username: %s", username)
    
    # Headers - User-Agent is important for many APIs
    headers = headers_with_auth(
        bearer=None, 
        content_type="application/json", 
        accept="application/json")

    verify_ssl = not config.insecure_tls

    r = session.get(
        full_url, 
        headers=headers, 
        auth=auth, 
        timeout=config.timeout, 
        verify=verify_ssl,
        allow_redirects=True  # Follow redirects like curl -L
    )
    
    # Print response details for debugging
    logger.info("Response status: %s", r.status_code)
    # logger.info("Response headers: %s", dict(r.headers))
    if r.status_code != 200:
        logger.error("Response body: %s", r.text[:500])  # First 500 chars
    
    r.raise_for_status()
    return r


def downloader_emit_download_progress(message: str, pct: int, progress_callback: Optional[Callable[[str, int], None]]) -> None:
    if progress_callback is None:
        return
    try:
        progress_callback(message, pct)
    except Exception as callback_exc:
        logger.debug("download progress callback failed: %s", callback_exc)

def downloader_total_bytes_expected(response: requests.Response, resumed_from: int, filename: str = "") -> int:
    content_range = response.headers.get("Content-Range", "")
    if response.status_code == 206 and content_range:
        match = _CONTENT_RANGE_RE.match(content_range.strip())
        if match:
            range_start = int(match.group(1))
            total_value = match.group(3)
            if range_start != resumed_from:
                logger.warning(
                    "[Resume] Server resumed %s from byte %s instead of requested %s.",
                    filename,
                    range_start,
                    resumed_from,
                )
            if total_value != "*":
                return int(total_value)
        logger.warning(
            "[Resume] Could not parse Content-Range %r for %s; using fallback sizing.",
            content_range,
            filename,
        )

    content_length = int(response.headers.get("Content-Length", "0") or "0")
    if response.status_code == 206:
        if content_range:
            return resumed_from + content_length if content_length > 0 else 0
        logger.warning(
            "[Resume] 206 response for %s missing Content-Range; disabling exact size validation for this attempt.",
            filename,
        )
        return 0
    return content_length

def downloader_download_file(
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
    Download a rootfs file from rdkportal with authentication.

    Equivalent to:
    curl -L <url> --user username:token -i -H "Content-Type: application/x-gzip" --output file.tar.gz

    Args:
        url: Full URL to the file (e.g., https://rdkportal.example.com/.../rootfs.tar.gz)
        username: RDKPortal username
        api_token: RDKPortal API token
        output_path: Local path where file should be saved
        timeout: Request timeout in seconds
        insecure_tls: If True, skip SSL verification
        retries: Number of retry attempts
        progress_callback: Optional callable invoked as ``(step, message, pct)``
            during streaming download. If omitted, behavior is unchanged.

    Returns:
        Path to the downloaded file
    """
    parsed = urlparse(url)
    file_path_param = parse_qs(parsed.query).get("file_path", [""])[0]
    derived_name = Path(file_path_param).name if file_path_param else Path(parsed.path).name
    file_fullpath = output_path / derived_name if derived_name else output_path

    if file_fullpath.is_file():
        logger.info("File already downloaded, reusing: %s", file_fullpath)
        return file_fullpath

    downloader_emit_download_progress(f"Starting download of rootfs from RDKPortal: {url}", 0, progress_callback)

    session = build_session(retries=retries)
    auth = (username, api_token)
    verify_ssl = not insecure_tls

    tmp_path = file_fullpath.with_suffix(file_fullpath.suffix + ".part")

    logger.info("Downloading %s", url)
    logger.info("Output: %s", file_fullpath)

    parent_dir = file_fullpath.parent
    if parent_dir.exists() and not parent_dir.is_dir():
        logger.warning("Removing stale file blocking directory creation: %s", parent_dir)
        parent_dir.unlink()
    parent_dir.mkdir(parents=True, exist_ok=True)

    attempt = 0
    while attempt < retries:
        try:
            headers = {
                "User-Agent": "log-fetcher/3.1",
                "Accept": "application/octet-stream",
            }
            resume_byte_pos = tmp_path.stat().st_size if tmp_path.exists() else 0
            if resume_byte_pos > 0:
                headers["Range"] = f"bytes={resume_byte_pos}-"
                logger.info(
                    "Resuming %s from byte %s (attempt %s/%s)",
                    file_fullpath.name,
                    resume_byte_pos,
                    attempt + 1,
                    retries,
                )
                downloader_emit_download_progress(
                    f"Resuming download of {file_fullpath.name} from byte {resume_byte_pos}",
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
                total_bytes_expected = downloader_total_bytes_expected(r, resume_byte_pos, file_fullpath.name)
                bytes_written = resume_byte_pos if server_resumed else 0
                mode = "ab" if server_resumed else "wb"
                last_reported_pct = -1
                with open(tmp_path, mode) as f, tqdm(
                    total=total_bytes_expected if total_bytes_expected > 0 else None,
                    unit="B",
                    unit_scale=True,
                    desc=f"Downloading {file_fullpath.name}",
                    leave=True
                ) as pbar:
                    if server_resumed:
                        pbar.update(resume_byte_pos)
                    if total_bytes_expected > 0 and bytes_written > 0:
                        last_reported_pct = min(100, (bytes_written * 100) // total_bytes_expected)
                        downloader_emit_download_progress(
                            f"Downloading {file_fullpath.name}: {last_reported_pct}%",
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
                                        f"Downloading {file_fullpath.name}: {report_pct}%",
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
                                        f"Downloading {file_fullpath.name}: {mb_written} MB received",
                                        min(99, mb_10),
                                        progress_callback,
                                    )
                            if total_bytes_expected > 0 and bytes_written >= total_bytes_expected:
                                break
                if total_bytes_expected > 0 and bytes_written != total_bytes_expected:
                    raise RuntimeError(
                        f"Download incomplete for {file_fullpath.name}: expected {total_bytes_expected} bytes, got {bytes_written} bytes."
                    )
                tmp_path.replace(file_fullpath)
                downloader_emit_download_progress(
                    f"Downloading {file_fullpath.name}: 100%",
                    100,
                    progress_callback
                )
                logger.info("Successfully downloaded to: %s", file_fullpath)
            return file_fullpath
        except IncompleteRead as e:
            attempt += 1
            logger.warning("[Retry %d/%d] IncompleteRead: %s. Retrying in 3 seconds...", attempt, retries, e)
            time.sleep(3)
        except Exception as e:
            attempt += 1
            logger.warning("[Retry %d/%d] Download error: %s. Retrying in 3 seconds...", attempt, retries, e)
            time.sleep(3)
    raise RuntimeError(f"Failed to download {url} after {retries} attempts.")



def downloader_portal_fetch_artifact_list(
    full_url: str,
    username: str,
    token: str,
    imagename: str,
) -> List[str]:
    """Fetch and validate the flat artifact-path list from the Portal API.

    Raises RuntimeError on HTTP errors or unexpected response shape so callers
    can convert it to a structured error dict without catching generic exceptions.
    """
    config = PortalConfig.from_settings()
    session = build_session(retries=config.retries, backoff=0.5)
    auth = (username, token) if username and token else None
    headers = headers_with_auth(bearer=None, content_type="application/json", accept="application/json")
    verify_ssl = not config.insecure_tls

    logger.info("Fetching artifact list from %s", full_url)
    try:
        r = session.get(
            full_url,
            headers=headers,
            auth=auth,
            timeout=config.timeout,
            verify=verify_ssl,
            allow_redirects=True,
        )
        if r.status_code != 200:
            logger.error("Artifact list response body: %s", r.text[:500])
        r.raise_for_status()
    except Exception as exc:
        raise RuntimeError(f"Failed to get artifact metadata for {imagename}: {exc}") from exc

    data = r.json()
    if not isinstance(data, list):
        raise RuntimeError(
            f"Unexpected artifact metadata format for {imagename}: "
            f"expected list, got {type(data).__name__}"
        )
    return data


def downloader_parse_rootfs_manifest_filename() -> Dict[str, Any]:
    if not RESOURCE_ROOTFS_MANIFEST_PATH.exists() or not RESOURCE_ROOTFS_MANIFEST_PATH.is_dir():
        logger.error("Rootfs manifest resource directory not found: %s", RESOURCE_ROOTFS_MANIFEST_PATH)
        raise FileNotFoundError(f"Rootfs manifest resource directory not found: {RESOURCE_ROOTFS_MANIFEST_PATH}")

    manifest_files = sorted(
        file_path.name
        for file_path in RESOURCE_ROOTFS_MANIFEST_PATH.iterdir()
        if file_path.is_file() and file_path.name.endswith(ROOTFS_MANIFEST_SUFFIX)
    )
    if not manifest_files:
        logger.error("No rootfs manifest files found in: %s", RESOURCE_ROOTFS_MANIFEST_PATH)
        raise FileNotFoundError(f"No rootfs manifest files found in: {RESOURCE_ROOTFS_MANIFEST_PATH}")
    if len(manifest_files) != 1:
        logger.error(
            "Expected exactly one rootfs manifest file in %s, found %d files: %s",
            RESOURCE_ROOTFS_MANIFEST_PATH,
            len(manifest_files),
            manifest_files,
        )
        raise ValueError(
            f"Expected exactly one rootfs manifest file in {RESOURCE_ROOTFS_MANIFEST_PATH}, "
            f"found {len(manifest_files)}: {manifest_files}"
        )

    manifest_filename = manifest_files[0]

    if not manifest_filename.endswith(ROOTFS_MANIFEST_SUFFIX):
        raise ValueError(
            f"Invalid manifest filename '{manifest_filename}'. Expected suffix '{ROOTFS_MANIFEST_SUFFIX}'."
        )

    manifest_stem = manifest_filename[: -len(ROOTFS_MANIFEST_SUFFIX)]

    release_match = ROOTFS_MANIFEST_RELEASE_FORMAT_RE.match(manifest_stem)
    if release_match:
        release_values = release_match.groupdict()
        return {
            "rootfs_manifest_file": manifest_filename,
            "format": "release",
            "model": release_values["model"],
            "dev_prod": release_values["dev_prod"],
            "version": release_values["version"],
            "branch": None,
            "date": None,
            "optional": None,
        }

    dev_match = ROOTFS_MANIFEST_DEV_FORMAT_RE.match(manifest_stem)
    if dev_match:
        dev_values = dev_match.groupdict()
        return {
            "rootfs_manifest_file": manifest_filename,
            "format": "develop",
            "model": dev_values["model"],
            "dev_prod": dev_values["dev_prod"],
            "version": None,
            "branch": dev_values["branch"],
            "date": dev_values["date"],
            "optional": dev_values.get("optional"),
        }

    raise ValueError(
        "Unsupported rootfs manifest filename format. "
        "Expected either '<MODEL>_<DEV/PROD/PRODLOG>_<branch>_<date>_<optional>.rootfs.manifest' "
        "or '<MODEL>_<version>_<DEV/PROD/PRODLOG-dbg>.rootfs.manifest'."
    )


def portal_downloader_upload_rootfs(
    identifier: str,
    filename: str,
    content: bytes,
    owner_identifier: str | None = None,
) -> dict[str, Any]:
    logger.info(f"Uploading rootfs file to backend: identifier={identifier}, filename={filename}, owner={owner_identifier}")

    rootfs_details = downloader_get_rootfs_details_from_file(filename)
    if not rootfs_details:
        logger.error("Failed to determine rootfs details from filename: %s", filename)
        return {
            "status": "failed",
            "message": "Failed to determine rootfs details from filename",
            "rootfs_file": "",
        }
    output_file = rootfs_details["rootfs_path"] / rootfs_details["rootfs_file"]
    if output_file.exists():
        # Validate the existing file before trusting it – a previous failed
        # download could have left a partial or corrupted archive at this path.
        # Use tarfile.open() rather than tarfile.is_tarfile(): is_tarfile() only
        # inspects the raw header block and returns False for many valid GNU/PAX
        # archives used in RDK rootfs builds.
        try:
            with tarfile.open(str(output_file), mode="r:*") as tf:
                tf.next()
            valid = True
        except Exception:
            valid = False
        if valid:
            logger.info("Rootfs file already exists and is valid, skipping upload: %s", output_file)
            return {
                "status": "success",
                "message": "Rootfs file already exists, skipping upload",
                "rootfs_file": output_file.name,
            }
        logger.warning(
            "Rootfs file exists at %s but failed archive validation – overwriting with uploaded content.",
            output_file,
        )
    output_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(output_file, "wb") as f:
            f.write(content)
        logger.info(f"Successfully saved rootfs file to: {output_file}")
        return {
            "status": "success",
            "message": f"Rootfs file '{filename}' uploaded successfully.",
            "rootfs_file": output_file.name,
        }
    except Exception as exc:
        logger.error(f"Failed to save rootfs file: {exc}")
        return {
            "status": "failed",
            "message": f"Failed to save rootfs file '{filename}': {exc}",
            "rootfs_file": "",
        }


def portal_downloader_resolve_rootfs_destination(
    filename: str,
) -> dict[str, Any]:

    rootfs_details = downloader_get_rootfs_details_from_file(filename)
    if not rootfs_details:
        raise ValueError(f"Failed to determine rootfs details from filename: {filename}")
    output_file: Path = rootfs_details["rootfs_path"] / rootfs_details["rootfs_file"]

    if output_file.exists():
        try:
            with tarfile.open(str(output_file), mode="r:*") as tf:
                tf.next()
            logger.info("Rootfs file already exists and is valid, skipping upload: %s", output_file)
            return {
                "output_file": output_file,
                "skip": True,
                "message": "Rootfs file already exists, skipping upload",
            }
        except Exception:
            logger.warning(
                "Rootfs file exists at %s but failed archive validation – will overwrite.",
                output_file,
            )
    output_file.parent.mkdir(parents=True, exist_ok=True)
    return {"output_file": output_file, "skip": False, "message": ""}


def portal_downloader_get_image_metadata(
    rdktype: str,
    imagename: str,
) -> Dict[str, Any]:
    config = PortalConfig.from_settings()
    config.validate()

    rdktype = rdktype.lower()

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

    # Construct the full URL
    # Format: https://rdkportal-e.stb.r53.xcal.tv/api/builds?image_name={imagename}
    # Ensure no double slashes
    endpoint = endpoint.rstrip("/")
    full_url = f"{endpoint}/builds?image_name={imagename}"

    # connect to the Portal API
    response = downloader_get_image_metadata(full_url, username, token)

    # Parse JSON response and create schema object
    data = response.json()
    
    # Response is a list containing a single dict, extract it
    if isinstance(data, list) and len(data) > 0:
        build_data = data[0]
    else:
        raise ValueError(f"Unexpected response format: {data}")
    
    # Map API field names to schema field names
    return {
        "status": build_data.get("status", ""),
        "device": build_data.get("device", ""),
        "job_name": build_data.get("job", ""),  # API uses 'job', schema uses 'job_name'
        "build_number": build_data.get("number", 0),  # API uses 'number', schema uses 'build_number'
        "branch": build_data.get("branch", ""),
        "images": build_data.get("images", []),
        "build_created_at": build_data.get("build_created_at", "")
    }


def portal_downloader_download_rootfs(
        rdktype: str,
        imagename: str,
        owner_identifier: str | None = None,
        progress_callback: Optional[Callable[[str, int], None]] = None,
) -> dict[str, Any]:
    config = PortalConfig.from_settings()
    config.validate()

    rdktype = rdktype.lower()

    if rdktype == "rdke":
        endpoint = config.rdke_endpoint
        token = config.rdke_api_token
        base_url = config.rdke_base_url
    elif rdktype == "rdkv":
        endpoint = config.rdkv_endpoint
        token = config.rdkv_api_token
        base_url = config.rdkv_base_url
    else:
        raise ValueError("Invalid RDK type. Must be 'rdke' or 'rdkv'.")

    rootfs_details = downloader_get_rootfs_output_path(imagename)
    if not rootfs_details:
        logger.error("Failed to determine rootfs output path for %s", imagename)
        return {
            "status": "failed",
            "message": "Failed to determine rootfs output path",
            "rootfs_file": "",
        }
    output_path = rootfs_details["rootfs_path"]
    output_file = rootfs_details["rootfs_path"] / rootfs_details["rootfs_file"]

    # Celery ensures at most one task per image is active at a time.
    # The atomic tmp→final rename (POSIX) protects against any edge-case
    # overlap; this existence check is a fast cache-hit short-circuit.
    if output_file.exists():
        logger.info("Rootfs cache hit for %s: %s", imagename, output_file)
        return {
            "status": "success",
            "message": "Rootfs already downloaded (cached)",
            "rootfs_file": output_file.name,
        }

    full_url = f"{endpoint.rstrip('/')}/artifacts?image_name={imagename}"
    try:
        artifact_data = downloader_portal_fetch_artifact_list(full_url, config.username, token, imagename)
    except RuntimeError as exc:
        logger.error("%s", exc)
        return {
            "status": "failed",
            "message": str(exc),
            "rootfs_file": "",
        }

    rootfs_imagename = normalize_rootfs_imagename(imagename)
    expected_filename = rootfs_imagename + "-dbg.rootfs.tar.gz"
    matched_artifact_path = ""
    base_download_url = full_url + "&download=true&file_path="
    for artifact_path in artifact_data:
        if Path(artifact_path).name == expected_filename:
            matched_artifact_path = artifact_path
            logger.info("Found debug rootfs artifact: %s", artifact_path)
            break
    if not matched_artifact_path:
        logger.error("Debug rootfs artifact not found for %s", imagename)
        return {
            "status": "failed",
            "message": "Debug rootfs artifact not found in metadata",
            "rootfs_file": "",
        }
    download_url = f"{base_download_url}{matched_artifact_path}"

    try:
        result = downloader_download_file(
            url=download_url,
            username=config.username,
            api_token=token,
            output_path=output_path,
            timeout=config.timeout,
            insecure_tls=config.insecure_tls,
            retries=config.retries,
            progress_callback=progress_callback,
        )
    except Exception as exc:
        logger.error("Rootfs download failed for %s: %s", imagename, exc)
        return {
            "status": "failed",
            "message": f"Download failed: {exc}",
            "rootfs_file": "",
        }

    if not result or not result.exists():
        logger.error("Downloaded rootfs file missing on disk for %s: %s", imagename, output_path)
        return {
            "status": "failed",
            "message": "Downloaded file not found after download completed",
            "rootfs_file": "",
        }

    return {
        "status": "success",
        "message": "Rootfs downloaded successfully",
        "rootfs_file": result.name,
    }


def portal_downloader_download_rootfsmanifest(
        rdktype: str,
        imagename: str,
        owner_identifier: str | None = None,
        progress_callback: Optional[Callable[[str, int], None]] = None,
) -> dict[str, Any]:
    config = PortalConfig.from_settings()
    config.validate()

    rdktype = rdktype.lower()

    if rdktype == "rdke":
        endpoint = config.rdke_endpoint
        token = config.rdke_api_token
        base_url = config.rdke_base_url
    elif rdktype == "rdkv":
        endpoint = config.rdkv_endpoint
        token = config.rdkv_api_token
        base_url = config.rdkv_base_url
    else:
        raise ValueError("Invalid RDK type. Must be 'rdke' or 'rdkv'.")

    rootfs_details = downloader_get_rootfs_manifest_output_path(imagename)

    if not rootfs_details:
        logger.error("Failed to determine rootfs manifest output path for %s", imagename)
        return {
            "status": "failed",
            "message": "Failed to determine rootfs manifest output path",
            "rootfs_manifest_file": "",
        }
    output_path = rootfs_details["rootfs_manifest_path"]
    output_file = rootfs_details["rootfs_manifest_path"] / rootfs_details["rootfs_manifest_file"]

    # Celery ensures at most one task per image is active at a time.
    # The atomic tmp→final rename (POSIX) protects against any edge-case
    # overlap; this existence check is a fast cache-hit short-circuit.
    if output_file.exists():
        logger.info("Manifest cache hit for %s: %s", imagename, output_file)
        return {
            "status": "success",
            "message": "Manifest already downloaded (cached)",
            "rootfs_manifest_file": output_file.name,
        }

    full_url = f"{endpoint.rstrip('/')}/artifacts?image_name={imagename}"
    try:
        artifact_data = downloader_portal_fetch_artifact_list(full_url, config.username, token, imagename)
    except RuntimeError as exc:
        logger.error("%s", exc)
        return {
            "status": "failed",
            "message": str(exc),
            "rootfs_manifest_file": "",
        }

    rootfs_imagename = normalize_rootfs_imagename(imagename)
    expected_filename = rootfs_imagename + ".rootfs.manifest"
    download_url = full_url + "&download=true&file_path="
    for artifact_path in artifact_data:
        if Path(artifact_path).name == expected_filename:
            download_url = f"{download_url}{artifact_path}"
            logger.info("Found rootfs manifest artifact: %s", download_url)
            break
    if not download_url:
        logger.error("Rootfs manifest artifact not found for %s", imagename)
        return {
            "status": "failed",
            "message": "Rootfs manifest artifact not found in metadata",
            "rootfs_manifest_file": "",
        }

    try:
        result = downloader_download_file(
            url=download_url,
            username=config.username,
            api_token=token,
            output_path=output_path,
            timeout=config.timeout,
            insecure_tls=config.insecure_tls,
            retries=config.retries,
            progress_callback=progress_callback,
        )
    except Exception as exc:
        logger.error("Manifest download failed for %s: %s", imagename, exc)
        return {
            "status": "failed",
            "message": f"Download failed: {exc}",
            "rootfs_manifest_file": "",
        }

    if not result or not result.exists():
        logger.error("Downloaded manifest file missing on disk for %s: %s", imagename, output_path)
        return {
            "status": "failed",
            "message": "Downloaded manifest file not found after download completed",
            "rootfs_manifest_file": "",
        }

    return {
        "status": "success",
        "message": "Rootfs manifest downloaded successfully",
        "rootfs_manifest_file": result.name,
    }


def portal_downloader_cleanup_partial_rootfsmanifest(imagename: str) -> Optional[Path]:
    """Remove the in-progress .part file for a manifest download, if present."""
    rootfs_details = downloader_get_rootfs_manifest_output_path(imagename)
    if not rootfs_details:
        logger.error("Failed to determine rootfs manifest output path for %s", imagename)
        return None
    manifest_file = rootfs_details["rootfs_manifest_path"] / rootfs_details["rootfs_manifest_file"]
    part_file = manifest_file.with_suffix(manifest_file.suffix + ".part")
    if not part_file.exists():
        return None
    part_file.unlink()
    logger.info("Removed partial manifest download: %s", part_file)
    return part_file


def portal_downloader_cleanup_partial_rootfs(imagename: str) -> Optional[Path]:
    """Remove the in-progress .part file for a rootfs download, if present."""
    rootfs_details = downloader_get_rootfs_output_path(imagename)
    if not rootfs_details:
        logger.error("Failed to determine rootfs output path for %s", imagename)
        return None
    rootfs_file = rootfs_details["rootfs_path"] / rootfs_details["rootfs_file"]
    part_file = rootfs_file.with_suffix(rootfs_file.suffix + ".part")
    if not part_file.exists():
        return None
    part_file.unlink()
    logger.info("Removed partial rootfs download: %s", part_file)
    return part_file


def portal_downloader_upload_rootfsmanifest(
    identifier: str,
    filename: str,
    content: bytes,
    owner_identifier: str | None = None,
) -> dict[str, Any]:
    """Upload a rootfs manifest file to the backend storage."""
    logger.info(f"Uploading rootfs manifest file to backend: identifier={identifier}, filename={filename}, owner={owner_identifier}")

    rootfs_details = downloader_get_rootfs_manifest_output_path(filename.replace(".rootfs.manifest", ""))
    if not rootfs_details:
        logger.error("Failed to determine rootfs manifest output path from filename: %s", filename)
        return {
            "status": "failed",
            "message": "Failed to determine rootfs manifest output path from filename",
            "rootfs_manifest_file": "",
        }
    
    output_file = rootfs_details["rootfs_manifest_path"] / rootfs_details["rootfs_manifest_file"]
    
    if output_file.exists():
        # Validate the existing file before trusting it
        try:
            with open(output_file, "r") as f:
                content_check = f.read(100)  # Read first 100 chars to validate
                if len(content_check) > 0:
                    valid = True
                else:
                    valid = False
        except Exception:
            valid = False
            
        if valid:
            logger.info("Rootfs manifest file already exists and is valid, skipping upload: %s", output_file)
            return {
                "status": "success",
                "message": "Rootfs manifest file already exists, skipping upload",
                "rootfs_manifest_file": output_file.name,
            }
        logger.warning(
            "Rootfs manifest file exists at %s but failed validation – overwriting with uploaded content.",
            output_file,
        )
    
    output_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(output_file, "wb") as f:
            f.write(content)
        logger.info(f"Successfully saved rootfs manifest file to: {output_file}")
        return {
            "status": "success",
            "message": f"Rootfs manifest file '{filename}' uploaded successfully.",
            "rootfs_manifest_file": output_file.name,
        }
    except Exception as exc:
        logger.error(f"Failed to save rootfs manifest file: {exc}")
        return {
            "status": "failed",
            "message": f"Failed to save rootfs manifest file '{filename}': {exc}",
            "rootfs_manifest_file": "",
        }        


def portal_downloader_rootfsmanifest_details_resource() -> Dict[str, Any]:

    parsed_manifest = downloader_parse_rootfs_manifest_filename()
    if not parsed_manifest:
        logger.error("Failed to parse rootfs manifest filename from resource directory")
        raise ValueError("Failed to parse rootfs manifest filename from resource directory")
    
    rootfs_manifest_file = parsed_manifest.get("rootfs_manifest_file")

    return {
        "rootfs_manifest_file": rootfs_manifest_file,
        "model": parsed_manifest.get("model"),
        "branch": parsed_manifest.get("branch"),
        "version": parsed_manifest.get("version"),
    }

def portal_downloader_rootfsmanifest_override(
    image_name: str,
) -> Dict[str, Any]:

    parsed_manifest = downloader_parse_rootfs_manifest_filename()
    if not parsed_manifest:
        logger.error("Failed to parse rootfs manifest filename from resource directory")
        raise ValueError("Failed to parse rootfs manifest filename from resource directory")

    rootfs_manifest_file = parsed_manifest.get("rootfs_manifest_file")
    if not isinstance(rootfs_manifest_file, str) or not rootfs_manifest_file:
        logger.error("Parsed rootfs manifest file name is missing or invalid: %s", rootfs_manifest_file)
        raise ValueError("Parsed rootfs manifest file name is missing or invalid")

    # copy the rootfs_manifest file from resource directory to output directory with given rootfs_manifest_file name
    resource_rootfs_manifest_fullpath = RESOURCE_ROOTFS_MANIFEST_PATH / rootfs_manifest_file
    if not resource_rootfs_manifest_fullpath.exists() or not resource_rootfs_manifest_fullpath.is_file():
        logger.error("Specified rootfs manifest file not found in resource directory: %s", resource_rootfs_manifest_fullpath)
        raise FileNotFoundError(f"Specified rootfs manifest file not found in resource directory: {resource_rootfs_manifest_fullpath}")

    rootfs_details = downloader_get_rootfs_manifest_output_path(image_name)
    if not rootfs_details:
        logger.error("Failed to determine rootfs manifest output path for %s", image_name)
        raise ValueError(f"Failed to determine rootfs manifest output path for {image_name}")
    manifest_file = rootfs_details["rootfs_manifest_path"] / rootfs_details["rootfs_manifest_file"]

    manifest_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        # only content of the manifest file is relevant, so we can overwrite an existing file without checking if it's valid
        shutil.copy(resource_rootfs_manifest_fullpath, manifest_file)
        logger.info(f"Successfully copied rootfs manifest override to: {manifest_file}")
    except Exception as exc:
        logger.error(f"Failed to copy rootfs manifest override: {exc}")
        raise RuntimeError(f"Failed to copy rootfs manifest override: {exc}") from exc

    return {
        "updated_rootfs_manifest_file": manifest_file.name,
        "source_rootfs_manifest_file": rootfs_manifest_file,
    }


@dataclass
class PortalConfig:
    # Configuration for Portal API access
    rdke_endpoint: str
    rdke_base_url: str
    rdke_api_token: str
    rdkv_endpoint: str
    rdkv_base_url: str
    rdkv_api_token: str
    output_path: str
    username: str
    retries: int = 3
    timeout: int = 60
    insecure_tls: bool = False

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            rdke_endpoint=str(settings.rdkportal_rdke_endpoint).rstrip("/"),
            rdke_base_url=str(settings.rdkportal_rdke_base_url).rstrip("/"),
            rdke_api_token=str(settings.rdkportal_rdke_api_token),
            rdkv_endpoint=str(settings.rdkportal_rdkv_endpoint).rstrip("/"),
            rdkv_base_url=str(settings.rdkportal_rdkv_base_url).rstrip("/"),
            rdkv_api_token=str(settings.rdkportal_rdkv_api_token),
            username=str(settings.rdkportal_username),
            retries=int(settings.rdkportal_http_retries),
            timeout=int(settings.rdkportal_http_timeout),
            insecure_tls=bool(settings.rdkportal_insecure_tls),
            output_path=str(settings.rdkportal_output_path),
        )


    def validate(self) -> None:
        if not self.rdke_endpoint:
            raise ValueError("RDKPORTAL_RDKE_ENDPOINT is required")
        if not self.rdke_base_url:
            raise ValueError("RDKPortal Base url is required")
