from dataclasses import dataclass
from fastapi import HTTPException
from app.config import get_settings
from requests.adapters import HTTPAdapter
from urllib3.util import Retry
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from jira import JIRA # type: ignore
import json, requests, os
from app.utils.user_helpers import owner_identifier_from_user as _owner_identifier
from app.utils.incident_paths import sanitize_owner_identifier

import logging
logger = logging.getLogger(__name__)

# Cache for JIRA issues to avoid redundant API calls
_jira_issue_cache: Dict[str, Any] = {}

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
    headers = {"User-Agent": "evvo-backend/1.0"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    if content_type:
        headers["Content-Type"] = content_type
    if accept:
        headers["Accept"] = accept
    return headers

def downloader_get_jira_instance(endpoint: str, token: str) -> JIRA:

    server = endpoint.rstrip("/")
    
    if not token:
        raise HTTPException(status_code=500, detail="JIRA_TOKEN not set")
    options = {
        "server": server,
        "headers": {
            "Authorization": f"Bearer {token}"
        }
    }
    try:
        instance = JIRA(options=options)
        return instance
    except Exception as e:
        logger.error("Failed to connect to JIRA: %s", e)
        raise HTTPException(status_code=503, detail="Cannot connect to JIRA")


def portal_downloader_get_ticket_details(jira_id: str, token: Optional[str]) -> Any:
    """
    Connect to the Portal API to get the Jira ticket metadata.
    Uses caching to avoid redundant API calls for the same JIRA ID.
    """
    # Check if issue is already in cache
    if jira_id in _jira_issue_cache:
        logger.info("Returning cached JIRA ticket info for: %s", jira_id)
        return _jira_issue_cache[jira_id]
    
    logger.info("Fetching JIRA ticket info for JIRA ID: %s", jira_id)

    # Get token from settings
    config = PortalConfig.from_settings()
    token = token or config.token

    # Construct the full URL
    # Format: https://example.com/rest/api/3/issue?jql=summary,description,assignee,status
    endpoint = config.base_url.rstrip("/")
    # full_url = f"{endpoint}/issue/{jira_id}?fields=summary,description,assignee,status"

    # connect to the Portal API to get the client
    client = downloader_get_jira_instance(endpoint=endpoint, token=token)
    try:
        issue = client.issue(jira_id)
        # Cache the issue fields for future requests
        _jira_issue_cache[jira_id] = issue.fields
        return issue.fields
    except Exception as e:  
        logger.error("Failed to fetch JIRA issue: %s", e)
        raise HTTPException(status_code=404, detail=f"JIRA issue {jira_id} not found")


def downloader_clear_cache(jira_id: Optional[str] = None) -> None:
    """
    Clear the JIRA issue cache.
    If jira_id is provided, only clear that specific entry.
    If jira_id is None, clear the entire cache.
    """
    if jira_id:
        _jira_issue_cache.pop(jira_id, None)
        logger.info("Cleared cache for JIRA ID: %s", jira_id)
    else:
        _jira_issue_cache.clear()
        logger.info("Cleared entire JIRA cache")


def portal_downloader_download_attachments(
    jira_id: str,
    url: str,
    type: str,
    current_user: Optional[Any] = None,
    token: Optional[str] = None,
    filter_extensions: Optional[List[str]] = None
):
    """
    Download a single attachment from a JIRA ticket.
    
    Args:
        jira_id: JIRA ticket ID
        url: URL of the attachment to download
        current_user: The current user making the request
        download_dir: Directory to save attachments (default: ./downloads/jira/{jira_id})
        type: Type of attachment ("logs" or "minidumps")
        token: Optional JIRA API token for authentication
        filter_extensions: List of file extensions to download (e.g., ['.log', '.txt'])
                          If None, download all attachments
    
    Returns:
        Dictionary with attachment info or None if skipped/failed:
        {"filename": str, "path": str, "size": int, "url": str}
    """
    logger.info("Downloading attachment for JIRA ID: %s from %s", jira_id, url)
    
    config = PortalConfig.from_settings()
    token = token or config.token
    owner_identifier = _owner_identifier(current_user)
    safe_owner_identifier = sanitize_owner_identifier(owner_identifier)
    # Set download directory based on attachment type (logs or minidumps)
    if type == "logs":
        download_dir = os.path.join(config.download_logs_dir, "users", safe_owner_identifier, jira_id,"logs")
        logger.info("Logs download directory: %s", download_dir)
    elif type == "minidumps":
        download_dir = os.path.join(config.download_minidumps_dir, "users", safe_owner_identifier, jira_id, "minidumps","dumps")
        logger.info("Minidumps download directory: %s", download_dir)
    else:
        download_dir = os.path.join("./incidents/", "users", safe_owner_identifier, jira_id, "logs")
        logger.info("Download directory: %s", download_dir)
    
    download_path = Path(download_dir)
    download_path.mkdir(parents=True, exist_ok=True)
    
    session = build_session(retries=config.http_retries)
    
    # Extract filename from URL
    filename = url.split("/")[-1]
    
    # Filter by extension if specified
    if filter_extensions:
        file_ext = Path(filename).suffix.lower()
        if file_ext not in filter_extensions:
            logger.info("Skipping %s (not in filter list)", filename)
            return None
    
    logger.info("Downloading: %s", filename)
    
    # Download attachment
    try:
        # JIRA attachment content URL requires authentication
        headers = { "Authorization": f"Bearer {token}", "X-Atlassian-Token": "no-check",}
        response = session.get(
            url,
            headers=headers,
            timeout=config.http_timeout,
            stream=True,
            allow_redirects=False,
        )
        response.raise_for_status()
        content_type = (response.headers.get("Content-Type") or "").lower()
        content_length = response.headers.get("Content-Length")
        logger.info("Jira attachment response received: filename=%s, content_type=%s, content_length=%s",filename,content_type,content_length,)
        if "text/html" in content_type:
            logger.error("Unexpected content type for attachment: %s", content_type)
            return None
        
        # Save to file
        file_path = download_path / filename
        with open(file_path, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                f.write(chunk)
        
        file_size = file_path.stat().st_size
        logger.info("✓ Downloaded: %s (%d bytes)", file_path, file_size)
        
        return {
            "filename": filename,
            "path": str(file_path),
            "size": file_size,
            "url": url
        }
        
    except Exception as e:
        logger.error("✗ Failed to download %s: %s", filename, e)
        return None

def portal_downloader_download_steps_to_reproduce(jira_id: str, steps: Optional[Dict[str, Any]], current_user: Optional[Any] = None) -> bool:
    """Update the steps to reproduce field in the JIRA ticket."""
    # This is a placeholder implementation. You can customize this function to update the JIRA ticket using the JIRA API or any other method you prefer.
    if not steps:
        logger.info("No steps to reproduce provided for JIRA %s", jira_id)
        return False
        
    # save this steps json object to a file named <jira_id>_steps_to_reproduce.json
    config = PortalConfig.from_settings()
    owner_identifier = _owner_identifier(current_user)
    safe_owner_identifier = sanitize_owner_identifier(owner_identifier)
    update_file_path = os.path.join(config.download_jira_dir, "users", safe_owner_identifier, jira_id, "jira", f"steps_to_reproduce.json")
    os.makedirs(os.path.dirname(update_file_path), exist_ok=True)
    with open(update_file_path, "w") as f:
        json.dump(steps, f, indent=2)
    logger.info("Updated JIRA %s with steps to reproduce: %s", jira_id, steps)
    return True

def portal_downloader_download_summary(jira_id: str, summary: Optional[str], current_user: Optional[Any] = None) -> bool:
    """Download the summary field from the JIRA ticket."""
    # This is a placeholder implementation. You can customize this function to download the JIRA ticket using the JIRA API or any other method you prefer.
    if not summary:
        logger.info("No summary provided for JIRA %s", jira_id)
        return False
    
    # save this summary to a file named <jira_id>_summary.json
    config = PortalConfig.from_settings()
    owner_identifier = _owner_identifier(current_user)
    safe_owner_identifier = sanitize_owner_identifier(owner_identifier)
    update_file_path = os.path.join(config.download_jira_dir, "users", safe_owner_identifier, jira_id, "jira", config.summary_filename)
    os.makedirs(os.path.dirname(update_file_path), exist_ok=True)
    with open(update_file_path, "w") as f:
        json.dump({"summary": summary}, f, indent=2)
    logger.info("Updated JIRA %s with summary: %s", jira_id, summary)
    return True

def portal_downloader_download_comments(jira_id: str, comments: Optional[List[Dict[str, Any]]], current_user: Optional[Any] = None) -> bool:
    """Download the comments field from the JIRA ticket."""
    # This is a placeholder implementation. You can customize this function to download the JIRA ticket using the JIRA API or any other method you prefer.
    if not comments:
        logger.info("No comments provided for JIRA %s", jira_id)
        return False
 
    # form the json object 
    comments_metadata = {
        "comments": comments
    }

    # save this comments list to a file named <jira_id>_comments.json
    config = PortalConfig.from_settings()
    owner_identifier = _owner_identifier(current_user)
    safe_owner_identifier = sanitize_owner_identifier(owner_identifier)
    update_file_path = os.path.join(config.download_jira_dir, "users", safe_owner_identifier, jira_id, "jira", config.comments_filename)
    os.makedirs(os.path.dirname(update_file_path), exist_ok=True)
    with open(update_file_path, "w") as f:
        json.dump(comments_metadata, f, indent=2)
    logger.info("Updated JIRA %s with comments: %s", jira_id, comments)
    return True


# def extract_comment_body(comment: Dict[str, Any]) -> Optional[str]:
#     body = comment.get("body")
#     if isinstance(body, str):
#         body = body.strip()
#         return body or None
#     if body is None:
#         return None
#     if isinstance(body, dict):
#         return json.dumps(body)
#     return str(body).strip() or None

def portal_downloader_update_comments(jira_id: str, comments: str, token: Optional[str] = None , current_user: Optional[Any] = None) -> bool:
    """Add a new comment to the JIRA ticket."""
    if not comments or not comments.strip():
        logger.info("No comments provided for JIRA %s", jira_id)
        return False

    config = PortalConfig.from_settings()
    api_token = token or config.token
    client = downloader_get_jira_instance(endpoint=config.base_url, token=api_token)

    try:
        issue = client.issue(jira_id)
    except Exception as e:
        logger.error("Failed to fetch JIRA issue %s for comment update: %s", jira_id, e)
        return False

    try:
        added = client.add_comment(issue, comments.strip())
        logger.info("Added new comment to JIRA %s (comment id: %s)", jira_id, added.id)
    except Exception as e:
        logger.error("Failed to add comment to JIRA %s: %s", jira_id, e)
        return False

    comment_snapshot = {
        "id": added.id,
        "body": added.body,
        "author": getattr(getattr(added, "author", None), "displayName", None),
        "created": getattr(added, "created", None),
        "updated": getattr(added, "updated", None),
    }

    comments_metadata = {
        "comments": [comment_snapshot]
    }
    owner_identifier = _owner_identifier(current_user)
    safe_owner_identifier = sanitize_owner_identifier(owner_identifier)
    update_file_path = os.path.join(config.download_jira_dir, "users", safe_owner_identifier, jira_id, "jira", config.comments_filename)
    os.makedirs(os.path.dirname(update_file_path), exist_ok=True)
    with open(update_file_path, "w") as f:
        json.dump(comments_metadata, f, indent=2)

    downloader_clear_cache(jira_id)
    logger.info("Updated JIRA %s comments successfully", jira_id)
    return True


@dataclass
class PortalConfig:
    # Configuration for Portal API access
    endpoint: str
    base_url: str
    token: str
    isnsecure_tls: bool
    http_timeout: int
    http_retries: int
    download_logs_dir: str 
    download_minidumps_dir: str
    download_jira_dir: str
    summary_filename: str
    comments_filename: str

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            endpoint=str(settings.rdkjira_endpoint).rstrip("/"),
            base_url=str(settings.rdkjira_base_url).rstrip("/"),
            token=str(settings.rdkjira_api_token),
            isnsecure_tls=bool(settings.rdkjira_insecure_tls),
            http_timeout=int(settings.rdkjira_http_timeout),
            http_retries=int(settings.rdkjira_http_retries),
            download_logs_dir=str(settings.rdkjira_download_logs_dir),
            download_minidumps_dir=str(settings.rdkjira_download_minidumps_dir),
            download_jira_dir=str(settings.rdkjira_download_jira_dir),
            summary_filename=str(settings.rdkjira_summary_filename),
            comments_filename=str(settings.rdkjira_comments_filename)
        )


    def validate(self) -> None:
        if not self.endpoint:
            raise ValueError("RDKJIRA_ENDPOINT is required")
        if not self.base_url:
            raise ValueError("RDKJIRA_BASE_URL is required")
        if not self.token:
            raise ValueError("RDKJIRA_API_TOKEN is required")

def portal_downloader_upload_jira_file(jira_id: str, filename: str, content: bytes, file_type: str, current_user: Optional[Any],) -> Optional[Path]:
    """
    Store a user-uploaded JIRA analysis artifact.
    """

    logger.info("Uploading JIRA file: jira_id=%s, type=%s, filename=%s",jira_id,file_type,filename,)

    config = PortalConfig.from_settings()

    if not config.download_jira_dir:
        logger.error("JIRA download directory is not configured.")
        return None

    if file_type not in ("logs", "minidumps"):
        logger.error("Unsupported file type: %s", file_type)
        return None

    if not filename:
        logger.error("Filename is empty.")
        return None

    if not content:
        logger.error("Uploaded file is empty.")
        return None
    owner_identifier = _owner_identifier(current_user)
    safe_owner_identifier = sanitize_owner_identifier(owner_identifier)

    if file_type == "logs":
        artifact_dir = (
            Path(config.download_jira_dir)
            / "users"
            / safe_owner_identifier
            / jira_id
            / file_type
        )
    elif file_type == "minidumps":
        artifact_dir = (
            Path(config.download_jira_dir)
            / "users"
            / safe_owner_identifier
            / jira_id
            / file_type
            / "dumps"
        )

    artifact_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    file_path = artifact_dir / Path(filename).name

    try:
        with open(file_path, "wb") as file:
            file.write(content)
        logger.info("Successfully uploaded JIRA file: %s", file_path)
        return file_path

    except Exception as e:
        logger.error( "Failed to write JIRA file %s: %s", filename, e,)
        return None