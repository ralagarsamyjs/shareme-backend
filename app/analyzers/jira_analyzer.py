from typing import Optional, Union, Dict, List, Any
import json
import ast

# models
from app.models.user import userInfo

# core logic
from app.core.rdkjiraportal.downloader import (
    portal_downloader_get_ticket_details,
    portal_downloader_download_comments,
    portal_downloader_update_comments,
    portal_downloader_download_attachments,
    portal_downloader_download_comments, 
    portal_downloader_download_steps_to_reproduce,
    portal_downloader_download_summary,
    portal_downloader_update_comments,
    portal_downloader_upload_jira_file
)
from app.core.aiassistant.jira.ai_assistant import aiassistant_jira_description_format

# error handling
from app.utils.upstream_errors import raise_if_upstream_error

# logger
import logging
logger = logging.getLogger(__name__)


class JiraAnalyserContext:
    def __init__(self):
        self.jira_context = [
            {
                "jira_id": "EXAMPLE-123",
                "ticket_info": None,  # This will hold the TicketInfoResult for this JIRA ID
                "raw_data": None     # This will hold the raw response data from the
            }
        ]  # List of JiraContext dictionaries
        
        
    def get_context(self, jira_id: str) -> Optional[Dict[str, Any]]:
        for context in self.jira_context:
            if context["jira_id"] == jira_id:
                return context
        return None
    
    def add_context(self, new_context: Dict[str, Any]):
        logger.info(f"Adding/updating context for JIRA {new_context['jira_id']}")
        # Find existing context for jira_id
        for context in self.jira_context:
            if context["jira_id"] == new_context["jira_id"]:
                logger.info(f"Updating existing context for JIRA {new_context['jira_id']}")
                return
        # If not found, create new context
        self.jira_context.append(new_context)

    def update_context(self, jira_id: str, key: str, value: Any):
        logger.info(f"Updating context for JIRA {jira_id}: setting {key} to {value}")
        for context in self.jira_context:
            if context["jira_id"] == jira_id:
                context[key] = value
                return

# Global context instance for caching JIRA data
_global_jira_context = JiraAnalyserContext()


def jira_get_PAT_token(current_user: userInfo) -> Optional[str]:
    """Get the user's Personal Access Token (PAT) for JIRA API from their settings."""
    if current_user and current_user.settings and current_user.settings.rdkjira_api_token:
        return current_user.settings.rdkjira_api_token
    return None


async def jira_format_ticket_description(description: str, comments: Optional[list] = None, attachments: Optional[list] = None) -> Dict[str, Any]|None:
    """Format the JIRA ticket description to extract relevant information for analysis."""
    
    result = await aiassistant_jira_description_format(description,comments,attachments)
    if result is not None:
        return result
    return None

def jira_format_ticket_summary(summary: str) -> str:
    """Format the JIRA ticket summary to extract relevant information for analysis."""

    logger.info(f"Original Summary: {summary}")
    return summary



async def jira_analyzer_get_ticket_details(jira_id: str, current_user: userInfo) -> Dict[str, Any]:
    global _global_jira_context
    
    # Check if context exists for this JIRA ID
    existing_context = _global_jira_context.get_context(jira_id)
    if existing_context and existing_context.get("ticket_info"):
        logger.info(f"Using cached context for JIRA {jira_id}")
        return existing_context["ticket_info"]
    
    user_pat_token = jira_get_PAT_token(current_user)
    
    try:
        # download Jira ticket details 
        response = portal_downloader_get_ticket_details(jira_id=jira_id, token=user_pat_token)
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error(f"Error fetching JIRA {jira_id} details: {e}")
        raise e

    # format the ticket description 
    comments=[
        {
            "body": comment.body,
            "author": comment.author.displayName if comment.author else None,
            "created": comment.created
        }
        for comment in response.comment.comments
    ]

    attachments=[
        attachment.filename
        for attachment in response.attachment
    ]
    formatted_description = await jira_format_ticket_description(response.description, comments, attachments)
    formatted_summary = jira_format_ticket_summary(response.summary)

    ticket_type = formatted_description.get("ticket_type") if isinstance(formatted_description, dict) else None
    ticket_type_confidence = formatted_description.get("ticket_type_confidence") if isinstance(formatted_description, dict) else None
    ticket_type_reason = formatted_description.get("ticket_type_reason") if isinstance(formatted_description, dict) else None
    logger.info(f"Formatted ticket type: {ticket_type}, confidence: {ticket_type_confidence}, reason: {ticket_type_reason}")

    # format the steps to reproduce
    steps_to_reproduce = formatted_description.get("test_characterization_steps") if isinstance(formatted_description, dict) else None
    logger.info(f"Formatted steps to reproduce: {steps_to_reproduce}")

    # format the crash timestamp
    crash_timestamp = formatted_description.get("crash_timestamp") if isinstance(formatted_description, dict) and ticket_type == "crash" else None
    if crash_timestamp is None:
        logger.info(f"No crash timestamp found in formatted description for JIRA {jira_id}")
    else:
        logger.info(f"Formatted crash timestamp: {crash_timestamp}")

    device_mac = formatted_description.get("mac_address") if isinstance(formatted_description, dict) else None
    if device_mac:
        logger.info(f"Formatted device MAC address: {device_mac}")
    else:
        logger.info(f"No device MAC address found in formatted description for JIRA {jira_id}")
        device_mac = None

    image_name = formatted_description.get("image_name") if isinstance(formatted_description, dict) else None
    if image_name:
        logger.info(f"Formatted image name: {image_name}")
    else:
        logger.info(f"No image name found in formatted description for JIRA {jira_id}")
        image_name = None

   
    # update the json formatting the description with the formatted steps to reproduce and crash timestamp
    description_json = json.dumps(formatted_description, indent=2) if isinstance(formatted_description, dict) else formatted_description  # Convert dict to JSON string if needed

    ticket_info = {
        "jira_id": jira_id, 
        "summary": formatted_summary, 
        "description": description_json,
        "ticket_type": ticket_type,
        "ticket_type_confidence": ticket_type_confidence,
        "ticket_type_reason": ticket_type_reason,
        "crash_timestamp": crash_timestamp,
        "steps_to_reproduce": steps_to_reproduce,
        "device_mac": device_mac,
        "image_name": image_name,
        "status": response.status.name,
        "labels": response.labels,
        "created": response.created,
        "updated": response.updated,
        "priority": response.priority.name if response.priority else None,
        "project": response.project.key if response.project else None,
        "issue_type": response.issuetype.name if response.issuetype else None,
        "reporter": response.reporter.displayName if response.reporter else None,
        "comments": [{"body": comment.body, "author": comment.author.displayName if comment.author else None, "created": comment.created} for comment in response.comment.comments],
        "attachments": [attachment.filename for attachment in response.attachment],
        "votes": response.votes.votes if response.votes else None,
        "watches": response.watches.watchCount if response.watches else None,
    }
    
    # Store in context for future use
    _global_jira_context.add_context({"jira_id": jira_id, "ticket_info": ticket_info, "raw_data": response})
    
    return ticket_info

async def jira_analyzer_get_required_fields(jira_id: str, current_user: userInfo):
    """Verify if the JIRA ticket has all required fields for analysis."""
    try:
        global _global_jira_context
        
        # Check if context exists for this JIRA ID
        existing_context = _global_jira_context.get_context(jira_id)

        if not existing_context:
            logger.info(f"JIRA {jira_id} has no context")
            return {
                    "logs_info": {
                        "is_logs_attached": False,
                        "logs_in": None,
                        "logs_out": None
                    },
                    "minidumps_info": {
                        "is_minidump_attached": False,
                        "minidump_in": None,
                        "minidump_out": None
                    },
                    "crash_timestamp_info": {
                        "is_crash_timestamp_updated": False,
                        "crash_timestamp": None
                    },
                    "steps_to_reproduce_info": {
                        "is_steps_to_reproduce_updated": False,
                        "steps_to_reproduce": None
                    }}
        
        if not existing_context.get("raw_data"):
            logger.info(f"JIRA {jira_id} has no raw data")
            return {
                    "logs_info": {
                        "is_logs_attached": False,
                        "logs_in": None,
                        "logs_out": None
                    },
                    "minidumps_info": {
                        "is_minidump_attached": False,
                        "minidump_in": None,
                        "minidump_out": None
                    },
                    "crash_timestamp_info": {
                        "is_crash_timestamp_updated": False,
                        "crash_timestamp": None
                    },
                    "steps_to_reproduce_info": {
                        "is_steps_to_reproduce_updated": False,
                        "steps_to_reproduce": None
                    }}
        
        logger.info(f"Using cached raw data for JIRA {jira_id} required fields check")
        response = existing_context["raw_data"]

        # Check attachments for logs and minidumps
        attachments = response.attachment if hasattr(response, "attachment") else []
        logger.info(f"JIRA {jira_id} has {len(attachments)} attachments")
        ticket_info = existing_context.get("ticket_info") if existing_context else None
        ticket_type = ticket_info.get("ticket_type") if ticket_info else None
        ticket_type_confidence = ticket_info.get("ticket_type_confidence") if ticket_info else None
        ticket_type_reason = ticket_info.get("ticket_type_reason") if ticket_info else None
        logger.info(f"Jira id {jira_id} Existing context ticket info: Ticket type: {ticket_type}, confidence: {ticket_type_confidence}, reason: {ticket_type_reason}")
        is_logs_attached = False
        is_minidump_attached = False
        logs_repo_list = []
        minidump_repo_list = []
        
        for attachment in attachments:
            logger.info(f"Attachment: {attachment.filename}, Size: {attachment.size}, Content Type: {attachment.content}")
            if (attachment.filename.endswith(".dmp") or attachment.filename.endswith(".dmp.tgz")) and ticket_type == "crash":
                logger.info(f"Found minidump attachment: {attachment.filename}")
                is_minidump_attached = True
                minidump_repo_list.append({
                    "repo_url": attachment.content,
                    "file_name": attachment.filename,
                    "file_size": attachment.size
                })
            elif attachment.filename.endswith((".tgz", ".tar.gz", ".gz")) or "log" in attachment.filename.lower():
                logger.info(f"Found log attachment: {attachment.filename}")
                is_logs_attached = True
                logs_repo_list.append({
                    "repo_url": attachment.content,
                    "file_name": attachment.filename,
                    "file_size": attachment.size
                })
        # check if steps to reproduce are included in the description
        logger.info(f"Checking steps to reproduce and crash timestamp in JIRA {jira_id} description")
        logger.info("Description:\n%s",json.dumps(ticket_info, indent=4, default=str) if ticket_info else "No ticket info",)

        if ticket_info and ticket_info.get("steps_to_reproduce"):
            logger.info(f"JIRA {jira_id} has steps to reproduce in the description")
            steps_to_reproduce_info = {
                "is_steps_to_reproduce_updated": True,
                "steps_to_reproduce": ticket_info.get("steps_to_reproduce")
            }
        else:
            logger.info(f"JIRA {jira_id} does not have steps to reproduce in the description")
            steps_to_reproduce_info = {
                "is_steps_to_reproduce_updated": False,
                "steps_to_reproduce": None
            }

        if ticket_info and ticket_info.get("crash_timestamp"):
            logger.info(f"JIRA {jira_id} has crash timestamp: {ticket_info.get('crash_timestamp')}")
            crash_timestamp_info = {
                "is_crash_timestamp_updated": True,
                "crash_timestamp": ticket_info.get("crash_timestamp")
            }
        else:
            logger.info(f"JIRA {jira_id} does not have crash timestamp information")
            crash_timestamp_info = {
                "is_crash_timestamp_updated": False,
                "crash_timestamp": None
            }

        return {
            "logs_info": {
                "is_logs_attached": is_logs_attached,
                "logs_in": logs_repo_list if logs_repo_list else None,
                "logs_out": None
            }, 
            "minidumps_info": {
                "is_minidump_attached": is_minidump_attached,
                "minidump_in": minidump_repo_list if minidump_repo_list else None,
                "minidump_out": None
            },
            "crash_timestamp_info": crash_timestamp_info,
            "steps_to_reproduce_info": steps_to_reproduce_info
        }
    
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error(f"Error verifying JIRA {jira_id}: {e}")
        return {
            "logs_info": {
                "is_logs_attached": False,
                "logs_in": None,
                "logs_out": None
            },
            "minidumps_info": {
                "is_minidump_attached": False,
                "minidump_in": None,
                "minidump_out": None
            },
            "crash_timestamp_info": {
                "is_crash_timestamp_updated": False,
                "crash_timestamp": None
            },
            "steps_to_reproduce_info": {
                "is_steps_to_reproduce_updated": False,
                "steps_to_reproduce": None
            }
        }


async def jira_analyzer_download_logs(jira_id: str, url: str,current_user):
    """Download log attachments from the JIRA ticket and return downloaded info."""
    user_pat_token = jira_get_PAT_token(current_user)
    try:
        response = portal_downloader_download_attachments(jira_id=jira_id, url=url, type="logs", current_user=current_user, token=user_pat_token)
        if not response:
            logger.info(f"No log attachments downloaded for JIRA {jira_id} from URL: {url}")
            return None
        
        return {
            "is_downloaded": True,
            "file_name": response.get("filename"),
            "downloaded_path": response.get("path"),
            "file_size": response.get("size"),
            "repo_url": response.get("url")
        }
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error(f"Error downloading log attachments for JIRA {jira_id}: {e}")
        return None


async def jira_analyzer_download_minidumps(jira_id: str, url: str,current_user):
    """Download minidump attachments from the JIRA ticket and return downloaded info."""
    user_pat_token = jira_get_PAT_token(current_user)
    try:
        response = portal_downloader_download_attachments(jira_id=jira_id, url=url, type="minidumps", current_user=current_user, token=user_pat_token)
        if not response:
            logger.info(f"No minidump attachments downloaded for JIRA {jira_id} from URL: {url}")
            return None
        
        return {
            "is_downloaded": True,
            "file_name": response.get("filename"),
            "downloaded_path": response.get("path"),
            "file_size": response.get("size"),
            "repo_url": response.get("url")
        }
    except Exception as e:
        raise_if_upstream_error(e)
        logger.error(f"Error downloading minidump attachments for JIRA {jira_id}: {e}")
        return None


async def jira_analyzer_download_attachments(jira_id: str, url: str, type: str, current_user):
    """Download attachments from the JIRA ticket and return downloaded info."""
    if type == "logs":
        result = await jira_analyzer_download_logs(jira_id, url, current_user)
        return {
            "logs_info": result,
            "minidumps_info": None
        }
    else:
        result = await jira_analyzer_download_minidumps(jira_id, url, current_user)
        return {
            "logs_info": None,
            "minidumps_info": result
        }


async def jira_analyzer_update_steps_to_reproduce(jira_id: str, steps: Optional[Dict[str, Any]], current_user: Optional[Any]) -> bool:
    return portal_downloader_download_steps_to_reproduce(jira_id, steps, current_user=current_user)


async def jira_analyzer_update_summary(jira_id: str, summary: Optional[str], current_user: Optional[Any]) -> bool:
    return portal_downloader_download_summary(jira_id, summary, current_user=current_user)


async def jira_analyzer_download_comments(jira_id: str, comments: Optional[List[Dict[str, Any]]], current_user: Optional[Any]) -> bool:
    return portal_downloader_download_comments(jira_id, comments, current_user=current_user)


def format_jira_comment_legacy(data: dict) -> str:
    if not isinstance(data, dict):
        return "h1. Incident Analysis Report\n\nNo analysis data was provided."

    lines = ["h1. Incident Analysis Report"]

    analysis_mode = data.get("analysis_mode")
    if analysis_mode:
        lines.append(f"*Analysis Mode:* {analysis_mode}")
        lines.append("\n\n----")

    # 1. Summary & Root Cause
    summary = data.get("summary")
    if summary:
        lines.append(f"h2. Summary\n{summary}")
        lines.append("\n\n----")

    root_cause_hypothesis = data.get("root_cause_hypothesis")
    if root_cause_hypothesis:
        lines.append(f"h2. Root Cause Hypothesis\n{root_cause_hypothesis}")
        lines.append("\n\n----")

    # 2. Recommendations
    suggestions = data.get("suggestions")
    if isinstance(suggestions, list) and suggestions:
        lines.append("h2. Recommendations")
        for index, suggestion in enumerate(suggestions, start=1):
            if isinstance(suggestion, dict):
                item = suggestion.get("item") or "N/A"
                next_steps = suggestion.get("next_steps")
                lines.append(f"# *{item}*")
                if next_steps:
                    lines.append(f"{index}. Next Steps: {next_steps}")
            else:
                lines.append(f"# {suggestion}")
        lines.append("\n\n----")

    # 3. Proposed Code Changes
    code_changes = data.get("code_changes")
    if isinstance(code_changes, list) and code_changes:
        lines.append("h2. Proposed Code Changes")
        for change in code_changes:
            if not isinstance(change, dict):
                continue

            lines.append(
                f"""{{panel:title={change.get('title') or 'Code Change'}|borderStyle=solid|titleBGColor=#DEEBFF}}
*Summary:* {change.get('code_change_summary') or 'N/A'}
*patch:*
{{code:language=diff}}
{change.get('patch') or 'N/A'}
{{code}}
*Confidence:* {change.get('confidence') or 'N/A'}
{{panel}}"""
            )
        lines.append("\n\n----")

    # 4. Crash Stack Snapshot
    crash_stack = data.get("crash_stack")
    if isinstance(crash_stack, dict) and crash_stack:
        signal_type = crash_stack.get("signal_type") or "N/A"
        fault_address = crash_stack.get("fault_address") or "N/A"
        lines.append(f"h2. Crash Stack\n*Signal Type:* {signal_type}\n*Fault Address:* {fault_address}")

        stack_functions = crash_stack.get("stack_functions") or []
        if isinstance(stack_functions, list) and stack_functions:
            lines.append("|| Function || File:Line || Component ||")
            for frame in stack_functions:
                if not isinstance(frame, dict):
                    continue
                function_name = frame.get("function") or "N/A"
                file_name = frame.get("file") or "N/A"
                line_value = frame.get("line")
                component_name = frame.get("component") or "N/A"
                line_display = line_value if line_value is not None else "N/A"
                lines.append(f"| {function_name} | {file_name}:{line_display} | {component_name} |")

        lines.append("\n\n----")

    return "\n\n".join(lines)


def parse_structured_value(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value

    if not isinstance(value, str):
        return value

    text = value.strip()
    if not text:
        return text

    looks_structured = (
        (text.startswith("{") and text.endswith("}"))
        or (text.startswith("[") and text.endswith("]"))
    )
    if not looks_structured:
        return value

    try:
        return json.loads(text)
    except Exception:
        pass

    try:
        return ast.literal_eval(text)
    except Exception:
        return value


def format_label(label: str) -> str:
    return str(label).replace("_", " ").strip().title()


def render_value_as_jira_text(value: Any, indent_level: int = 0) -> List[str]:
    indent = "  " * indent_level

    if isinstance(value, dict):
        lines: List[str] = []
        for key, item in value.items():
            key_label = format_label(key)
            if isinstance(item, (dict, list)):
                lines.append(f"{indent}*{key_label}:*")
                lines.extend(render_value_as_jira_text(item, indent_level + 1))
            else:
                item_text = "N/A" if item is None else str(item)
                lines.append(f"{indent}*{key_label}:* {item_text}")
        return lines

    if isinstance(value, list):
        lines: List[str] = []
        for item in value:
            if isinstance(item, (dict, list)):
                lines.append(f"{indent}* Item")
                lines.extend(render_value_as_jira_text(item, indent_level + 1))
            else:
                item_text = "N/A" if item is None else str(item)
                lines.append(f"{indent}* {item_text}")
        return lines

    scalar = "N/A" if value is None else str(value)
    return [f"{indent}{scalar}"]


def render_section_content(value: Any) -> str:
    normalized_value = parse_structured_value(value)
    lines = render_value_as_jira_text(normalized_value)
    return "\n".join(lines).strip()


def sanitize_jira_table_cell(value: Any) -> str:
    text = "N/A" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ").strip()


def compact_symbol_text(value: Any, max_length: int = 140) -> tuple[str, bool]:
    text = "N/A" if value is None else str(value)
    if len(text) <= max_length:
        return text, False

    truncated = text[: max_length - 3].rstrip() + "..."
    return truncated, True


def parse_crash_callstack_line(line: str) -> Optional[Dict[str, Any]]:
    if not isinstance(line, str):
        return None

    parts = [part.strip() for part in line.split("|")]
    if len(parts) < 7:
        return None

    thread_id_raw = parts[0]
    frame_index_raw = parts[1]

    if not thread_id_raw.isdigit() or not frame_index_raw.isdigit():
        return None

    module_name = parts[2] or "N/A"
    function_name = parts[3] or "N/A"
    file_name = parts[4] or "N/A"
    line_value = parts[5] or "N/A"
    offset_value = parts[6] or "N/A"

    return {
        "thread_id": thread_id_raw,
        "frame_index": int(frame_index_raw),
        "module": module_name,
        "function": function_name,
        "file": file_name,
        "line": line_value,
        "offset": offset_value,
    }


def normalize_stack_frame_dict(frame: Dict[str, Any], fallback_index: int) -> Dict[str, Any]:
    frame_index_raw = frame.get("frame_index", frame.get("frame", frame.get("index", fallback_index)))
    try:
        frame_index = int(frame_index_raw)
    except Exception:
        frame_index = fallback_index

    line_raw = frame.get("line")
    line_value = "N/A" if line_raw is None or str(line_raw).strip() == "" else str(line_raw)

    return {
        "thread_id": str(frame.get("thread_id") or frame.get("thread") or "N/A"),
        "frame_index": frame_index,
        "module": str(frame.get("module") or frame.get("component") or "N/A"),
        "function": str(frame.get("function") or "N/A"),
        "file": str(frame.get("file") or "N/A"),
        "line": line_value,
        "offset": str(frame.get("offset") or frame.get("address") or "N/A"),
    }


def extract_crash_thread_frames(crash_stack: Dict[str, Any]) -> tuple[Optional[str], List[Dict[str, Any]]]:
    frames: List[Dict[str, Any]] = []
    detected_thread_id: Optional[str] = None

    raw_stack_candidates: List[Any] = [
        crash_stack.get("stack_frames"),
        crash_stack.get("crash_thread_callstack"),
        crash_stack.get("crash_thread_stack"),
        crash_stack.get("callstack"),
        crash_stack.get("stack_trace"),
        crash_stack.get("stack"),
        crash_stack.get("raw"),
    ]

    for candidate in raw_stack_candidates:
        if isinstance(candidate, str):
            for line in candidate.splitlines():
                parsed = parse_crash_callstack_line(line)
                if parsed:
                    frames.append(parsed)
                    if detected_thread_id is None:
                        detected_thread_id = parsed["thread_id"]
        elif isinstance(candidate, list):
            for item in candidate:
                if isinstance(item, str):
                    parsed = parse_crash_callstack_line(item)
                    if parsed:
                        frames.append(parsed)
                        if detected_thread_id is None:
                            detected_thread_id = parsed["thread_id"]
                elif isinstance(item, dict):
                    normalized = normalize_stack_frame_dict(item, len(frames))
                    frames.append(normalized)
                    if detected_thread_id is None and normalized.get("thread_id") != "N/A":
                        detected_thread_id = normalized.get("thread_id")

    if not frames:
        stack_functions = crash_stack.get("stack_functions") or []
        if isinstance(stack_functions, list):
            for idx, frame in enumerate(stack_functions):
                if isinstance(frame, dict):
                    normalized = normalize_stack_frame_dict(frame, idx)
                    frames.append(normalized)
                    if detected_thread_id is None and normalized.get("thread_id") != "N/A":
                        detected_thread_id = normalized.get("thread_id")

    if detected_thread_id:
        crash_thread_frames = [frame for frame in frames if str(frame.get("thread_id")) == str(detected_thread_id)]
        if crash_thread_frames:
            frames = crash_thread_frames

    frames.sort(key=lambda frame: frame.get("frame_index", 0))
    return detected_thread_id, frames


def build_crash_start_summary(crash_stack: Dict[str, Any], crash_thread_frames: List[Dict[str, Any]]) -> Optional[str]:
    candidate_frames = crash_stack.get("stack_frames")
    normalized_frames: List[Dict[str, Any]] = []

    if isinstance(candidate_frames, list):
        for idx, frame in enumerate(candidate_frames):
            if isinstance(frame, dict):
                normalized_frames.append(normalize_stack_frame_dict(frame, idx))

    if not normalized_frames:
        normalized_frames = crash_thread_frames

    if not normalized_frames:
        return None

    normalized_frames.sort(key=lambda frame: frame.get("frame_index", 0))
    crash_site = normalized_frames[0]
    function_name = crash_site.get("function") or "N/A"
    file_name = crash_site.get("file") or "N/A"
    line_value = crash_site.get("line") or "N/A"

    return f"{function_name} at {file_name}:{line_value}"


def render_confined_related_threads(
    thread_analysis: Any,
    crash_thread_id: Optional[str],
    max_related_threads: int = 6,
) -> List[str]:
    if not isinstance(thread_analysis, list) or not thread_analysis:
        return ["*Related Threads:* N/A"]

    crash_thread_text = str(crash_thread_id) if crash_thread_id is not None else "N/A"
    lines: List[str] = [f"*Crashed Thread List:* {crash_thread_text}"]

    related_items: List[str] = []
    for entry in thread_analysis:
        if not isinstance(entry, dict):
            continue

        thread_id = entry.get("thread_id")
        if thread_id is None:
            continue

        thread_id_text = str(thread_id)
        if crash_thread_id is not None and thread_id_text == str(crash_thread_id):
            continue

        role_text = str(entry.get("role") or "N/A")
        classification_text = str(entry.get("classification") or "N/A")
        relevance_text = str(entry.get("relevance_to_crash") or "").strip()
        if len(relevance_text) > 120:
            relevance_text = relevance_text[:117].rstrip() + "..."

        related_items.append(
            f"# Thread {thread_id_text} ({classification_text}) - {role_text}. {relevance_text or 'No additional relevance details.'}"
        )

    if not related_items:
        lines.append("*Related Threads:* N/A")
        return lines

    lines.append("*Related Threads:*")
    lines.extend(related_items[:max_related_threads])
    return lines


def format_jira_comment(data: dict) -> str:
    if not isinstance(data, dict):
        return "h1. Incident Analysis Report\n\nNo analysis data was provided."

    lines = ["h1. Incident Analysis Report"]

    analysis_mode = data.get("analysis_mode")
    if analysis_mode:
        lines.append(f"*Analysis Mode:* {analysis_mode}")
        lines.append("\n\n----")

    # 1. Summary & Root Cause
    summary = data.get("summary")
    if summary:
        lines.append(f"h2. Summary\n{render_section_content(summary)}")
        lines.append("\n\n----")

    root_cause_hypothesis = data.get("root_cause_hypothesis")
    if root_cause_hypothesis:
        lines.append(f"h2. Root Cause Hypothesis\n{render_section_content(root_cause_hypothesis)}")
        lines.append("\n\n----")

    incident_story = data.get("incident_story")
    if incident_story:
        lines.append(f"h2. Incident Story\n{render_section_content(incident_story)}")
        lines.append("\n\n----")

    # 2. Recommendations
    suggestions = data.get("suggestions")
    if isinstance(suggestions, list) and suggestions:
        lines.append("h2. Recommendations")
        for index, suggestion in enumerate(suggestions, start=1):
            if isinstance(suggestion, dict):
                item = suggestion.get("item") or "N/A"
                next_steps = suggestion.get("next_steps")
                lines.append(f"# *{item}*")
                if next_steps:
                    lines.append(f"{index}. Next Steps: {next_steps}")
            else:
                lines.append(f"# {suggestion}")
        lines.append("\n\n----")

    # 3. Proposed Code Changes
    code_changes = data.get("code_changes")
    if isinstance(code_changes, list) and code_changes:
        lines.append("h2. Proposed Code Changes")
        for change in code_changes:
            if not isinstance(change, dict):
                continue

            lines.append(
                f"""{{panel:title={change.get('title') or 'Code Change'}|borderStyle=solid|titleBGColor=#DEEBFF}}
*Summary:* {change.get('code_change_summary') or 'N/A'}
*patch:*
{{code:language=diff}}
{change.get('patch') or 'N/A'}
{{code}}
*Confidence:* {change.get('confidence') or 'N/A'}
{{panel}}"""
            )
        lines.append("\n\n----")

    # 4. Crash Stack Snapshot
    crash_stack = data.get("crash_stack")
    if isinstance(crash_stack, dict) and crash_stack:
        signal_type = crash_stack.get("signal_type") or "N/A"
        fault_address = crash_stack.get("fault_address") or "N/A"
        crash_thread_id, crash_thread_frames = extract_crash_thread_frames(crash_stack)
        crash_start_summary = build_crash_start_summary(crash_stack, crash_thread_frames)

        crash_stack_header = [
            "h2. Crash Stack",
            f"*Signal Type:* {signal_type}",
            f"*Fault Address:* {fault_address}",
        ]
        if crash_thread_id:
            crash_stack_header.append(f"*Crash Thread:* {crash_thread_id}")
        if crash_start_summary:
            crash_stack_header.append(f"*Crash Start:* {crash_start_summary}")
        lines.append("\n".join(crash_stack_header))

        if crash_thread_frames:
            code_lines: List[str] = []
            for frame in crash_thread_frames:
                file_name = frame.get("file") or "N/A"
                line_value = frame.get("line") or "N/A"
                full_function = frame.get("function") or "N/A"
                frame_index = frame.get("frame_index", "N/A")

                code_lines.append(
                    "\t".join(
                        [
                            sanitize_jira_table_cell(frame_index),
                            sanitize_jira_table_cell(frame.get("module", "N/A")),
                            sanitize_jira_table_cell(full_function),
                            f"{sanitize_jira_table_cell(file_name)}:{sanitize_jira_table_cell(line_value)}",
                        ]
                    )
                )

            lines.append("{code}")
            lines.extend(code_lines)
            lines.append("{code}")

        lines.append("h3. Concurrent State")
        concurrent_state = crash_stack.get("concurrent_state")
        if concurrent_state:
            lines.append(render_section_content(concurrent_state))
        else:
            lines.append("N/A")

        crash_timeline = data.get("crash_timeline") if isinstance(data.get("crash_timeline"), dict) else {}
        causal_chain = crash_timeline.get("causal_chain") if isinstance(crash_timeline, dict) else None
        lines.append("h3. Causal Chain")
        lines.append(str(causal_chain).strip() if causal_chain else "N/A")

        lines.append("h3. Related Thread Analysis")
        related_thread_lines = render_confined_related_threads(data.get("thread_analysis"), crash_thread_id)
        lines.extend(related_thread_lines)

        lines.append("\n\n----")

    return "\n\n".join(lines)


async def jira_analyzer_ticket_update_comments(jira_id: str, comments: Dict[str, Any], current_user: userInfo) -> bool:
    formatted_comments = format_jira_comment(comments)
    if not formatted_comments:
        logger.info(f"No formatted comments generated for JIRA {jira_id}")
        return False
    
    user_pat_token = jira_get_PAT_token(current_user)

    result = portal_downloader_update_comments(jira_id, formatted_comments, token=user_pat_token , current_user=current_user)

    return result

async def jira_analyzer_upload_file(jira_id: str, filename: str, content: bytes, file_type: str, current_user: userInfo,) -> Optional[Dict[str, Any]]:
    """
    Upload a user-provided JIRA analysis artifact.

    file_type:
        - logs
        - minidumps
    """

    try:
        if file_type not in ("logs", "minidumps"):
            logger.error( "Unsupported JIRA upload type: %s",file_type,)
            return None

        logger.info( "Uploading JIRA artifact: jira_id=%s, file_type=%s, filename=%s, size=%d",jira_id, file_type, filename, len(content),)

        result = portal_downloader_upload_jira_file(jira_id=jira_id,filename=filename,content=content,file_type=file_type,current_user=current_user,)

        if not result:
            logger.error("Failed to upload JIRA artifact: jira_id=%s, filename=%s", jira_id, filename,)
            return None

        return {
            "jira_id": jira_id,
            "status": "success",
            "message": f"{file_type.capitalize()} uploaded successfully",
            "file_type": file_type,
            "file_size": len(content),
            "filename": filename,
            "file_path": str(result),
        }

    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("Error uploading JIRA artifact for %s: %s", jira_id, e)
        return None