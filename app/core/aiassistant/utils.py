from pathlib import Path
import re
from typing import Optional, List
import json
from datetime import datetime, timezone

from app.core.aiassistant.tools.github_tools import make_github_source_fetch_tool
from app.core.aiassistant.tools.logs_tools import make_logs_events_tool
from app.core.aiassistant.tools.minidump_tools import make_minidump_callstack_tool
from app.core.github.downloader import portal_downloader_read_component_sourcecode
from app.core.aiassistant.tools.tools_tokenizer import (
    llmTokenizer, llama, gemma3, claude, gpt5nano,
)
from app.core.rdkstackportal.downloader import (
    downloader_extract_crashed_thread,
    downloader_extract_other_threads,
)
from app.core.rdkstackportal.dmptxt_handler import dmptxtHandler

import logging

from app.datastore.logs.database_proxy import logs_events_get_all_events, logs_events_get_db_instance, logs_events_get_events
logger = logging.getLogger(__name__)


MAX_EVENTS_PROMPT_LINES = 4000
MAX_EVENTS_PROMPT_CHARS = 800000


def parse_time_bound_value(value: object) -> Optional[datetime]:
    """Parse supported time-bound values into a naive UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value
    if isinstance(value, str):
        raw_value = value.strip()
        if not raw_value:
            return None
        try:
            return datetime.fromisoformat(raw_value.replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            return None
    return None


def iter_json_array_items(file_path: Path):
    """Yield one object at a time from a top-level JSON array file."""
    decoder = json.JSONDecoder()
    text_buffer = ""
    inside_array = False

    with file_path.open("r", encoding="utf-8") as file_handle:
        while True:
            chunk = file_handle.read(1024 * 1024)
            is_eof = chunk == ""
            if not is_eof:
                text_buffer += chunk

            cursor = 0
            while True:
                while cursor < len(text_buffer) and text_buffer[cursor].isspace():
                    cursor += 1

                if not inside_array:
                    if cursor >= len(text_buffer):
                        break
                    if text_buffer[cursor] != "[":
                        raise ValueError(f"Unexpected JSON format in {file_path}; top-level array expected")
                    inside_array = True
                    cursor += 1
                    continue

                while cursor < len(text_buffer) and text_buffer[cursor].isspace():
                    cursor += 1

                if cursor >= len(text_buffer):
                    break

                # A separator split across a chunk boundary arrives before the next item
                if text_buffer[cursor] == ",":
                    cursor += 1
                    continue

                if text_buffer[cursor] == "]":
                    return

                try:
                    item, end_cursor = decoder.raw_decode(text_buffer, cursor)
                except ValueError:
                    if is_eof:
                        raise
                    break

                yield item
                cursor = end_cursor

                while cursor < len(text_buffer) and text_buffer[cursor].isspace():
                    cursor += 1
                if cursor < len(text_buffer) and text_buffer[cursor] == ",":
                    cursor += 1

            text_buffer = text_buffer[cursor:]

            if is_eof:
                if text_buffer.strip():
                    raise ValueError(f"Incomplete JSON in {file_path}")
                return


def normalise_event_line_from_item(item: dict) -> Optional[str]:
    """Apply the same event filtering semantics used by datastore normalisation."""
    source_file = item.get("_source_file")
    if source_file == "ntp_log":
        return None

    data_type = item.get("data_type")
    if data_type == "ntp:log:entry":
        return None

    raw_value = item.get("raw")
    if isinstance(raw_value, str) and raw_value.strip():
        return raw_value

    message_value = item.get("message")
    if isinstance(message_value, str) and message_value.strip():
        return message_value

    return None


def parse_event_timestamp_us(item: dict) -> Optional[datetime]:
    timestamp_values = (
        item.get("date_time", {})
            .get("time_elements_tuple")
    )

    if not timestamp_values or len(timestamp_values) < 6:
        return None

    try:
        return datetime(
            int(timestamp_values[0]),
            int(timestamp_values[1]),
            int(timestamp_values[2]),
            int(timestamp_values[3]),
            int(timestamp_values[4]),
            int(timestamp_values[5]),
            int(timestamp_values[6]) if len(timestamp_values) > 6 else 0,
        )
    except (TypeError, ValueError):
        return None


def aiassistant_utils_read_jira_summary(jira_summary_file: str, jira_path: Path) -> Optional[str]:
    """Read and return the content of the Jira summary file."""
    if not jira_path.exists():
        return None
    
    file_fullpath = jira_path / jira_summary_file
    if not file_fullpath.exists() or not file_fullpath.is_file():
        logger.warning("Jira summary file '%s' does not exist or is not a file", file_fullpath)
        return None
    
    try:
        with open(file_fullpath, 'r', encoding='utf-8') as f:
            return f.read()
    except OSError as e:
        logger.warning("Could not read Jira summary file '%s': %s", file_fullpath, e)
        return None


def aiassistant_utils_read_jira_steps(jira_steps_file: str, jira_path: Path) -> Optional[str]:
    """Read and return the content of the Jira steps to reproduce file."""
    if not jira_path.exists() or not jira_path.is_file():
        return None
    
    file_fullpath = jira_path / jira_steps_file
    if not file_fullpath.exists() or not file_fullpath.is_file():
        logger.warning("Jira steps file '%s' does not exist or is not a file", file_fullpath)
        return None
    
    try:
        with open(file_fullpath, 'r', encoding='utf-8') as f:
            return f.read()
    except OSError as e:
        logger.warning("Could not read Jira steps file '%s': %s", file_fullpath, e)
        return None


def aiassistant_utils_read_jira_comments(jira_comments_file: str, jira_path: Path) -> Optional[str]:
    """Read and return the content of the Jira comments file."""
    if not jira_path.exists() or not jira_path.is_file():
        return None
    file_fullpath = jira_path / jira_comments_file
    if not file_fullpath.exists() or not file_fullpath.is_file():
        logger.warning("Jira comments file '%s' does not exist or is not a file", file_fullpath)
        return None
    try:
        with open(file_fullpath, 'r', encoding='utf-8') as f:
            return f.read()
    except OSError as e:
        logger.warning("Could not read Jira comments file '%s': %s", file_fullpath, e)
        return None

# read the events from json file
# if needed, function name will be changed to use the DB API
# aiassistant_utils_read_timeline_events_from_json
def aiassistant_utils_read_timeline_events(
    logs_dir: Path,
    identifier: str,
    starttime=None,
    endtime=None,
) -> Optional[str]:
    """Read timeline events with streaming + prompt-size safety limits.

    This avoids loading very large events JSON files fully into memory.
    """
    db_name = f"events_{identifier}.json"
    events_file_path = logs_dir / db_name

    if not events_file_path.exists() or not events_file_path.is_file():
        logger.warning("Events file '%s' does not exist or is not a file", events_file_path)
        return None

    start_bound = parse_time_bound_value(starttime)
    end_bound = parse_time_bound_value(endtime)

    try:
        selected_lines: list[str] = []
        selected_chars = 0
        total_scanned = 0
        total_matched = 0
        was_truncated = False

        for item in iter_json_array_items(events_file_path):
            if not isinstance(item, dict):
                continue

            total_scanned += 1
            event_timestamp = parse_event_timestamp_us(item)
            if start_bound is not None and event_timestamp is not None and event_timestamp < start_bound:
                continue
            if end_bound is not None and event_timestamp is not None and event_timestamp > end_bound:
                continue

            normalised_line = normalise_event_line_from_item(item)
            if not normalised_line:
                continue

            total_matched += 1
            projected_chars = selected_chars + len(normalised_line) + 1
            if len(selected_lines) >= MAX_EVENTS_PROMPT_LINES or projected_chars > MAX_EVENTS_PROMPT_CHARS:
                was_truncated = True
                continue

            selected_lines.append(normalised_line)
            selected_chars = projected_chars

        if not selected_lines:
            logger.warning("No events found in '%s' after filtering", events_file_path)
            return None

        if was_truncated:
            selected_lines.append(
                f"[Truncated events for prompt safety: included {len(selected_lines)} lines out of {total_matched} matched events; scanned {total_scanned} total events.]"
            )

        logger.info(
            "Including %d events from '%s' (matched=%d, scanned=%d, truncated=%s)",
            len(selected_lines),
            events_file_path,
            total_matched,
            total_scanned,
            was_truncated,
        )
        return "\n".join(selected_lines)
    except Exception as exc:
        logger.warning("Could not read events from '%s': %s", events_file_path, exc)
        return None
 
# read the events from DB instance
# if needed, function name will be changed to use the JSON API
# aiassistant_utils_read_timeline_events_from_db
def aiassistant_utils_read_timeline_events_from_db(
    logs_dir: Path,
    identifier: str,
    starttime=None,
    endtime=None,
) -> Optional[str]:
    """Read and return log events from the consolidated events file.

    Uses the datastore proxy layer (``logs_events_get_db_instance``) so this
    function is decoupled from the concrete database implementation.  Any
    future change to the backing store only requires updating
    ``database_proxy.py``, not every call-site.

    When *starttime* and *endtime* are supplied the events are filtered to
    that window via ``logs_events_get_events()``;  otherwise all events are
    returned.

    Returns the events as a newline-joined string, or *None* when the file
    cannot be found or read.
    """
    db_name = f"events_{identifier}.json"

    try:
        db = logs_events_get_db_instance(
                source_type="json",
                logs_events_db_name=db_name,
                logs_events_db_path=logs_dir,
            )

        if starttime and endtime:
            events = logs_events_get_events(db, starttime=starttime, endtime=endtime)
        else:
            events = logs_events_get_all_events(db)

        if not events:
            logger.warning("No events found in '%s'", logs_dir / db_name)
            return None

        logger.info("Including %d events from '%s'", len(events), logs_dir / db_name)
        return "\n".join(str(e) for e in events)
    except Exception as exc:
        logger.warning("Could not read events from '%s': %s", logs_dir / db_name, exc)
        return None


def aiassistant_utils_read_time_bounds(timebound_file:str, timebound_path: Path):
    """Extract logs_starttime and logs_endtime from logs/timebound.json."""
    if not timebound_path.exists():
        return None, None
    file_fullpath = timebound_path / timebound_file
    if not file_fullpath.exists() or not file_fullpath.is_file():
        logger.warning("Timebound file '%s' does not exist or is not a file", file_fullpath)
        return None, None

    try:
        with open(file_fullpath, 'r', encoding='utf-8') as f:
            payload = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        logger.warning("Could not parse timebound file '%s': %s", file_fullpath, e)
        return None, None

    start = payload.get("logs_starttime")
    end = payload.get("logs_endtime")
    return start, end


def aiassistant_utils_read_crashed_thread(
        file_type: str, 
        stack_format: str, 
        stack_file: str, dumps_path: Path) -> str | None:
    """Read and return the content of the raw callstack .txt file."""
    if not dumps_path.exists() or not dumps_path.is_dir():
        logger.warning("Dumps path '%s' does not exist or is not a directory", dumps_path)
        return None

    file_fullpath = dumps_path / stack_file
    if not file_fullpath.exists() or not file_fullpath.is_file():
        logger.warning("Minidump callstack file '%s' does not exist or is not a file", file_fullpath)
        return None

    try:
        with open(file_fullpath, 'r', encoding='utf-8') as f:
            threads_callstack = f.read() 
    except OSError as e:
        logger.warning("Could not read minidump callstack file '%s': %s", file_fullpath, e)
        return None
    
    # get the crashed thread's callstack lines 
    crashed_thread_stack = downloader_extract_crashed_thread(file_type, stack_format,threads_callstack)
    if isinstance(crashed_thread_stack, list) and len(crashed_thread_stack) > 0:
        return "\n".join(crashed_thread_stack)
    return None


def aiassistant_utils_read_other_threads(
        file_type: str, 
        stack_format: str, 
        stack_file: str, dumps_path: Path) -> str | None:
    """Read and return the content of the raw callstack .txt file."""
    if not dumps_path.exists() or not dumps_path.is_dir():
        logger.warning("Dumps path '%s' does not exist or is not a directory", dumps_path)
        return None

    file_fullpath = dumps_path / stack_file
    if not file_fullpath.exists() or not file_fullpath.is_file():
        logger.warning("Minidump callstack file '%s' does not exist or is not a file", file_fullpath)
        return None

    try:
        with open(file_fullpath, 'r', encoding='utf-8') as f:
            threads_callstack = f.read() 
    except OSError as e:
        logger.warning("Could not read minidump callstack file '%s': %s", file_fullpath, e)
        return None
    
    threads = downloader_extract_other_threads(file_type, stack_format, threads_callstack )


    if not threads:
        logger.info("No threads extracted from %s", file_fullpath)
        return None

    # Identify the crashed thread so that "other threads" does not duplicate it.
    if stack_format == "registers":
        crashed_match = re.search(
            r'^Thread\s+(\d+)\s*\(crashed\)',
            threads_callstack,
            re.MULTILINE | re.IGNORECASE
        )
        explicit_crash_tid = crashed_match.group(1) if crashed_match else None
    else:
        explicit_crash_tid = dmptxtHandler().handler_extract_crashed_thread_id(
            threads_callstack
        )

    output_parts: list[str] = []

    output_parts.append("## OTHER THREADS")
    output_parts.append(
        "The following contains all available non-crashing threads "
        "parsed from the minidump callstack."
    )
    output_parts.append(
        "No relevance, idle-state, score, or diversity filtering has been applied."
    )
    output_parts.append("")

    for tid, thread in threads.items():
        if explicit_crash_tid is not None and tid == explicit_crash_tid:
            continue

        output_parts.append(f"### Thread {tid}")
        frames = getattr(thread, "frames", [])
        for frame in frames:
            raw = getattr(frame, "raw", None)
            if raw:
                output_parts.append(str(raw))
        output_parts.append("")

    return "\n".join(output_parts)


def aiassistant_utils_read_impacted_components(
        identifier: str,
        owner_identifier: str, 
        impacted_components_file:str|None, impacted_components_path: Path) -> str|None:
    """Read and return the content of the impacted components JSON file."""
    if not impacted_components_path.exists() or not impacted_components_path.is_dir():
        logger.warning("Impacted components path '%s' does not exist or is not a directory", impacted_components_path)
        return None
    
    if not impacted_components_file:
        logger.info("No impacted components file specified for identifier=%s", identifier)
        return None

    file_fullpath = impacted_components_path / impacted_components_file
    if not file_fullpath.exists() or not file_fullpath.is_file():
        logger.warning("Impacted components file '%s' does not exist or is not a file", file_fullpath)
        return None
    try:
        with open(file_fullpath, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        logger.warning("Could not read impacted components file '%s': %s", file_fullpath, e)
        return None

    output_parts: list[str] = []
    components = data.get("components")
    logger.info("Read %d impacted components from '%s' for identifier=%s", len(components) if components else 0, file_fullpath, identifier)
    content = []
    for comp_name, stack_frames in components.items():
        for stack_frame in stack_frames:
            file_name = stack_frame.get("file")
            function_name = stack_frame.get("function")
            line_no = stack_frame.get("line")
            result = portal_downloader_read_component_sourcecode(
                        identifier = identifier,
                        owner_identifier = owner_identifier,
                        component_name = comp_name,
                        source_file = file_name,
                        function_name = function_name,
                        line_no = line_no,
                    )
            status = result.get("status") if isinstance(result, dict) else "unknown"
            if status != "success":
                logger.warning("Failed to read source code for component '%s' frame %s:%s:%s - status=%s",
                               comp_name, file_name, function_name, line_no, status)
                continue
            
            sourcecode = result.get("sourcecode") if isinstance(result, dict) else None
            if not sourcecode:
                logger.warning("No source code content for component '%s' frame %s:%s:%s",
                               comp_name, file_name, function_name, line_no)
                continue
            context_block = (
                f"component={comp_name}\n"
                f"source_file={file_name}\n"
                f"function_name={function_name}\n"
                f"stack_line={line_no}\n"
                "source_snippet:\n"
                f"{sourcecode}"
            )
            content.append(context_block)
    # Build output: pre-analysis metadata header followed by raw frame lines.
    # The metadata tells the LLM which threads are relevant and explicitly names
    # idle threads that were excluded so it cannot hallucinate them as suspects.
    if not content:
        logger.info("No impacted component frames found in '%s' for identifier=%s", file_fullpath, identifier)
        return None
    
    output_parts.append("### INSTRUCTIONS:")
    output_parts.append("1. Pinpoint the exact line or operation causing the crash (e.g., Null pointer dereference, Use-after-free).")
    output_parts.append("2. Explain why the logic fails.")
    output_parts.append("3. Write a concrete possible fix for at least one stack-mapped function using this source snippet.")
    output_parts.append("4. Do not provide generic defensive advice (like blind null checks) unless directly supported by stack+source evidence.")
    output_parts.append("5. In JSON suggestions.next_steps, include target function, file path, and exact code-change intent.")
    output_parts.append("6. Include build and verification steps a developer can run to validate the fix.")
    output_parts.extend(content)
    return "\n".join(output_parts)


def aiassistant_utils_calculate_token_usage(
        prompt: str,
        model_name: str,
) -> int:
    logger.info("Calculating token usage for model '%s' with prompt length %d", model_name, len(prompt))

    # Map incoming model names (e.g. Ollama format "llama3.1:8b") to supported
    # tokenizer model name constants.  Any unrecognised model falls back to
    # the Claude / cl100k_base encoding as requested.
    model_lower = (model_name or "").lower()
    if "llama" in model_lower:
        resolved_model = llama
    elif "gemma" in model_lower:
        resolved_model = gemma3
    elif "claude" in model_lower:
        resolved_model = claude
    elif "gpt" in model_lower:
        resolved_model = gpt5nano
    else:
        resolved_model = claude
        logger.info(
            "Model '%s' not recognised by tokenizer; falling back to '%s' encoding.",
            model_name, claude,
        )

    try:
        tokenizer = llmTokenizer(resolved_model)
        number_of_tokens = tokenizer.countTokensFromString(prompt)
        logger.info(
            "Token count for model '%s' (resolved: '%s'): %d tokens",
            model_name, resolved_model, number_of_tokens,
        )
        return number_of_tokens
    except FileNotFoundError as e:
        # Tokenizer file missing (e.g. Llama / Gemma .json not deployed) –
        # fall back to Claude so we still return a useful estimate.
        logger.warning(
            "Tokenizer file missing for '%s': %s; falling back to '%s' encoding.",
            resolved_model, e, claude,
        )
    except ValueError as e:
        logger.warning("Tokenizer ValueError for '%s': %s; falling back to '%s' encoding.", resolved_model, e, claude)

    try:
        tokenizer = llmTokenizer(claude)
        return tokenizer.countTokensFromString(prompt)
    except Exception as e:
        logger.error("Fallback tokenizer also failed: %s", e)
        return 0


def aiassistant_utils_detect_analysis_mode(
                            has_events_file: bool, 
                            has_time_bounds: bool, 
                            has_minidump_artifacts: bool) -> str:
    """Detect analysis mode based on available artifacts."""
    has_logs_artifacts = has_events_file or has_time_bounds

    if has_logs_artifacts and has_minidump_artifacts:
        return "02-minidumps_logs"
    elif has_logs_artifacts:
        return "03-logs_only"
    elif has_minidump_artifacts:
        return "01-default-crash-prompt"
    else:
        return "unknown"

def aiassistant_utils_get_output_json_schema(analysis_mode: str) -> str:
    """
    Convenience selector to return the correct schema dict for the given mode.
    """
    mode = (analysis_mode or "").strip()
    if mode == "01-default-crash-prompt":
        return aiassistant_utils_get_schema_minidump_only()
    if mode == "03-logs_only":
        return aiassistant_utils_get_schema_logs_only()
    if mode == "02-minidumps_logs":
        return aiassistant_utils_get_schema_logs_and_minidump()
    raise ValueError(f"Unknown analysis_mode: {analysis_mode!r}")


def aiassistant_utils_build_input_context_bullets(has_events_file: bool, has_time_bounds: bool, has_minidump_artifacts: bool,
                                  rootfs_manifest: Path, jira_summary_file: Path, jira_steps_file: Path, jira_comments_file: Path):
    """Build input context bullet list based on available artifacts."""
    bullets = []
    
    if has_events_file:
        bullets.append(
            "- Timeline events: key events with timestamps that can indicate failure onset, crash time, and module/component activity. "
            "Those timeline log events MUST be used as evidence to determine the problem window and active components during that window."
        )
    if jira_summary_file.exists() or jira_steps_file.exists() or jira_comments_file.exists():
        bullets.append(
            "- Jira summary/steps/comments: user-reported symptoms, reproduction steps, and any developer insights"
        )

    return bullets


def aiassistant_utils_common_defs() -> dict:
    """
    Shared JSON Schema definitions for all analysis modes.
    These are reused via $ref to keep schemas consistent and maintainable.
    """
    return {
        "$defs": {
            "nullable_repo_url": {
                "anyOf": [
                    {"type": "null"},
                    {"type": "string", "pattern": "^(https?|ssh|git)://.+"}
                ]
            },
            "nullable_srcrev": {
                "anyOf": [
                    {"type": "null"},
                    {"type": "string", "pattern": "^[0-9a-fA-F]{40}$"}
                ]
            },
            "nullable_string": {"type": ["string", "null"]},
            "string_nonempty": {"type": "string", "minLength": 1},
            "line_int": {"type": "integer", "minimum": -1},
            "confidence": {"type": "string", "enum": ["high", "medium", "low"]},

            "suggestion": {
                "type": "object",
                "additionalProperties": False,
                "required": ["item", "next_steps"],
                "properties": {
                    "item": {"$ref": "#/$defs/string_nonempty"},
                    "next_steps": {"$ref": "#/$defs/string_nonempty"}
                }
            },

            "fix_proposal": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "title",
                    "target_file",
                    "target_function",
                    "failing_operation",
                    "patch_intent",
                    "code_change_summary",
                    "build_steps",
                    "verification_steps",
                    "evidence",
                    "confidence"
                ],
                "properties": {
                    "title": {"$ref": "#/$defs/string_nonempty"},
                    "target_file": {"$ref": "#/$defs/string_nonempty"},
                    "target_function": {"$ref": "#/$defs/string_nonempty"},
                    "failing_operation": {"$ref": "#/$defs/string_nonempty"},
                    "patch_intent": {"$ref": "#/$defs/string_nonempty"},
                    "code_change_summary": {"$ref": "#/$defs/string_nonempty"},
                    "build_steps": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"$ref": "#/$defs/string_nonempty"}
                    },
                    "verification_steps": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"$ref": "#/$defs/string_nonempty"}
                    },
                    "evidence": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"$ref": "#/$defs/string_nonempty"}
                    },
                    "confidence": {"$ref": "#/$defs/confidence"}
                }
            },

            "problem_window": {
                "type": "object",
                "additionalProperties": False,
                "required": ["start", "end", "evidence"],
                "properties": {
                    "start": {"$ref": "#/$defs/string_nonempty"},
                    "end": {"$ref": "#/$defs/string_nonempty"},
                    "evidence": {
                        "type": "array",
                        "minItems": 2,
                        "items": {"$ref": "#/$defs/string_nonempty"}
                    }
                }
            },

            "commit_analysis": {
                "type": "object",
                "additionalProperties": False,
                "required": ["intent", "changed_files", "affected_functions", "risk_patterns"],
                "properties": {
                    "intent": {"$ref": "#/$defs/string_nonempty"},
                    "changed_files": {"type": "array", "items": {"$ref": "#/$defs/string_nonempty"}},
                    "affected_functions": {"type": "array", "items": {"$ref": "#/$defs/string_nonempty"}},
                    "risk_patterns": {"type": "array", "items": {"$ref": "#/$defs/string_nonempty"}}
                }
            },

            "suspected_fault_location": {
                "type": "object",
                "additionalProperties": False,
                "required": ["file", "function", "line", "confidence", "reason"],
                "properties": {
                    "file": {"$ref": "#/$defs/string_nonempty"},
                    "function": {"$ref": "#/$defs/string_nonempty"},
                    "line": {"$ref": "#/$defs/line_int"},
                    "confidence": {"$ref": "#/$defs/confidence"},
                    "reason": {"$ref": "#/$defs/string_nonempty"}
                }
            },

            "component": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "name",
                    "version",
                    "recipe_revision",
                    "repo_url",
                    "src_revision",
                    "branch",
                    "purpose",
                    "usage_in_incident",
                    "description",
                    "commit_analysis",
                    "code_flow",
                    "suspected_fault_locations",
                    "evidence"
                ],
                "properties": {
                    "name": {"$ref": "#/$defs/string_nonempty"},
                    "version": {"$ref": "#/$defs/string_nonempty"},

                    # Allow nulls to prevent hallucination when build metadata is missing
                    "recipe_revision": {"$ref": "#/$defs/nullable_string"},
                    "repo_url": {"$ref": "#/$defs/nullable_repo_url"},
                    "src_revision": {"$ref": "#/$defs/nullable_srcrev"},
                    "branch": {"$ref": "#/$defs/nullable_string"},

                    "purpose": {"$ref": "#/$defs/string_nonempty"},
                    "usage_in_incident": {"$ref": "#/$defs/string_nonempty"},
                    "description": {"$ref": "#/$defs/string_nonempty"},

                    "commit_analysis": {"$ref": "#/$defs/commit_analysis"},

                    "code_flow": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"$ref": "#/$defs/string_nonempty"}
                    },

                    "suspected_fault_locations": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 3,
                        "items": {"$ref": "#/$defs/suspected_fault_location"}
                    },

                    "evidence": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"$ref": "#/$defs/string_nonempty"}
                    }
                }
            },

            "crash_stack_function": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "function",
                    "file",
                    "line",
                    "component",
                    "version",
                    "repo_url",
                    "tag_or_version",
                    "source_available",
                    "possible_causes",
                    "defensive_fixes"
                ],
                "properties": {
                    "function": {"$ref": "#/$defs/string_nonempty"},
                    "file": {"$ref": "#/$defs/string_nonempty"},
                    "line": {"$ref": "#/$defs/line_int"},
                    "component": {"$ref": "#/$defs/string_nonempty"},
                    "version": {"$ref": "#/$defs/string_nonempty"},

                    # In crash_stack, repo_url may be unknown too
                    "repo_url": {"$ref": "#/$defs/nullable_repo_url"},

                    "tag_or_version": {"$ref": "#/$defs/string_nonempty"},
                    "source_available": {"type": "boolean"},
                    "possible_causes": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"$ref": "#/$defs/string_nonempty"}
                    },
                    "defensive_fixes": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"$ref": "#/$defs/fix_proposal"}
                    }
                }
            },

            "manual_requirement": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "file",
                    "function",
                    "line_or_address",
                    "expected_repo",
                    "expected_tag_or_version",
                    "reason_unavailable"
                ],
                "properties": {
                    "file": {"$ref": "#/$defs/string_nonempty"},
                    "function": {"$ref": "#/$defs/string_nonempty"},
                    "line_or_address": {"$ref": "#/$defs/string_nonempty"},
                    "expected_repo": {"$ref": "#/$defs/nullable_repo_url"},
                    "expected_tag_or_version": {"$ref": "#/$defs/string_nonempty"},
                    "reason_unavailable": {"$ref": "#/$defs/string_nonempty"}
                }
            },

            "crash_stack": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "signal_type",
                    "fault_address",
                    "stack_functions",
                    "manual_requirements"
                ],
                "properties": {
                    "signal_type": {"$ref": "#/$defs/string_nonempty"},
                    "fault_address": {"type": ["string", "null"]},
                    "stack_functions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 10,
                        "items": {"$ref": "#/$defs/crash_stack_function"}
                    },
                    "manual_requirements": {
                        "type": "array",
                        "items": {"$ref": "#/$defs/manual_requirement"}
                    },
                }
            }
        }
    }


def aiassistant_utils_get_schema_minidump_only():
    """JSON schema for minidump_only analysis mode."""
    return """{
    "analysis_mode": "minidump_only",
    "summary": "3-5 sentence crisp summary focused on crash signature, likely root cause, impacted component, and user/system impact",
    "root_cause_hypothesis": "1-2 sentence hypothesis that links crash signature -> component -> code path",
    "suggestions": [
        {"item": "Specific, prioritized action item 1", "next_steps": "Concrete implementation steps for action 1"},
        {"item": "Specific, prioritized action item 2", "next_steps": "Concrete implementation steps for action 2"},
        {"item": "Specific, prioritized action item 3", "next_steps": "Concrete implementation steps for action 3"}
    ],
    "code_changes": [
        {
            "title": "Short actionable fix title",
            "target_file": "path/to/file.c",
            "target_function": "function_name",
            "failing_operation": "The specific operation that crashes",
            "patch_intent": "Exact code-change intent tied to evidence",
            "code_change_summary": "Developer-usable patch summary",
            "build_steps": ["Build command or target 1"],
            "verification_steps": ["Crash-path validation step 1"],
            "evidence": ["Stack frame + source snippet evidence"],
            "confidence": "high|medium|low"
        }
    ],
    "components": [
        {
            "name": "Full component/package name",
            "version": "Version number extracted from minidump path/metadata",
            "recipe_revision": "Recipe build revision (if available)",
            "repo_url": "Complete git repository URL (https:// or ssh:// format)",
            "src_revision": "Full 40-character git commit hash (SRCREV)",
            "branch": "Git branch name (e.g., main, develop)",
            "purpose": "What this component does in the RDK stack",
            "usage_in_incident": "How this component/module appears in stack frames during crash",
            "description": "Brief reason this component is suspected in this incident",
            "commit_analysis": {
                "intent": "What this revision likely changed",
                "changed_files": ["file/path1", "file/path2"],
                "affected_functions": ["funcA", "ClassB.methodC"],
                "risk_patterns": ["Risk pattern 1", "Risk pattern 2"]
            },
            "code_flow": [
                "Step-by-step flow node 1",
                "Step-by-step flow node 2"
            ],
            "suspected_fault_locations": [
                {
                    "file": "path/to/file.c",
                    "function": "function_name",
                    "line": 123,
                    "confidence": "high|medium|low",
                    "reason": "Why this line/function is suspected"
                }
            ],
            "evidence": [
                "Relevant minidump/callstack evidence",
                "Correlated source/commit evidence for repo+commit"
            ]
        }
    ],
    "crash_stack": {
        "signal_type": "SIGSEGV|SIGABRT|...",
        "fault_address": "0x... or null",
        "stack_functions": [
            {
                "function": "function_name",
                "file": "path/to/file.c or unknown",
                "line": 123,
                "component": "component_name",
                "version": "x.y.z or unknown",
                "repo_url": "https://github.com/rdkcentral/...",
                "tag_or_version": "vX.Y.Z|branch|unknown",
                "source_available": true,
                "possible_causes": ["cause 1", "cause 2"],
                "defensive_fixes": [
                    {
                        "title": "Short actionable fix title",
                        "target_file": "path/to/file.c",
                        "target_function": "function_name",
                        "failing_operation": "The specific operation that crashes",
                        "patch_intent": "Exact code-change intent tied to evidence",
                        "code_change_summary": "Developer-usable patch summary",
                        "build_steps": ["Build command or target 1"],
                        "verification_steps": ["Crash-path validation step 1"],
                        "evidence": ["Stack frame + source snippet evidence"],
                        "confidence": "high|medium|low"
                    }
                ]
            }
        ],
        "manual_requirements": [
            {
                "file": "path/to/file.c",
                "function": "function_name",
                "line_or_address": "123 or 0x...",
                "expected_repo": "https://github.com/rdkcentral/...",
                "expected_tag_or_version": "vX.Y.Z",
                "reason_unavailable": "why auto-fetch failed"
            }
        ]
    }
}"""


def aiassistant_utils_get_schema_logs_only() -> str:
    base = aiassistant_utils_common_defs()
    schema = {
        **base,
        "type": "object",
        "additionalProperties": False,
        "required": [
            "analysis_mode",
            "summary",
            "root_cause_hypothesis",
            "problem_window",
            "suggestions",
            "components"
        ],
        "properties": {
            "analysis_mode": {"type": "string", "enum": ["logs_only"]},
            "summary": {"$ref": "#/$defs/string_nonempty"},
            "root_cause_hypothesis": {"$ref": "#/$defs/string_nonempty"},
            "problem_window": {"$ref": "#/$defs/problem_window"},
            "suggestions": {
                "type": "array",
                "minItems": 2,
                "maxItems": 5,
                "items": {"$ref": "#/$defs/suggestion"}
            },
            "components": {
                "type": "array",
                "minItems": 1,
                "items": {"$ref": "#/$defs/component"}
            }
        }
    }
    result = json.dumps(schema, indent=2)
    return result


def aiassistant_utils_get_schema_logs_and_minidump() -> str:
    base = aiassistant_utils_common_defs()
    schema = {
        **base,
        "type": "object",
        "additionalProperties": False,
        "required": [
            "analysis_mode",
            "summary",
            "root_cause_hypothesis",
            "problem_window",
            "suggestions",
            "components",
            "crash_stack",
            "code_changes"
        ],
        "properties": {
            "analysis_mode": {"type": "string", "enum": ["logs_and_minidump"]},
            "summary": {"$ref": "#/$defs/string_nonempty"},
            "root_cause_hypothesis": {"$ref": "#/$defs/string_nonempty"},
            "problem_window": {"$ref": "#/$defs/problem_window"},
            "suggestions": {
                "type": "array",
                "minItems": 2,
                "maxItems": 5,
                "items": {"$ref": "#/$defs/suggestion"}
            },
            "components": {
                "type": "array",
                "minItems": 1,
                "items": {"$ref": "#/$defs/component"}
            },
            "crash_stack": {"$ref": "#/$defs/crash_stack"},
            "code_changes": {
                "type": "array",
                "minItems": 1,
                "items": {"$ref": "#/$defs/fix_proposal"}
            }
        }
    }
    result = json.dumps(schema, indent=2)
    return result


def aiassistant_utils_get_tools(
        identifier,
        has_time_bounds, has_events_file, 
        has_minidump_artifacts, dumps_path, dmp_txt_file, callstack_file, registers_file, callstack_path,
        has_impacted_components_file, 
        events_file, logs_path, owner_identifier, base_incidents) -> list:
    # Build tools scoped to this request
    tools = []
    if has_time_bounds or has_events_file:
        tools.append(
            make_logs_events_tool(
                identifier=identifier,
                events_file=events_file,
                events_path=logs_path,
                owner_identifier=owner_identifier,
            )
        )
        logger.info(
            "Registered logs_events tool for identifier=%s file=%s",
            identifier, events_file,
        )
    if has_minidump_artifacts:
        resolved=callstack_file and callstack_file.exists()
        tools.append(
            make_minidump_callstack_tool(
                identifier=identifier,
                dumps_path=dumps_path,
                dmp_txt_file=dmp_txt_file,
                callstack_file=callstack_file,
                registers_file=registers_file,
                callstack_path=callstack_path,
                owner_identifier=owner_identifier,
            )
        )
        logger.info(
            "Registered minidump_callstack tool for identifier=%s resolved=%s "
            "dmp_txt=%s dmp_json=%s callstack=%s registers_file=%s",
            identifier, resolved,
            dmp_txt_file if dmp_txt_file else None,
            callstack_file if callstack_file else None,
            registers_file if registers_file else None,
        )

    # Call configured AI provider with the constructed prompt
    # Register GitHub source-fetch tool for crash analysis so the LLM can
    # retrieve source code for impacted components it identifies.
    if has_impacted_components_file:
        tools.append(make_github_source_fetch_tool(
            identifier=identifier,
            source_base_path=base_incidents / "source",
        ))
        logger.info("Registered github_source_fetch tool for identifier=%s source_dir=%s",
                    identifier, base_incidents / "source")
    return tools
