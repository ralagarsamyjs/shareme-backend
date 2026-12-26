from dataclasses import dataclass
from typing import Optional
from pathlib import Path
from datetime import datetime, timezone
import asyncio
import json
import re

from app.core.aiassistant.gateway import gateway_model_supports_tools
from click import prompt

from app.config import get_settings

from app.core.aiassistant.prompts import (
    aiassistant_get_system_prompt,
    aiassistant_get_user_prompt,
    aiassistant_get_tools_prompt
)

from app.core.aiassistant.utils import (
    aiassistant_utils_get_tools,
    aiassistant_utils_calculate_token_usage,
)

from app.core.aiassistant.runner import run_ai, run_ai_with_tools
from app.utils.incident_paths import resolve_identifier_path


import logging
logger = logging.getLogger(__name__)


def sanitize_for_filename(s: str) -> str:
    """Replace filesystem-unsafe characters with hyphens for use in filenames."""
    return re.sub(r'[^\w\-]', '-', s).strip('-')

def aiassistant_resolve_minidump_txt(base_incidents: Path) -> dict:
    """Resolve minidump artifacts from minidumps/dumps only.

    Expected directory layout under ``minidumps/dumps/``::

          <name>.txt            ← raw (unresolved) callstack text
          <name>.json           ← crash metadata JSON
          <name>.dmp.tgz        ← minidump archive (ignored)
          callstack/            ← present only when callstack is resolved
            <name>.stack.txt    ← resolved callstack (same base name)
          <name>.json           ← impacted components (dumps/<name>.json)

    Resolution rules:
    - ``dmp_txt_file``  : first ``.txt`` file directly inside ``dumps/``
    - ``dmp_json_file`` : first ``.json`` file directly inside ``dumps/``
    - ``callstack_file``: first ``*.stack.txt`` inside ``dumps/callstack/``
      (only present when the callstack has been symbolicated/resolved)
    - ``callstack_path``: ``dumps/callstack/`` directory when it exists,
    - ``impacted_components``: the ``.json`` file directly inside ``dumps/`` 
        that contains impacted components information,
      otherwise ``None``

    Returns:
        dict with keys: callstack_file, callstack_path, dmp_txt_file,
        dmp_json_file, dumps_path, impacted_components
    """
    dumps_path = base_incidents / "minidumps" / "dumps"

    callstack_file = None
    registers_file = None
    callstack_path = None
    dmp_txt_file = None
    dmp_json_file = None

    if not (dumps_path.exists() and dumps_path.is_dir()):
        return {
            "callstack_file": None,
            "registers_file": None,
            "pre_resolved_callstack_file": None,
            "callstack_path": None,
            "dmp_txt_file": None,
            "dmp_json_file": None,
            "dumps_path": dumps_path,
            "impacted_components_file": None,
        }

    # Scan dumps/ directly for the raw .txt and .json artifacts.
    # Files in subdirectories (e.g. callstack/) are handled separately below.
    for p in sorted(dumps_path.iterdir()):
        if not p.is_file():
            continue
        suffix = p.suffix.lower()
        if suffix == ".txt" and dmp_txt_file is None:
            dmp_txt_file = p
        elif suffix == ".json" and dmp_json_file is None:
            dmp_json_file = p

    # Check for a resolved callstack in the dedicated callstack/ subfolder.
    # The resolved file follows the pattern  <name>.stack.txt.
    callstack_dir = dumps_path / "callstacks"
    pre_resolved_callstack_file = None
    if callstack_dir.exists() and callstack_dir.is_dir():
        for p in sorted(callstack_dir.iterdir()):
            if p.is_file() and p.name.lower().endswith(".stack.txt"):
                callstack_file = p
                callstack_path = callstack_dir
            if p.is_file() and p.name.lower().endswith(".registers.txt"):
                registers_file = p
                callstack_path = callstack_dir
            if p.is_file() and p.name.lower().endswith(".pre_resolved.callstack.txt"):
                pre_resolved_callstack_file = p
                callstack_path = callstack_dir
                logger.info("Found pre-resolved callstack file: %s", p.name)
    
    # Check for a impacted_components.json file in dumps directory 
    # file is impacted_components.json and contains a list of suspected 
    # impacted components based on minidump analysis. This is generated b
    # y the minidump processing pipeline and can be used as additional evidence 
    # for component impact in the incident analysis.
    impacted_components_file = dumps_path / "impacted_components.json"
    if not impacted_components_file.exists() or not impacted_components_file.is_file():
        impacted_components_file = None

    return {
        "callstack_file": callstack_file,
        "registers_file": registers_file,
        "pre_resolved_callstack_file": pre_resolved_callstack_file,
        "callstack_path": callstack_path,
        "dmp_txt_file": dmp_txt_file,
        "dmp_json_file": dmp_json_file,
        "dumps_path": dumps_path,
        "impacted_components_file": impacted_components_file,
    }

async def aiassistant_create_prompt(
        identifier: str,
        owner_identifier: str,
        mode: str, 
        component_name=None, 
        is_model_tools_capable=False,
        prompt_name: str | None = None
)->dict:
    config = PortalConfig.from_settings()
    if not config.fingerprint_path:
        raise ValueError("AIASSISTANT_FINGERPRINT_PATH is not configured")
    base_incidents = resolve_identifier_path(
        config.fingerprint_path,
        identifier,
        owner_identifier,
    )
    if not base_incidents.exists():
        raise FileNotFoundError(
            f"Incident folder for ticket {identifier} not found "
            f"(owner={owner_identifier!r}, searched {config.fingerprint_path})."
        )
    logger.info("Processing incident request for ticket %s in mode %s prompt_name=%s component_name=%s", identifier, mode, prompt_name, component_name)

    # Step 1: Find required files from jira directory
    jira_path = base_incidents / "jira"
    jira_summary_file = "summary.json"
    jira_steps_file = "steps_to_reproduce.json"
    jira_comments_file = "comments.json"

    has_jira_summary = False
    has_jira_steps = False
    has_jira_comments = False

    # Step 2: Find required files from logs directory
    logs_path = base_incidents / "logs"
    timebound_file = "timebound.json"
    events_file = f"events_{identifier}.json"

    has_time_bounds = False
    has_events_file = False

    # Step 3: For crash analysis, resolve minidump artifacts
    callstack_file = None
    registers_file = None
    pre_resolved_callstack_file = None
    callstack_path = None
    dmp_txt_file = None
    dumps_path = None
    impacted_components_file = None
    if mode == "crash":
        minidumps_details = aiassistant_resolve_minidump_txt(base_incidents)
        callstack_file = minidumps_details["callstack_file"]
        registers_file = minidumps_details["registers_file"]
        pre_resolved_callstack_file = minidumps_details["pre_resolved_callstack_file"]
        callstack_path = minidumps_details["callstack_path"]
        dmp_txt_file = minidumps_details["dmp_txt_file"]
        dumps_path = minidumps_details["dumps_path"]
        impacted_components_file = minidumps_details["impacted_components_file"]

    has_minidump_artifacts = False
    has_callstack_file = False
    has_registers_file = False
    has_dmp_txt_file = False
    has_impacted_components_file = False

    missing = []
    for f in [jira_steps_file, jira_summary_file, jira_comments_file]:
        if f == jira_steps_file:
            file_fullpath = jira_path / f
            if file_fullpath.exists():
                has_jira_steps = True
            else:
                has_jira_steps = False
                missing.append(f"Missing {f} under {jira_path}")
        if f == jira_summary_file:
            file_fullpath = jira_path / f
            if file_fullpath.exists():
                has_jira_summary = True
            else:
                has_jira_summary = False
                missing.append(f"Missing {f} under {jira_path}")
        if f == jira_comments_file:
            file_fullpath = jira_path / f
            if file_fullpath.exists():
                has_jira_comments = True
            else:
                has_jira_comments = False
                missing.append(f"Missing {f} under {jira_path}")              
    
    for f in [timebound_file, events_file]:
        if f == timebound_file:
            file_fullpath = logs_path / f
            if file_fullpath.exists():
                has_time_bounds = True
            else:
                has_time_bounds = False
                missing.append(f"Missing {f} under {logs_path}")

        if f == events_file:
            file_fullpath = logs_path / f
            if file_fullpath.exists():
                has_events_file = True
            else:
                missing.append(f"Missing {f} under {logs_path}")
                has_events_file = False

    if mode == "crash":
        if callstack_file is not None and callstack_file.exists():
            has_callstack_file = True
            has_minidump_artifacts = True
        else:
            has_callstack_file = False
            missing.append(
                f"Missing minidump callstack_file (.stack.txt) under {base_incidents / 'minidumps/dumps/callstacks'}"
            )

        if registers_file is not None and registers_file.exists():
            has_registers_file = True
            has_minidump_artifacts = True
        else:
            has_registers_file = False
            missing.append(
                f"Missing minidump registers_file (.registers.txt) under {base_incidents / 'minidumps/dumps/callstacks'}"
            )
        
        if dmp_txt_file is not None and dmp_txt_file.exists():
            has_dmp_txt_file = True
            has_minidump_artifacts = True
        else:
            has_dmp_txt_file = False
            missing.append(
                f"Missing minidump dmp_txt_file (.dmp.txt) under {base_incidents / 'minidumps/dumps/dmp_txt'}"
            )
        
        if impacted_components_file is not None and impacted_components_file.exists():
            has_impacted_components_file = True
            has_minidump_artifacts = True
        else:
            has_impacted_components_file = False
            missing.append(
                f"Missing minidump impacted_components_file (.json) under {base_incidents / 'minidumps/dumps/impacted_components'}"
            )
    if missing:
        logger.warning("Missing required files: %s", missing)


    # ── System message: permanent persona + output rules + JSON schema guardrails based on analysis mode
    system_prompt = await aiassistant_get_system_prompt(
        owner_identifier,
        component_name,
        has_events_file, 
        has_time_bounds, 
        has_minidump_artifacts,
        has_impacted_components_file,
        prompt_name,
        mode
    )

    # ── Crash metadata (written by the UI after DMP processing) ─────────────
    crash_metadata: dict = {}
    if mode == "crash":
        crash_metadata_file = base_incidents / "crash_metadata.json"
        if crash_metadata_file.exists():
            try:
                parsed = json.loads(crash_metadata_file.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    crash_metadata = parsed
                    logger.info("Loaded crash_metadata.json for identifier %s", identifier)
                else:
                    logger.warning("crash_metadata.json for %s is not a dict (got %s); ignoring", identifier, type(parsed).__name__)
            except Exception as meta_err:
                logger.warning("Could not read crash_metadata.json: %s", meta_err)

    # ── human-readable: context bullets + prompt inputs list
    # Run in a thread pool to avoid blocking the asyncio event loop with
    # synchronous file I/O while other requests (login/logout) can be served.
    user_prompt = await asyncio.to_thread(
        aiassistant_get_user_prompt,
        has_jira_summary, jira_summary_file,
        has_jira_steps, jira_steps_file,
        has_jira_comments, jira_comments_file, jira_path,
        has_time_bounds, timebound_file, logs_path,
        crash_metadata,
    )

    # if model is NOT tools-capable, we include the raw content of logs and minidump artifacts
    # directly in the prompt inputs to ensure the model has access to all available evidence for analysis.
    # We also provide explicit instructions on how to use that evidence to correlate with timeline events
    # and identify active modules/components during the failure window.
    # Run in a thread pool: this function performs heavy blocking I/O (large events JSON, file reads,
    # ChromaDB queries, and embedding HTTP calls) that would stall the event loop if called directly.
    tools_prompt = await asyncio.to_thread(
        aiassistant_get_tools_prompt,
        identifier, owner_identifier,
        is_model_tools_capable,
        has_events_file, events_file,
        has_time_bounds, timebound_file,
        has_minidump_artifacts, dmp_txt_file, callstack_file, registers_file, callstack_path,
        has_impacted_components_file, impacted_components_file,
        logs_path, dumps_path,
        pre_resolved_callstack_file,
    )


    user_prompt = user_prompt + "\n\n" + tools_prompt
    user_prompt += "\nBEGIN JSON:"
    # Write prompt files to the incident folder for debugging
    prompt_md_path = base_incidents / "prompt.md"
    system_prompt_md_path = base_incidents / "systemprompt.md"
    user_prompt_md_path = base_incidents / "userprompt.md"
    try:
        await asyncio.to_thread(
            prompt_md_path.write_text,
            system_prompt + user_prompt,
            encoding="utf-8",
        )
        await asyncio.to_thread(
            system_prompt_md_path.write_text,
            system_prompt,
            encoding="utf-8",
        )
        await asyncio.to_thread(
            user_prompt_md_path.write_text,
            user_prompt,
            encoding="utf-8",
        )
    except OSError as e:
        logger.warning("Failed to write prompt file(s) under '%s': %s", base_incidents, e)

    tools = []
    if is_model_tools_capable:
        # if model supprots tools, the logs and minidump content will be fetched by tools 
        # and included in the conversation as tool outputs, so we do NOT include the raw content 
        # in the prompt inputs to avoid redundancy and potential token overload. Instead, 
        # we include descriptions of the types of evidence that should be extracted from those artifacts 
        # and explicitly instruct the model to use the tool-fetched content as primary evidence for analysis.
        # Build tools scoped to this request
        tools = aiassistant_utils_get_tools(
            identifier=identifier,
            has_time_bounds=has_time_bounds,
            has_events_file=has_events_file,
            has_minidump_artifacts=has_minidump_artifacts,
            dumps_path=dumps_path,
            dmp_txt_file=dmp_txt_file,
            callstack_file=callstack_file,
            registers_file=registers_file,
            callstack_path=callstack_path,
            has_impacted_components_file=has_impacted_components_file,
            events_file=events_file,
            logs_path=logs_path,
            owner_identifier=owner_identifier,
            base_incidents=base_incidents,
        )

    return {
        "system_prompt": system_prompt,
        "user_prompt": user_prompt,
        "tools": tools,
    }


def aiassistant_calculate_prompt_tokens(
        prompt:str,
        model_name:str = "llama3.1:8B"
)->int:
    propmt_tokens = aiassistant_utils_calculate_token_usage(prompt, model_name)
    logger.info("Estimated token usage for prompt: %d tokens", propmt_tokens)
    return propmt_tokens


async def process_incident_request(
                        identifier, 
                        owner_identifier,
                        mode,
                        account_name:str,
                        model_name:str, 
                        provider_name:str,
                        component_name=None, 
                        is_model_tools_capable=False,
                        prompt_name: str | None = None
                        ):
    """
    Step1: Find the request from front end with ticket ID, Mode
    {bootup or crash}, Crashed component name (if mode provided as crash),
    and component tag which is consumed in that build.
    Step2: Find the folder inside incidents named as ticket ID.
    Step3: Ensure the timeline_events.json inside logs/events folder,
    minidump callstack .txt for crash analysis inside rootfs/minidump
    or minidumps folder,
    Jira details (summary.txt, steps.txt and comments.txt) inside
    Jira folder.
    Step4: Generate the prompt with all those (logevents, minidump,
    Jira details and cloned src code baseline path) inputs and get
    summary response.
    """
    config = PortalConfig.from_settings()
    if not config.fingerprint_path:
        raise ValueError("AIASSISTANT_FINGERPRINT_PATH is not configured")
    base_incidents = resolve_identifier_path(
        config.fingerprint_path,
        identifier,
        owner_identifier,
    )
    if not base_incidents.exists():
        raise FileNotFoundError(
            f"Incident folder for ticket {identifier} not found "
            f"(owner={owner_identifier!r}, searched {config.fingerprint_path})."
        )
    logger.info("Processing incident request for ticket %s in mode %s prompt_name=%s component_name=%s", identifier, mode, prompt_name, component_name)

    system_prompt_md_path = base_incidents / "systemprompt.md"
    user_prompt_md_path = base_incidents / "userprompt.md"

    if account_name.strip().lower() == "rdk-llm-gateway":
        is_model_tools_capable = await gateway_model_supports_tools(owner_identifier, model_name)

    if system_prompt_md_path.exists() and user_prompt_md_path.exists():
        logger.info("Re-using cached prompts from disk for ticket %s", identifier)
        system_prompt = system_prompt_md_path.read_text(encoding="utf-8")
        user_prompt = user_prompt_md_path.read_text(encoding="utf-8")

        # Tools are Python objects (path closures) — not serialisable to disk.
        # Rebuild them from the already-resolved minidump paths when needed.
        tools = []

        logs_path = base_incidents / "logs"
        events_file = f"events_{identifier}.json"

        has_events_file = (logs_path / events_file).exists()
        has_time_bounds = (logs_path / "timebound.json").exists()

        if is_model_tools_capable:
            if mode == "crash":
                minidumps_details = aiassistant_resolve_minidump_txt(base_incidents)

                has_minidump_artifacts = any([
                    minidumps_details["callstack_file"],
                    minidumps_details["dmp_txt_file"],
                    minidumps_details["registers_file"],
                ])

                has_impacted_components_file = (
                    minidumps_details["impacted_components_file"] is not None
                )
            else:
                # Non-crash analysis must not access minidump artifacts.
                minidumps_details = {
                    "callstack_file": None,
                    "dmp_txt_file": None,
                    "registers_file": None,
                    "callstack_path": None,
                    "impacted_components_file": None,
                    "dumps_path": None,
                }

                has_minidump_artifacts = False
                has_impacted_components_file = False

            tools = aiassistant_utils_get_tools(
                identifier=identifier,
                has_time_bounds=has_time_bounds,
                has_events_file=has_events_file,
                has_minidump_artifacts=has_minidump_artifacts,
                dumps_path=minidumps_details["dumps_path"],
                dmp_txt_file=minidumps_details["dmp_txt_file"],
                callstack_file=minidumps_details["callstack_file"],
                registers_file=minidumps_details["registers_file"],
                callstack_path=minidumps_details["callstack_path"],
                has_impacted_components_file=has_impacted_components_file,
                events_file=events_file,
                logs_path=logs_path,
                owner_identifier=owner_identifier,
                base_incidents=base_incidents,
            )
    else:
        prompt_details = await aiassistant_create_prompt(
            identifier=identifier,
            owner_identifier=owner_identifier,
            mode=mode,
            component_name=component_name,
            is_model_tools_capable=is_model_tools_capable,
            prompt_name=prompt_name
        )

        if not prompt_details:
            return json.dumps({
                "summary": "Failed to create prompt for AI analysis. Please check incident files and configuration.",
                "suggestions": [
                    "Verify incident folder contains required files (jira, logs, minidumps)",
                    "Check server logs for errors during prompt creation",
                    "Ensure AIASSISTANT_FINGERPRINT_PATH is configured correctly"
                ]
            }, indent=2, ensure_ascii=False)

        system_prompt = prompt_details["system_prompt"]
        user_prompt = prompt_details["user_prompt"]
        tools = prompt_details["tools"]

    if is_model_tools_capable == False:
        logger.info("calling run_ai() without tools: provider_name=%s, model=%s", provider_name, model_name)
        result = await run_ai(
            account_name=account_name,
            provider_name=provider_name, 
            model_name=model_name, 
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            owner_identifier=owner_identifier,
        )
    else:
        logger.info("calling run_ai_with_tools(): provider_name=%s, model=%s, tools=%s", provider_name, model_name, [t.name for t in tools])
        result = await run_ai_with_tools(
            account_name=account_name,
            provider_name=provider_name, 
            model_name=model_name, 
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            tools=tools,
            owner_identifier=owner_identifier,
        )

    # Format: analysis_{provider}_{model}_{YYYYMMDD-HHMMSS}.md
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    safe_provider = sanitize_for_filename(provider_name)
    safe_model = sanitize_for_filename(model_name)
    analysis_filename = f"analysis_{safe_provider}_{safe_model}_{timestamp}.md"
    analysis_md_path = base_incidents / analysis_filename

    analysis_write_ok = True
    try:
        with open(analysis_md_path, 'w', encoding='utf-8') as f:
            if result:
                f.write(result)
            else:
                f.write("No response from AI provider.")
                return json.dumps({
                    "summary": "No response from AI provider. Please check if it's installed and authenticated.",
                    "suggestions": [
                        "Ensure AI provider is installed and configured correctly",
                        "Ensure you are authenticated with the AI provider",
                        "Re-run the analysis after resolving AI provider issues"
                    ]
                }, indent=2, ensure_ascii=False)
    except OSError as e:
        logger.error("Failed to write analysis file '%s': %s", analysis_md_path, e)
        analysis_write_ok = False
    
    if not analysis_write_ok:
        # Fall back to returning basic information without parsed or HTML report data
        return json.dumps({
            "summary": "Analysis could not be saved to disk due to a file write error.",
            "suggestions": [
                "Check server logs for file write errors",
                "Ensure the server has write permissions to the incidents directory",
                "Re-run the analysis after resolving disk issues"
            ]
        }, indent=2, ensure_ascii=False)
    
    # Parse the analysis
    try:
        parsed_data = parse_analysis_md(analysis_md_path)
    except Exception as e:
        logger.error("Error parsing analysis: %s", e)
        # Return fallback response as JSON text
        parsed_data = json.dumps({
            "summary": "Failed to parse AI provider response. Please check the analysis.md file.",
            "suggestions": [
                "Verify AI provider completed successfully",
                "Check if output was truncated",
                "Re-run the analysis if needed"
            ]
        }, indent=2, ensure_ascii=False)
        
    try:
        parsed_obj = json.loads(parsed_data)
        parsed_obj["analysis_file"] = analysis_filename
        parsed_data = json.dumps(parsed_obj, indent=2, ensure_ascii=False)
    except (json.JSONDecodeError, TypeError, AttributeError):
        pass  # parsed_data may already be a fallback string — leave it as-is

    # Return extracted JSON text from analysis file (fenced or raw)
    return parsed_data


# Parse analysis.md and extract JSON response
def parse_analysis_md(analysis_md_path):
    """
    Extract JSON response from analysis.md and return original JSON text.

    Supported formats:
    1) JSON inside a ```json fenced block
    2) JSON inside a generic ``` fenced block
    3) Raw JSON object as full file content
    4) First valid balanced JSON object embedded in mixed text
    """
    import json
    import re

    def _try_parse_json(text: str):
        text = text.strip()
        if not text:
            return None
        try:
            json.loads(text)
            return text
        except json.JSONDecodeError:
            return None

    def _extract_balanced_json_object(text: str):
        in_string = False
        escaped = False
        depth = 0
        start_idx = None

        for idx, ch in enumerate(text):
            if in_string:
                if escaped:
                    escaped = False
                elif ch == '\\':
                    escaped = True
                elif ch == '"':
                    in_string = False
                continue

            if ch == '"':
                in_string = True
                continue

            if ch == '{':
                if depth == 0:
                    start_idx = idx
                depth += 1
            elif ch == '}':
                if depth > 0:
                    depth -= 1
                    if depth == 0 and start_idx is not None:
                        candidate = text[start_idx:idx + 1]
                        parsed = _try_parse_json(candidate)
                        if parsed is not None:
                            return parsed

        return None
    
    with open(analysis_md_path, 'r', encoding='utf-8') as f:
        content = f.read().lstrip('\ufeff')

    # Method 1: Try each ```json fenced block
    for match in re.finditer(r'```\s*json\s*\n(.*?)\n```', content, re.DOTALL | re.IGNORECASE):
        parsed = _try_parse_json(match.group(1))
        if parsed is not None:
            return parsed

    # Method 2: Try each generic fenced block
    for match in re.finditer(r'```\s*\n(.*?)\n```', content, re.DOTALL):
        parsed = _try_parse_json(match.group(1))
        if parsed is not None:
            return parsed

    # Method 3: Try raw content directly
    parsed_raw = _try_parse_json(content)
    if parsed_raw is not None:
        return parsed_raw

    # Method 4: Extract first valid balanced JSON object from mixed text
    extracted = _extract_balanced_json_object(content)
    if extracted is not None:
        return extracted

    # Method 5: Repair malformed JSON (e.g. model emitted `"key": value` inside an array)
    start, end = content.find('{'), content.rfind('}')
    if start != -1 and end > start:
        try:
            from json_repair import repair_json
            repaired = repair_json(content[start:end + 1])
            repaired_obj = json.loads(repaired)
            if isinstance(repaired_obj, dict) and repaired_obj:
                logger.warning("analysis file contained malformed JSON; used json_repair")
                return repaired
        except Exception as exc:
            logger.warning("json_repair failed: %s", exc)

    raise ValueError(
        "Could not parse valid JSON from analysis.md in fenced, raw, or embedded-object formats."
    )


@dataclass
class PortalConfig:
    # Configuration for Portal API access
    fingerprint_path: Optional[str] = None

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            fingerprint_path=str(settings.aiassistant_identifier_path).rstrip("/"),
        )

    def validate(self) -> None:
        if not self.fingerprint_path:
            raise ValueError("AIASSISTANT_FINGERPRINT_PATH is required")
