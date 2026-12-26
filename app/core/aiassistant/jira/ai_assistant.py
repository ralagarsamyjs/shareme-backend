from typing import Optional, Dict, Any
import json
import re

from app.core.aiassistant.runner import run_ai

import logging
logger = logging.getLogger(__name__)

async def aiassistant_jira_description_format(description: str,comments: Optional[list] = None, attachments: Optional[list] = None,) -> Optional[Dict[str, Any]]:
    # This is a placeholder implementation. You can customize this function to analyze the CLI output and extract relevant information for analysis.
    # For example, you can use regular expressions to find specific patterns, or you can use natural language processing techniques to summarize the output.
    
    # For now, we will just return a placeholder result.

    # Call Copilot CLI with the constructed prompt (now async)
    comments = comments or []
    attachments = attachments or []

    comments_text = "\n".join(
        str(comment) for comment in comments
    )

    attachment_names = "\n".join(
        getattr(attachment, "filename", str(attachment))
        for attachment in attachments
    )
    prompt = f"""Analyze the following JIRA ticket and extract all structured information into a well-formatted JSON output.

    JIRA Ticket Description:
    {description}
    
    JIRA Ticket Comments:
    {comments_text}

    JIRA Ticket Attachments:
    {attachment_names}
    
    Your tasks are:

    1. Determine whether this JIRA ticket is a CRASH ticket or a NON-CRASH ticket.
    2. Extract all relevant structured information from the ticket.
    3. Extract crash-related information when present.
    4. Do not assume that every JIRA ticket is a crash.

    CRITICAL TICKET CLASSIFICATION:

    The output MUST contain these fields:

    - ticket_type: MUST be exactly either "crash" or "non_crash"
    - ticket_type_confidence: number between 0 and 1
    - ticket_type_reason: concise explanation of why the ticket was classified this way

    Classify the ticket as "crash" when the ticket contains clear evidence that a process, application, service, or system actually crashed or terminated abnormally.

    Examples of crash evidence include, but are not limited to:

    - Process/application crash
    - SIGSEGV
    - SIGABRT
    - SIGBUS
    - SIGILL
    - SIGFPE
    - segmentation fault
    - core dump
    - minidump
    - crash dump
    - stack trace caused by a process crash
    - WPE process crashed
    - application terminated unexpectedly
    - service/process crashed and restarted
    - backtrace/stack trace associated with an actual crash
    - crash followed by reboot/restart when the crash is identified as the cause

    IMPORTANT:
    - A crash ticket does NOT need to have a minidump attached.
    - If the ticket clearly describes a crash but the minidump is missing, classify it as "crash".
    - Do NOT classify a ticket as "non_crash" merely because no minidump is attached.
    - A mention of the word "crash" alone is not always sufficient. Determine whether the ticket actually describes a crash-related issue.
    - Distinguish an actual crash from generic statements such as "crash testing", "crash test", "crash scenario", or "prevent crash" when no actual crash occurred.
    - If the evidence is ambiguous, use the available description and surrounding context to make the best determination and lower the confidence accordingly.

    Classify the ticket as "non_crash" when the issue does not describe an actual process/application/system crash.

    Examples include:

    - Functional failures
    - UI/display issues
    - Performance problems
    - Configuration issues
    - Connectivity/network problems
    - Authentication failures
    - Incorrect behavior
    - Feature issues
    - Frequency/statistical analysis without an actual crash
    - Test failures without evidence of a crash
    - Reboot issues where no actual crash is identified
    - Logging/telemetry problems
    - Build/version issues without a crash
    - General investigation/tracking tickets without evidence of a crash

    IMPORTANT FOR MINIDUMP:
    Only crash tickets require minidump-related processing.

    If ticket_type is "crash":
    - Extract minidump information if present.
    - Extract minidump_filename if present.
    - Extract crash timestamp if available.
    - Extract stack trace information if present.
    - Extract crash-related logs if present.
    - If the ticket indicates a crash but does not provide a minidump, still classify it as "crash".
    - Do not invent missing crash information. Return null when information is not available.

    If ticket_type is "non_crash":
    - Do not infer or invent minidump information.
    - minidump and minidump_filename should be null unless the ticket explicitly contains such information.
    - Crash-specific fields should be null when there is no actual crash evidence.

    Extract and organize all available information from the description. Common fields to look for include, but are not limited to:

    - issue_summary or problem description
    - test_case: Test case name/identifier
    - test_characterization_steps: MUST BE AN OBJECT with title and steps array - DO NOT return as string
    - image_name: Build or image version
    - frequency: How often the issue occurs
    - crash_timestamp: Timestamp of the actual crash, if available
    - core_log_snippet: Relevant log excerpts
    - user_impact: Impact on users
    - stack_trace: Stack trace information
    - stack_trace_link: Link to stack trace
    - service_failed_logs: Failed services information
    - minidump: Minidump file references
    - minidump_filename: Minidump filename if present
    - logs_link: Links to log files
    - mac_address: MAC address if present
    - any other structured information present

    IMPORTANT FOR TIMESTAMPS:

    For crash tickets, look for the actual crash timestamp in:
    - Log entries
    - Filenames
    - Crash messages
    - Minidump filenames
    - Test descriptions
    - Any date/time references in the description

    For crash tickets:
    - crash_timestamp should represent the timestamp associated with the actual crash whenever it can be determined.
    - Do not confuse the JIRA ticket creation/update timestamp with the crash timestamp.
    - If the crash timestamp cannot be determined, return null.

    For non-crash tickets:
    - crash_timestamp MUST be null.
    - Do not extract or infer any crash timestamp.

    CRITICAL FOR test_characterization_steps:

    - This field MUST be a JSON object, NOT a string.
    - DO NOT concatenate steps into a single string.
    - Parse each numbered step (e.g., "1)", "2)", "3)") into separate array elements.
    - Extract the test title/name before the steps.
    - Each step object must have:
    {{"step": <number>, "message": "<step description>"}}

    Final format:

    {{
        "title": "Test Title",
        "steps": [
            {{"step": 1, "message": "..."}},
            {{"step": 2, "message": "..."}}
        ]
    }}

    Example:

    Input:
    "Reboot Test: 1) Load build 2) Perform reboot 3) Wait"

    Output:
    {{
        "title": "Reboot Test",
        "steps": [
            {{"step": 1, "message": "Load build"}},
            {{"step": 2, "message": "Perform reboot"}},
            {{"step": 3, "message": "Wait"}}
        ]
    }}

    OUTPUT REQUIREMENTS:

    Return ONLY valid JSON.

    Use snake_case for all field names.

    Do not return markdown.

    Do not return code blocks.

    Do not add explanations outside the JSON.

    Example output for a CRASH ticket:

    {{
        "ticket_type": "crash",
        "ticket_type_confidence": 0.95,
        "ticket_type_reason": "The ticket describes an actual process crash and contains crash-related evidence.",
        "issue_summary": "...",
        "test_case": "...",
        "test_characterization_steps": null,
        "image_name": "...",
        "frequency": "...",
        "crash_timestamp": "...",
        "mac_address": "...",
        "core_log_snippet": "...",
        "user_impact": "...",
        "stack_trace": "...",
        "stack_trace_link": "...",
        "service_failed_logs": "...",
        "minidump": "...",
        "minidump_filename": "...",
        "logs_link": "..."
    }}

    Example output for a NON-CRASH ticket:

    {{
        "ticket_type": "non_crash",
        "ticket_type_confidence": 0.92,
        "ticket_type_reason": "The ticket describes a functional issue and does not provide evidence of an actual process or system crash.",
        "issue_summary": "...",
        "test_case": "...",
        "test_characterization_steps": null,
        "image_name": "...",
        "frequency": "...",
        "crash_timestamp": null,
        "mac_address": "...",
        "core_log_snippet": "...",
        "user_impact": "...",
        "stack_trace": null,
        "stack_trace_link": null,
        "service_failed_logs": "...",
        "minidump": null,
        "minidump_filename": null,
        "logs_link": "..."
    }}
    """

    result = await run_ai(
        source_name = "jira",
        account_name="rdkv-coverity",
        provider_name = "azure",
        model_name = "gpt-5.4-nano",
        system_prompt = prompt,
        user_prompt = prompt
        )
    
    if not result:
        return None
    
    try:
        # Clean up potential markdown code blocks or extra formatting
        cleaned_result = result.strip()
        
        # Try to extract JSON from the response
        # Method 1: Remove markdown code blocks
        if "```json" in cleaned_result or "```" in cleaned_result:
            # Extract content between ```json and ``` or just ``` markers
            json_match = re.search(r'```(?:json)?\s*\n(.*?)\n```', cleaned_result, re.DOTALL)
            if json_match:
                cleaned_result = json_match.group(1).strip()
        
        # Method 2: If no code blocks, try to find JSON object directly
        # Look for content between { and } that appears to be JSON
        if not cleaned_result.startswith('{'):
            json_match = re.search(r'(\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})', cleaned_result, re.DOTALL)
            if json_match:
                cleaned_result = json_match.group(1).strip()
        
        # Parse JSON string into dict
        parsed_json = json.loads(cleaned_result)
        return parsed_json
        
    except json.JSONDecodeError as e:
        logger.error("Failed to parse JSON from Copilot CLI result: %s", e)
        logger.error("Raw result: %s", result)
        return None
