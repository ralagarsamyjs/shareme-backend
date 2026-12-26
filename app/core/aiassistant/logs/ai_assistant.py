from typing import List, Optional, Dict, Any
import json
import re

from app.core.aiassistant.runner import run_ai
import logging
logger = logging.getLogger(__name__)

async def aiassistant_logs_find_right_attached_logs(
    issue_timestamp: str, 
    logs_out: List[str],
    device_mac: Optional[str] = None,
    image_name: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """
    Analyzes attached logs to find the right set of logs for the given issue timestamp.
    
    Args:
        issue_timestamp: The timestamp of the issue to analyze
        logs_out: List of log file information (dicts with file_name, downloaded_path, etc.)
        device_mac: MAC address of the device (optional)
        image_name: Image/firmware name (optional)
        
    Returns:
        Dictionary with the analysis result including the selected log file, or None if failed
    """
    # Extract metadata from log files for analysis
    # logs_out should be a list of dicts with file_name, downloaded_path, file_size, etc.
    log_metadata = []
    for log_info in logs_out:
        if isinstance(log_info, dict):
            # Extract filename and try to parse timestamp from it
            file_name = log_info.get('file_name', '')
            downloaded_path = log_info.get('downloaded_path', '')
            file_size = log_info.get('file_size', 0)
            
            # Try to extract timestamp and MAC from filename
            # Example: DCEC4F0AF12D_logs_1770740017528.tar.gz
            timestamp_match = re.search(r'(\d{13})', file_name)  # Unix timestamp in milliseconds
            mac_match = re.search(r'([0-9A-Fa-f]{12})', file_name)
            
            metadata = {
                'file_name': file_name,
                'downloaded_path': downloaded_path,
                'file_size': file_size,
                'extracted_timestamp': timestamp_match.group(1) if timestamp_match else None,
                'extracted_mac': mac_match.group(1) if mac_match else None
            }
            log_metadata.append(metadata)
        else:
            # If it's just a string path
            log_metadata.append({'file_path': str(log_info)})
    
    # Build context information
    context_info = f"Issue Timestamp: {issue_timestamp}"
    if device_mac:
        context_info += f"\nMAC Address: {device_mac}"
    if image_name:
        context_info += f"\nImage/Firmware: {image_name}"
    
    # Call Copilot CLI with the constructed prompt (now async)
    prompt = f"""Analyze the following log file metadata and find the right set of logs for the given issue.

    Context:
    {context_info}

    Available Log Files (metadata):
    {json.dumps(log_metadata, indent=2)}

    Your task:
    1. Compare the issue timestamp with the extracted timestamps from log filenames
       - Note: extracted_timestamp is in Unix milliseconds format (e.g., 1770740017528)
       - Convert or compare appropriately with the issue timestamp
    2. If MAC address is provided, check if extracted_mac matches
    3. Check file names for relevance to the issue
    4. Identify which log file is most relevant to the issue
    5. Return information about the selected log file
    
    Return ONLY valid JSON in this exact format:
    {{
        "selected_log_file": "full_downloaded_path_from_metadata",
        "confidence": "high|medium|low",
        "reason": "brief explanation of why this log was selected"
    }}
    
    Return ONLY the JSON, no markdown formatting, no code blocks, no additional text."""

    result = await run_ai(
        source_name="logs",
        account_name="rdkv-coverity",
        provider_name = "azure",
        model_name = "gpt-5.4-nano",
        system_prompt = prompt,
        user_prompt = prompt
    )
    if not result:
        logger.warning("No response from Copilot CLI")
        return None
    
    try:
        # Clean up the response - remove markdown code blocks if present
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
        
        # Parse JSON response
        parsed_result = json.loads(cleaned_result)
        
        # Validate expected structure
        if not isinstance(parsed_result, dict):
            logger.error("Invalid response: expected JSON object")
            return None
            
        return parsed_result
        
    except json.JSONDecodeError as e:
        logger.error("Failed to parse Copilot response as JSON: %s", e)
        logger.error("Raw response: %s", result)
        return None
    except Exception as e:
        logger.error("Error processing Copilot response: %s", e)
        return None
