from pathlib import Path
from pydantic import BaseModel, Field, field_validator
from typing import Optional, Dict, List, Any
import re
from datetime import datetime, timezone


MAC_REGEX = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

# Accepts colon or hyphen separated, upper/lowercase
MAC_REGEX = re.compile(r"^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$")
MAC_NO_SEP = re.compile(r'^[0-9A-Fa-f]{12}$')
MAC_COLON  = re.compile(r'^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$')
MAC_DASH   = re.compile(r'^[0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5}$')
MAC_DOT    = re.compile(r'^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}$')  

def normalize_mac(mac: str) -> str:
    """
    Normalize to canonical uppercase AABBCCDDEEFF.
    Supports: AA:BB:..., AA-BB-..., AABBCC..., aabbcc..., aabb.ccdd.eeff
    """
    s = mac.strip()
    if MAC_COLON.fullmatch(s):
        parts = s.split(':')
    elif MAC_DASH.fullmatch(s):
        parts = s.split('-')
    elif MAC_NO_SEP.fullmatch(s):
        parts = [s[i:i+2] for i in range(0, 12, 2)]
    elif MAC_DOT.fullmatch(s):
        compact = s.replace('.', '')
        parts = [compact[i:i+2] for i in range(0, 12, 2)]
    else:
        raise ValueError("Invalid MAC address format")

    return ''.join(p.upper() for p in parts)



class minidumpListDumpsQuery(BaseModel):
    mac: str = Field(..., description="MAC address in any common format; normalized to AABBCCDDEEFF", min_length=1)
    startDateTime: datetime = Field(..., description="ISO 8601 string or datetime (e.g., 2026-01-20%2006:04)")
    endDateTime: datetime = Field(..., description="ISO 8601 string or datetime (e.g., 2026-01-21%2006:04)")

    @field_validator("mac", mode="before")
    @classmethod
    def validate_mac(cls, v: str) -> str:
        if not isinstance(v, str):
            raise ValueError("MAC must be a string")
        v = normalize_mac(v)
        if not MAC_NO_SEP.fullmatch(v):
            raise ValueError("Invalid MAC format. Expected AABBCCDDEEFF")
        return v
    
    @field_validator("startDateTime", "endDateTime", mode="before")
    @classmethod
    def parse_to_aware_utc(cls, v):
        """
        Accepts:
          - ISO string: '2026-01-20 06:04' or '2026-01-20T06:04' or '...:00Z' or with offset
          - datetime (naive or aware)
        Normalizes to aware UTC datetime.
        """
        if isinstance(v, str):
            s = v.strip().replace(" ", "T")
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            # Add seconds if missing (YYYY-MM-DDTHH:MM)
            if len(s) == 16:
                s += ":00"
            try:
                dt = datetime.fromisoformat(s)
            except Exception as e:
                raise ValueError(f"Invalid ISO 8601 datetime: {v!r} ({e})")
        elif isinstance(v, datetime):
            dt = v
        else:
            raise ValueError("Must be ISO 8601 string or datetime")

        # Make timezone-aware and convert to UTC
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt

    @field_validator("endDateTime")
    @classmethod
    def ensure_end_after_start(cls, end: datetime, info):
        start = info.data.get("startDateTime")
        if isinstance(start, datetime) and end < start:
            raise ValueError("endDateTime must be after or equal to startDateTime")
        return end
    

class minidumpListDumpsResponse(BaseModel):
    status: str
    message: str
    items: List[Dict[str, Any]]


class minidumpDownloadDumpsQuery(BaseModel):
    identifier: str = Field(..., description="Image fingerprint (e.g., '88607778')", examples=["88607778"])
    dmp_txt_url: str = Field(..., description="URL of the analyzed minidump text file (e.g., 'https://example.com/minidump.txt')")
    dmp_json_url:str = Field(..., description="URL of the analyzed minidump JSON file (e.g., 'https://example.com/minidump.json')")
    dmp_tar_url: str = Field(..., description="URL of the minidump tar.gz file (e.g., 'https://example.com/crash.tar.gz')")

class minidumpDownloadDumpsResponse(BaseModel):
    status: str = Field(..., description="Status of the events generation task", examples=["pending", "progress", "success", "failed"])
    message: str = Field(..., description="Additional message about the download result")
    identifier: str = Field(..., description="Image fingerprint (e.g., '88607778')", examples=["88607778"])
    dmp_txt_file: Optional[str] = Field(None, description="Name of the downloaded minidump text file", examples=["minidump.txt"])
    dmp_json_file: Optional[str] = Field(None, description="Name of the downloaded minidump JSON file", examples=["minidump.json"])
    dmp_tar_file: Optional[str] = Field(None, description="Name of the downloaded minidump tar.gz file", examples=["crash.dmp.tgz"])
    dumps_path: Optional[Path] = Field(None, description="Directory containing all the downloaded dump files", examples=["/path/to/dumps"])


class minidumpUploadDumpsQuery(BaseModel):
    identifier: str = Field(..., description="Image fingerprint (e.g., '88607778')", examples=["88607778"])
    dump_id: Optional[str] = Field(None, description="Optional dump identifier for grouping related dumps", examples=["dump123"])
    filename: str = Field(..., description="Name of the file to upload", examples=["minidump.dmp"])
    mime: str = Field(..., description="MIME type of the file", examples=["application/octet-stream"])
    content: bytes = Field(..., description="Base64-encoded content of the file")
    metadata: Optional[Dict[str, Any]] = Field(None, description="Additional metadata about the file")

class minidumpUploadDumpsResponse(BaseModel):
    status: str = Field(..., description="Status of the events generation task", examples=["pending", "progress", "success", "failed"])
    message: Optional[str] = Field(None, description="Additional message about the upload result")
    file_url: Optional[str] = Field(None, description="URL where the uploaded file can be accessed")


class minidumpGenerateSymbolsQuery(BaseModel):
    identifier: str = Field(..., description="identifier could be a fingerprint (e.g., '88607778')", examples=["88607778"])
    rootfs_file: str = Field(..., description="Name of the rootfs file (e.g., 'rootfs.img')")
    rootfs_path: Path = Field(..., description="Path to the rootfs directory (e.g., '/path/to/rootfs')")


class minidumpGenerateSymbolsResponse(BaseModel):
    status: str = Field(..., description="Status of the symbol generation", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the symbol generation", examples=["Symbol generation completed successfully"])
    symbols_path: Path = Field(..., description="Path to the generated symbols directory", examples=["/path/to/symbols-debug.sym"])


class minidumpResolveSymbolsQuery(BaseModel):
    identifier: str = Field(..., description="identifier could be a fingerprint (e.g., '88607778')", examples=["88607778"])
    symbols_path: Path = Field(..., description="Path to the symbols directory (e.g., '/path/to/symbols-debug.sym')")


class minidumpResolveSymbolsResponse(BaseModel):
    status: str = Field(..., description="Status of the symbol resolution", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the symbol resolution", examples=["Symbol resolution completed successfully"])
    dmp_file: Optional[str] = Field(default=None, description="Name of the resolved minidump file")
    stack_file: Optional[str] = Field(default=None, description="Path to the resolved minidump file")
    stack_path: Optional[Path] = Field(default=None, description="Directory containing the resolvedminidump file")
    callstack: List[str] = Field(default_factory=list, description="Callstack of the crashed thread after symbol resolution")
    error: Optional[str] = Field(default=None, description="Error encountered during symbol resolution")

class minidumpImpactedComponentsQuery(BaseModel):
    identifier: str = Field(..., description="identifier could be a fingerprint (e.g., '88607778')", examples=["88607778"])

class minidumpImpactedComponentsResponse(BaseModel):
    status: str = Field(..., description="Status of the impacted source retrieval", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the impacted source retrieval", examples=["Impacted sources retrieved successfully"])
    components: List[str] = Field(...,description="list of impacted components",examples=[{"appsserviced"}])
    components_file: Optional[str] = Field(default=None,description="Filename of the persisted JSON report (relative to the server-side dumps directory, not a client-accessible path)",examples=["impacted_components.json"])
    error: Optional[str] = Field(default=None, description="Error encountered during impacted source retrieval")

class minidumpGeneratePromptsQuery(BaseModel):
    identifier: str = Field(..., description="identifier could be a fingerprint (e.g., '88607778')", examples=["88607778"])
    mode: str = Field(..., description="Mode of prompt generation (e.g., 'crash', 'performance')", examples=["crash"])
    component_name: Optional[str] = Field(None, description="Name of the impacted component to focus on (e.g., 'appsserviced')", examples=["appsserviced"])
    llm_provider: str = Field(..., description="LLM provider to use for prompt generation", examples=["openai"])
    llm_model: str = Field(..., description="LLM model to use for prompt generation", examples=["gpt-4"])
    prompt_name: Optional[str] = Field(None, description="Name of the prompt to use for generation", examples=["default_prompt"])

class minidumpGeneratePromptsResponse(BaseModel):
    status: str = Field(..., description="Status of the prompt generation", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the prompt generation", examples=["Prompts generated successfully"])
    system_prompt: str = Field(..., description="Generated system prompt for the AI assistant")
    user_prompt: str = Field(..., description="Generated user prompt for the AI assistant")
    tokens: str = Field(..., description="Number of tokens in the generated prompts (as string to avoid JSON serialization issues with large numbers)")


class minidumpUpdatePromptsQuery(BaseModel):
    identifier: str = Field(..., description="identifier could be a fingerprint (e.g., '88607778')", examples=["88607778"])
    system_prompt: str = Field(..., description="Updated system prompt for the AI assistant")
    user_prompt: str = Field(..., description="Updated user prompt for the AI assistant")

class minidumpUpdatePromptsResponse(BaseModel):
    status: str = Field(..., description="Status of the prompt update", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the prompt update", examples=["Prompts updated successfully"])
    system_prompt: str = Field(..., description="Updated system prompt for the AI assistant")
    user_prompt: str = Field(..., description="Updated user prompt for the AI assistant")
    tokens: str = Field(..., description="Number of tokens in the updated prompts (as string to avoid JSON serialization issues with large numbers)")


class minidumpStackwalkDmpQuery(BaseModel):
    identifier: str = Field(..., description="Unique identifier for the dump set (e.g. fingerprint)", examples=["88607778"])


class minidumpStackwalkDmpResponse(BaseModel):
    status: str = Field(..., description="Status of the stackwalk operation", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the stackwalk result")
    txt_content: Optional[str] = Field(None, description="Human-readable stackwalk output (contents of the generated .txt file)")
    txt_filename: Optional[str] = Field(None, description="Filename of the generated stackwalk text file")
    symbols_resolved: Optional[bool] = Field(None, description="Whether symbols are resolved in the callstack (True = resolved, False = needs symbols)")
    error: Optional[str] = Field(None, description="Error message if the stackwalk operation failed")


class minidumpPreResolvedCallstackQuery(BaseModel):
    identifier: str = Field(..., description="Image fingerprint (e.g., '88607778')", examples=["88607778"])

class minidumpPreResolvedCallstackResponse(BaseModel):
    status: str = Field(..., description="Status of the operation", examples=["success", "skipped", "failed"])
    message: str = Field(..., description="Additional information about the result")
    pre_resolved_callstack_file: Optional[str] = Field(None, description="Filename of the written pre-resolved callstack file (relative to callstacks directory)")
    error: Optional[str] = Field(None, description="Error message if the operation failed")


class minidumpSaveCrashMetadataQuery(BaseModel):
    identifier: str = Field(..., description="Image fingerprint / dump identifier")
    crash_timestamp: Optional[str] = Field(None, description="Unix epoch of the crash (as string)")
    process_name: Optional[str] = Field(None, description="Name of the crashed process, e.g. OCDM")
    process_crashed_id: Optional[str] = Field(None, description="PID of the crashed process")
    thread_id: Optional[str] = Field(None, description="Thread ID within the crashed process")
    crash_classifier: Optional[str] = Field(None, description="Signal number that caused the dump, e.g. 11 (SIGSEGV)")

class minidumpSaveCrashMetadataResponse(BaseModel):
    status: str = Field(..., description="'success' or 'failed'")
    message: str = Field(..., description="Additional information about the result")
    error: Optional[str] = Field(None, description="Error message if the write failed")


#-----------------------------------------------------------------
# Blow APIs are non-blocking calls
# API consumer should get the referenced task_id in response 
# can use task_id to query for status or cancel the task 
#-----------------------------------------------------------------

# generate symbols — async task models
class minidumpGenerateSymbolsStartQuery(BaseModel):
    identifier: str = Field(..., description="Image fingerprint", examples=["88607778"])
    rootfs_file: str = Field(..., description="RootFS filename", examples=["rootfs.img"])

class minidumpGenerateSymbolsStartResponse(BaseModel):
    status: str = Field(..., description="Status of the queued task", examples=["pending"])
    message: str = Field(..., description="Message about the queued task")
    task_id: str = Field(..., description="Identifier of the generate-symbols task", examples=["task123"])

class minidumpGenerateSymbolsStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the generate-symbols task", examples=["task123"])

class minidumpGenerateSymbolsStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the generate-symbols task", examples=["pending", "progress", "success", "failed"])
    message: str = Field(..., description="Message about the task state")
    task_id: str = Field(..., description="Identifier of the generate-symbols task", examples=["task123"])
    progress: int = Field(0, description="Progress percentage of the symbol generation (0-100)", examples=[0, 30, 100])
    symbols_path: Optional[Path] = Field(None, description="Path to the generated symbols directory")
    error: Optional[str] = Field(None, description="Error encountered during symbol generation")

class minidumpGenerateSymbolsCancelQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the generate-symbols task to cancel", examples=["task123"])

class minidumpGenerateSymbolsDeleteQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the generate-symbols task to delete", examples=["task123"])

class minidumpGenerateSymbolsTaskActionResponse(BaseModel):
    status: str = Field(..., description="Result of the task action", examples=["canceled", "deleted"])
    message: str = Field(..., description="Message about the task action")
    task_id: str = Field(..., description="Identifier of the generate-symbols task", examples=["task123"])
    error: Optional[str] = Field(None, description="Error encountered while performing the task action")


# Resolve symbols — async task models
class minidumpResolveSymbolsStartQuery(BaseModel):
    identifier: str = Field(..., description="Image fingerprint", examples=["88607778"])
    symbols_path: Path = Field(..., description="Path to the symbols directory", examples=["/path/to/symbols-debug.sym"])

class minidumpResolveSymbolsStartResponse(BaseModel):
    status: str = Field(..., description="Status of the queued task", examples=["pending"])
    message: str = Field(..., description="Message about the queued task")
    task_id: str = Field(..., description="Identifier of the resolve-symbols task", examples=["task123"])

class minidumpResolveSymbolsStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the resolve-symbols task", examples=["task123"])

class minidumpResolveSymbolsStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the resolve-symbols task", examples=["pending", "progress", "success", "failed"])
    message: str = Field(..., description="Message about the task state")
    task_id: str = Field(..., description="Identifier of the resolve-symbols task", examples=["task123"])
    progress: int = Field(0, description="Progress percentage of the analysis (0-100)", examples=[0, 40, 75, 100])
    dmp_file: Optional[str] = Field(None, description="Name of the resolved minidump file")
    stack_file: Optional[str] = Field(None, description="Path to the resolved minidump file")
    stack_path: Optional[Path] = Field(None, description="Directory containing the resolved minidump file")
    callstack: Optional[List[str]] = Field(None, description="Resolved callstack of the crashed thread")
    
class minidumpResolveSymbolsCancelQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the resolve-symbols task to cancel", examples=["task123"])

class minidumpResolveSymbolsDeleteQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the resolve-symbols task to delete", examples=["task123"])

class minidumpResolveSymbolsTaskActionResponse(BaseModel):
    status: str = Field(..., description="Result of the task action", examples=["canceled", "deleted"])
    message: str = Field(..., description="Message about the task action")
    task_id: str = Field(..., description="Identifier of the resolve-symbols task", examples=["task123"])
    error: Optional[str] = Field(None, description="Error encountered while performing the task action")

#  analysis — async task models

class minidumpAnalysisStartQuery(BaseModel):
    identifier: str = Field(..., description="identifier could be a fingerprint (e.g., '88607778')", examples=["88607778"])
    type_of_analysis: str = Field("crash", description="Type of analysis to be performed (e.g., 'crash', 'performance')")
    llm_account: str = Field(..., description="Account identifier for access control and logging purposes")
    llm_provider: str = Field(..., description="LLM provider to use for analysis (e.g., 'azure', 'openai')")
    llm_model: str = Field(..., description="LLM model to use for analysis (e.g., 'gpt-4', 'gpt-3.5-turbo')")
    prompt_name: Optional[str] = Field(None, description="Name of the prompt to use for analysis", examples=["default_prompt"])
    process_name: Optional[str] = Field(None, description="Process name to focus the analysis on (e.g., 'webrtc', 'Receiver')", examples=["webrtc", "Receiver"])

class minidumpAnalysisStartResponse(BaseModel):
    status: str = Field(..., description="Status of the analysis", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the analysis result", examples=["Analysis completed successfully"])
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])

class minidumpAnalysisStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])

class minidumpAnalysisStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the analysis", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the analysis result", examples=["Analysis completed successfully"])
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])
    progress: int = Field(0, description="Progress percentage of the analysis (0-100)", examples=[0, 40, 75, 100])
    analysis_report: Optional[Dict[str, Any]] = Field(None, description="Detailed analysis report returned by the AI assistant")
