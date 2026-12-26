from pathlib import Path
from pydantic import BaseModel, Field, model_validator
from typing import Optional, Dict, List, Any
from datetime import datetime


class DeviceLogItem(BaseModel):
    upload_hour: datetime = Field(..., description="Timestamp when the device log was uploaded",)
    filename: str = Field(..., description="Log archive filename")
    filepath: str = Field(..., description="Log location within storage")
    bucket: str = Field(..., description="Storage bucket containing the log")


class logsListFilesQuery(BaseModel):
    mac: str = Field(..., min_length=1, description="MAC address of the device",)
    start_datetime: datetime = Field(..., description="Inclusive start of the requested log time range", )
    end_datetime: datetime = Field(..., description="Inclusive end of the requested log time range",)

    @model_validator(mode="after")
    def validate_time_range(self):
        if self.start_datetime > self.end_datetime:
            raise ValueError(
                "start_datetime must be before or equal to end_datetime"
            )
        return self


class logsListFilesResponse(BaseModel):
    status: str
    message: Optional[str] = None
    available_logs: List[DeviceLogItem] = Field(default_factory=list)

class logsDownloadSelectedFileQuery(BaseModel):
    filename: str = Field(...,min_length=1,description="Filename of the selected device log archive",)

class MCPlogsDownloadSelectedFileQuery(BaseModel):
    filename: str = Field(...,min_length=1,description="Filename of the selected MCP log archive",)
    identifier: str = Field(..., description="Incident identifier associated with the MCP log archive")

class MCPLogSet(BaseModel):
    label: str
    path: str

class logsDownloadSelectedFileResponse(BaseModel):
    status: str
    message: Optional[str] = None
    extracted_logs: List[str] = Field(default_factory=list)
    missing_logs: List[str] = Field(default_factory=list)
    logs_tar_file: Optional[str] = None
    logs_path: Optional[str] = None

class MCPlogsDownloadSelectedFileResponse(BaseModel):
    status: str
    message: Optional[str] = None
    discovered_log_structures: List[str] = Field(default_factory=list)
    available_log_sets: List[MCPLogSet] = Field(default_factory=list)
    extracted_path: Optional[str] = None
    logs_tar_file: Optional[str] = None

class logsParseAppMigrationLogQuery(BaseModel):
    file_path: str = Field(..., description="Path to the app migration log file to be parsed")

class logsParseAppMigrationLogResponse(BaseModel):
    status: str = Field(..., description="Status of the log parsing operation")
    message: Optional[str] = Field(None, description="Additional message about the log parsing result")
    parsed_content: Optional[Dict[str, Any]] = Field(None, description="Parsed content of the app migration log in JSON format")

class logsConsolidatedArchive(BaseModel):
    filename: str = Field(..., min_length=1, description="Log archive filename that was analyzed")
    status: str = Field(..., description="Analysis status of the archive, e.g. analyzed, not_started, download_failed")
    message: Optional[str] = Field(None, description="Additional message about the archive analysis")
    analysis: Optional[Dict[str, Any]] = Field(None, description="Parsed app migration analysis of the archive, if available")

class logsSaveConsolidatedAnalysisQuery(BaseModel):
    identifier: str = Field(..., pattern=r"^[A-Za-z0-9]{1,64}$", description="Incident identifier (the device MAC without separators) the consolidated analysis is saved under")
    mac: str = Field(..., min_length=1, description="MAC address the archives belong to")
    start_datetime: datetime = Field(..., description="Start of the searched log time range")
    end_datetime: datetime = Field(..., description="End of the searched log time range")
    archives: List[logsConsolidatedArchive] = Field(..., min_length=1, description="Per-archive results to consolidate")

    @model_validator(mode="after")
    def validate_time_range(self):
        if self.start_datetime > self.end_datetime:
            raise ValueError("start_datetime must be before or equal to end_datetime")
        return self

class logsSaveConsolidatedAnalysisResponse(BaseModel):
    status: str = Field(..., description="Status of the save operation")
    message: Optional[str] = Field(None, description="Additional message about the save result")
    identifier: Optional[str] = Field(None, description="Incident identifier the file was saved under")
    file_name: Optional[str] = Field(None, description="Name of the saved consolidated analysis file")

class logsUploadFilesQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the uploaded logs with a specific issue or analysis session")
    filename: str = Field(..., description="Name of the log file being uploaded")
    mime: str = Field(..., description="MIME type of the uploaded log file")
    content: bytes = Field(..., description="Base64-encoded content of the log file")
    metadata: Optional[Dict[str, Any]] = Field(None, description="Additional metadata about the log file (e.g., device info, log type, etc.)")
    selected_logs_path: Optional[Path] = Field(None, description="Optional path to the selected logs if they are already stored on the server")


class logsUploadFilesResponse(BaseModel):
    status: str = Field(..., description="Status of the log upload operation", examples=["success", "error"])
    message: Optional[str] = Field(None, description="Additional message about the log upload result")
    logs_tar_file: str = Field(..., description="Name of the uploaded logs tar file to be analysed")
    logs_uploaded_path: Optional[Path] = Field(None, description="Path to the uploaded logs")  # e.g., [{"log_name": "log1.txt", "date": "2024-01-20T06:04:00Z", "size": 12345}, ...]    


class logsUploadCommentsQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the uploaded logs with a specific issue or analysis session")
    comments: Optional[Dict[str, Any]] = Field(None, description="Comments to update in the JIRA ticket regarding the logs upload")


class logsUploadCommentsResponse(BaseModel):
    status: str = Field(..., description="Status of the comments update operation")
    message: Optional[str] = Field(None, description="Additional message about the comments update result")
    uploaded_path: Optional[Path] = Field(None, description="Path to the uploaded logs")  # e.g., [{"log_name": "log1.txt", "date": "2024-01-20T06:04:00Z", "size": 12345}, ...]


class logsUploadStepsToReproduceQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the uploaded logs with a specific issue or analysis session")
    steps_to_reproduce: Optional[Dict[str, Any]] = Field(None, description="Steps to reproduce to update in the JIRA ticket regarding the logs upload")


class logsUploadStepsToReproduceResponse(BaseModel):
    status: str = Field(..., description="Status of the steps to reproduce update operation")
    message: Optional[str] = Field(None, description="Additional message about the steps to reproduce update result")
    uploaded_path: Optional[Path] = Field(None, description="Path to the uploaded logs")  # e.g., [{"log_name": "log1.txt", "date": "2024-01-20T06:04:00Z", "size": 12345}, ...]

class logsUploadTimeBoundQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the uploaded logs with a specific issue or analysis session")
    logs_starttime: Optional[datetime] = Field(None, description="Start time of the logs to update in the JIRA ticket regarding the logs upload")
    logs_endtime: Optional[datetime] = Field(None, description="End time of the logs to update in the JIRA ticket regarding the logs upload")


class logsUploadTimeBoundResponse(BaseModel):
    status: str = Field(..., description="Status of the time bound update operation")
    message: Optional[str] = Field(None, description="Additional message about the time bound update result")
    uploaded_path: Optional[Path] = Field(None, description="Path to the uploaded logs")  # e.g., [{"log_name": "log1.txt", "date": "2024-01-20T06:04:00Z", "size": 12345}, ...]


class logsUploadSelectedComponentsQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the uploaded logs with a specific issue or analysis session")
    selected_components: Optional[Dict[str, Any]] = Field(None, description="Selected components to update in the JIRA ticket regarding the logs upload")


class logsUploadSelectedComponentsResponse(BaseModel):
    status: str = Field(..., description="Status of the selected components update operation")
    message: Optional[str] = Field(None, description="Additional message about the selected components update result")
    uploaded_path: Optional[Path] = Field(None, description="Path to the uploaded logs")  # e.g., [{"log_name": "log1.txt", "date": "2024-01-20T06:04:00Z", "size": 12345}, ...]


class logsUploadSelectedFunctionalitiesQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the uploaded logs with a specific issue or analysis session")
    selected_functionalities: Optional[Dict[str, Any]] = Field(None, description="Selected functionalities to update in the JIRA ticket regarding the logs upload")


class logsUploadSelectedFunctionalitiesResponse(BaseModel):
    status: str = Field(..., description="Status of the selected functionalities update operation")
    message: Optional[str] = Field(None, description="Additional message about the selected functionalities update result")
    uploaded_path: Optional[Path] = Field(None, description="Path to the uploaded logs")  # e.g., [{"log_name": "log1.txt", "date": "2024-01-20T06:04:00Z", "size": 12345}, ...]


class logsGenerateEventsQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the logs with a specific issue or analysis session")
    logs_tar_file: str = Field(..., description="log tar file name to be analysed")
    logs_path: Path = Field(..., description="Path to the logs to be analysed")


class logsGenerateEventsResponse(BaseModel):
    status: str = Field(..., description="Status of the event generation operation")
    message: Optional[str] = Field(None, description="Additional message about the event generation result")
    events_file: Optional[Path] = Field(None, description="Name of the generated events file")
    events_path: Optional[Path] = Field(None, description="Path to the generated events file")


class logsGeneratedEventsDetailsQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the logs with a specific issue or analysis session")
    events_file: str = Field(..., description="events file name to be analysed")
    events_path: Path = Field(..., description="Path to the events to be analysed")


class logsGeneratedEventsDetailsResponse(BaseModel):
    status: str = Field(..., description="Status of the event details retrieval operation")
    message: Optional[str] = Field(None, description="Additional message about the event details retrieval result")
    logs_starttime: Optional[datetime] = Field(None, description="Start time of the logs associated with the generated events")
    logs_endtime: Optional[datetime] = Field(None, description="End time of the logs associated with the generated events")
    component_list: Optional[List[str]] = Field(None, description="List of components associated with the generated events")
    events_per_hour: Optional[List[Dict[str, Any]]] = Field(
        None,
        description=(
            "Number of log events per UTC hour bucket, sorted chronologically. "
            "Each entry is {\"hour\": \"2026-03-12T18:00:00Z\", \"count\": 1234}. "
            "Use this to select a meaningful time window before calling the analysis."
        ),
    )

#-----------------------------------------------------------------
# Blow Models are non-blocking calls
# API consumer should get the referenced task_id in response 
# can use task_id to query for status or cancel the task 
#-----------------------------------------------------------------

class logsGenerateEventsStartQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the logs with a specific issue or analysis session")
    logs_tar_file: str = Field(..., description="log tar file name to be analysed")
    logs_set: Optional[str] = Field(None, description="Server-side log set path identified by logs_find_crash_logsset")
    process_name: Optional[str] = Field(None, description="Name of the crashed process, used to filter relevant log events")

class logsGenerateEventsStartResponse(BaseModel):
    status: str = Field(..., description="Status of the event generation operation")
    message: str = Field(..., description="Additional message about the event generation result")
    task_id: str = Field(..., description="Identifier of the event generation task", examples=["task123"])


class logsGenerateEventsStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the event generation task", examples=["task123"])

class logsGenerateEventsStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the event generation operation")
    message: str = Field(..., description="Additional message about the event generation result")
    task_id: str = Field(..., description="Identifier of the event generation task", examples=["task123"])
    progress: Optional[float] = Field(None, description="Progress of the rootfs download task (0-100)", examples=[75.5])
    events_file: str = Field(..., description="Name of the downloaded source code file")
    events_path: Path = Field(..., description="Path to the downloaded source code")
    error: Optional[str] = Field(None, description="Error encountered while downloading the rootfs file")

class logsGenerateEventsCancelQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the event generation task to cancel", examples=["task123"])

class logsGenerateEventsCancelResponse(BaseModel):
    status: str = Field(..., description="Status of the event generation cancellation operation")
    message: str = Field(..., description="Additional message about the event generation cancellation result")
    task_id: str = Field(..., description="Identifier of the event generation task that was cancelled", examples=["task123"])
  

class logsFindCrashLogssetQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the logs with a specific issue or analysis session")
    crash_timestamp: int = Field(..., description="Crash timestamp in epoch seconds, used to locate the matching log set within the uploaded archive")


class logsFindCrashLogssetResponse(BaseModel):
    status: str = Field(..., description="Status of the operation, e.g. success / failure")
    message: str = Field(..., description="Additional message or details about the result")
    logsset: Optional[str] = Field(None, description="Relative path (within the archive) of the log folder that matches the crash timestamp")
    logs_tar_file: Optional[str] = Field(None, description="Name of the log archive file associated with this session")


class logsAnalysisStartQuery(BaseModel):
    identifier: str = Field(..., description="Session identifier to associate the logs with a specific issue or analysis session")
    analysis_mode: Optional[str] = Field(None, description="Mode of analysis (e.g., 'crash', 'detailed', etc.)")
    llm_account: Optional[str] = Field(None, description="LLM account name used for analysis request routing and policy")
    llm_provider: Optional[str] = Field(None, description="LLM provider to use for analysis (e.g., 'openai', 'azure', etc.)")
    llm_model: Optional[str] = Field(None, description="LLM model to use for analysis (e.g., 'gpt-4')")
    prompt_name: Optional[str] = Field(None, description="Name of the prompt to use for analysis")


class logsAnalysisStartResponse(BaseModel):
    status: str = Field(..., description="Status of the analysis operation")
    message: Optional[str] = Field(None, description="Additional message about the analysis result")
    task_id: str = Field(..., description="Identifier of the analysis task", examples=["task123"])


class logsAnalysisStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the analysis task", examples=["task123"])


class logsAnalysisStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the analysis", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the analysis result", examples=["Analysis completed successfully"])
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])
    analysis_report: Optional[Dict[str, Any]] = Field(None, description="Detailed analysis report returned by the AI assistant")

