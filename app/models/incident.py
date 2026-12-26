from pydantic import BaseModel, Field, field_validator
from typing import Optional, Dict, Any, List, Literal
import re

TaskName = Literal[
    "unknown",
    "jira",
    "logs",
    "minidump",
    "aiassistant",
    "nextstep",
    "analysisfailed",
]
jira_steps = Literal["connect", "fetch", "analyze", "summarize"]
logs_steps = Literal["connect", "download", "generate_events", "analyze", "summarize"]
minidump_steps = Literal["connect", "fetch", "analyze", "download_rootfs", "resolve_symbols","summarize"]
aiassistant_steps = Literal["thinking", "working", "analyzing", "generate_summary"]

TaskStatus = Literal["queued", "running", "succeeded", "failed", "skipped"]

class SubStep(BaseModel):
    name: str = Field(..., description="Name of the sub-step")
    status: TaskStatus = Field(..., description="Current status of the sub-step")
    message: List[str] = Field(
        default_factory=list,
        description="Messages associated with the sub-step"
    )

class TaskProgress(BaseModel):
    """Progress for each main task (JIRA, logs, minidump, aiassistant, nextstep)"""
    status: TaskStatus
    substeps: List[SubStep] = Field(default_factory=list)
    summary: Optional[Dict[str, Any]] = Field(None, description="Task-specific summary data for frontend display")

class AllTasksProgress(BaseModel):
    """Container for all task progress"""
    jira: Optional[TaskProgress] = None
    logs: Optional[TaskProgress] = None
    minidump: Optional[TaskProgress] = None
    aiassistant: Optional[TaskProgress] = None

class AnalysisStatusResponse(BaseModel):
    jira_id: str
    overall_status: TaskStatus
    tasks: AllTasksProgress

class AnalysisStartRequest(BaseModel):
    jira_id: str = Field(..., min_length=3, description="JIRA issue ID", examples=["RDKTV-XXXX" or "RDKEMW-XXXX"])

    verification_data: Optional[Dict[str, Any]] = Field( default=None, description="Additional information collected during JIRA verification and resource upload",)
    
    @field_validator('jira_id')
    @classmethod
    def validate_jira_id(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("jira_id cannot be empty")
        # Optional: Add JIRA ID format validation (e.g., RDKTV-123)
        if not re.match(r'^[A-Z]+-\d+$', v):
            raise ValueError("jira_id must be in format RDKTV-123")
        return v

class JiraFetchRequest(BaseModel):

    """
    Request payload for fetching JIRA ticket details.
    """

    jira_id: str = Field(..., min_length=3, description="JIRA issue ID", examples=["RDKTV-XXXX" or "RDKEMW-XXXX"])
    
    @field_validator('jira_id')
    @classmethod
    def validate_jira_id(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("jira_id cannot be empty")
        # Optional: Add JIRA ID format validation (e.g., RDKTV-123)
        if not re.match(r'^[A-Z]+-\d+$', v):
            raise ValueError("jira_id must be in format RDKTV-123")
        return v 

class JiraValidation(BaseModel):
    """
    Validation information for the JIRA Ticket.

    missing_fields:
        Information that is required from the user but is not
        available in the JIRA Ticket.

    missing_artifacts:
        Artifacts required for subsequent analysis steps but
        not currently available in the JIRA Ticket.
    """

    missing_fields: List[str] = Field(default_factory=list, description="Required JIRA information that is missing",)

    missing_artifacts: List[str] = Field(default_factory=list, description="Required analysis artifacts that are missing",)

class JiraFetchResponse(BaseModel):
    """
    Response returned after fetching and validating a JIRA Ticket.
    """

    jira_id: str = Field(..., description="JIRA issue key", examples=["RDK-12345"],)

    status: str = Field(..., description="Current state after fetching JIRA details", examples=["ready", "missing_information"],)

    validation: JiraValidation = Field(..., description="Validation results for the JIRA incident",)

    jira: Dict[str, Any] = Field(default_factory=dict, description="JIRA issue details",)


class JiraFileUploadResponse(BaseModel):
    """
    Response returned after uploading a file to the JIRA Ticket.
    """
    jira_id: str = Field(..., description="JIRA issue key", examples=["RDK-12345"],)
    status: str = Field(..., description="Upload status", examples=["success", "failure"],)
    message: str = Field(..., description="Detailed message about the upload result",)
    file_type: str = Field(..., description="Type of the uploaded file",)
    file_size: Optional[int] = Field(None, description="Size of the uploaded file in bytes",)
    filename: Optional[str] = Field(None, description="Name of the uploaded file",)
    file_path: Optional[str] = Field(None, description="Path to the uploaded file",)