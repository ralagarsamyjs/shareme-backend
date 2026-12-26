from pydantic import BaseModel, Field, field_validator
from typing import Optional, Dict, List, Any
import re


class jiraTicketDetailsQuery(BaseModel):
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


class jiraTicketDetailsResponse(BaseModel):
    jira_id: str
    summary: Optional[str] = None
    description: Optional[str] = None
    issue_timestamp: Optional[str] = None
    steps_to_reproduce: Optional[Dict[str, Any]] = None
    device_mac: Optional[str] = None
    image_name: Optional[str] = None
    status: Optional[str] = None
    assignee: Optional[str] = None
    created: Optional[str] = None
    labels: Optional[List[str]] = None
    updated: Optional[str] = None
    priority: Optional[str] = None
    project: Optional[str] = None
    issue_type: Optional[str] = None
    reporter: Optional[str] = None
    comments: Optional[List[Dict[str, Any]]] = None
    attachments: Optional[List[str]] = None
    votes: Optional[int] = None
    watches: Optional[int] = None



class jiraTicketDetails(BaseModel):
    """JIRA ticket metadata"""
    jira_id: Optional[str] = Field(None, description="JIRA issue ID")
    title: Optional[str] = Field(None, description="JIRA ticket title/summary")
    description: Optional[str] = Field(None, description="JIRA ticket description")
    created_at: Optional[str] = Field(None, description="Ticket creation timestamp")
    status: Optional[str] = Field(None, description="Current ticket status")
    assignee: Optional[str] = Field(None, description="Assigned user")
    project: Optional[str] = Field(None, description="Project name")
    platforms: Optional[str] = Field(None, description="Platform or product line")
    priority: Optional[str] = Field(None, description="Ticket priority")
    comments: Optional[List[Dict[str, Any]]] = Field(None, description="List of comments on the ticket")    
    logs_attachments: Optional[List[Dict[str, Any]]] = Field(None, description="List of attachments on the ticket")
    minidump_attachments: Optional[List[Dict[str, Any]]] = Field(None, description="List of minidump attachments on the ticket")
    issue_timestamps: Optional[Dict[str, str]] = Field(None, description="Various issue-related timestamps")
    device_mac: Optional[str] = Field(None, description="Device MAC address")
    image_name: Optional[str] = Field(None, description="Image/firmware name")

class jiraTicketUpdateCommentsQuery(BaseModel):
    jira_id: str = Field(..., description="JIRA issue ID (e.g., 'PROJ-123')", examples=["PROJ-123"])
    comments: Optional[Dict[str, Any]] = Field(None, description="Comments to update in the JIRA ticket")

class jiraTicketUpdateCommentsResponse(BaseModel):
    status: str = Field(..., description="HTTP status code of the update result")
    message: Optional[str] = Field(None, description="Additional message about the update result")
