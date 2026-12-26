from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Literal

class dashboardQueryParams(BaseModel):
    limit: Optional[int] = Field(50, ge=1, le=1000, description="Maximum number of items to return")
    project: Optional[str] = Field(None, description="Project name to filter by")
    status: Optional[str] = Field(None, description="Status to filter by")
    @field_validator('project', 'status')
    @classmethod
    def validate_optional_str(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            v = v.strip()
            if not v:
                return None
        return v
    
class dashboardResponseItem(BaseModel):
    incident_id: str
    analyzed: bool
    current_status: str
    feedback: Optional[str] = None
    platforms: Optional[List[str]] = None
    created_at: str
    last_updated_at: str
    last_activity_datetime: str


class dashboardResponse(BaseModel):
    items: List[dashboardResponseItem] = Field(default_factory=list, description="List of dashboard items")


class dashboardDeleteQuery(BaseModel):
    incident_id: str = Field(..., description="Incident ID to delete from the dashboard")

class dashboardDeleteResponse(BaseModel):
    status: str = Field(..., description="Status of the delete operation")
    message: Optional[str] = Field(None, description="Additional message about the delete result")


class dashboardFileQuery(BaseModel):
    incident_id: str = Field(..., description="Incident ID that owns the file")
    file_path: str = Field(..., description="Relative path of the file inside the incident directory")


class dashboardFileDetailsResponse(BaseModel):
    file_type: str
    file_name: str
    mime_type: str
    size_bytes: int
    created_at: str
    last_modified_at: str


class dashboardFileListResponse(BaseModel):
    incident_id: str
    files: List[dashboardFileDetailsResponse] = Field(default_factory=list, description="Files available under the incident directory")


class adminIncidentItem(BaseModel):
    incident_id: str
    analyzed: bool
    current_status: str
    created_at: str
    last_activity_datetime: str
    last_updated_at: str


class adminUserIncidents(BaseModel):
    user: str
    incidents: list[adminIncidentItem]


class adminIncidentsResponse(BaseModel):
    users: list[adminUserIncidents]

class IncidentBundleRequest(BaseModel):
    file_names: list[str]
    archive_format: Literal["tar", "zip"] = "zip"

class IncidentBundleResponse(BaseModel):
    ticket: str
    expires_in: int