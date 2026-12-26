from pydantic import BaseModel, EmailStr, Field
from typing import Optional

class tokenResponse(BaseModel):
    identifier: str = Field(..., description="Email address of the authenticated user")
    role: str = Field(..., description="Role of the authenticated user")
    access_token: str = Field(..., description="Bearer token issued by the configured authentication provider")
    token_type: str = Field(default="bearer", description="Token type (always 'bearer')")
    expires_in: int = Field(..., description="Token validity in seconds")

class userLogoutResponse(BaseModel):
    message: str = Field(..., description="Human-readable logout confirmation")

class userSettings(BaseModel):
    rdkjira_api_token: Optional[str] = Field(None, description="Personal Access Token for RDK JIRA API")
    rdkportal_rdkv_api_token: Optional[str] = Field(None, description="Personal Access Token for RDK Portal RDKV API")
    rdkportal_rdke_api_token: Optional[str] = Field(None, description="Personal Access Token for RDK Portal RDKE API")
    rdkjenkins_username: Optional[str] = Field(None, description="Username for RDK Jenkins")
    rdkjenkins_rdke_api_token: Optional[str] = Field(None, description="API token for RDKE Jenkins")
    rdkjenkins_rdkv_api_token: Optional[str] = Field(None, description="API token for RDKV Jenkins")


class userInfo(BaseModel):
    identifier: EmailStr = Field(..., description="Email address")
    role: str = Field(..., description="Role of the user")
    onpremisessamaccountname: str = Field(default="", description="On-premises SAM account name (NTID)")
    settings: userSettings = Field(..., description="User-specific settings")

class SSOCodeRequest(BaseModel):
    code: str = Field(..., description="Short-lived, one-time SSO code")

