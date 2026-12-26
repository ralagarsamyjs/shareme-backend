from pydantic import BaseModel, Field
from typing import Any, Dict, Literal, Optional, Optional


class aiassistantAnalysisStartQuery(BaseModel):
    identifier: str = Field(..., description="identifier for the analysis, e.g. a Jira ticket ID", examples=["PROJ-123"])
    type_of_analysis: Literal["bootup", "crash"] = Field(..., description="Type of analysis")
    process_name: str = Field(..., description="Name of the process to analyze")

class aiassistantAnalysisStartResponse(BaseModel):
    status: str = Field(..., description="Status of the analysis", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the analysis result", examples=["Analysis completed successfully"])
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])

class aiassistantAnalysisStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])

class aiassistantAnalysisStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the analysis", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the analysis result", examples=["Analysis completed successfully"])
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])
    progress: int = Field(0, description="Progress percentage of the analysis (0-100)", examples=[0, 40, 75, 100])
    analysis_report: Optional[Dict[str, Any]] = Field(None, description="Detailed analysis report returned by the AI assistant")

class aiassistantAnalysisCancelQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])

class aiassistantAnalysisCancelResponse(BaseModel):
    status: str = Field(..., description="Status of the analysis", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the analysis result", examples=["Analysis completed successfully"])
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])
    analysis_report: Optional[Dict[str, Any]] = Field(None, description="Detailed analysis report returned by the AI assistant")

class aiassistantAnalysisDeleteQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])

class aiassistantAnalysisDeleteResponse(BaseModel):
    status: str = Field(..., description="Status of the analysis", examples=["success", "failed"])
    message: str = Field(..., description="Message providing additional information about the analysis result", examples=["Analysis completed successfully"])
    task_id: str = Field(..., description="Identifier of the analysis session", examples=["4de8f4e3-0ff1-4a8a-8381-14c2db95f871"])
    analysis_report: Optional[Dict[str, Any]] = Field(None, description="Detailed analysis report returned by the AI assistant")
