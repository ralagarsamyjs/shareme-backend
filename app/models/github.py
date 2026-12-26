from pathlib import Path
from pydantic import BaseModel, Field, field_validator
from typing import Dict, List, Any, Optional


class gitHubDownloadSrcQuery(BaseModel):
    identifier: str = Field(..., description="identifier could be a fingerprint (e.g., '88607778')", examples=[88607778])
    build_type: str = Field(..., description="RDK type: 'RDKE' or 'RDKV'", examples=["RDKE", "RDKV"])
    components: List[str] = Field(...,description="list of impacted components",examples=[{"appsserviced"}])
    rootfs_manifest_file: str = Field(
        ...,
        description="rootfs manifest file (not a directory). "
                    "Example: /data/downloads/rdkjenkins/XUSHTB11MWR_8.3p11s1_PROD/prod/image-manifest.txt",
        examples=["/data/downloads/rdkjenkins/XUSHTB11MWR_8.3p11s1_PROD/prod/image-manifest.txt"],
    )
    
class gitHubDownloadSrcResponse(BaseModel):
    status: str = Field(..., description="Status of the download operation")
    message: str = Field(..., description="Additional message about the download result")
    task_id: str = Field(..., description="Identifier of the github repo download task")

class gitHubDownloadSrcStatusQuery(BaseModel):
    task_id: str = Field(..., description="Task ID for tracking the download operation")

class gitHubDownloadSrcStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the download operation")
    message: str = Field(..., description="Additional message about the download result")
    task_id: str = Field(..., description="Task ID for tracking the download operation")
    progress: int = Field(0, description="Progress percentage of the analysis (0-100)", examples=[0, 40, 75, 100])


class gitHubIndexingComponentQuery(BaseModel):
    identifier: str = Field(..., description="identifier could be a fingerprint (e.g., '88607778')", examples=[88607778])
    components: List[str] = Field(...,description="list of impacted components",examples=[{"appsserviced"}])
    force_reindex: bool = Field(False, description="Force reindex even if component commit is already cached in ChromaDB")


class gitHubIndexingComponentResponse(BaseModel):
    status: str = Field(..., description="Status of the indexing operation")
    message: str = Field(..., description="Additional message about the indexing result")
    task_id: str = Field(..., description="Identifier of the github repo indexing task")

class gitHubIndexingComponentStatusQuery(BaseModel):
    task_id: str = Field(..., description="Task ID for tracking the indexing operation")

class gitHubIndexingComponentStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the indexing operation")
    message: str = Field(..., description="Additional message about the indexing result")
    task_id: str = Field(..., description="Task ID for tracking the indexing operation")
    progress: int = Field(0, description="Progress percentage of the analysis (0-100)", examples=[0, 40, 75, 100])
