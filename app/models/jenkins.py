from pydantic import BaseModel, Field
from typing import Optional
from pathlib import Path

class jenkinsGetRootfsQuery(BaseModel):
    rdktype: str = Field(..., description="RDK type: 'RDKE' or 'RDKV'", examples=["RDKE", "RDKV"])
    imagename: str = Field(..., description="Image name (firmware version)", examples=["rdkb-prod-2024"])

class jenkinsGetRootfsResponse(BaseModel):
    status: str = Field(..., description="Status of the delete operation")
    message: Optional[str] = Field(None, description="Additional message about the delete result")
    rootfs_file: Optional[str] = Field(None, description="Name of the downloaded rootfs debug image file")
    rootfs_path: Optional[Path] = Field(None, description="Path to the downloaded rootfs debug image")


class jenkinsGetRootfsStartResponse(BaseModel):
    status: str = Field(..., description="Status of the rootfs download task")
    message: Optional[str] = Field(None, description="Additional message about the queued rootfs download")
    task_id: str = Field(..., description="Identifier of the rootfs download task")

class jenkinsGetRootfsStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the rootfs download task", examples=["task123"])


class jenkinsGetRootfsTaskActionResponse(BaseModel):
    status: str = Field(..., description="Result of the task action")
    message: Optional[str] = Field(None, description="Additional message about the task action")
    task_id: str = Field(..., description="Identifier of the rootfs download task")
    error: Optional[str] = Field(None, description="Error encountered while performing the action")

class jenkinsGetRootfsStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the rootfs download task")
    message: Optional[str] = Field(None, description="Additional message about the rootfs download state")
    task_id: str = Field(..., description="Identifier of the rootfs download task")
    rootfs_file: Optional[str] = Field(None, description="Name of the downloaded rootfs debug image file")
    rootfs_path: Optional[Path] = Field(None, description="Path to the downloaded rootfs debug image")
    error: Optional[str] = Field(None, description="Error encountered while downloading the rootfs image")


class jenkinsGetRootfsManifestQuery(BaseModel):
    identifier: str = Field(..., description="identifier could be a fingerprint (e.g., '88607778')", examples=[88607778])
    rdktype: str = Field(..., description="RDK type: 'RDKE' or 'RDKV'", examples=["RDKE", "RDKV"])
    imagename: str = Field(..., description="Image name (firmware version)", examples=["rdkb-prod-2024"])

class jenkinsGetRootfsManifestResponse(BaseModel):
    status: str = Field(..., description="Status of the delete operation")
    message: Optional[str] = Field(None, description="Additional message about the delete result")
    rootfs_manifest_file: Optional[str] = Field(None, description="Name of the downloaded rootfs debug image file")
    rootfs_manifest_path: Optional[Path] = Field(None, description="Path to the downloaded rootfs debug image")


class jenkinsGetRootfsManifestStartResponse(BaseModel):
    status: str = Field(..., description="Status of the rootfs manifest download task")
    message: Optional[str] = Field(None, description="Additional message about the queued rootfs manifest download")
    task_id: str = Field(..., description="Identifier of the rootfs manifest download task")


class jenkinsGetRootfsManifestStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the rootfs manifest download task", examples=["task123"])


class jenkinsGetRootfsManifestStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the rootfs manifest download task")
    message: Optional[str] = Field(None, description="Additional message about the rootfs manifest download state")
    task_id: str = Field(..., description="Identifier of the rootfs manifest download task")
    rootfs_manifest_file: Optional[str] = Field(None, description="Name of the downloaded rootfs manifest file")
    rootfs_manifest_path: Optional[Path] = Field(None, description="Path to the downloaded rootfs manifest file")
    error: Optional[str] = Field(None, description="Error encountered while downloading the rootfs manifest")


class jenkinsGetRootfsManifestTaskActionResponse(BaseModel):
    status: str = Field(..., description="Result of the rootfs manifest task action")
    message: Optional[str] = Field(None, description="Additional message about the rootfs manifest task action")
    task_id: str = Field(..., description="Identifier of the rootfs manifest download task")
    error: Optional[str] = Field(None, description="Error encountered while performing the task action")
