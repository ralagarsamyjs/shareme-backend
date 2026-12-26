from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional
from pathlib import Path

class rdkportalUploadRootfsQuery(BaseModel):
    identifier: str = Field(..., description="Unique identifier (fingerprint) to associate the rootfs with")
    filename: str = Field(..., description="Name of the rootfs archive file, e.g. 'rootfs.tar.gz'")
    content: bytes = Field(..., description="Base64-encoded binary content of the rootfs archive")
    mime: str = Field("application/octet-stream", description="MIME type of the rootfs archive")

class rdkportalUploadRootfsResponse(BaseModel):
    status: str = Field(..., description="Upload status: 'success' or 'error'")
    message: Optional[str] = Field(None, description="Additional message about the upload result")
    rootfs_file: Optional[str] = Field(None, description="Filename of the saved rootfs archive on the backend")


class rdkportalUploadRootfsStreamResponse(BaseModel):
    status: str = Field(..., description="Upload status: 'success' or 'error'")
    message: Optional[str] = Field(None, description="Additional message about the upload result")
    rootfs_file: Optional[str] = Field(None, description="Filename of the saved rootfs archive on the backend")


class rdkportalGetImageMetadataQuery(BaseModel):
    rdktype: str = Field(..., description="RDK type: 'RDKE' or 'RDKV'", examples=["RDKE", "RDKV"])
    imagename: str = Field(..., description="Image name (firmware version)", examples=["rdkb-prod-2024"])

class rdkportalImage(BaseModel):
    name: str = Field(..., description="Image name")
    size: str = Field(..., description="Image download size")

class rdkportalGetImageMetadataResponse(BaseModel):
    status: str = Field(..., description="Status of the metadata retrieval")
    device: str = Field(..., description="Device model")
    job_name: str = Field(..., description="Jenkins job name")
    build_number: int = Field(..., description="Jenkins build number")
    branch: str = Field(..., description="Git branch name")
    images: List[rdkportalImage] = Field(
        ..., 
        description="List of image artifacts",
        examples=[[
            {"name": "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1.rootfs.tar.gz", "size": "450MB"},
            {"name": "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1-dbg.rootfs.tar.gz", "size": "1.2GB"},
            {"name": "uImage-XUSHTC11MWR_DEV.bin", "size": "8MB"}
        ]]
    )
    build_created_at: str = Field(..., description="Build creation timestamp")


class rdkportalDownloadManifestQuery(BaseModel):
    rdktype: str = Field(..., description="RDK type: 'RDKE' or 'RDKV'", examples=["RDKE", "RDKV"])
    imagename: str = Field(..., description="Image name (firmware version)", examples=["SHUHTS11MEI_8.3p15s2_DEV"])


class rdkportalDownloadManifestStartResponse(BaseModel):
    status: str = Field(..., description="Status of the queued manifest download task")
    message: Optional[str] = Field(None, description="Additional message about the queued task")
    task_id: str = Field(..., description="Identifier of the manifest download task")


class rdkportalDownloadManifestStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the manifest download task", examples=["task123"])


class rdkportalDownloadManifestStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the manifest download task")
    message: Optional[str] = Field(None, description="Additional message about the manifest download state")
    task_id: str = Field(..., description="Identifier of the manifest download task")
    rootfs_manifest_file: Optional[str] = Field(None, description="Name of the downloaded rootfs manifest file")
    error: Optional[str] = Field(None, description="Error encountered while downloading the manifest")


class rdkportalDownloadRootfsQuery(BaseModel):
    rdktype: str = Field(..., description="RDK type: 'RDKE' or 'RDKV'", examples=["RDKE", "RDKV"])
    imagename: str = Field(..., description="Image name (firmware version)", examples=["SHUHTS11MEI_8.3p15s2_DEV"])


class rdkportalDownloadRootfsStartResponse(BaseModel):
    status: str = Field(..., description="Status of the queued rootfs download task")
    message: Optional[str] = Field(None, description="Additional message about the queued task")
    task_id: str = Field(..., description="Identifier of the rootfs download task")


class rdkportalDownloadRootfsStatusQuery(BaseModel):
    task_id: str = Field(..., description="Identifier of the rootfs download task", examples=["task123"])


class rdkportalDownloadRootfsStatusResponse(BaseModel):
    status: str = Field(..., description="Status of the rootfs download task")
    message: Optional[str] = Field(None, description="Additional message about the rootfs download state")
    task_id: str = Field(..., description="Identifier of the rootfs download task")
    progress: int = Field(0, description="Progress percentage of the analysis (0-100)", examples=[0, 40, 75, 100])
    rootfs_file: Optional[str] = Field(None, description="Name of the downloaded debug rootfs file")
    error: Optional[str] = Field(None, description="Error encountered while downloading the rootfs")

class rdkportalUploadRootfsManifestQuery(BaseModel):
    identifier: str
    filename: str
    content: bytes
    mime: str
    metadata: Dict[str, Any]

class rdkportalUploadRootfsManifestResponse(BaseModel):
    status: str
    message: Optional[str] = Field(None, description="Additional message about the upload result")
    rootfs_manifest_file: Optional[str] = Field(None, description="Filename of the saved rootfs manifest on the backend")


class rdkportalRootfsManifestResourceDetailsResponse(BaseModel):
    status: str = Field(..., description="Result status")
    message: Optional[str] = Field(None, description="Additional details")
    rootfs_manifest_file: str = Field(..., description="Manifest file discovered in resource directory")


class rdkportalRootfsManifestOverrideQuery(BaseModel):
    imagename: str = Field(..., description="Target image name for writing override manifest", examples=["ELTE11MWR_DEV_develop_20260505025638_enrich"])


class rdkportalRootfsManifestOverrideResponse(BaseModel):
    status: str = Field(..., description="Result status")
    message: Optional[str] = Field(None, description="Additional details")
    updated_rootfs_manifest_file: str = Field(..., description="Full target output path of copied manifest file")
    source_rootfs_manifest_file: str = Field(..., description="Manifest file selected from resource directory")
