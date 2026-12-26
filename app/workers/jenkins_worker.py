from pathlib import Path
from typing import Any, Protocol, cast

from celery import Celery, Task
from celery.exceptions import SoftTimeLimitExceeded
from celery.utils.log import get_task_logger

from app.config import get_settings
from app.core.rdkjenkins.downloader import (
    portal_downloader_cleanup_partial_rootfs_manifest,
    portal_downloader_download_rootfs_manifest,
)
from app.workers.task_progress import (
    build_task_status_response,
    cancel_task_response,
    create_progress_callback,
    delete_task_response,
    queued_task_response,
)
from app.utils.task_coordination import (
    delete_task_metadata,
    remember_task_metadata,
    require_task_owner,
)

logger = get_task_logger(__name__)

_settings = get_settings()
_broker_url = _settings.celery_broker_url or "redis://localhost:6379/0"
_backend_url = _settings.celery_backend_url or "redis://localhost:6379/0"

celery_app = Celery(
    "jenkins_tasks",
    broker=_broker_url,
    backend=_backend_url,
)


class RootfsManifestDownloadTask(Task):
    def on_failure(self, exc, task_id, args, kwargs, einfo):
        logger.error("Rootfs manifest download task %s failed: %s", task_id, exc)
        imagename = args[1] if len(args) > 1 else kwargs.get("imagename")
        if imagename:
            logger.info(
                "Preserving partial rootfs manifest download for task %s so a later retry can resume: %s",
                task_id,
                imagename,
            )

    def on_success(self, retval, task_id, args, kwargs):
        logger.info("Rootfs manifest download task %s completed successfully", task_id)


class DownloadRootfsManifestTask(Protocol):
    def __call__(self, rdktype: str, imagename: str, owner_identifier: str | None = None) -> dict[str, Any]:
        ...

    def apply_async(self, kwargs: dict[str, Any], queue: str) -> Any:
        ...


@celery_app.task(
    base=RootfsManifestDownloadTask,
    bind=True,
    name="run_rootfs_manifest_download_task",
    soft_time_limit=_settings.celery_task_soft_time_limit,
    time_limit=_settings.celery_task_time_limit,
)
def run_rootfs_manifest_download_task(self, rdktype: str, imagename: str, owner_identifier: str | None = None) -> dict[str, Any]:
    _progress = create_progress_callback(self, logger, "Rootfs manifest")

    _progress("downloading_rootfs_manifest", f"RootFS manifest download started for {rdktype}:{imagename}", 0)
    logger.info(
        "Starting rootfs manifest download task_id=%s rdktype=%s imagename=%s",
        self.request.id,
        rdktype,
        imagename,
    )

    try:
        result = portal_downloader_download_rootfs_manifest(
            rdktype=rdktype,
            imagename=imagename,
            current_user=None,
            progress_callback=_progress,
            coordination_owner=str(self.request.id),
            coordination_task_id=str(self.request.id),
        )
        if result is None:
            error_msg = f"No rootfs found for rdktype={rdktype}, imagename={imagename}"
            logger.warning(error_msg)
            return {
                "status": "failed",
                "message": error_msg,
                "error": error_msg,
            }
        rootfs_path = Path(result)
        payload = {
            "status": "success",
            "message": "Rootfs manifest downloaded successfully",
            "progress": 100,
            "rootfs_manifest_file": rootfs_path.name,
            "rootfs_manifest_path": str(rootfs_path.parent),
        }
        self.update_state(state="COMPLETE", meta={"result": payload})
        logger.info("Completed rootfs manifest download task_id=%s result=%s", self.request.id, payload)
        return payload
    except SoftTimeLimitExceeded:
        logger.error(
            "Rootfs manifest download task %s exceeded time limit for %s:%s",
            self.request.id,
            rdktype,
            imagename,
        )
        raise
    except Exception as exc:
        logger.error(
            "Rootfs manifest download task %s failed for %s:%s with %s",
            self.request.id,
            rdktype,
            imagename,
            exc,
        )
        raise


download_rootfs_manifest_task = cast(DownloadRootfsManifestTask, run_rootfs_manifest_download_task)


def jenkins_worker_download_rootfs_manifest_start(rdktype: str, imagename: str, owner_identifier: str) -> dict[str, Any]:
    logger.info(
        "Queueing rootfs manifest download task for rdktype=%s imagename=%s owner=%s",
        rdktype,
        imagename,
        owner_identifier,
    )
    task = download_rootfs_manifest_task.apply_async(
        kwargs={"rdktype": rdktype, "imagename": imagename, "owner_identifier": owner_identifier},
        queue="jenkins",
    )
    remember_task_metadata(task.id, owner_identifier, "rootfs_manifest")
    return queued_task_response(task.id, "Rootfs manifest download has been queued.")


def jenkins_worker_download_rootfs_manifest_status(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    return build_task_status_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="Rootfs manifest download",
        success_message="Rootfs manifest downloaded successfully",
    )


def jenkins_worker_download_rootfs_manifest_cancel(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    return cancel_task_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="Rootfs manifest download",
        status_getter=lambda current_task_id: jenkins_worker_download_rootfs_manifest_status(current_task_id, owner_identifier),
        cleanup_callback=lambda current_task_id, imagename: portal_downloader_cleanup_partial_rootfs_manifest(imagename, task_id=current_task_id),
        logger=logger,
        cleanup_warning_message="Failed to clean partial rootfs manifest after cancel for task %s: %s",
    )


def jenkins_worker_download_rootfs_manifest_delete(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    result = delete_task_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="Rootfs manifest download",
        status_getter=lambda current_task_id: jenkins_worker_download_rootfs_manifest_status(current_task_id, owner_identifier),
    )
    if result.get("status") == "deleted":
        delete_task_metadata(task_id)
    return result
