from typing import Any, Protocol, cast

from celery import Celery, Task
from celery.exceptions import SoftTimeLimitExceeded
from celery.utils.log import get_task_logger

from app.config import get_settings
from app.core.rdkportal.downloader import (
    portal_downloader_cleanup_partial_rootfsmanifest,
    portal_downloader_cleanup_partial_rootfs,
    portal_downloader_download_rootfsmanifest,
    portal_downloader_download_rootfs,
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
    "rdkportal_tasks",
    broker=_broker_url,
    backend=_backend_url,
)


class RootfsManifestDownloadTask(Task):
    def on_failure(self, exc, task_id, args, kwargs, einfo):
        logger.error("RDKPortal manifest download task %s failed: %s", task_id, exc)

    def on_success(self, retval, task_id, args, kwargs):
        logger.info("RDKPortal manifest download task %s completed successfully", task_id)


class DownloadRootfsManifestTask(Protocol):
    def __call__(self, rdktype: str, imagename: str, owner_identifier: str | None = None) -> dict[str, Any]:
        ...

    def apply_async(self, kwargs: dict[str, Any], queue: str) -> Any:
        ...


@celery_app.task(
    base=RootfsManifestDownloadTask,
    bind=True,
    name="run_rdkportal_rootfs_manifest_download_task",
    soft_time_limit=_settings.celery_task_soft_time_limit,
    time_limit=_settings.celery_task_time_limit,
)
def run_rdkportal_rootfs_manifest_download_task(
    self, rdktype: str, imagename: str, owner_identifier: str | None = None
) -> dict[str, Any]:
    _progress = create_progress_callback(self, logger, "RDKPortal manifest download")

    _progress("downloading_rootfs_manifest", f"Rootfs manifest download started for {rdktype}:{imagename}", 0)
    logger.info(
        "Starting rdkportal manifest download task_id=%s rdktype=%s imagename=%s",
        self.request.id,
        rdktype,
        imagename,
    )

    def _manifest_progress_callback(message: str, pct: int) -> None:
        _progress("downloading_rootfs_manifest", message, pct)

    try:
        result = portal_downloader_download_rootfsmanifest(
            rdktype=rdktype,
            imagename=imagename,
            owner_identifier=owner_identifier,
            progress_callback=_manifest_progress_callback,
        )
        if result.get("status") != "success":
            error_msg = result.get("message", "Manifest download failed")
            logger.warning(
                "Manifest download returned non-success for task_id=%s: %s",
                self.request.id,
                error_msg,
            )
            return {
                "status": "failed",
                "message": error_msg,
                "error": error_msg,
            }
        payload = {
            "status": "success",
            "message": result.get("message", "Rootfs manifest downloaded successfully"),
            "progress": 100,
            "rootfs_manifest_file": result.get("rootfs_manifest_file", ""),
        }
        self.update_state(state="COMPLETE", meta={"result": payload})
        logger.info("Completed rdkportal manifest download task_id=%s result=%s", self.request.id, payload)
        return payload
    except SoftTimeLimitExceeded:
        logger.error(
            "RDKPortal manifest download task %s exceeded time limit for %s:%s",
            self.request.id,
            rdktype,
            imagename,
        )
        raise
    except Exception as exc:
        logger.error(
            "RDKPortal manifest download task %s failed for %s:%s with %s",
            self.request.id,
            rdktype,
            imagename,
            exc,
        )
        raise


download_rootfs_manifest_task = cast(DownloadRootfsManifestTask, run_rdkportal_rootfs_manifest_download_task)


def rdkportal_worker_download_manifest_start(rdktype: str, imagename: str, owner_identifier: str) -> dict[str, Any]:
    logger.info(
        "Queueing rdkportal manifest download task for rdktype=%s imagename=%s owner=%s",
        rdktype,
        imagename,
        owner_identifier,
    )
    task = download_rootfs_manifest_task.apply_async(
        kwargs={"rdktype": rdktype, "imagename": imagename, "owner_identifier": owner_identifier},
        queue="rdkportal",
    )
    remember_task_metadata(task.id, owner_identifier, "rootfs_manifest")
    return queued_task_response(task.id, "Rootfs manifest download has been queued.")


def rdkportal_worker_download_manifest_status(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    response = build_task_status_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="RDKPortal manifest download",
        success_message="Rootfs manifest downloaded successfully",
    )
    response.setdefault("rootfs_manifest_file", "")
    return response


def rdkportal_worker_download_manifest_cancel(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    return cancel_task_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="RDKPortal manifest download",
        status_getter=lambda current_task_id: rdkportal_worker_download_manifest_status(current_task_id, owner_identifier),
        cleanup_callback=lambda current_task_id, imagename: portal_downloader_cleanup_partial_rootfsmanifest(imagename),
        logger=logger,
        cleanup_warning_message="Failed to clean partial manifest after cancel for task %s: %s",
    )


def rdkportal_worker_download_manifest_delete(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    result = delete_task_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="RDKPortal manifest download",
        status_getter=lambda current_task_id: rdkportal_worker_download_manifest_status(current_task_id, owner_identifier),
    )
    if result.get("status") == "deleted":
        delete_task_metadata(task_id)
    return result


# ---------------------------------------------------------------------------
# Rootfs download task
# ---------------------------------------------------------------------------

class RootfsDownloadTask(Task):
    def on_failure(self, exc, task_id, args, kwargs, einfo):
        logger.error("RDKPortal rootfs download task %s failed: %s", task_id, exc)

    def on_success(self, retval, task_id, args, kwargs):
        logger.info("RDKPortal rootfs download task %s completed successfully", task_id)


class DownloadRootfsTask(Protocol):
    def __call__(self, rdktype: str, imagename: str, owner_identifier: str | None = None) -> dict[str, Any]:
        ...

    def apply_async(self, kwargs: dict[str, Any], queue: str) -> Any:
        ...


@celery_app.task(
    base=RootfsDownloadTask,
    bind=True,
    name="run_rdkportal_rootfs_download_task",
    soft_time_limit=_settings.celery_task_soft_time_limit,
    time_limit=_settings.celery_task_time_limit,
)
def run_rdkportal_rootfs_download_task(
    self, rdktype: str, imagename: str, owner_identifier: str | None = None
) -> dict[str, Any]:
    _progress = create_progress_callback(self, logger, "RDKPortal rootfs download")

    _progress("downloading_rootfs", f"Rootfs download started for {rdktype}:{imagename}", 0)
    logger.info(
        "Starting rdkportal rootfs download task_id=%s rdktype=%s imagename=%s",
        self.request.id,
        rdktype,
        imagename,
    )

    try:
        result = portal_downloader_download_rootfs(
            rdktype=rdktype,
            imagename=imagename,
            owner_identifier=owner_identifier,
            progress_callback=lambda message, pct: _progress("downloading_rootfs", message, pct),
        )
        if result.get("status") != "success":
            error_msg = result.get("message", "Rootfs download failed")
            logger.warning(
                "Rootfs download returned non-success for task_id=%s: %s",
                self.request.id,
                error_msg,
            )
            return {
                "status": "failed",
                "message": error_msg,
                "error": error_msg,
            }
        payload = {
            "status": "success",
            "message": result.get("message", "Rootfs downloaded successfully"),
            "progress": 100,
            "rootfs_file": result.get("rootfs_file", ""),
        }
        self.update_state(state="COMPLETE", meta={"result": payload})
        logger.info("Completed rdkportal rootfs download task_id=%s result=%s", self.request.id, payload)
        return payload
    except SoftTimeLimitExceeded:
        logger.error(
            "RDKPortal rootfs download task %s exceeded time limit for %s:%s",
            self.request.id,
            rdktype,
            imagename,
        )
        raise
    except Exception as exc:
        logger.error(
            "RDKPortal rootfs download task %s failed for %s:%s with %s",
            self.request.id,
            rdktype,
            imagename,
            exc,
        )
        raise


download_rootfs_task = cast(DownloadRootfsTask, run_rdkportal_rootfs_download_task)


def rdkportal_worker_download_rootfs_start(rdktype: str, imagename: str, owner_identifier: str) -> dict[str, Any]:
    logger.info(
        "Queueing rdkportal rootfs download task for rdktype=%s imagename=%s owner=%s",
        rdktype,
        imagename,
        owner_identifier,
    )
    task = download_rootfs_task.apply_async(
        kwargs={"rdktype": rdktype, "imagename": imagename, "owner_identifier": owner_identifier},
        queue="rdkportal",
    )
    remember_task_metadata(task.id, owner_identifier, "rootfs")
    return queued_task_response(task.id, "Rootfs download has been queued.")


def rdkportal_worker_download_rootfs_status(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    return build_task_status_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="RDKPortal rootfs download",
        success_message="Rootfs downloaded successfully",
    )


def rdkportal_worker_download_rootfs_cancel(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    return cancel_task_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="RDKPortal rootfs download",
        status_getter=lambda current_task_id: rdkportal_worker_download_rootfs_status(current_task_id, owner_identifier),
        cleanup_callback=lambda current_task_id, imagename: portal_downloader_cleanup_partial_rootfs(imagename),
        logger=logger,
        cleanup_warning_message="Failed to clean partial rootfs after cancel for task %s: %s",
    )


def rdkportal_worker_download_rootfs_delete(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    result = delete_task_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="RDKPortal rootfs download",
        status_getter=lambda current_task_id: rdkportal_worker_download_rootfs_status(current_task_id, owner_identifier),
    )
    if result.get("status") == "deleted":
        delete_task_metadata(task_id)
    return result
