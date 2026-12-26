from pathlib import Path
from typing import Any, Dict, Protocol, cast, List


from celery import Celery, Task
from celery.exceptions import SoftTimeLimitExceeded
from celery.utils.log import get_task_logger
from celery.result import AsyncResult 


from app.core.github.downloader import (
    portal_downloader_download_sourcecode,
    portal_downloader_indexing_sourcecode
)

from app.config import get_settings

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
    "github_tasks",
    broker=_broker_url,
    backend=_backend_url,
)

class GithubRepoDownloadTask(Task):
    def on_failure(self, exc, task_id, args, kwargs, einfo):
        logger.error("GitHub repo download task %s failed: %s", task_id, exc)
        imagename = args[1] if len(args) > 1 else kwargs.get("imagename")
        if imagename:
            logger.info(
                "Preserving partial GitHub repo download for task %s so a later retry can resume: %s",
                task_id,
                imagename,
            )

    def on_success(self, retval, task_id, args, kwargs):
        logger.info("GitHub repo download task %s completed successfully", task_id)


class DownloadGithubRepoTask(Protocol):
    def __call__(self, identifier: str, component: list, rootfs_manifest_path: Path, owner_identifier: str | None = None) -> dict[str, Any]:
        ...

    def apply_async(self, kwargs: dict[str, Any], queue: str) -> Any:
        ...


@celery_app.task(
    base=GithubRepoDownloadTask,
    bind=True,
    name="run_github_download_sourcecode_task",
    soft_time_limit=_settings.celery_task_soft_time_limit,
    time_limit=_settings.celery_task_time_limit,
)
def run_github_download_sourcecode_task(self, identifier: str, components: List[str], rootfs_manifest_file: str, owner_identifier: str | None = None) -> dict[str, Any]:
    _progress = create_progress_callback(self, logger, "Github Repo Download ")
    _progress("downloading_github_repo", f"GitHub repo download started for identifier={identifier}, components={components}", 0)
    logger.info(f"GitHub download task started for identifier={identifier}, components={components}, rootfs_manifest_file={rootfs_manifest_file}, owner_identifier={owner_identifier}")

    if owner_identifier is None:
        error_msg = "Owner identifier is required to run GitHub download task."
        logger.error(error_msg)
        return {
            "status": "failed",
            "message": error_msg,
            "error": error_msg,
        }

    try:
        _progress("cloning_repos", f"Cloning GitHub repositories for {identifier}", 10)
        result = portal_downloader_download_sourcecode(
            identifier=identifier,
            components=components,
            rootfs_manifest_file=rootfs_manifest_file,
            progress_callback=_progress,
            owner_identifier=owner_identifier,
        )
        if result is None:
            # Downloader already emitted error via _progress callback
            # Read the current task meta to get the error message set by downloader
            current_meta = AsyncResult(self.request.id, app=celery_app).info  # ← No import needed
            
            if isinstance(current_meta, dict) and current_meta.get("message"):
                # Use the error message from downloader
                error_msg = current_meta.get("message")
            else:
                # Fallback if no message was set
                error_msg = f"GitHub download failed for identifier={identifier}"
            
            logger.warning(error_msg)
            return {
                "status": "failed",
                "message": error_msg,
                "error": error_msg,
            }
        _progress("processing_results", "Processing downloaded repositories", 90)
        # Extract component names and common parent path
        src_files = []
        seen = set()
        for path in result:
            # If path ends with repo1, repo2, etc., get parent directory name (component name)
            if path.name.startswith('repo') and path.name[4:].isdigit():
                component_name = path.parent.name
            else:
                component_name = path.name
            
            # Deduplicate (in case multiple repos per component)
            if component_name not in seen:
                src_files.append(component_name)
                seen.add(component_name)

        # Get identifier path (common parent of all components)
        if result:
            first_path = result[0]
            # If it's a repo1/repo2, go up 2 levels to get identifier path
            if first_path.name.startswith('repo') and first_path.name[4:].isdigit():
                src_path = str(first_path.parent.parent)
            else:
                src_path = str(first_path.parent)
        else:
            src_path = None

        payload = {
            "status": "success",
            "message": "GitHub download completed.",
            "progress": 100,  # ← ADD progress
            "step": "complete",  # ← ADD step
            "src_file": src_files,
            "src_path": src_path,
        }
        self.update_state(state="COMPLETE", meta={"result": payload})
        logger.info("Completed GitHub download task_id=%s result=%s", self.request.id, payload)
        return payload
        
    except SoftTimeLimitExceeded:
        error_msg = f"GitHub download task for identifier={identifier}, component={components} exceeded time limit"
        logger.error(error_msg)
        return {
            "status": "failed",
            "message": error_msg,
            "error": "Task exceeded time limit and was terminated.",  # ← ADD error field
        }
    except Exception as exc:
        error_msg = f"GitHub download task failed: {str(exc)}"
        logger.error(error_msg)
        return {
            "status": "failed",
            "message": error_msg,
            "error": str(exc),  # ← ADD error field
        }

      
github_download_sourcecode_task = cast(DownloadGithubRepoTask, run_github_download_sourcecode_task)


def github_worker_download_sourcecode_start(
    identifier: str, 
    components: List[str],
    rdktype: str,
    rootfs_manifest_file: str,
    owner_identifier: str
) -> dict[str, Any]:
    task = github_download_sourcecode_task.apply_async(
        kwargs={
            "identifier": identifier,
            "components": components,
            "rootfs_manifest_file": rootfs_manifest_file,
            "owner_identifier": owner_identifier,
        },
        queue="github",  # ← Change from "github_tasks" to "github"
    )
    remember_task_metadata(
        task.id,
        owner_identifier,
        "github_download_source",
    )
    return queued_task_response(task.id, "GitHub source download has been queued.")


def github_worker_download_sourcecode_status(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    return build_task_status_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="GitHub source download",
        success_message="GitHub source downloaded successfully",
    )


def github_worker_download_sourcecode_cancel(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    return cancel_task_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="GitHub source download",
        status_getter=lambda current_task_id: github_worker_download_sourcecode_status(current_task_id, owner_identifier),
        cleanup_callback=None,  # ← ADD: No partial file cleanup needed for git clones
        logger=logger,
        cleanup_warning_message="",  # ← ADD: Not used when cleanup_callback is None
    )


# ------------------------------------------------------
# source code indexing task and handlers
# ------------------------------------------------------

class IndexingSourceCodeTask(Task):
    def on_failure(self, exc, task_id, args, kwargs, einfo):
        logger.error("GitHub repo indexing task %s failed: %s", task_id, exc)
        imagename = args[1] if len(args) > 1 else kwargs.get("imagename")
        if imagename:
            logger.info(
                "Preserving partial GitHub repo indexing for task %s so a later retry can resume: %s",
                task_id,
                imagename,
            )

    def on_success(self, retval, task_id, args, kwargs):
        status = str((retval or {}).get("status", "")).lower() if isinstance(retval, dict) else ""
        if status == "failed":
            logger.warning("GitHub repo indexing task %s completed with failed status payload: %s", task_id, retval)
        else:
            logger.info("GitHub repo indexing task %s completed successfully", task_id)



class IndexingSourceCodeProtocol(Protocol):
    def __call__(self, identifier: str, component: list, rootfs_manifest_path: Path, owner_identifier: str | None = None) -> dict[str, Any]:
        ...

    def apply_async(self, kwargs: dict[str, Any], queue: str) -> Any:
        ...


@celery_app.task(
    base=IndexingSourceCodeTask,
    bind=True,
    name="run_github_indexing_sourcecode_task",
    soft_time_limit=_settings.celery_task_soft_time_limit,
    time_limit=_settings.celery_task_time_limit,
)
def run_github_indexing_sourcecode_task(
    self,
    identifier: str,
    components: List[str],
    owner_identifier: str | None = None,
    force_reindex: bool = False,
) -> dict[str, Any]:
    _progress = create_progress_callback(self, logger, "Indexing Source Code ")
    _progress("Indexing_github_repo", f"GitHub repo indexing started for identifier={identifier}, components={components}", 0)
    logger.info(f"GitHub indexing source code task started for identifier={identifier}, components={components}, owner_identifier={owner_identifier}")

    if owner_identifier is None:
        error_msg = "Owner identifier is required to run GitHub download task."
        logger.error(error_msg)
        return {
            "status": "failed",
            "message": error_msg,
            "error": error_msg,
        }

    try:
        _progress("Indexing repo", f"Indexing GitHub repositories for {identifier}", 10)
        result = portal_downloader_indexing_sourcecode(
            identifier=identifier,
            components=components,
            force_reindex=force_reindex,
            progress_callback=_progress,
            owner_identifier=owner_identifier,
        )
        if result is None:
            # Downloader already emitted error via _progress callback
            # Read the current task meta to get the error message set by downloader
            current_meta = AsyncResult(self.request.id, app=celery_app).info  # ← No import needed
            
            if isinstance(current_meta, dict) and current_meta.get("message"):
                # Use the error message from downloader
                error_msg = current_meta.get("message")
            else:
                # Fallback if no message was set
                error_msg = f"GitHub indexing failed for identifier={identifier}"
            
            logger.warning(error_msg)
            return {
                "status": "failed",
                "message": error_msg,
                "error": error_msg,
            }

        if str(result.get("status") or "").lower() != "success":
            error_msg = str(result.get("message") or f"GitHub indexing failed for identifier={identifier}")
            failure_payload = {
                "status": "failed",
                "message": error_msg,
                "progress": 100,
                "step": "error",
                "error": error_msg,
            }
            self.update_state(state="COMPLETE", meta={"result": failure_payload})
            logger.error("GitHub indexing task_id=%s failed result=%s", self.request.id, failure_payload)
            return failure_payload

        _progress("processing_results", "Processing downloaded repositories", 90)

        payload = {
            "status": "success",
            "message": "GitHub indexing source code is completed.",
            "progress": 100,  
            "step": "complete",
        }
        self.update_state(state="COMPLETE", meta={"result": payload})
        logger.info("Completed GitHub indexing task_id=%s result=%s", self.request.id, payload)
        return payload
        
    except SoftTimeLimitExceeded:
        error_msg = f"GitHub indexing task for identifier={identifier}, components={components} exceeded time limit"
        logger.error(error_msg)
        return {
            "status": "failed",
            "message": error_msg,
            "error": "Task exceeded time limit and was terminated.",  # ← ADD error field
        }
    except Exception as exc:
        error_msg = f"GitHub indexing task failed: {str(exc)}"
        logger.error(error_msg)
        return {
            "status": "failed",
            "message": error_msg,
            "error": str(exc),  # ← ADD error field
        }


github_indexing_sourcecode_task = cast(IndexingSourceCodeTask, run_github_indexing_sourcecode_task)


def github_worker_indexing_sourcecode_start(
    identifier: str, 
    components: List[str],
    force_reindex: bool,
    owner_identifier: str
) -> dict[str, Any]:
    task = github_indexing_sourcecode_task.apply_async(
        kwargs={
            "identifier": identifier,
            "components": components,
            "force_reindex": force_reindex,
            "owner_identifier": owner_identifier,
        },
        queue="github",  # ← Change from "github_tasks" to "github"
    )
    remember_task_metadata(
        task.id,
        owner_identifier,
        "github_indexing_component",
    )
    return queued_task_response(task.id, "GitHub source indexing has been queued.")


def github_worker_indexing_sourcecode_status(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    return build_task_status_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="GitHub source indexing",
        success_message="GitHub source indexed successfully",
    )


def github_worker_indexing_sourcecode_cancel(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    return cancel_task_response(
        celery_app=celery_app,
        task_id=task_id,
        subject="GitHub source indexing",
        status_getter=lambda current_task_id: github_worker_indexing_sourcecode_status(current_task_id, owner_identifier),
        cleanup_callback=None,
        logger=logger,
        cleanup_warning_message="",
    )
