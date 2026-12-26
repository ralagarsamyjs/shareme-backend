from dataclasses import dataclass
from app.config import get_settings
import asyncio
from typing import Any, Protocol, cast
from pathlib import Path

# Import the actual Celery app instance
from celery.result import AsyncResult
from celery import Celery
from celery.utils.log import get_task_logger
from celery.exceptions import SoftTimeLimitExceeded

from app.core.rdkstackportal.downloader import (
    portal_downloader_dumps_details,
    portal_downloader_generate_symbols,
    portal_downloader_resolve_symbols,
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

CELERY_QUEUE_NAME = "minidump"

celery_app = Celery(
    'minidump_tasks',
    broker=_broker_url,
    backend=_backend_url
)

celery_app.conf.update(
    broker_connection_retry=True,
    broker_connection_retry_on_startup=True,
    broker_connection_max_retries=0,
    broker_heartbeat=30,
    worker_cancel_long_running_tasks_on_connection_loss=False,
)

logger.info(
    "Minidump worker configured: soft_time_limit=%s time_limit=%s broker_heartbeat=%s",
    _settings.celery_task_soft_time_limit,
    _settings.celery_task_time_limit,
    celery_app.conf.broker_heartbeat,
)


class ResolveSymbolsTask(Protocol):
    def __call__(self, identifier: str, symbols_path_str: str, owner_identifier: str | None = None) -> dict:
        ...

    def delay(self, identifier: str, symbols_path_str: str) -> Any:
        ...

    def apply_async(self, args: list[Any] | None = None, kwargs: dict[str, Any] | None = None, queue: str = "heavy") -> Any:
        ...


@celery_app.task(
    bind=True,
    name="run_resolve_symbols_task",
    soft_time_limit=_settings.celery_task_soft_time_limit,
    time_limit=_settings.celery_task_time_limit,
)
def run_resolve_symbols_task(self, identifier: str, symbols_path_str: str, owner_identifier: str | None = None) -> dict:
    symbols_path = Path(symbols_path_str)
    self.update_state(state="PROGRESS", meta={"step": "resolving_symbols", "message": f"Symbol resolution started for {identifier}"})
    logger.info("Starting resolve_symbols_task task_id=%s identifier=%s owner=%s", self.request.id, identifier, owner_identifier)
    try:
        result = asyncio.run(
            portal_downloader_resolve_symbols(
                identifier=identifier,
                symbols_path=symbols_path,
                owner_identifier=owner_identifier,
            )
        )

        if result is None:
            error_msg = f"Minidump file is corrupt or invalid format for identifier {identifier}"
            logger.error(error_msg)
            return {"status": "failed", "message": error_msg, "error": error_msg}

        if result.get("status") != "success":
            logger.error("Symbol resolution failed for %s with result=%s", identifier, result)
            return result

        payload = {
            "status": "success",
            "message": f"Symbols resolved successfully for identifier: {identifier}",
            "dmp_file": result.get("dmp_file", ""),
            "stack_file": result.get("stack_file", ""),
            "stack_path": str(result.get("stack_path", "")),
        }
        self.update_state(state="COMPLETE", meta={"result": payload})
        logger.info("Completed resolve_symbols_task task_id=%s result=%s", self.request.id, payload)
        return payload

    except SoftTimeLimitExceeded:
        logger.error("resolve_symbols_task %s exceeded time limit for %s", self.request.id, identifier)
        raise
    except Exception as exc:
        logger.error("resolve_symbols_task %s failed for %s: %s", self.request.id, identifier, exc)
        raise


resolve_symbols_task = cast(
    ResolveSymbolsTask,
    run_resolve_symbols_task,
)


# ---- Generate symbols Celery task ----

class GenerateSymbolsTask(Protocol):
    def __call__(self, identifier: str, rootfs_file: str, owner_identifier: str | None = None) -> dict:
        ...

    def apply_async(self, args: list[Any] | None = None, kwargs: dict[str, Any] | None = None, queue: str = CELERY_QUEUE_NAME) -> Any:
        ...


@celery_app.task(
    bind=True,
    name="run_generate_symbols_task",
    soft_time_limit=_settings.celery_task_soft_time_limit,
    time_limit=_settings.celery_task_time_limit,
)
def run_generate_symbols_task(self, identifier: str, rootfs_file: str, owner_identifier: str | None = None) -> dict:
    self.update_state(state="PROGRESS", meta={"step": "generating_symbols", "message": f"Symbol generation started for {identifier}", "progress": 5})
    logger.info("Starting generate_symbols_task task_id=%s identifier=%s owner=%s", self.request.id, identifier, owner_identifier)
    try:
        dumps_details = portal_downloader_dumps_details(identifier, owner_identifier=owner_identifier)
        if not dumps_details:
            error_msg = f"No dumps details found for identifier {identifier}"
            logger.error(error_msg)
            return {"status": "failed", "message": error_msg, "error": error_msg}

        dumps_path = Path(dumps_details.get("dumps_path", ""))
        dmp_txt_file = dumps_details.get("dmp_txt_file", "")

        if not dumps_path or not rootfs_file:
            error_msg = f"Missing dumps_path or rootfs_file for identifier {identifier}"
            logger.error(error_msg)
            return {"status": "failed", "message": error_msg, "error": error_msg}

        self.update_state(state="PROGRESS", meta={"step": "generating_symbols", "message": "Extracting modules and generating symbols", "progress": 30})

        symbols_path = asyncio.run(
            portal_downloader_generate_symbols(
                dmp_txt_file=dmp_txt_file,
                dumps_path=dumps_path,
                rootfs_file=rootfs_file,
                current_user=None,
            )
        )

        if symbols_path is None:
            error_msg = f"Failed to generate symbols for identifier {identifier}."
            logger.warning(error_msg)
            return {"status": "failed", "message": error_msg, "error": error_msg}

        payload = {
            "status": "success",
            "message": "Symbols generated successfully",
            "symbols_path": str(symbols_path),
        }
        self.update_state(state="COMPLETE", meta={"result": payload})
        logger.info("Completed generate_symbols_task task_id=%s result=%s", self.request.id, payload)
        return payload
    except SoftTimeLimitExceeded:
        logger.error("generate_symbols_task %s exceeded time limit for %s", self.request.id, identifier)
        raise
    except Exception as exc:
        logger.error("generate_symbols_task %s failed for %s: %s", self.request.id, identifier, exc)
        raise


generate_symbols_task = cast(GenerateSymbolsTask, run_generate_symbols_task)


def _resolve_normalize_status(task_result: AsyncResult) -> str:
    state = str(task_result.state).upper()
    if state == "REVOKED":
        return "canceled"
    if state == "FAILURE":
        return "failed"
    if state in {"SUCCESS", "COMPLETE"}:
        return "success"
    if state == "PROGRESS":
        return "progress"
    if state == "PENDING":
        return "pending"
    return state.lower()


# ---- Generate symbols worker API ----

def minidump_worker_generate_symbols_start(identifier: str, rootfs_file: str, owner_identifier: str) -> dict[str, Any]:
    logger.info("Queueing generate_symbols_task for identifier=%s owner=%s", identifier, owner_identifier)
    task = generate_symbols_task.apply_async(
        kwargs={
            "identifier": identifier,
            "rootfs_file": rootfs_file,
            "owner_identifier": owner_identifier,
        },
        queue=CELERY_QUEUE_NAME,
    )
    remember_task_metadata(task.id, owner_identifier, "minidump_generate_symbols")
    return {"status": "pending", "message": "Symbol generation has been queued.", "task_id": task.id}


def minidump_worker_generate_symbols_status(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    task_result = AsyncResult(task_id, app=celery_app)
    response: dict[str, Any] = {
        "task_id": task_id,
        "status": _resolve_normalize_status(task_result),
        "message": "Symbol generation status retrieved.",
        "progress": 0,
    }
    meta = task_result.info
    if task_result.state == "PROGRESS":
        if isinstance(meta, dict):
            response["message"] = str(meta.get("message") or "Symbol generation is in progress.")
            response["step"] = str(meta.get("step") or "")
            response["progress"] = int(meta["progress"]) if meta.get("progress") is not None else 0
        else:
            response["message"] = "Symbol generation is in progress."
            response["step"] = ""
            response["progress"] = 0
    elif task_result.state == "REVOKED":
        response["status"] = "canceled"
        response["message"] = "Symbol generation was canceled."
    elif task_result.state == "COMPLETE":
        if isinstance(meta, dict):
            result = meta.get("result")
            if isinstance(result, dict):
                response.update(result)
                response["status"] = str(result.get("status") or "success")
                response["message"] = str(result.get("message") or "Symbols generated successfully")
                response["progress"] = 100
    elif task_result.ready():
        if task_result.successful():
            if isinstance(task_result.result, dict):
                response.update(task_result.result)
                response["status"] = str(task_result.result.get("status") or "success")
                response["message"] = str(task_result.result.get("message") or "Symbols generated successfully")
                response["progress"] = 100
            else:
                response["status"] = "success"
                response["message"] = "Symbols generated successfully"
                response["progress"] = 100
        else:
            response["status"] = "failed"
            response["message"] = "Symbol generation failed."
            response["error"] = str(task_result.info)
    return response


def minidump_worker_generate_symbols_cancel(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    task_result = AsyncResult(task_id, app=celery_app)
    current_status = minidump_worker_generate_symbols_status(task_id, owner_identifier).get("status")
    if current_status in {"success", "failed", "canceled"}:
        return {
            "task_id": task_id,
            "status": str(current_status),
            "message": f"Symbol generation task {task_id} is already in terminal state.",
            "error": f"Task is already {current_status}.",
        }
    task_result.revoke(terminate=True, signal="SIGTERM")
    return {"task_id": task_id, "status": "canceled", "message": f"Symbol generation task {task_id} was canceled."}


def minidump_worker_generate_symbols_delete(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    task_result = AsyncResult(task_id, app=celery_app)
    current_status = minidump_worker_generate_symbols_status(task_id, owner_identifier).get("status")
    if current_status in {"pending", "progress"}:
        return {
            "task_id": task_id,
            "status": str(current_status),
            "message": f"Symbol generation task {task_id} is still active and cannot be deleted.",
            "error": "Cancel the task before deleting it.",
        }
    task_result.forget()
    delete_task_metadata(task_id)
    return {"task_id": task_id, "status": "deleted", "message": f"Symbol generation task {task_id} was deleted."}



def minidump_worker_resolve_symbols_start(identifier: str, symbols_path: Path, owner_identifier: str) -> dict[str, Any]:
    logger.info("Queueing resolve_symbols_task for identifier=%s owner=%s", identifier, owner_identifier)
    task = resolve_symbols_task.apply_async(
        kwargs={
            "symbols_path_str": str(symbols_path),
            "identifier": identifier,
            "owner_identifier": owner_identifier,
        },
        queue=CELERY_QUEUE_NAME,
    )
    remember_task_metadata(task.id, owner_identifier, "minidump_resolve_symbols")
    return {"status": "pending", "message": "Symbol resolution has been queued.", "task_id": task.id}


def minidump_worker_resolve_symbols_status(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    task_result = AsyncResult(task_id, app=celery_app)
    response: dict[str, Any] = {
        "task_id": task_id,
        "status": _resolve_normalize_status(task_result),
        "message": "Symbol resolution status retrieved.",
        "progress": 0,
        "dmp_file": "",
        "stack_file": "",
        "stack_path": "",
    }
    meta = task_result.info
    if task_result.state == "PROGRESS":
        if isinstance(meta, dict):
            response["message"] = str(meta.get("message") or "Symbol resolution is in progress.")
            response["step"] = str(meta.get("step") or "")
        else:
            response["message"] = "Symbol resolution is in progress."
            response["step"] = ""
    elif task_result.state == "REVOKED":
        response["status"] = "canceled"
        response["message"] = "Symbol resolution was canceled."
    elif task_result.state == "COMPLETE":
        if isinstance(meta, dict):
            result = meta.get("result")
            if isinstance(result, dict):
                response.update(result)
                response["status"] = str(result.get("status") or "success")
                response["message"] = str(result.get("message") or "Symbols resolved successfully")
                response["progress"] = result.get("progress", 100)
                response["dmp_file"] = result.get("dmp_file", "")
                response["stack_file"] = result.get("stack_file", "")
                response["stack_path"] = result.get("stack_path", "")
    elif task_result.ready():
        if task_result.successful():
            if isinstance(task_result.result, dict):
                response.update(task_result.result)
                response["status"] = str(task_result.result.get("status") or "success")
                response["message"] = str(task_result.result.get("message") or "Symbols resolved successfully")
                response["progress"] = task_result.result.get("progress", 100)
                response["dmp_file"] = task_result.result.get("dmp_file", "")
                response["stack_file"] = task_result.result.get("stack_file", "")
                response["stack_path"] = task_result.result.get("stack_path", "")
            else:
                response["status"] = "success"
                response["message"] = "Symbols resolved successfully"
        else:
            response["status"] = "failed"
            response["message"] = "Symbol resolution failed."
            response["error"] = str(task_result.info)
    return response


def minidump_worker_resolve_symbols_cancel(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    task_result = AsyncResult(task_id, app=celery_app)
    current_status = minidump_worker_resolve_symbols_status(task_id, owner_identifier).get("status")
    if current_status in {"success", "failed", "canceled"}:
        return {
            "task_id": task_id,
            "status": str(current_status),
            "message": f"Symbol resolution task {task_id} is already in terminal state.",
            "error": f"Task is already {current_status}.",
        }
    task_result.revoke(terminate=True, signal="SIGTERM")
    return {"task_id": task_id, "status": "canceled", "message": f"Symbol resolution task {task_id} was canceled."}


def minidump_worker_resolve_symbols_delete(task_id: str, owner_identifier: str) -> dict[str, Any]:
    require_task_owner(task_id, owner_identifier)
    task_result = AsyncResult(task_id, app=celery_app)
    current_status = minidump_worker_resolve_symbols_status(task_id, owner_identifier).get("status")
    if current_status in {"pending", "progress"}:
        return {
            "task_id": task_id,
            "status": str(current_status),
            "message": f"Symbol resolution task {task_id} is still active and cannot be deleted.",
            "error": "Cancel the task before deleting it.",
        }
    task_result.forget()
    delete_task_metadata(task_id)
    return {"task_id": task_id, "status": "deleted", "message": f"Symbol resolution task {task_id} was deleted."}


#------------------------------------------------------------------------------------------------
# The CeleryConfig dataclass is used to load and validate Celery-related settings 
# from the application configuration. 
#------------------------------------------------------------------------------------------------


@dataclass
class CeleryConfig:
    # Configuration for Celery
    celery_broker_url: str
    celery_backend_url: str
    celery_logging_path: str
    celery_logging_level: str
    celery_logging_filename: str
    celery_task_soft_time_limit: int = 5400  # Default to 1.5 hours
    celery_task_time_limit: int = 6000  # Default to 1.67 hours

    @classmethod
    def from_settings(cls) -> "CeleryConfig":
        settings = get_settings()
        return cls(
            celery_broker_url=settings.celery_broker_url
            , celery_backend_url=settings.celery_backend_url
            , celery_logging_path=settings.celery_logging_path
            , celery_logging_level=settings.celery_logging_level
            , celery_logging_filename=settings.celery_logging_filename
            , celery_task_soft_time_limit=settings.celery_task_soft_time_limit
            , celery_task_time_limit=settings.celery_task_time_limit
        )

    def validate(self) -> None:
        if not self.celery_broker_url:
            raise ValueError("CELERY_BROKER_URL is required")
        if not self.celery_backend_url:
            raise ValueError("CELERY_BACKEND_URL is required")
