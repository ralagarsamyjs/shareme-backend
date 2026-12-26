from __future__ import annotations

from typing import Any, Callable, Protocol

from celery import Celery, Task
from celery.result import AsyncResult


class SupportsInfo(Protocol):
    def info(self, msg: str, *args: Any) -> None:
        ...

    def warning(self, msg: str, *args: Any) -> None:
        ...


def create_progress_callback(task: Task, logger: SupportsInfo, log_prefix: str):
    def _progress(step: str, message: str, pct: int) -> None:
        task.update_state(
            state="PROGRESS",
            meta={
                "step": step,
                "message": message,
                "progress": pct,
            },
        )
        logger.info(
            "%s task_id=%s progress=%d%% step=%s message=%s",
            log_prefix,
            task.request.id,
            pct,
            step,
            message,
        )

    return _progress


def active_task_state(celery_app: Celery, task_id: str, timeout: float = 3.0) -> str | None:
    inspector = celery_app.control.inspect(timeout=timeout)
    for label, tasks in (
        ("running", inspector.active() or {}),
        ("pending", inspector.reserved() or {}),
        ("pending", inspector.scheduled() or {}),
    ):
        for worker_tasks in tasks.values():
            for task in worker_tasks:
                if str(task.get("id")) == task_id:
                    return label
    return None


def normalize_task_status(task_result: AsyncResult) -> str:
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


def queued_task_response(task_id: str, message: str) -> dict[str, Any]:
    return {
        "status": "pending",
        "message": message,
        "progress": 0,
        "step": "queued",
        "task_id": task_id,
    }


def _apply_progress_meta(
    response: dict[str, Any],
    meta: Any,
    default_message: str,
) -> None:
    if isinstance(meta, dict):
        response["message"] = str(meta.get("message") or default_message)
        if meta.get("step") is not None:
            response["step"] = str(meta.get("step") or "")
        response["progress"] = int(meta["progress"]) if meta.get("progress") is not None else response.get("progress", 0)
    else:
        response["message"] = default_message
        response.setdefault("progress", 0)


def build_task_status_response(
    celery_app: Celery,
    task_id: str,
    subject: str,
    success_message: str,
) -> dict[str, Any]:
    task_result = AsyncResult(task_id, app=celery_app)
    # Capture state once to avoid multiple backend round-trips that can race
    # with each other and cause inconsistent branching.
    _TERMINAL_STATES = {"SUCCESS", "FAILURE", "REVOKED", "COMPLETE"}
    state = task_result.state

    # Only consult the live inspector when the backend shows PENDING.
    # - If the backend already reports PROGRESS we have all the data we need;
    #   skipping the inspector prevents it from "downgrading" a PROGRESS state
    #   back to pending (inspector.reserved() can still see a task that has
    #   already started emitting progress updates).
    # - For terminal / COMPLETE states the inspector is irrelevant.
    if state in _TERMINAL_STATES or state == "PROGRESS":
        active_state = None
    else:
        active_state = active_task_state(celery_app, task_id)

    response: dict[str, Any] = {
        "task_id": task_id,
        "status": normalize_task_status(task_result),
        "message": f"{subject} status retrieved.",
    }

    meta = task_result.info
    if state == "PROGRESS":
        # Backend definitively reports in-progress state — trust it over the inspector.
        _apply_progress_meta(response, meta, f"{subject} is in progress.")
    elif active_state == "running":
        # Backend still shows PENDING but the worker is actively executing the task.
        response["status"] = "progress"
        _apply_progress_meta(response, meta, f"{subject} is in progress.")
    elif active_state == "pending" or state == "PENDING":
        response["status"] = "pending"
        response["message"] = f"{subject} is queued."
        response["progress"] = 0
        response["step"] = "queued"
    elif state == "REVOKED":
        response["status"] = "canceled"
        response["message"] = f"{subject} was canceled."
    elif state == "COMPLETE":
        if isinstance(meta, dict):
            result = meta.get("result")
            if isinstance(result, dict):
                response.update(result)
                response["status"] = str(result.get("status") or "success")
                response["message"] = str(result.get("message") or success_message)
        else:
            response["status"] = "success"
            response["message"] = success_message
    elif task_result.ready():
        if task_result.successful():
            if isinstance(task_result.result, dict):
                response.update(task_result.result)
                response["status"] = str(task_result.result.get("status") or "success")
                response["message"] = str(task_result.result.get("message") or success_message)
            else:
                response["status"] = "success"
                response["message"] = success_message
        else:
            response["status"] = "failed"
            response["message"] = f"{subject} failed."
            response["error"] = str(task_result.info)
            response["traceback"] = task_result.traceback

    return response


def cancel_task_response(
    celery_app: Celery,
    task_id: str,
    subject: str,
    status_getter: Callable[[str], dict[str, Any]],
    cleanup_callback: Callable[[str, str], Any] | None,
    logger: SupportsInfo,
    cleanup_warning_message: str,
) -> dict[str, Any]:
    task_result = AsyncResult(task_id, app=celery_app)
    # Check terminal state directly from the result backend to avoid the
    # blocking inspector round-trip that status_getter would trigger.
    _state = task_result.state
    _TERMINAL = {"SUCCESS", "FAILURE", "REVOKED", "COMPLETE"}
    if _state in _TERMINAL:
        current_status = normalize_task_status(task_result)
        return {
            "task_id": task_id,
            "status": current_status,
            "message": f"{subject} task {task_id} is already in terminal state.",
            "error": f"Task is already {current_status}.",
        }

    task_result.revoke(terminate=True, signal="SIGTERM")
    task_args = getattr(task_result, "args", None) or []
    task_kwargs = getattr(task_result, "kwargs", None) or {}
    identifier = task_kwargs.get("imagename")
    if identifier is None and isinstance(task_args, (list, tuple)) and len(task_args) > 1:
        identifier = task_args[1]
    if identifier and cleanup_callback is not None:
        try:
            cleanup_callback(task_id, str(identifier))
        except Exception as cleanup_exc:
            logger.warning(cleanup_warning_message, task_id, cleanup_exc)
    return {
        "task_id": task_id,
        "status": "canceled",
        "message": f"{subject} task {task_id} was canceled.",
    }


def delete_task_response(
    celery_app: Celery,
    task_id: str,
    subject: str,
    status_getter: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    task_result = AsyncResult(task_id, app=celery_app)
    # Check active state directly from the result backend to avoid the
    # blocking inspector round-trip that status_getter would trigger.
    _state = task_result.state
    _ACTIVE_STATES = {"PENDING", "PROGRESS"}
    if _state in _ACTIVE_STATES:
        current_status = normalize_task_status(task_result)
        return {
            "task_id": task_id,
            "status": current_status,
            "message": f"{subject} task {task_id} is still active and cannot be deleted.",
            "error": "Cancel the task before deleting it.",
        }

    task_result.forget()
    return {
        "task_id": task_id,
        "status": "deleted",
        "message": f"{subject} task {task_id} was deleted.",
    }
