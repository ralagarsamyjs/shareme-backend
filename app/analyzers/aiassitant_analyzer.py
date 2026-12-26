from __future__ import annotations
from app.config import get_settings
import asyncio
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional
from uuid import uuid4


from app.datastore.analysis.database_proxy import (
    database_create_analysis,
    database_delete_analysis,
    database_get_analysis,
    database_get_analysis_instance,
    database_update_analysis,
)
from app.workers.analysis_worker import celery_app as analysis_celery_app
from app.workers.analysis_worker import run_analysis_task as run_analysis_task_celery

import logging
logger = logging.getLogger(__name__)

ANALYSIS_TERMINAL_STATUSES = {"completed", "failed", "canceled"}
ANALYSIS_ACTIVE_STATUSES = {"pending", "running"}


def aiassistant_analyzer_utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def aiassistant_analyzer_failed_result(summary: str) -> Dict[str, Any]:
    return {
        "summary": summary,
        "suggestions": [
            "Ensure required incident files exist under incidents/<JIRA_ID>",
            "Ensure GitHub Copilot CLI is installed and authenticated",
            "Re-run analysis after resolving the issue",
        ],
        "components": [],
    }


def aiassistant_analyzer_normalize_result(raw_result: Any) -> Dict[str, Any]:
    if not raw_result:
        logger.error("AI assistant analyzer returned an empty response.")
        return aiassistant_analyzer_failed_result(
            "AI assistant analyzer returned an empty response."
        )
    if isinstance(raw_result, dict):
        return raw_result
    try:
        parsed = json.loads(raw_result)
        if isinstance(parsed, dict):
            return parsed
        return aiassistant_analyzer_failed_result(
            "AI assistant analyzer returned non-object JSON output."
        )
    except json.JSONDecodeError:
        return aiassistant_analyzer_failed_result(
            "AI assistant analyzer returned invalid JSON output."
        )


def aiassistant_analyzer_is_failed_result(result: Dict[str, Any]) -> bool:
    summary = str(result.get("summary") or "").strip().lower()
    failure_markers = (
        "failed",
        "invalid json",
        "empty response",
        "non-object json",
        "unexpected analyzer error",
        "could not",
        "no response",
    )
    return any(marker in summary for marker in failure_markers)


def aiassistant_analyzer_build_status_payload(task: Dict[str, Any]) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "task_id": task["task_id"],
        "status": task["status"],
        "progress": task.get("progress", 0),
        "message": task.get("message"),
        "error": task.get("error"),
        "created_at": task.get("created_at"),
        "started_at": task.get("started_at"),
        "completed_at": task.get("completed_at"),
    }
    if task["status"] in ANALYSIS_TERMINAL_STATUSES and task.get("result") is not None:
        payload["analysis_result"] = task["result"]
    return payload


def aiassistant_analyzer_require_task_owner(task: Dict[str, Any], owner_identifier: Optional[str]) -> None:
    if owner_identifier is None:
        return
    task_owner = task.get("owner_identifier")
    if not task_owner:
        raise PermissionError("Task ownership metadata is unavailable for this analysis task.")
    if str(task_owner) != owner_identifier:
        raise PermissionError("Analysis task does not belong to the current user.")


class AiAssistantAnalyzer:
    """Manage AI assistant analysis tasks backed by the shared datastore."""

    def __init__(self) -> None:
        settings = get_settings()
        self.analysis_db_name = settings.app_analysis_db_name
        self.analysis_db_path = Path(settings.app_analysis_db_path)
        self.analysis_db = database_get_analysis_instance(
            source_type="json",
            analysis_db_name=self.analysis_db_name,
            analysis_db_path=self.analysis_db_path,
        )

    async def _save_task(self, record: Dict[str, Any]) -> None:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, database_create_analysis, self.analysis_db, record)

    async def _update_task(self, task_id: str, **updates: Any) -> Optional[Dict[str, Any]]:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None, database_update_analysis, self.analysis_db, task_id, updates
        )

    async def _get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, database_get_analysis, self.analysis_db, task_id)

    async def _delete_task(self, task_id: str) -> None:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, database_delete_analysis, self.analysis_db, task_id)

    async def start_analysis_task(
        self,
        identifier: str,
        type_of_analysis: str,
        llm_account: str,
        llm_provider: str,
        llm_model: str,
        process_name: Optional[str] = None,
        prompt_name: Optional[str] = None,
        owner_identifier: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Queue analysis as a background task and return the task status."""
        task_id = str(uuid4())
        task_record: Dict[str, Any] = {
            "task_id": task_id,
            "owner_identifier": owner_identifier,
            "identifier": identifier,
            "type_of_analysis": type_of_analysis,
            "process_name": process_name,
            "prompt_name": prompt_name,
            "llm_account": llm_account,
            "llm_provider": llm_provider,
            "llm_model": llm_model,
            "status": "pending",
            "progress": 0,
            "message": f"Analysis for {identifier} is queued.",
            "result": None,
            "error": None,
            "created_at": aiassistant_analyzer_utcnow_iso(),
            "started_at": None,
            "completed_at": None,
        }
        await self._save_task(task_record)

        try:
            run_analysis_task_celery.apply_async(  # type: ignore[attr-defined]
                kwargs={
                    "task_id": task_id,
                    "identifier": identifier,
                    "type_of_analysis": type_of_analysis,
                    "process_name": process_name,
                    "prompt_name": prompt_name,
                    "llm_account": llm_account,
                    "llm_provider": llm_provider,
                    "llm_model": llm_model,
                    "owner_identifier": owner_identifier,
                },
                task_id=task_id,
                queue="analysis",
            )
        except Exception as exc:
            logger.exception("Failed to enqueue AI assistant analysis task")
            await self._update_task(
                task_id,
                status="failed",
                progress=100,
                message=f"Analysis for {identifier} could not be scheduled.",
                error=str(exc),
                result=aiassistant_analyzer_failed_result(
                    f"AI assistant analyzer failed to start: {exc}"
                ),
                completed_at=aiassistant_analyzer_utcnow_iso(),
            )

        task = await self._get_task(task_id)
        if task is None:
            logger.error("Failed to retrieve analysis task after creation: %s", task_id)
            return {
                "task_id": task_id,
                "status": "failed",
                "message": f"Analysis for {identifier} could not be created.",
                "progress": 100,
                "error": "Task registry error",
            }
        return aiassistant_analyzer_build_status_payload(task)

    async def get_analysis_status(self, task_id: str, owner_identifier: Optional[str] = None) -> Dict[str, Any]:
        """Return current task status."""
        task = await self._get_task(task_id)
        if task is None:
            return {
                "task_id": task_id,
                "status": "not_found",
                "message": f"Analysis task {task_id} was not found.",
                "progress": 0,
                "error": "Analysis task not found.",
            }
        aiassistant_analyzer_require_task_owner(task, owner_identifier)
        return aiassistant_analyzer_build_status_payload(task)

    async def cancel_analysis_task(self, task_id: str, owner_identifier: Optional[str] = None) -> Dict[str, Any]:
        """Cancel a queued or running Celery-backed analysis task."""
        task = await self._get_task(task_id)
        if task is None:
            return {
                "task_id": task_id,
                "status": "not_found",
                "message": f"Analysis task {task_id} was not found.",
                "progress": 0,
                "error": "Analysis task not found.",
            }
        aiassistant_analyzer_require_task_owner(task, owner_identifier)

        current_status = str(task.get("status") or "")
        if current_status == "canceled":
            return aiassistant_analyzer_build_status_payload(task)

        if current_status not in ANALYSIS_ACTIVE_STATUSES:
            return {
                "task_id": task_id,
                "status": current_status or "invalid_state",
                "message": (
                    task.get("message")
                    or f"Analysis task {task_id} cannot be canceled in its current state."
                ),
                "progress": task.get("progress", 0),
                "error": f"Analysis task is already {current_status or 'finished'}.",
                "created_at": task.get("created_at"),
                "started_at": task.get("started_at"),
                "completed_at": task.get("completed_at"),
            }

        try:
            analysis_celery_app.control.revoke(
                task_id,
                terminate=True,
                signal="SIGTERM",
            )
            updated_task = await self._update_task(
                task_id,
                status="canceled",
                progress=100,
                message=f"Analysis for {task['identifier']} was canceled by the user.",
                error="Task canceled by user.",
                completed_at=aiassistant_analyzer_utcnow_iso(),
            )
        except Exception as exc:
            logger.exception("Failed to cancel AI assistant analysis task: %s", task_id)
            return {
                "task_id": task_id,
                "status": "cancel_failed",
                "message": f"Analysis task {task_id} could not be canceled.",
                "progress": task.get("progress", 0),
                "error": str(exc),
                "created_at": task.get("created_at"),
                "started_at": task.get("started_at"),
                "completed_at": task.get("completed_at"),
            }

        if updated_task is None:
            return {
                "task_id": task_id,
                "status": "cancel_failed",
                "message": f"Analysis task {task_id} could not be updated after cancellation.",
                "progress": 100,
                "error": "Task cancellation status update failed.",
            }
        return aiassistant_analyzer_build_status_payload(updated_task)

    async def delete_analysis_task(self, task_id: str, owner_identifier: Optional[str] = None) -> Dict[str, Any]:
        """Delete a terminal analysis task from the shared datastore."""
        task = await self._get_task(task_id)
        if task is None:
            return {
                "task_id": task_id,
                "status": "not_found",
                "message": f"Analysis task {task_id} was not found.",
                "error": "Analysis task not found.",
            }
        aiassistant_analyzer_require_task_owner(task, owner_identifier)

        current_status = str(task.get("status") or "")
        if current_status in ANALYSIS_ACTIVE_STATUSES:
            return {
                "task_id": task_id,
                "status": current_status,
                "message": (
                    task.get("message")
                    or f"Analysis task {task_id} is still active and cannot be deleted."
                ),
                "error": "Cancel the task before deleting it.",
            }

        try:
            await self._delete_task(task_id)
        except Exception as exc:
            logger.exception("Failed to delete AI assistant analysis task: %s", task_id)
            return {
                "task_id": task_id,
                "status": "delete_failed",
                "message": f"Analysis task {task_id} could not be deleted.",
                "error": str(exc),
            }

        return {
            "task_id": task_id,
            "status": "deleted",
            "message": f"Analysis task {task_id} was deleted.",
        }


_ai_analyzer: Optional[AiAssistantAnalyzer] = None
_init_lock = threading.Lock()


def get_ai_analyzer() -> AiAssistantAnalyzer:
    """Return the process-wide singleton, creating it on first call."""
    global _ai_analyzer
    if _ai_analyzer is None:
        with _init_lock:
            if _ai_analyzer is None:
                _ai_analyzer = AiAssistantAnalyzer()
    return _ai_analyzer


