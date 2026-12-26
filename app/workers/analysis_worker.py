"""
Celery worker for AI-assistant analysis tasks.

Architecture
------------
FastAPI (API process)                  Celery worker process(es)
─────────────────────────────────      ──────────────────────────────────────
start_analysis_task()                  run_analysis_task(task_id, ...)
  ├─ writes "pending" record to DB       ├─ updates DB → "running"
    ├─ enqueues run_analysis_task on the   ├─ calls process_incident_request()
    │  analysis queue via apply_async()   │
  └─ returns {task_id, status}       └─ updates DB → "completed" / "failed"

The JSON analysis DB (or Redis) is the shared state between the API and
worker processes.  FastAPI never runs the analysis itself — it only enqueues
the task and reads back status / result from the shared DB.

Worker startup (example)
------------------------
    celery -A app.workers.analysis_worker worker \
        --queues analysis \
        --concurrency 4 \
        --loglevel INFO

Or add it alongside the existing minidump heavy-worker in the systemd unit.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional
from app.config import get_settings

from celery import Celery, Task
from celery.exceptions import SoftTimeLimitExceeded
from celery.utils.log import get_task_logger

from app.core.aiassistant.incidents.ai_assistant import process_incident_request
from app.datastore.analysis.database_proxy import (
    database_get_analysis_instance,
    database_get_analysis,
    database_update_analysis,
)

# ---------------------------------------------------------------------------
# Module-level logger (Celery task logger captures worker context)
# ---------------------------------------------------------------------------

logger = get_task_logger(__name__)

# ---------------------------------------------------------------------------
# Celery application  (mirrors minidump_worker bootstrap)
# ---------------------------------------------------------------------------

_settings = get_settings()
_broker_url = _settings.celery_broker_url or "redis://localhost:6379/0"
_backend_url = _settings.celery_backend_url or "redis://localhost:6379/0"

celery_app = Celery(
    "analysis_tasks",
    broker=_broker_url,
    backend=_backend_url,
)

# ---------------------------------------------------------------------------
# Helpers (pure functions, no state)
# ---------------------------------------------------------------------------


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _failed_result(summary: str) -> Dict[str, Any]:
    return {
        "summary": summary,
        "suggestions": [
            "Ensure required incident files exist under incidents/<JIRA_ID>",
            "Ensure GitHub Copilot CLI is installed and authenticated",
            "Re-run analysis after resolving the issue",
        ],
        "components": [],
    }


def _normalize_analysis_result(raw_result: Any) -> Dict[str, Any]:
    if not raw_result:
        logger.error("AI assistant analyzer returned an empty response.")
        raise RuntimeError("AI assistant analyzer returned an empty response.")
    if isinstance(raw_result, dict):
        return raw_result
    try:
        parsed = json.loads(raw_result)
        if isinstance(parsed, dict):
            return parsed
        raise RuntimeError("AI assistant analyzer returned non-object JSON output.")
    except json.JSONDecodeError as exc:
        raise RuntimeError("AI assistant analyzer returned invalid JSON output.") from exc


# def _is_failed_analysis_result(result: Dict[str, Any]) -> bool:
#     summary = str(result.get("summary") or "").strip().lower()
#     failure_markers = (
#         "failed",
#         "invalid json",
#         "empty response",
#         "non-object json",
#         "unexpected analyzer error",
#         "could not",
#         "no response",
#     )
#     return any(marker in summary for marker in failure_markers)


def _open_analysis_db():
    """Open a fresh DB handle for use inside a Celery worker process."""
    settings = get_settings()
    return database_get_analysis_instance(
        source_type="json",
        analysis_db_name=settings.app_analysis_db_name,
        analysis_db_path=Path(settings.app_analysis_db_path),
    )


def _is_canceled_status(status: Optional[str]) -> bool:
    return (status or "").lower() == "canceled"


# ---------------------------------------------------------------------------
# Custom Task base — lifecycle hooks
# ---------------------------------------------------------------------------


class AnalysisTask(Task):
    """Base class that logs task lifecycle and updates DB on hard failure."""

    def on_failure(self, exc, task_id, args, kwargs, einfo):
        logger.error(
            "Analysis task %s failed with uncaught exception: %s", task_id, exc
        )
        # Best-effort DB update so the caller doesn't see "running" forever.
        resolved_task_id = kwargs.get("task_id") or (args[0] if args else None)
        try:
            if resolved_task_id:
                db = _open_analysis_db()
                existing_task = database_get_analysis(db, resolved_task_id)
                if existing_task and _is_canceled_status(existing_task.get("status")):
                    logger.info("Skipping failure update for already canceled analysis %s", resolved_task_id)
                    return
                database_update_analysis(
                    db,
                    resolved_task_id,
                    {
                        "status": "failed",
                        "progress": 100,
                        "message": f"Worker task {resolved_task_id} failed with an unexpected error.",
                        "error": str(exc),
                        "result": _failed_result(f"Unexpected worker error: {exc}"),
                        "completed_at": _utcnow_iso(),
                    },
                )
        except Exception:  # noqa: BLE001
            logger.exception(
                "Could not update DB after task failure for %s",
                resolved_task_id or task_id,
            )

    def on_success(self, retval, task_id, args, kwargs):
        logger.info("Analysis task %s completed successfully.", task_id)
        # Best-effort DB update so that any consumer polling status sees "completed".
        resolved_task_id = kwargs.get("task_id") or (args[0] if args else None)
        if not resolved_task_id:
            return
        try:
            db = _open_analysis_db()
            existing = database_get_analysis(db, resolved_task_id)
            if existing and existing.get("status") not in {"completed", "failed", "canceled"}:
                database_update_analysis(
                    db,
                    resolved_task_id,
                    {
                        "status": "completed",
                        "progress": 100,
                        "message": f"Analysis task {resolved_task_id} completed successfully.",
                        "completed_at": _utcnow_iso(),
                    },
                )
        except Exception:  # noqa: BLE001
            logger.exception("Could not update DB on success for %s", resolved_task_id)


# ---------------------------------------------------------------------------
# Celery task
# ---------------------------------------------------------------------------


@celery_app.task(
    base=AnalysisTask,
    bind=True,
    name="run_analysis_task",
    soft_time_limit=_settings.celery_task_soft_time_limit,
    time_limit=_settings.celery_task_time_limit,
)
def run_analysis_task(
    self,
    task_id: str,
    identifier: str,
    type_of_analysis: str,
    llm_account: str,
    llm_provider: str,
    llm_model: str,
    prompt_name: Optional[str] = None,
    process_name: Optional[str] = None,
    owner_identifier: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute an AI-assistant incident analysis and persist the result.

    Parameters
    ----------
    task_id:
        The ``task_id`` already stored in the DB by FastAPI (status="pending").
    identifier:
        JIRA ticket ID or other incident identifier.
    type_of_analysis:
        Analysis mode (e.g. ``"crash"``, ``"logs"``).
    process_name:
        Optional component / process name.
    prompt_name:
        Optional name of the prompt to use for generation.
    llm_provider:
        LLM provider override.
    llm_model:
        LLM model override.

    Returns
    -------
    dict
        ``{"status": "completed"|"failed", "task_id": task_id}``
    """
    db = _open_analysis_db()
    existing_task = database_get_analysis(db, task_id)
    if existing_task and owner_identifier is None:
        owner_identifier = existing_task.get("owner_identifier")
    if existing_task and _is_canceled_status(existing_task.get("status")):
        logger.info("Skipping execution for already canceled analysis %s", task_id)
        return {"status": "canceled", "task_id": task_id}

    # ── Step 1: Mark as running ──────────────────────────────────────────
    database_update_analysis(
        db,
        task_id,
        {
            "status": "running",
            "progress": 15,
            "message": f"Analysis for {identifier} has started.",
            "started_at": _utcnow_iso(),
        },
    )
    logger.info(
        "run_analysis_task started: task_id=%s identifier=%s mode=%s",
        task_id,
        identifier,
        type_of_analysis,
    )

    try:
        # ── Step 2: Run analysis (async → sync bridge) ───────────────────
        # Celery workers are synchronous processes; asyncio.run() creates a
        # fresh event loop for each task so there is no loop-reuse conflict.
        database_update_analysis(
            db,
            task_id,
            {
                "status": "running",
                "progress": 40,
                "message": f"Running AI analysis for {identifier}.",
            },
        )
        logger.info("run_analysis_task progress 40%%: task_id=%s provider=%s model_name=%s prompt_name=%s process_name=%s", task_id, llm_provider, llm_model, prompt_name, process_name)
        raw_result = asyncio.run(
            process_incident_request(
                identifier=identifier,
                owner_identifier=owner_identifier,
                mode=type_of_analysis,
                component_name=process_name,
                account_name=llm_account,
                model_name=llm_model,
                provider_name=llm_provider,
                prompt_name=prompt_name,
            )
        )

        database_update_analysis(
            db,
            task_id,
            {
                "status": "running",
                "progress": 75,
                "message": f"Processing analysis result for {identifier}.",
            },
        )
        logger.info("run_analysis_task progress 75%%: task_id=%s provider=%s model_name=%s prompt_name=%s process_name=%s", task_id, llm_provider, llm_model, prompt_name, process_name)
        parsed_result = _normalize_analysis_result(raw_result)
        # is_failure = _is_failed_analysis_result(parsed_result)
        latest_task = database_get_analysis(db, task_id)
        if latest_task and _is_canceled_status(latest_task.get("status")):
            logger.info("Analysis %s was canceled while running; skipping final result write", task_id)
            return {"status": "canceled", "task_id": task_id}

        # ── Step 3: Persist outcome ──────────────────────────────────────
        final_status = "completed"
        database_update_analysis(
            db,
            task_id,
            {
                "status": final_status,
                "progress": 100,
                "message": f"Analysis for {identifier} completed successfully.",
                "error": None,
                "result": parsed_result,
                "completed_at": _utcnow_iso(),
            },
        )
        logger.info(
            "run_analysis_task finished: task_id=%s status=%s provider=%s model_name=%s prompt_name=%s process_name=%s", task_id, final_status, llm_provider, llm_model, prompt_name, process_name
        )
        return {"status": final_status, "task_id": task_id}

    except SoftTimeLimitExceeded:
        logger.error(
            "run_analysis_task %s exceeded soft time limit for %s", task_id, identifier
        )
        latest_task = database_get_analysis(db, task_id)
        if latest_task and _is_canceled_status(latest_task.get("status")):
            logger.info("Analysis %s exceeded time limit after cancellation; keeping canceled state", task_id)
            raise
        database_update_analysis(
            db,
            task_id,
            {
                "status": "failed",
                "progress": 100,
                "message": f"Analysis for {identifier} timed out.",
                "error": "Task exceeded the configured time limit.",
                "result": _failed_result(
                    "Analysis timed out — increase celery_task_soft_time_limit if needed."
                ),
                "completed_at": _utcnow_iso(),
            },
        )
        raise  # re-raise so Celery marks the task as FAILURE in its backend

    except Exception as exc:  # noqa: BLE001
        logger.exception(
            "run_analysis_task %s raised an unexpected error for %s provider=%s model_name=%s prompt_name=%s process_name=%s", task_id, identifier, llm_provider, llm_model, prompt_name, process_name
        )
        latest_task = database_get_analysis(db, task_id)
        if latest_task and _is_canceled_status(latest_task.get("status")):
            logger.info("Analysis %s raised after cancellation; keeping canceled state", task_id)
            raise
        database_update_analysis(
            db,
            task_id,
            {
                "status": "failed",
                "progress": 100,
                "message": f"Analysis for {identifier} failed.",
                "error": str(exc),
                "result": _failed_result(f"AI assistant analyzer failed: {exc}"),
                "completed_at": _utcnow_iso(),
            },
        )
        raise  # re-raise so Celery marks the task as FAILURE in its backend
