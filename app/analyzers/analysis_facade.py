"""Shared facade for starting / polling AI analysis tasks.

Both ``logs_analyzer`` and ``minidump_analyzer`` had near-identical thin
wrappers around :pyclass:`AiAssistantAnalyzer`.  This module provides a
single pair of helpers that both can call, eliminating the duplication.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from app.analyzers.aiassitant_analyzer import get_ai_analyzer
from app.utils.user_helpers import owner_identifier_from_user

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from app.models.user import userInfo

logger = logging.getLogger(__name__)


async def analysis_facade_start(
    *,
    identifier: str,
    type_of_analysis: str,
    process_name: Optional[str] = None,
    prompt_name: Optional[str] = None,
    llm_account: str,
    llm_provider: str,
    llm_model: str,
    current_user: Optional["userInfo"] = None,
    caller: str = "analysis",
) -> Dict[str, Any]:
    """Start an AI analysis task and return a normalised response dict.

    Parameters
    ----------
    caller:
        A human-readable label used in log messages (e.g. ``"logs"`` or
        ``"minidump"``).
    """
    owner = owner_identifier_from_user(current_user)
    logger.info(
        "%s analysis_facade_start identifier=%s type=%s owner=%s process_name=%s prompt_name=%s",
        caller, identifier, type_of_analysis, owner, process_name, prompt_name
    )
    try:
        result = await get_ai_analyzer().start_analysis_task(
            identifier=identifier,
            type_of_analysis=type_of_analysis,
            llm_account=llm_account,
            process_name=process_name,
            prompt_name=prompt_name,
            llm_provider=llm_provider,
            llm_model=llm_model,
            owner_identifier=owner,
        )
        if result:
            return {
                "status": result.get("status", "pending"),
                "message": result.get("message", f"Analysis queued for identifier: {identifier}"),
                "task_id": result.get("task_id", ""),
            }
        return {"status": "failed", "message": "Failed to start analysis.", "task_id": ""}
    except Exception:
        logger.exception("%s analysis_facade_start failed for %s", caller, identifier)
        return {"status": "failed", "message": "Error occurred during analysis.", "task_id": ""}


async def analysis_facade_status(
    *,
    task_id: str,
    current_user: Optional["userInfo"] = None,
    caller: str = "analysis",
) -> Dict[str, Any]:
    """Poll AI analysis task status and return a normalised response dict."""
    owner = owner_identifier_from_user(current_user)
    logger.info("%s analysis_facade_status task_id=%s owner=%s", caller, task_id, owner)
    try:
        result = await get_ai_analyzer().get_analysis_status(
            str(task_id),
            owner_identifier=owner,
        )
        return {
            "task_id": str(result.get("task_id") or task_id),
            "status": result.get("status", "unknown"),
            "message": result.get("message", "No message available."),
            "progress": result.get("progress", 0),
            "analysis_result": result.get("analysis_result"),
            "analysis_report": result.get("analysis_result") or {},
        }
    except PermissionError:
        raise
    except Exception:
        logger.exception("%s analysis_facade_status failed for %s", caller, task_id)
        return {
            "task_id": task_id,
            "status": "error",
            "message": "Error occurred while checking analysis status.",
            "progress": 0,
            "analysis_result": None,
            "analysis_report": {},
        }


async def analysis_facade_cancel(
    *,
    task_id: str,
    current_user: Optional["userInfo"] = None,
    caller: str = "analysis",
) -> Dict[str, Any]:
    """Cancel an AI analysis task and return a normalised response dict."""
    owner = owner_identifier_from_user(current_user)
    logger.info("%s analysis_facade_cancel task_id=%s owner=%s", caller, task_id, owner)
    try:
        result = await get_ai_analyzer().cancel_analysis_task(
            str(task_id),
            owner_identifier=owner,
        )
        return {
            "task_id": str(result.get("task_id") or task_id),
            "status": result.get("status", "unknown"),
            "message": result.get("message", "No message available."),
            "analysis_result": result.get("analysis_result"),
        }
    except PermissionError:
        raise
    except Exception:
        logger.exception("%s analysis_facade_cancel failed for %s", caller, task_id)
        return {"task_id": task_id, "status": "error", "message": "Error occurred while canceling analysis."}


async def analysis_facade_delete(
    *,
    task_id: str,
    current_user: Optional["userInfo"] = None,
    caller: str = "analysis",
) -> Dict[str, Any]:
    """Delete an AI analysis task and return a normalised response dict."""
    owner = owner_identifier_from_user(current_user)
    logger.info("%s analysis_facade_delete task_id=%s owner=%s", caller, task_id, owner)
    try:
        result = await get_ai_analyzer().delete_analysis_task(
            str(task_id),
            owner_identifier=owner,
        )
        return {
            "task_id": str(result.get("task_id") or task_id),
            "status": result.get("status", "unknown"),
            "message": result.get("message", "No message available."),
            "analysis_result": result.get("analysis_result"),
        }
    except PermissionError:
        raise
    except Exception:
        logger.exception("%s analysis_facade_delete failed for %s", caller, task_id)
        return {"task_id": task_id, "status": "error", "message": "Error occurred while deleting analysis."}
