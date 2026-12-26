
from datetime import datetime
from pathlib import Path
from typing import Optional
import asyncio
from pydantic import BaseModel

from langchain_core.tools import StructuredTool
from app.datastore.logs.database_proxy import (
    logs_events_get_db_instance,
    logs_events_get_events,
    logs_events_get_starttime,
    logs_events_get_endtime,
)

import logging
logger = logging.getLogger(__name__)

# Maximum number of raw log lines returned in a single tool call.
# Keeping this well under the model context window forces the LLM to
# work with narrow time windows rather than dumping the full dataset.
_MAX_EVENTS_PER_CALL = 500


class _LogsEventsInput(BaseModel):
    """Arguments the LLM must supply when calling the logs-events tool."""
    starttime: datetime
    endtime: datetime
    page: int = 0
    """Zero-based page index. Start at 0; increment by 1 while has_more is true."""


def make_logs_events_tool(
    identifier: str,
    events_file: str,
    events_path: Path,
    owner_identifier: Optional[str] = None,
) -> StructuredTool:
    """
    Factory that returns a LangChain StructuredTool scoped to one request.

    Opens the events DB directly from the resolved path so that:
    - Path resolution is deterministic (no hidden fallback surprises)
    - The actual DB range can be returned when 0 events are found,
      giving the LLM the information it needs to retry with a valid window.

    Each call produces a fresh DB instance with its own in-memory DataFrame
    so concurrent users are fully isolated.
    """

    def _run(starttime: datetime, endtime: datetime, page: int = 0) -> dict:
        logger.info(
            "logs_events tool called: identifier=%s starttime=%s endtime=%s page=%d",
            identifier, starttime, endtime, page,
        )
        try:
            db = logs_events_get_db_instance(
                source_type="json",
                logs_events_db_name=events_file,
                logs_events_db_path=events_path,
            )
        except FileNotFoundError:
            logger.error(
                "logs_events tool: events file not found: %s / %s",
                events_path, events_file,
            )
            return {"events": [], "error": f"Events file not found: {events_path / events_file}"}

        events = logs_events_get_events(db, starttime, endtime)

        if not events:
            actual_start = logs_events_get_starttime(db)
            actual_end = logs_events_get_endtime(db)
            logger.warning(
                "logs_events tool: 0 events for identifier=%s in [%s, %s]. "
                "Actual DB range: [%s, %s]",
                identifier, starttime, endtime, actual_start, actual_end,
            )
            return {
                "events": [],
                "note": (
                    f"No events found in the requested window [{starttime}, {endtime}]. "
                    f"The events database for this incident covers [{actual_start}, {actual_end}]. "
                    "Call this tool again with starttime/endtime adjusted to that range."
                ),
            }

        total = len(events)
        start_idx = page * _MAX_EVENTS_PER_CALL
        end_idx = start_idx + _MAX_EVENTS_PER_CALL
        batch = events[start_idx:end_idx]
        has_more = end_idx < total

        result: dict = {
            "events": batch,
            "page": page,
            "total": total,
            "has_more": has_more,
        }
        if has_more:
            result["next_page"] = page + 1
            result["note"] = (
                f"Page {page} returned events {start_idx + 1}–{min(end_idx, total)} of {total}. "
                f"Call this tool again with the same starttime/endtime and page={page + 1} "
                "to retrieve the next batch. Repeat until has_more is false."
            )
            logger.warning(
                "logs_events tool paged result: identifier=%s page=%d total=%d returned=%d has_more=True",
                identifier, page, total, len(batch),
            )
        else:
            logger.info(
                "logs_events tool: identifier=%s page=%d returned=%d/%d (final page)",
                identifier, page, len(batch), total,
            )
        return result

    async def _arun(starttime: datetime, endtime: datetime, page: int = 0) -> dict:
        return await asyncio.to_thread(_run, starttime, endtime, page)

    return StructuredTool.from_function(
        func=_run,
        coroutine=_arun,
        name="logs_events",
        description=(
            f"Retrieve raw log lines between starttime and endtime for the current incident. "
            f"Results are paged at {_MAX_EVENTS_PER_CALL} lines per call. "
            "Always start with page=0. "
            "When the response contains has_more=true, call this tool again with the same "
            "starttime/endtime and page=next_page to fetch the next batch. "
            "Continue until has_more=false so that no events are missed. "
            "If 0 events are returned, the response includes the actual available date range "
            "so you can retry with corrected time bounds."
        ),
        args_schema=_LogsEventsInput,
        return_direct=False,
    )
