from pathlib import Path
from typing import Optional
import asyncio
import json as _json
from pydantic import BaseModel

from langchain_core.tools import StructuredTool

from app.core.rdkstackportal.downloader import (
    downloader_extract_crashed_thread,
)

import logging
logger = logging.getLogger(__name__)

# Maximum number of callstack lines returned in a single tool call.
_MAX_CALLSTACK_LINES_PER_CALL = 500


class minidumpCallstackInput(BaseModel):
    """Arguments the LLM must supply when calling the minidump-callstack tool."""
    page: int = 0
    """Zero-based page index. Start at 0; increment by 1 while has_more is true."""


def make_minidump_callstack_tool(
    identifier: str,
    dumps_path: Path,
    dmp_txt_file: Optional[str],
    callstack_file: Optional[str],
    registers_file: Optional[str],
    callstack_path: Optional[Path],
    owner_identifier: Optional[str] = None,
) -> StructuredTool:
    """
    Factory that returns a LangChain StructuredTool scoped to one request.

    Receives all minidump artifacts discovered for this incident:
    - ``dumps_path``    : ``minidumps/dumps/`` directory
    - ``dmp_txt_file``  : raw (unresolved) callstack filename inside ``dumps_path``
    - ``dmp_json_file`` : crash metadata JSON filename inside ``dumps_path``
    - ``callstack_file``: resolved callstack filename inside ``callstack_path``
                          (``None`` when not yet symbolicated)
    - ``callstack_path``: ``dumps/callstack/`` directory (``None`` when not present)

    The tool serves the resolved callstack to the LLM when available,
    falling back to the raw txt file otherwise.  The JSON metadata is
    always included on page 0.  Callstack lines are paginated at
    ``_MAX_CALLSTACK_LINES_PER_CALL`` lines per call.
    """

    def _read(path: Path) -> Optional[str]:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.error("minidump-callstack tool: cannot read %s: %s", path, exc)
            return None

    def _run(page: int = 0) -> dict:
        logger.info(
            "minidump-callstack tool called: identifier=%s page=%d",
            identifier, page,
        )
        result: dict = {}
        file_type = "txt"
        if registers_file is not None and callstack_path is not None:
            stack_file = callstack_path / registers_file
            stack_format = "register"
        elif callstack_file is not None and callstack_path is not None:
            stack_file = callstack_path / callstack_file
            stack_format = "callstack"
        elif dmp_txt_file is not None:
            stack_file = dumps_path / dmp_txt_file
            stack_format = "original"
        else:
            result["error"] = "No callstack file available"
            return result

        text = _read(stack_file)
        result["callstack_type"] = stack_format
        if text is None:
            result["error"] = "No callstack file available"
            return result
        # Extract only the crashed thread instead of all threads
        crash_lines = downloader_extract_crashed_thread(file_type, stack_format, text)
        if crash_lines:
            total_raw_lines = len(text.splitlines())
            lines = crash_lines
            result["note_filter"] = (
                f"Showing crashed thread only: {len(lines)} frame(s) "
                f"(full file has {total_raw_lines} lines across all threads)."
            )
            logger.info(
                "minidump-callstack tool: identifier=%s extracted crash thread: %d/%d lines",
                identifier, len(lines), total_raw_lines,
            )
        else:
            lines = text.splitlines()
            logger.info(
                "minidump-callstack tool: identifier=%s no crash thread extracted, returning full callstack with %d lines",
                identifier, len(lines),
            )

        total = len(lines)
        start_idx = page * _MAX_CALLSTACK_LINES_PER_CALL
        end_idx = start_idx + _MAX_CALLSTACK_LINES_PER_CALL
        batch = lines[start_idx:end_idx]
        has_more = end_idx < total

        result["thread_callstacks"] = batch
        result["page"] = page
        result["total_lines"] = total
        result["has_more"] = has_more
        if has_more:
            result["next_page"] = page + 1
            result["note"] = (
                f"Page {page} returned lines {start_idx + 1}–{min(end_idx, total)} of {total}. "
                f"Call this tool again with page={page + 1} to retrieve the next batch. "
                "Repeat until has_more is false."
            )
            logger.warning(
                "minidump-callstack tool paged: identifier=%s page=%d total=%d returned=%d has_more=True",
                identifier, page, total, len(batch),
            )
        else:
            logger.info(
                "minidump-callstack tool: identifier=%s page=%d returned=%d/%d (final page)",
                identifier, page, len(batch), total,
            )

        return result

    async def _arun(page: int = 0) -> dict:
        return await asyncio.to_thread(_run, page)

    return StructuredTool.from_function(
        func=_run,
        coroutine=_arun,
        name="minidump_callstack",
        description=(
            f"Retrieve minidump crash callstack for this incident. "
            f"Returns the callstack text (resolved/symbolicated when available, raw otherwise) "
            f"and crash metadata JSON (signal type, fault address, thread info) on the first call. "
            f"Results are paged at {_MAX_CALLSTACK_LINES_PER_CALL} lines per call. "
            "Always start with page=0. "
            "When the response contains has_more=true, call this tool again with "
            "page=next_page to fetch the next batch. "
            "Continue until has_more=false so that no callstack lines are missed."
        ),
        args_schema=minidumpCallstackInput,
        return_direct=False,
    )
