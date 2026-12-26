"""
GitHub source-read tool for the AI assistant.

Source code is downloaded **before** LLM analysis via the
``/source/download/start`` + ``/source/download/status`` APIs.  Once the
download is complete, each component's repository tree is extracted under::

    <incident_dir>/source/<component_name>/

This tool reads files from that pre-downloaded tree and serves them to the
LLM so it can identify the root cause and suggest a fix — without any
external network access at analysis time.

Layout expected::

    <source_base_path>/
      rdkservices/           ← component_name (repo folder)
        plugins/
          DisplaySettings/
            DisplaySettings.cpp
      ocdm/
        ...
"""

import asyncio
from pathlib import Path
from typing import Optional, List

from pydantic import BaseModel
from langchain_core.tools import StructuredTool

import logging
logger = logging.getLogger(__name__)

# Lines of context returned each side of the fault line when line_number is given.
_CONTEXT_LINES = 60
# Maximum source lines returned per page for full-file mode.
_MAX_LINES_PER_PAGE = 300


# Pydantic schema for the tool input arguments.  The LLM must supply these when calling the tool.

class GitHubSourceFetchInput(BaseModel):
    """Arguments the LLM must supply when calling the github-source-fetch tool."""

    component_name: str
    """
    Name of the impacted component as it appears in the source directory,
    e.g. ``rdkservices``, ``ocdm``, ``wpeframework``.  This is the folder
    name under ``<incident>/source/``.
    """

    file_path: str
    """
    Repository-relative path to the source file within the component tree,
    e.g. ``plugins/DisplaySettings/DisplaySettings.cpp``.
    """

    line_number: Optional[int] = None
    """
    Suspected fault line (1-based).  When supplied, the tool returns
    ``_CONTEXT_LINES`` lines of context around this line (fault marked with
    ``>>>``).  When omitted, the full file is returned with pagination.
    """

    page: int = 0
    """
    Zero-based page index for full-file pagination (ignored when line_number
    is given).  Start at 0; increment by 1 while has_more is true.
    """


# Tool factory

def make_github_source_fetch_tool(
    identifier: str,
    source_base_path: Path,
) -> StructuredTool:
    """
    Return a LangChain StructuredTool that reads pre-downloaded source files.

    Parameters
    ----------
    identifier:
        Incident identifier (used for logging only).
    source_base_path:
        Path to the ``source/`` directory inside the incident folder, i.e.
        ``<aiassistant_identifier_path>/users/<owner>/<identifier>/source/``.
        Each direct subdirectory is expected to be a downloaded component repo.
    """

    def _list_available_components() -> List[str]:
        """Return the names of components that have been downloaded."""
        if not source_base_path.exists():
            return []
        return [
            p.name for p in sorted(source_base_path.iterdir()) if p.is_dir()
        ]

    def _run(
        component_name: str,
        file_path: str,
        line_number: Optional[int] = None,
        page: int = 0,
    ) -> dict:
        logger.info(
            "github-source-fetch tool called: identifier=%s component=%s file=%s line=%s page=%d",
            identifier, component_name, file_path, line_number, page,
        )

        available = _list_available_components()

        if not available:
            return {
                "error": (
                    "No source code has been downloaded for this incident yet. "
                    "Use the /source/download/start API to download the impacted "
                    "component source before running analysis."
                ),
                "available_components": [],
            }

        component_dir = source_base_path / component_name
        if not component_dir.exists():
            return {
                "error": (
                    f"Component '{component_name}' not found in pre-downloaded source. "
                    f"Available components: {available}. "
                    "Ensure the component was downloaded via the /source/download/start API."
                ),
                "available_components": available,
            }

        source_file = component_dir / file_path.lstrip("/")
        if not source_file.exists():
            # Help the LLM discover what files are present in the component.
            nearby = [
                str(p.relative_to(component_dir))
                for p in sorted(source_file.parent.iterdir())
                if p.is_file()
            ] if source_file.parent.exists() else []
            return {
                "error": (
                    f"File '{file_path}' not found under component '{component_name}'. "
                    f"Files in the same directory: {nearby or 'directory does not exist'}."
                ),
                "component_name": component_name,
                "file_path": file_path,
                "available_components": available,
            }

        try:
            content = source_file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.error(
                "github-source-fetch: cannot read %s: %s", source_file, exc
            )
            return {
                "error": f"Cannot read source file: {exc}",
                "component_name": component_name,
                "file_path": file_path,
            }

        all_lines: List[str] = content.splitlines()
        total_lines = len(all_lines)

        base_result = {
            "component_name": component_name,
            "file_path": file_path,
            "total_lines": total_lines,
        }

        if line_number is not None:
            # Focused window around the suspected fault line (1-based → 0-based).
            idx = max(0, line_number - 1)
            start = max(0, idx - _CONTEXT_LINES)
            end = min(total_lines, idx + _CONTEXT_LINES + 1)
            window = all_lines[start:end]
            annotated = [
                f"{start + i + 1:>6}  {'>>>' if (start + i) == idx else '   '}  {line}"
                for i, line in enumerate(window)
            ]
            logger.info(
                "github-source-fetch: identifier=%s component=%s file=%s lines %d-%d fault=%d",
                identifier, component_name, file_path, start + 1, end, line_number,
            )
            return {
                **base_result,
                "mode": "fault_window",
                "fault_line": line_number,
                "window_start": start + 1,
                "window_end": end,
                "source_lines": annotated,
                "note": (
                    f"Showing {len(window)} lines around line {line_number} "
                    f"({_CONTEXT_LINES} lines of context each side). "
                    "The suspected fault line is marked with '>>>'. "
                    "Use the source to identify the root cause and propose a concrete fix."
                ),
            }

        # Full-file pagination.
        start_idx = page * _MAX_LINES_PER_PAGE
        end_idx = start_idx + _MAX_LINES_PER_PAGE
        batch = all_lines[start_idx:end_idx]
        has_more = end_idx < total_lines

        annotated_batch = [
            f"{start_idx + i + 1:>6}    {line}"
            for i, line in enumerate(batch)
        ]

        result = {
            **base_result,
            "mode": "full_file",
            "page": page,
            "has_more": has_more,
            "source_lines": annotated_batch,
        }
        if has_more:
            result["next_page"] = page + 1
            result["note"] = (
                f"Page {page} returned lines {start_idx + 1}–{min(end_idx, total_lines)} "
                f"of {total_lines}. "
                f"Call this tool again with the same component_name/file_path and "
                f"page={page + 1} to fetch the next batch. "
                "Repeat until has_more is false."
            )
            logger.warning(
                "github-source-fetch paged: identifier=%s component=%s file=%s "
                "page=%d total=%d returned=%d has_more=True",
                identifier, component_name, file_path, page, total_lines, len(batch),
            )
        else:
            logger.info(
                "github-source-fetch: identifier=%s component=%s file=%s "
                "page=%d returned=%d/%d (final page)",
                identifier, component_name, file_path, page, len(batch), total_lines,
            )

        return result

    async def _arun(
        component_name: str,
        file_path: str,
        line_number: Optional[int] = None,
        page: int = 0,
    ) -> dict:
        return await asyncio.to_thread(_run, component_name, file_path, line_number, page)

    available_hint = ", ".join(_list_available_components()) or "none downloaded yet"

    return StructuredTool.from_function(
        func=_run,
        coroutine=_arun,
        name="github_source_fetch",
        description=(
            "Read pre-downloaded source code for an impacted component identified from the "
            "minidump callstack. Source must be downloaded before analysis via the "
            "/source/download/start API. "
            f"Currently available components: [{available_hint}]. "
            "Provide component_name (the folder name under source/) and file_path "
            "(repository-relative path, e.g. plugins/Foo/Foo.cpp). "
            "If you know the suspected fault line, provide line_number and the tool returns "
            f"a {_CONTEXT_LINES}-line context window around that line (fault marked '>>>'). "
            "Without line_number the full file is returned paginated at "
            f"{_MAX_LINES_PER_PAGE} lines per page — start page=0 and increment while "
            "has_more=true. Use the source to identify the root cause and propose a concrete fix."
        ),
        args_schema=GitHubSourceFetchInput,
        return_direct=False,
    )