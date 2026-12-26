"""
logsset_finder.py

Identifies the correct log-set folder inside an uploaded log archive by
grepping for a crash timestamp string.  The result is returned as a
relative path (e.g. "opt/logs/RDKB_Log_20260312_182345") that can be
passed downstream to the events-generation worker.

Two archive formats are supported:

  Nested format  — files live under opt/logs/<folder>/
                   Returns e.g. "opt/logs/04-11-26-01-36AM-logbackup"

  Flat format    — all files sit at the archive root with a
                   "<timestamp>-[bakN_]<logname>" naming scheme.
                   The archive is reorganised into current/, backup1/ …
                   and the name of the matching backup is returned
                   (e.g. "current", "backup1").
                   This matches what extract_fingerprints_logs() expects
                   for selected_logs_path when is_flat_format() is True.
"""

import asyncio
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

import logging

from app.core.logevents.plaso.logs_events_generator import (
    is_flat_format,
    FLAT_FILENAME_RE,
)

logger = logging.getLogger(__name__)


class searchLogsHandler:

    def handler_find_logsset(self, archive_path: Path, log_file_path: str, issue_timestamp: str) -> Optional[str]:
        tmp_dir = tempfile.mkdtemp(prefix="clearticket_logs_")
        try:
            try:
                with tarfile.open(str(archive_path), "r:*") as tar:
                    tar.extractall(tmp_dir)
            except Exception as exc:
                logger.error("Failed to extract archive %s: %s", log_file_path, exc)
                return None

            tmp_path = Path(tmp_dir)

            # ── Flat-format: timestamp-prefixed files at archive root ──────────
            if is_flat_format(tmp_path):
                logger.info(
                    "Detected flat-format archive; grepping in-place without reorganising"
                )
                try:
                    result = subprocess.run(
                        ["grep", "-r", "-l", "-m", "1", issue_timestamp, str(tmp_path)],
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    matched_files = [l.strip() for l in result.stdout.splitlines() if l.strip()]
                except subprocess.TimeoutExpired:
                    logger.warning("grep timed out in flat-format archive")
                    return None
                except Exception as exc:
                    logger.error("grep failed in flat-format archive: %s", exc)
                    return None

                if not matched_files:
                    logger.warning(
                        "Flat-format: no file contains timestamp '%s'", issue_timestamp
                    )
                    return None

                # Derive the backup name from the matched filename using the
                # same regex that reorganize_flat_backups uses — no file moves needed.
                for matched in matched_files:
                    fname = Path(matched).name
                    logger.info(f"file matched in flat-format archive: {fname}")
                    m = FLAT_FILENAME_RE.match(fname)

                    if m:
                        backup_name = f"backup{m.group(3)}" if m.group(3) else "current"
                        logger.info(
                            "Flat-format: timestamp '%s' found in '%s' → backup '%s'",
                            issue_timestamp, fname, backup_name,
                        )
                        return backup_name

                logger.warning(
                    "Flat-format: matched files did not parse to a backup name: %s",
                    matched_files,
                )
                return None

            # ── Nested format (opt/logs/ sub-tree or archive root) ────────────
            opt_logs = tmp_path / "opt" / "logs"
            search_root = opt_logs if opt_logs.exists() else tmp_path
            logger.info(
                "Grepping in '%s' for timestamp: %s",
                "opt/logs" if opt_logs.exists() else "root",
                issue_timestamp,
            )

            try:
                grep_proc = subprocess.run(
                    ["grep", "-r", "-m", "5", issue_timestamp, str(search_root)],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                output = grep_proc.stdout.strip()
            except subprocess.TimeoutExpired:
                logger.warning(
                    "grep timed out searching for timestamp: %s", issue_timestamp
                )
                return None
            except Exception as exc:
                logger.error("grep failed: %s", exc)
                return None

            if not output:
                logger.warning(
                    "No log entries found matching timestamp: %s", issue_timestamp
                )
                return None

            # Parse first match — format: /tmp/xxx/folder/file.log:line:content
            first_line = output.split("\n")[0]
            matched_file = first_line.split(":")[0]
            try:
                relative = Path(matched_file).relative_to(tmp_path)
            except ValueError:
                relative = Path(matched_file)

            # For nested archives (opt/logs/<folder>/file.log) this yields
            # "opt/logs/<folder>"; for archives with files at root it yields "".
            log_folder = str(relative.parent) if len(relative.parts) > 1 else ""
            logger.info(
                "Matched log folder: '%s', matched file: %s",
                log_folder,
                matched_file,
            )
            return log_folder

        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    async def handler_find_log_folder_by_timestamp(
        self,
        issue_timestamp: str,
        log_file_path: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Extract a log archive and grep for *issue_timestamp* to determine which
        sub-folder contains log entries that match the crash time.

        Args:
            issue_timestamp: Human-readable timestamp string to search for,
                             e.g. "2026-03-12 18:23" (minute precision).
            log_file_path:   Absolute path to the uploaded log archive
                             (.tgz / .tar.gz / .tar).

        Returns:
            {"log_folder": "<relative-path>"} on success, None on failure.
            *log_folder* is relative to the archive root, e.g.:
              - "opt/logs/RDKB_Log_20260312_182345"  (nested archive)
              - "RDKB_Log_20260312_182345"            (flat archive)
              - ""                                    (files at archive root)
        """
        if not log_file_path:
            logger.error("No log file path provided for timestamp search")
            return None

        archive_path = Path(log_file_path)
        if not archive_path.exists():
            logger.error("Log archive not found: %s", log_file_path)
            return None

        log_folder = await asyncio.to_thread(
            self.handler_find_logsset, archive_path, log_file_path, issue_timestamp
        )
        if log_folder is None:
            return None

        return {"log_folder": log_folder}
