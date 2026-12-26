from dataclasses import dataclass
from typing import Callable, Optional
from app.config import get_settings
from pathlib import Path
import math
import os, re, tempfile, tarfile, shutil

# plaso
from app.core.logevents.plaso.run import plaso_run
from app.core.logevents.plaso.consolidate_events import logevents_consolidate_all_events

# logger
import logging
logger = logging.getLogger(__name__)


PRINTABLE_LOG_BYTES = set(range(32, 127)) | {9, 10, 13}

# ---------------------------------------------------------------------------
# Flat-format archive support (RDK-V / Sky TV device log packaging)
# ---------------------------------------------------------------------------
# In the flat format every log file is placed directly at the archive root
# with a timestamp prefix and an optional rotation tag:
#
#   <timestamp>-<logname>          →  current (most recent logs)
#   <timestamp>-bak1_<logname>     →  backup1 (one rotation older)
#   <timestamp>-bak2_<logname>     →  backup2
#   <timestamp>-bak3_<logname>     →  backup3
#
# Example filenames:
#   05-04-26-08-29PM-messages.txt
#   05-04-26-08-29PM-bak1_messages.txt
#   05-04-26-08-29PM-bak3_wpeframework.log.2
#
# The "backups" mirror the log-rotation scheme on-device: when a log set is
# backed up the active set becomes backup1, backup1 becomes backup2, and so on.
# ---------------------------------------------------------------------------

FLAT_FILENAME_RE = re.compile(
    r"^(\d{2}-\d{2}-\d{2}-\d{2}-\d{2}(?:AM|PM))-(bak(\d+)_)?(.+)$"
)


def is_flat_format(extract_to: Path) -> bool:
    """Return True when the extracted archive root looks like a flat-format archive.

    A flat-format archive has *all* files directly at the archive root and
    every filename follows the pattern ``<timestamp>-[bakN_]<logname>``.
    """
    root_files = [p for p in extract_to.iterdir() if p.is_file()]
    if not root_files:
        return False
    matched = sum(1 for f in root_files if FLAT_FILENAME_RE.match(f.name))
    # Treat as flat format if ≥70 % of root files match the pattern (tolerates a few
    # stray files that might not carry the timestamp prefix).
    threshold = max(1, math.ceil(len(root_files) * 0.7))
    return matched >= threshold


def reorganize_flat_backups(extract_to: Path) -> dict[str, Path]:
    """Reorganize flat-format files into per-backup subdirectories.

    Each file is moved from::

        <extract_to>/<timestamp>-<logname>          →  <extract_to>/current/<logname>
        <extract_to>/<timestamp>-bak1_<logname>     →  <extract_to>/backup1/<logname>
        <extract_to>/<timestamp>-bak2_<logname>     →  <extract_to>/backup2/<logname>

    Files that do not match the expected naming pattern are left in place and a
    warning is logged.

    Returns a dict mapping backup name (``"current"``, ``"backup1"``, …) to the
    corresponding directory ``Path``.
    """
    backup_dirs: dict[str, Path] = {}

    for file_path in list(extract_to.iterdir()):
        if not file_path.is_file():
            continue
        m = FLAT_FILENAME_RE.match(file_path.name)
        if not m:
            logger.warning("flat-format reorganise: skipping unrecognised file %s", file_path.name)
            continue

        # group(2) = "bakN_" or None, group(3) = "N" or None, group(4) = bare log name
        backup_name = f"backup{m.group(3)}" if m.group(3) else "current"
        log_name = m.group(4)  # e.g. "messages.txt", "wpeframework.log.2"

        backup_dir = extract_to / backup_name
        backup_dir.mkdir(exist_ok=True)
        backup_dirs[backup_name] = backup_dir

        dest = backup_dir / log_name
        if dest.exists():
            # Two files in the same archive map to the same log name (e.g. two
            # different timestamp captures of the same log).  Overwrite with the
            # current file so no source file is left stranded in the root.
            logger.warning(
                "flat-format reorganise: '%s' already exists in %s; overwriting with %s",
                log_name, backup_name, file_path.name,
            )
        file_path.replace(dest)

    logger.info(
        "flat-format: reorganised into %d backup(s): %s",
        len(backup_dirs),
        sorted(backup_dirs.keys()),
    )
    return backup_dirs


def filter_printable_log_bytes(raw_content: bytes) -> bytes:
    return bytes(byte for byte in raw_content if byte in PRINTABLE_LOG_BYTES)


def remove_printable_characters_log_file(log_file: Path) -> Path:
    if not log_file.is_file():
        logger.warning("Skipping non-file entry: %s", log_file)
        return log_file
    logger.info("Cleaning log file: %s", log_file)
    raw_content = log_file.read_bytes()
    cleaned_content = filter_printable_log_bytes(raw_content)
    if cleaned_content == raw_content:
        return log_file
    log_file.write_bytes(cleaned_content)
    return log_file


def iter_extracted_log_files(extracted_logs_path: Path) -> list[Path]:
    return [path for path in extracted_logs_path.rglob("*") if path.is_file()]


def logevents_raw_line_from_event(event: dict) -> str | None:
    """Return the printable log line for an event, preferring the parser's `raw` field."""
    for field in ("raw", "message", "display_name"):
        value = event.get(field)
        if isinstance(value, str) and value.strip():
            # Collapse embedded newlines so one event stays on one output line.
            return " ".join(value.splitlines()).strip()
    return None


def logevents_write_raw_events_text(events: list[dict], events_json_file: Path) -> Path | None:
    """Write each event's raw log line to `events_<identifier>.txt` next to the JSON file."""
    json_name = events_json_file.name
    text_name = (json_name[: -len(".json")] if json_name.endswith(".json") else json_name) + ".txt"
    text_output_file = events_json_file.with_name(text_name)
    written = 0
    skipped = 0

    try:
        with open(text_output_file, "w", encoding="utf-8") as text_file:
            for event in events:
                raw_line = logevents_raw_line_from_event(event)
                if raw_line is None:
                    skipped += 1
                    continue
                text_file.write(raw_line + "\n")
                written += 1
    except OSError as exc:
        logger.error("Failed to write raw events text file %s: %s", text_output_file, exc, exc_info=True)
        return None

    logger.info(
        "Wrote %d raw log line(s) to %s (%d event(s) had no usable raw text)",
        written, text_output_file, skipped,
    )
    return text_output_file



def extract_logs(logs_file_path: str, extract_to: str) -> None:
    """
    Extract log files from tar.gz archive to a directory.
    
    Args:
        logs_file_path: Path to the compressed log file (tar.gz)
        extract_to: Directory to extract files to
    """
    logger.info("Extracting %s to %s...", logs_file_path, extract_to)
    
    # Ensure the log file exists
    if not os.path.exists(logs_file_path):
        raise FileNotFoundError(f"Log file not found: {logs_file_path}")
    
    # Create extraction directory if it doesn't exist
    os.makedirs(extract_to, exist_ok=True)
    
    # Extract based on file type (use 'r:*' to auto-detect compression)
    if logs_file_path.endswith('.tar.gz') or logs_file_path.endswith('.tgz') or logs_file_path.endswith('.tar'):
        with tarfile.open(logs_file_path, 'r:*') as tar:
            tar.extractall(path=extract_to)
            logger.info("Extracted %d files", len(tar.getmembers()))
    else:
        remove_printable_characters_log_file(Path(logs_file_path))
        # If it's not an archive, just copy the file
        shutil.copy2(logs_file_path, extract_to)
        logger.info("Copied single log file to %s", extract_to)

def extract_fingerprints_logs(
        log_file_name:str,
        logs_file_path: Path,
        selected_logs_path: Path|None,
        extract_to: Path) -> Path|None:
    """
    Extract log files from tar.gz archive to a directory.
    
    Args:
        logs_file_path: Path to the compressed log file (tar.gz)
        extract_to: Directory to extract files to
    """
    logger.info("Extracting %s/%s to %s...", logs_file_path, log_file_name, extract_to)
    
    log_file_fullpath = logs_file_path / log_file_name

    # Ensure the log file exists
    if not log_file_fullpath.exists():
        logger.error("Log file not found: %s", log_file_fullpath)
        return None
    
    # Create extraction directory if it doesn't exist
    extract_to.mkdir(parents=True, exist_ok=True)
    
    # Extract based on file type (use 'r:*' to auto-detect compression)
    if log_file_fullpath.suffixes[-2:] == ['.tar', '.gz'] or log_file_fullpath.suffix in ('.tgz', '.tar'):
        with tarfile.open(log_file_fullpath, 'r:*') as tar:
            tar.extractall(path=extract_to)
            logger.info("Extracted %d files", len(tar.getmembers()))

        # ----------------------------------------------------------------
        # Flat-format: all files sit at the archive root and carry a
        # "<timestamp>-[bakN_]<logname>" naming scheme.  Reorganise them
        # into per-backup subdirectories (current/, backup1/, backup2/, …) so that
        # the rest of the pipeline can treat each backup like an ordinary log
        # directory.
        # ----------------------------------------------------------------
        if is_flat_format(extract_to):
            logger.info("Detected flat-format archive; reorganising into backup subdirectories")
            backup_dirs = reorganize_flat_backups(extract_to)

            if selected_logs_path:
                backup_name = str(selected_logs_path)
                backup_dir = backup_dirs.get(backup_name)
                if backup_dir:
                    logger.info("Using selected backup '%s' at %s", backup_name, backup_dir)
                    return backup_dir
                logger.warning(
                    "Requested backup '%s' not found in archive; available backups: %s. "
                    "Falling back to 'current'.",
                    backup_name, sorted(backup_dirs),
                )

            # Default: use the current (most recent) backup
            current_dir = backup_dirs.get("current")
            if current_dir:
                logger.info("Using default 'current' backup at %s", current_dir)
                return current_dir

            # Last resort: use the lowest-numbered backup present
            if backup_dirs:
                fallback = sorted(backup_dirs)[0]
                logger.info("No 'current' backup found; falling back to '%s'", fallback)
                return backup_dirs[fallback]

            logger.error("flat-format archive contained no usable backup directories after reorganisation")
            return None

        # ----------------------------------------------------------------
        # Standard nested-directory format (e.g. 38A6… tar.gz):
        #   opt/logs/<logname>                    ← current logs
        #   opt/logs/<timestamp>-logbackup/       ← backup set (subdir)
        # ----------------------------------------------------------------
        if selected_logs_path:
            selected_log_fullpath = extract_to / selected_logs_path
            if selected_log_fullpath.is_dir():
                logger.info(f"Selected logs directory {selected_logs_path} found at {selected_log_fullpath}")
                # Remove subdirectories within the selected logs directory
                # (e.g. backup log sets) — only the direct files are needed.
                for item in list(selected_log_fullpath.iterdir()):
                    if item.is_dir():
                        logger.info(f"Removing backup subdirectory: {item}")
                        shutil.rmtree(item)
                return selected_log_fullpath
            else:
                logger.warning(f"Selected logs directory {selected_logs_path} not found in extracted contents")
    else:
        remove_printable_characters_log_file(log_file_fullpath)
        # If it's not an archive, just copy the file
        shutil.copy2(log_file_fullpath, extract_to)
        logger.info("Copied single log file to %s", extract_to)
    return extract_to


def logevents_generate_events_from_logs(
        identifier: str, 
        logs_tar_file: str, 
        logs_path: Path,
        selected_logs_path: Optional[Path] = None,
        process_name: Optional[str] = None,
        output_path: Path|None = None,
        owner_identifier: Optional[str] = None,
        progress_callback: Optional[Callable[[int, str], None]] = None)->dict|None:
    """
    Generate events from log files using Plaso.
    
    Args:
        identifier: Unique identifier for this log set
        logs_tar_file: Name of the log file or compressed archive
        logs_path: Path to log file or compressed archive
        output_path: Optional explicit output path override
        owner_identifier: Owner/user identifier for multiuser path isolation
        progress_callback: Optional callback(progress_pct, message) for progress updates
    """
    
    logger.info("Generating events from %s/%s log files (owner=%s)...", logs_path, logs_tar_file, owner_identifier)
    
    # Create a temporary directory for extraction
    temp_dir = tempfile.mkdtemp(prefix="devices_logs_")
    temp_dir = Path(temp_dir)
    temp_results_dir = tempfile.mkdtemp(prefix="plaso_results_")
    temp_results_dir = Path(temp_results_dir)

    # create output directory for Plaso results, scoped per user
    configured_output_dir = get_settings().plasolog2timeline_output_dir
    from app.utils.incident_paths import get_user_scoped_root
    base_output = get_user_scoped_root(configured_output_dir, owner_identifier)
    output_dir = base_output / identifier / "logs"
    output_dir.mkdir(parents=True, exist_ok=True)

    # all event json files will be stored in this directory for consolidation
    events_output_dir = output_dir / "events"
    events_output_dir.mkdir(parents=True, exist_ok=True)

    # update output filename for consolidated events, scoped per identifier
    # Use an identifier-scoped filename so multiple incidents don't collide and
    # downstream callers (e.g. the frontend) can reconstruct the name as
    # "events_{identifier}.json".
    base_events_filename = get_settings().plasolog2timeline_events_filename  # e.g. "events.json"
    stem, suffix = os.path.splitext(base_events_filename)
    consolidated_events_filename = f"{stem}_{identifier}{suffix}"  # e.g. "events_20260429050401.json"
    consolidated_events_output_file = Path(output_dir) / consolidated_events_filename
    
    # Create directory for Plaso diagnostic logs
    plaso_log_dir = Path(output_dir) / "plaso_logs"
    plaso_log_dir.mkdir(parents=True, exist_ok=True)
    consolidated_events_output: Path | None = None
    consolidated_events_text_output: Path | None = None

    try:
        # Extract log files to temp directory; returns the exact directory
        # containing the logs to analyse (selected_logs_path when set, otherwise
        # the archive root).
        extracted_logs_path = extract_fingerprints_logs(logs_tar_file, logs_path, selected_logs_path, temp_dir)
        if extracted_logs_path is None:
            logger.error("Failed to extract log files for identifier %s", identifier)
            return None
        if progress_callback:
            progress_callback(45, "Log files extracted successfully")
        log_files = iter_extracted_log_files(extracted_logs_path)
        logger.info("Identified %d log files for processing:", len(log_files))
        for log_file in log_files:
            logger.info("  - %s", log_file)
            remove_printable_characters_log_file(log_file)

        if progress_callback:
            progress_callback(50, f"Processing {len(log_files)} log files with Plaso")

        # Run plaso only on the selected log files directory
        generated_events = plaso_run(Path(extracted_logs_path), Path(temp_results_dir), archive=True, verbose=True, log_dir=plaso_log_dir, process_name=process_name)
        if generated_events is not None:
            logger.info("Generated %d events from logs", generated_events)
            if progress_callback:
                progress_callback(65, f"Generated {generated_events} events, consolidating results")
            # Consolidate results
            consolidated_events = logevents_consolidate_all_events(
                                    Path(temp_results_dir), 
                                    Path(events_output_dir),
                                    Path(consolidated_events_output_file), 
                                    sort_by_time=True)
            if consolidated_events:
                logger.info("Consolidated %d events", len(consolidated_events))
                consolidated_events_output = consolidated_events_output_file
                consolidated_events_text_output = logevents_write_raw_events_text(
                    consolidated_events, consolidated_events_output_file
                )
        else:
            logger.info("No events generated from logs")
            return None
    except Exception as e:
        logger.error("Error processing logs: %s", e, exc_info=True)
        raise
    finally:
        # Cleanup temporary directories
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir)
            logger.info("Cleaned up temporary directory: %s", temp_dir)
        if os.path.exists(temp_results_dir):
            shutil.rmtree(temp_results_dir)
            logger.info("Cleaned up temporary results directory: %s", temp_results_dir)
    return {
        "events_file": consolidated_events_output_file.name,
        "events_text_file": consolidated_events_text_output.name if consolidated_events_text_output else "",
        "events_path": str(output_dir)
    }


@dataclass
class PortalConfig:
    # Configuration for Portal API access
    plasolog2timeline_output_dir: str
    plasolog2timeline_debuglog_dir: str
    plasolog2timeline_events_filename: str

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            plasolog2timeline_output_dir=str(settings.plasolog2timeline_output_dir).rstrip("/"),
            plasolog2timeline_debuglog_dir=str(settings.plasolog2timeline_debuglog_dir).rstrip("/"),
            plasolog2timeline_events_filename=settings.plasolog2timeline_events_filename,
        )


    def validate(self) -> None:
        if not self.plasolog2timeline_output_dir:
            raise ValueError("PLASOLOG2TIMELINE_OUTPUT_DIR is required")
