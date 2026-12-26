"""Utilities for finding, sorting, and managing log files."""
import re
import shutil
from pathlib import Path

import logging
logger = logging.getLogger(__name__)

def find_log_files(
        source_dir: Path, 
        base_name: str, 
        supports_rotation: bool, 
        supports_timestamp_prefix: bool, 
        supports_minidump_prefix: bool) -> list[Path]:
    """
    Find all matching log files for a given parser.
    
    Returns files sorted in processing order:
    - Rotated: .log.4 -> .log.3 -> .log.2 -> .log.1 -> .log
    - Timestamped: oldest -> newest (lexicographic)
    - Timestamped + rotated: MM-DD-YY-HH-MMAM-basename.log.N
    - Minidump logs format: YYYY-MM-DDTHH-MM-SS.sssZ-basename.log
    """
    matches = []
    
    # Pattern 1: exact match
    exact = source_dir / base_name
    if exact.exists():
        matches.append((exact, 0, ""))  # (path, rotation_number, timestamp_prefix)
    
    # Pattern 2: rotated logs (.log.1, .log.2, etc.)
    if supports_rotation:
        logger.info("Searching for rotated logs for base name '%s' in %s...", base_name, source_dir)
        rotation_pattern = re.escape(base_name) + r"\.(\d+)$"
        for candidate in source_dir.iterdir():
            if m := re.match(rotation_pattern, candidate.name):
                rotation_num = int(m.group(1))
                matches.append((candidate, rotation_num, ""))
    
    # Pattern 3: timestamped prefix (MM-DD-YY-HH-MMAM/PM-basename)
    if supports_timestamp_prefix:
        logger.info("Searching for timestamped logs for base name '%s' in %s...", base_name, source_dir)
        # Example: 01-20-26-08-21AM-wpeframework.log
        timestamp_pattern = r"^(\d{2}-\d{2}-\d{2}-\d{2}-\d{2}[AP]M)-" + re.escape(base_name) + r"$"
        for candidate in source_dir.iterdir():
            if m := re.match(timestamp_pattern, candidate.name):
                timestamp_prefix = m.group(1)
                matches.append((candidate, 0, timestamp_prefix))
    
    # Pattern 4: timestamped prefix + rotation suffix
    # Example: 01-20-26-08-21AM-wpeframework.log.1
    if supports_rotation and supports_timestamp_prefix:
        logger.info("Searching for timestamped + rotated logs for base name '%s' in %s...", base_name, source_dir)
        timestamped_rotation_pattern = r"^(\d{2}-\d{2}-\d{2}-\d{2}-\d{2}[AP]M)-" + re.escape(base_name) + r"\.(\d+)$"
        for candidate in source_dir.iterdir():
            if m := re.match(timestamped_rotation_pattern, candidate.name):
                timestamp_prefix = m.group(1)
                rotation_num = int(m.group(2))
                matches.append((candidate, rotation_num, timestamp_prefix))
    if supports_minidump_prefix:
        logger.info("Searching for minidump logs for base name '%s' in %s...", base_name, source_dir)
        # Example: adcfcffef833b986352816bd13ed75e5a6248512_mac1C2FA2269742_dat2026-03-09-14-03-31_boxTC_modXUSHTB11MWR_wpeframework.log
        minidump_pattern = (
            r"^([a-f0-9]{40}_mac[0-9A-F]{12}_dat\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}_box\w+_mod\w+_)"
            + re.escape(base_name) + r"$"
        )
        for candidate in source_dir.iterdir():
            if m := re.match(minidump_pattern, candidate.name):
                timestamp_prefix = m.group(1)
                matches.append((candidate, 0, timestamp_prefix))


    # Sort: rotated files by number descending, timestamped files by prefix ascending
    # Final order: .log.4, .log.3, .log.2, .log.1, .log, then timestamped (oldest->newest)
    def sort_key(item):
        path, rotation_num, timestamp_prefix = item
        if rotation_num > 0 and not timestamp_prefix:
            return (0, -rotation_num, "")  # plain rotated files first, descending
        elif rotation_num > 0 and timestamp_prefix:
            return (2, timestamp_prefix, -rotation_num)  # timestamped+rotated: by timestamp asc, then rotation desc
        elif timestamp_prefix:
            return (2, timestamp_prefix, 0)  # timestamped files (no rotation): by timestamp ascending
        else:
            return (1, 0, "")  # base file in the middle
    
    matches.sort(key=sort_key)
    return [path for path, _, _ in matches]


def clean_results_dir(results_dir: Path, archive_old: bool = False):
    """
    Clean previous results.
    If archive_old=True, move old .plaso/.json to results/archive/ with timestamp suffix.
    Otherwise, delete them.
    """
    if not results_dir.exists():
        return
    
    archive_dir = results_dir / "archive"
    
    for file in results_dir.iterdir():
        if file.is_file() and file.suffix in {".plaso", ".json"}:
            if archive_old:
                archive_dir.mkdir(exist_ok=True)
                # Add timestamp to archived filename
                from datetime import datetime
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                new_name = f"{file.stem}_{timestamp}{file.suffix}"
                shutil.move(str(file), str(archive_dir / new_name))
                logger.info("Archived %s to %s", file, archive_dir / new_name)
            else:
                file.unlink()
                logger.info("Deleted %s", file)


def require_tool(tool_name: str) -> str:
    """Check if a CLI tool exists in PATH and return its path."""
    import shutil as sh
    tool_path = sh.which(tool_name)
    if not tool_path:
        raise RuntimeError(f"Required tool '{tool_name}' not found in PATH. Install Plaso and ensure it's on your PATH.")
    return tool_path