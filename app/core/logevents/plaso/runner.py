"""Core logic for running log2timeline and psort."""
import shutil
import subprocess
import os
from pathlib import Path
from typing import Optional

from app.core.logevents.plaso.utils import require_tool

import logging
logger = logging.getLogger(__name__)


def run_log2timeline_append(parser_name: str, storage_file: Path, input_log: Path, verbose: bool = False, log_dir: Optional[Path] = None):
    """
    Run log2timeline for a single input file, appending to existing storage.
    
    Args:
        parser_name: Name of the parser to use
        storage_file: Path to the .plaso storage file
        input_log: Path to the input log file
        verbose: Enable verbose output
        log_dir: Directory to store log2timeline diagnostic logs (optional)
    """
    log2timeline = require_tool("log2timeline")
    # log2timeline = shutil.which("log2timeline")
    if not log2timeline:
        raise RuntimeError("log2timeline not found in PATH. Please install Plaso and ensure it's on your PATH.")

    cmd = [
        log2timeline,
        "--parsers", parser_name,
        "--storage-file", str(storage_file),
    ]
    
    # Add log file path if log_dir is specified
    if log_dir:
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / f"log2timeline-{parser_name}.log"
        cmd.extend(["--log-file", str(log_file)])
    
    cmd.append(str(input_log))
    
    # If storage file exists, try to append (if supported by your Plaso version)
    if storage_file.exists():
        # Check if --append flag is supported
        help_output = subprocess.run([log2timeline, "--help"], capture_output=True, text=True, check=False)
        if "--append" in (help_output.stdout or "") or "--append" in (help_output.stderr or ""):
            cmd.insert(1, "--append")
    
    if verbose:
        logger.info("[RUN] %s", " ".join(cmd))
    
    # Set environment variable to make custom parsers discoverable
    env = os.environ.copy()
    # Get the absolute path to the parsers directory
    parsers_dir = Path(__file__).parent.parent / "parsers"
    env['PLASO_ADDITIONAL_MODULES_PATH'] = str(parsers_dir.absolute())
    
    subprocess.run(cmd, check=True, env=env)


def run_psort_to_json(storage_file: Path, output_json: Path, verbose: bool = False, log_dir: Optional[Path] = None):
    """
    Run psort to convert .plaso to .json.
    Overwrites existing JSON safely.
    
    Args:
        storage_file: Path to the .plaso storage file
        output_json: Path to the output JSON file
        verbose: Enable verbose output
        log_dir: Directory to store psort diagnostic logs (optional)
    """
    psort = require_tool("psort")
    # psort = shutil.which("psort")
    if not psort:
        raise RuntimeError("psort not found in PATH. Please install Plaso and ensure it's on your PATH.")
    
    if output_json.exists():
        output_json.unlink()
    
    cmd = [
        psort,
        "-o", "json",
        "-w", str(output_json),
    ]
    
    # Add log file path if log_dir is specified
    if log_dir:
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "psort.log"
        cmd.extend(["--log-file", str(log_file)])
    
    cmd.append(str(storage_file))
    
    if verbose:
        logger.info("[RUN] %s", " ".join(cmd))
    
    # Set environment variable to make custom parsers discoverable
    env = os.environ.copy()
    parsers_dir = Path(__file__).parent.parent / "parsers"
    env['PLASO_ADDITIONAL_MODULES_PATH'] = str(parsers_dir.absolute())
    
    subprocess.run(cmd, check=True, env=env)


def process_parser(parser_name: str, input_files: list[Path], results_dir: Path, verbose: bool = False, log_dir: Optional[Path] = None):
    """
    Process all input files for a given parser into a single .plaso, then generate .json.
    
    Args:
        parser_name: Name of the parser to use
        input_files: List of input log files
        results_dir: Directory to store .plaso and .json results
        verbose: Enable verbose output
        log_dir: Directory to store log2timeline diagnostic logs (optional)
    """
    results_dir.mkdir(parents=True, exist_ok=True)
    
    plaso_path = results_dir / f"{parser_name}.plaso"
    json_path = results_dir / f"{parser_name}.json"
    
    # Clean up any previous run's files
    if plaso_path.exists():
        plaso_path.unlink()
    if json_path.exists():
        json_path.unlink()
    
    # Run log2timeline for each input file (appending to same .plaso)
    for input_file in input_files:
        if verbose:
            logger.info("  Processing: %s", input_file.name)
        run_log2timeline_append(parser_name, plaso_path, input_file, verbose=verbose, log_dir=log_dir)
    
    # Convert .plaso to .json
    run_psort_to_json(storage_file=plaso_path, output_json=json_path, verbose=verbose, log_dir=log_dir)
    
    # Count events properly by parsing JSON
    try:
        import json
        with open(json_path, "r") as f:
            data = json.load(f)
        # Count keys that match "event_<number>"
        event_count = sum(1 for key in data.keys() if key.startswith("event_"))
    except Exception as e:
        if verbose:
            logger.warning("  [WARN] Failed to count events in %s: %s", json_path, e, exc_info=True)
        event_count = 0
    
    return plaso_path, json_path, event_count