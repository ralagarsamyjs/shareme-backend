"""
Plaso Log Parser Runner

Usage:
    python3 run.py --source-dir /path/to/logs --output-dir ./results [--archive] [--verbose]

Options:
    --source-dir    Directory containing log files to parse
    --output-dir    Directory to store .plaso and .json outputs (default: ./results)
    --archive       Move old results to results/archive/ instead of deleting
    --verbose       Print detailed command output
"""
import argparse
import sys
from pathlib import Path
from typing import Optional

from app.core.logevents.plaso.config import PARSER_CONFIG ,PARSER_WPEFRAMEWORK_CONFIG, PARSER_WPEWEBKIT_CONFIG
from app.core.logevents.plaso.runner import process_parser
from app.core.logevents.plaso.utils import find_log_files, clean_results_dir
from app.core.logevents.plaso.consolidate_events import logevents_consolidate_all_events

import logging
logger = logging.getLogger(__name__)

def plaso_run(source_dir: Path, output_dir: Path, archive: bool = False, verbose: bool = False, log_dir: Optional[Path] = None, process_name: Optional[str] = None):
    """
    Run Plaso log2timeline on log files in source_dir.
    
    Args:
        source_dir: Directory containing log files
        output_dir: Directory to store .plaso and .json outputs
        archive: Move old results to archive instead of deleting
        verbose: Enable verbose output
        log_dir: Directory to store log2timeline diagnostic logs (optional, defaults to output_dir/plaso_logs)
    """
    
    if not source_dir.exists():
        logger.error("Source directory not found: %s", source_dir)
        sys.exit(1)
    
    # Default log directory to output_dir/plaso_logs if not specified
    if log_dir is None:
        log_dir = output_dir / "plaso_logs"
    
    # Clean previous results
    clean_results_dir(output_dir, archive_old=archive)
    
    logger.info("Source directory: %s", source_dir)
    logger.info("Results directory: %s", output_dir)
    logger.info("")
    
    total_parsers = 0
    total_files = 0
    total_events = 0
    ParserConfig = PARSER_WPEFRAMEWORK_CONFIG
    if process_name and process_name.lower() == "wpeframework":
            ParserConfig = PARSER_WPEFRAMEWORK_CONFIG
    elif process_name and process_name.lower() == "wpewebprocess":
            ParserConfig = PARSER_WPEWEBKIT_CONFIG
    logger.info(50*"=")
    logger.info("Using parser configuration for process: %s", process_name if process_name else "default")
    logger.info(50*"=")
    for parser_name, config in ParserConfig.items():
        # Find matching log files
        input_files = find_log_files(
            source_dir,
            config["base_name"],
            config["supports_rotation"],
            config["supports_timestamp_prefix"],
            config["supports_minidump_prefix"],
        )
        
        if not input_files:
            if verbose:
                logger.info("[SKIP] %s: no matching files for '%s'", parser_name, config["base_name"])
            continue
        
        logger.info("[PARSE] %s", parser_name)
        logger.info("  Files (%d):", len(input_files))
        for f in input_files:
            logger.info("    - %s", f.name)
        
        try:
            plaso_path, json_path, event_count = process_parser(
                parser_name,
                input_files,
                output_dir,
                verbose=verbose,
                log_dir=log_dir,
            )
            
            logger.info("  Output: %s, %s", plaso_path.name, json_path.name)
            logger.info("  Events: %d", event_count)
            logger.info("")
            
            total_parsers += 1
            total_files += len(input_files)
            total_events += event_count
            
        except Exception as e:
            logger.error("  [ERROR] %s", e, exc_info=True)
            logger.info("")
            continue
    
    logger.info("[DONE] Processed %d parsers, %d log files, %d total events", total_parsers, total_files, total_events)
    
    return total_events


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Run Plaso parsers on log files with automatic rotation handling."
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        required=True,
        help="Directory containing log files",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("./results"),
        help="Output directory for .plaso and .json files (default: ./results)",
    )
    parser.add_argument(
        "--archive",
        action="store_true",
        help="Archive old results instead of deleting them",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print detailed command output",
    )
    parser.add_argument(
        "--process-name",
        type=str,
        default=None,
        help="Name of the crashed process (e.g. WPEFramework) to select a focused parser config",
    )
    args = parser.parse_args()
    plaso_run(args.source_dir, args.output_dir, args.archive, args.verbose, process_name=args.process_name)