#!/usr/bin/env python3
"""
Consolidate all parser JSON outputs into a single events file.
"""
import json
import argparse
from datetime import datetime, timezone, timedelta
from pathlib import Path

import logging
import shutil
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# NTP timestamp correction
# ---------------------------------------------------------------------------
# RDK devices often boot with a wrong system clock (no NTP sync yet), then
# jump to the correct wall-clock time once NTP syncs.  Correction is applied
# in three tiers, tried in order:
#
# Tier 1 – ntp.log (most authoritative)
#   systemd-timesyncd writes "adjust (jump): +X.XXX sec" with the exact NTP
#   offset.  The line's timestamp is the post-NTP wall-clock time, so the
#   pre-NTP cutoff is:  cutoff = adjust_ts − offset_usec
#
#   Example:
#   2026-03-12T18:21:22.515Z systemd-timesyncd[6744]:  NTP Response received
#   2026-03-12T18:23:31.664Z systemd-timesyncd[6744]:    adjust (jump): +129.148 sec
#
# Tier 2 – system.log / messages.log
#   systemd logs "Time has been changed" at the NTP sync moment.  The offset
#   is computed from the same-source timestamp gap around that event.
#
#   Example:
#   2025-12-24T18:10:46.009Z  systemd[1]: Started WPE MaintenanceManager.
#   2026-03-12T18:18:54.008Z  systemd[1]: Time has been changed
#
# Tier 3 – largest timestamp gap (fallback)
#   If neither authoritative source is present, the largest consecutive
#   timestamp gap in the sorted event list is used as the NTP boundary.
#
# In all cases the original timestamps are preserved as
# `_pre_ntp_timestamp` / `_pre_ntp_datetime` for auditability.
# ---------------------------------------------------------------------------

# Field name set by ntp_log.py parser on the "adjust (jump)" event.
_NTP_LOG_ADJUST_FIELD = 'ntp_adjust_sec'

_NTP_SYNC_MESSAGES = (
    "Time has been changed",
    "time has been changed",   # defensive lower-case variant
)

_USEC_PER_SECOND = 1_000_000


def _usec_to_iso(usec: int) -> str:
    """Convert Plaso microseconds-since-epoch to an ISO-8601 UTC string."""
    dt = datetime.fromtimestamp(usec / _USEC_PER_SECOND, tz=timezone.utc)
    # Preserve microsecond precision in the output string.
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{dt.microsecond:06d}'[:3] + 'Z'


def _is_ntp_sync_event(event: dict) -> bool:
    """Return True if *event* represents the systemd 'Time has been changed' notice."""
    msg: str = event.get('message') or event.get('display_name') or ''
    return any(marker in msg for marker in _NTP_SYNC_MESSAGES)


def _apply_ntp_offset(
    events: list[dict],
    pre_ntp_cutoff: int,
    offset_usec: int,
    tier_label: str,
) -> list[dict]:
    """
    Add *offset_usec* to every event whose timestamp is ≤ *pre_ntp_cutoff*.

    The original timestamp and datetime are preserved as ``_pre_ntp_timestamp``
    and ``_pre_ntp_datetime``.  The list is re-sorted after correction.
    """
    offset_td = timedelta(microseconds=offset_usec)
    pre_ntp_count = sum(1 for e in events if int(e.get('timestamp', 0)) <= pre_ntp_cutoff)
    logger.info(
        "[%s] Shifting %d pre-NTP events forward by %s (%.3f days).",
        tier_label, pre_ntp_count, offset_td, offset_td.total_seconds() / 86400,
    )

    corrected = []
    for event in events:
        ts = int(event.get('timestamp', 0))
        if ts > pre_ntp_cutoff:
            corrected.append(event)
            continue
        new_ts = ts + offset_usec
        updated = dict(event)          # shallow copy – avoids mutating callers' data
        updated['_pre_ntp_timestamp'] = ts
        updated['_pre_ntp_datetime']  = event.get('datetime', '')
        updated['_ntp_corrected']     = True
        updated['timestamp']          = new_ts
        if 'datetime' in event:
            updated['datetime'] = _usec_to_iso(new_ts)
        corrected.append(updated)

    try:
        corrected.sort(key=lambda e: e.get('timestamp', 0))
    except Exception as exc:
        logger.warning("[%s] Re-sort after NTP correction failed: %s", tier_label, exc)

    logger.info(
        "[%s] NTP timestamp correction complete – %d events corrected.",
        tier_label, pre_ntp_count,
    )
    return corrected


def correct_ntp_timestamps(events: list[dict]) -> tuple[list[dict], bool]:
    """
    Detect and correct pre-NTP timestamps using a 3-tier strategy.

    Tier 1 – ntp.log (authoritative)
        The ntp_log parser sets ``ntp_adjust_sec`` on the "adjust (jump)" line.
        The offset is taken directly from the NTP response; no timestamp
        arithmetic is required.

    Tier 2 – system.log / messages.log
        The "Time has been changed" message from systemd marks the sync point.
        The offset is computed by looking backwards for the last event in the
        same source file (avoiding false ~0 ms gaps from interleaved files).

    Tier 3 – largest timestamp gap (fallback)
        When neither authoritative source is present the largest consecutive
        timestamp gap that exceeds MIN_OFFSET_USEC is used.

    In all cases:
    - Timestamps are Plaso's integer microseconds-since-Unix-epoch.
    - The corrected ``datetime`` ISO string is updated in-place.
    - Original values are kept as ``_pre_ntp_timestamp`` / ``_pre_ntp_datetime``.
    - A minimum offset of 60 s guards against false positives.

    Args:
        events: Chronologically sorted list of Plaso event dicts.

    Returns:
        (corrected_events, was_corrected)
    """
    MIN_OFFSET_USEC = 60 * _USEC_PER_SECOND

    # ── Tier 1: ntp.log ───────────────────────────────────────────────────
    # systemd-timesyncd writes the precise NTP offset as
    # "adjust (jump): +X.XXX sec" and the ntp_log parser stores it in the
    # ``ntp_adjust_sec`` field.  The line's timestamp is already post-NTP, so
    # the pre-NTP cutoff is simply:  cutoff = adjust_ts − offset_usec
    adjust_event = next(
        (e for e in events if e.get(_NTP_LOG_ADJUST_FIELD) is not None),
        None,
    )
    if adjust_event is not None:
        try:
            offset_sec = float(adjust_event[_NTP_LOG_ADJUST_FIELD])
        except (TypeError, ValueError):
            offset_sec = 0.0
        offset_usec = int(offset_sec * _USEC_PER_SECOND)
        if abs(offset_usec) >= MIN_OFFSET_USEC:
            ntp_sync_ts = int(adjust_event.get('timestamp', 0))
            pre_ntp_cutoff = ntp_sync_ts - offset_usec
            logger.info(
                "Tier 1 (ntp.log): NTP offset %+.3f s. "
                "Pre-NTP cutoff: %s. Applying correction.",
                offset_sec, _usec_to_iso(pre_ntp_cutoff),
            )
            return _apply_ntp_offset(events, pre_ntp_cutoff, offset_usec, "ntp.log"), True
        logger.warning(
            "Tier 1 (ntp.log): offset %+.3f s is below the %d s threshold – skipping.",
            offset_sec, MIN_OFFSET_USEC // _USEC_PER_SECOND,
        )

    # ── Tier 2: system.log / messages.log "Time has been changed" ─────────
    ntp_index = next(
        (i for i, e in enumerate(events) if _is_ntp_sync_event(e)),
        None,
    )
    if ntp_index is not None:
        if ntp_index == 0:
            logger.warning(
                "Tier 2 (system.log): 'Time has been changed' is the very first "
                "event – nothing to correct."
            )
        else:
            ntp_ts = int(events[ntp_index].get('timestamp', 0))
            ntp_source_file: str = events[ntp_index].get('_source_file', '')

            # Scan backwards for the last event from the same source file so
            # that interleaved post-NTP events from other files don't give a
            # spurious ~0 ms offset.
            prev_ts: int | None = None
            for i in range(ntp_index - 1, -1, -1):
                if ntp_source_file and events[i].get('_source_file', '') == ntp_source_file:
                    prev_ts = int(events[i].get('timestamp', 0))
                    logger.debug(
                        "Tier 2: same-source pre-NTP event at index %d (source: %s).",
                        i, ntp_source_file,
                    )
                    break

            # Inner fallback: no earlier same-source entry — use the most
            # recent event significantly older than ntp_ts.
            if prev_ts is None:
                for i in range(ntp_index - 1, -1, -1):
                    ts_candidate = int(events[i].get('timestamp', 0))
                    if ntp_ts - ts_candidate >= MIN_OFFSET_USEC:
                        prev_ts = ts_candidate
                        logger.debug(
                            "Tier 2: using event at index %d as pre-NTP anchor.", i
                        )
                        break

            if prev_ts is None:
                logger.warning(
                    "Tier 2 (system.log): could not determine pre-NTP anchor – skipping."
                )
            else:
                offset_usec = ntp_ts - prev_ts
                if offset_usec >= MIN_OFFSET_USEC:
                    # Anchor the pre-NTP cutoff to prev_ts (the last known
                    # wrong-clock event from the same source file) plus a small
                    # tolerance to capture interleaved events from OTHER log
                    # files that were written with the same wrong clock.
                    #
                    # Using `ntp_ts - 1` is INCORRECT for large clock jumps
                    # (e.g. the 78-day boot-clock-to-NTP correction common on
                    # RDK devices).  When the jump is large, systemd may log
                    # "Time has been changed" several minutes after the clock
                    # actually jumped.  Processes that started in that window
                    # (e.g. controlMgr, ripple) already have correct wall-clock
                    # timestamps; shifting them by the full offset pushes them
                    # ~78 days into the future.
                    #
                    # A 60-second tolerance is large enough to catch any pre-NTP
                    # interleaved events (which cluster within milliseconds of
                    # each other) while remaining orders of magnitude smaller
                    # than a large clock jump.
                    _PRE_NTP_TOLERANCE_USEC = 60 * _USEC_PER_SECOND
                    pre_ntp_cutoff = prev_ts + _PRE_NTP_TOLERANCE_USEC
                    logger.info(
                        "Tier 2 (system.log): 'Time has been changed' at index %d "
                        "(source: %s), offset %s. "
                        "Cutoff: %s (prev_ts + 60 s tolerance). Applying correction.",
                        ntp_index, ntp_source_file or 'unknown',
                        timedelta(microseconds=offset_usec),
                        _usec_to_iso(pre_ntp_cutoff),
                    )
                    return _apply_ntp_offset(events, pre_ntp_cutoff, offset_usec, "system.log"), True
                logger.warning(
                    "Tier 2 (system.log): computed offset (%s) is too small – skipping.",
                    timedelta(microseconds=offset_usec),
                )

    # ── Tier 3: largest timestamp gap ─────────────────────────────────────
    logger.warning(
        "Tier 3 (gap): no authoritative NTP source detected. "
        "Scanning for the largest timestamp gap."
    )
    max_gap = 0
    max_gap_index = -1
    for i in range(1, len(events)):
        gap = int(events[i].get('timestamp', 0)) - int(events[i - 1].get('timestamp', 0))
        if gap > max_gap:
            max_gap = gap
            max_gap_index = i

    if max_gap_index > 0 and max_gap >= MIN_OFFSET_USEC:
        # Use the first post-gap timestamp - 1 as the cutoff so that events
        # from ALL log files before the gap boundary are corrected, not just
        # those up to the single event immediately preceding the gap.
        gap_next_ts = int(events[max_gap_index].get('timestamp', 0))
        ntp_src = events[max_gap_index].get('_source_file', 'unknown')
        logger.info(
            "Tier 3 (gap): largest gap %s at index %d (source: %s). "
            "Cutoff: %s. Applying correction.",
            timedelta(microseconds=max_gap), max_gap_index, ntp_src,
            _usec_to_iso(gap_next_ts - 1),
        )
        return _apply_ntp_offset(events, gap_next_ts - 1, max_gap, "gap"), True

    logger.warning(
        "No NTP correction applied – no qualifying discontinuity found "
        "in %d events.", len(events),
    )
    return events, False

def _timestamp_from_event(event: dict) -> tuple[int | None, str | None]:
    """
    Extract a flat (timestamp_usec, datetime_iso) pair from a raw psort event.

    Psort's ``-o json`` output serialises the dfdatetime value as a nested
    ``date_time`` object instead of a flat integer ``timestamp`` field::

        "date_time": {
            "__class_name__": "TimeElementsInMicroseconds",
            "time_elements_tuple": [2025, 12, 24, 18, 10, 46, 22000]
        }

    The tuple layout is ``(year, month, day, hour, minute, second, microsecond)``.
    All times are UTC.  If a flat ``timestamp`` is already present (e.g. in the
    consolidated events file written by a previous run) it is used directly.
    """
    # Already a flat integer timestamp (consolidated file re-read, or future psort)
    raw_ts = event.get('timestamp')
    if raw_ts is not None:
        try:
            ts = int(raw_ts)
            return ts, _usec_to_iso(ts)
        except (TypeError, ValueError):
            pass

    # Nested dfdatetime object produced by psort -o json
    dt_field = event.get('date_time')
    if isinstance(dt_field, dict):
        tpl = dt_field.get('time_elements_tuple')
        if tpl and len(tpl) >= 6:
            try:
                year, month, day, hour, minute, second = (int(x) for x in tpl[:6])
                microsecond = int(tpl[6]) if len(tpl) > 6 else 0
                dt = datetime(year, month, day, hour, minute, second,
                               microsecond, tzinfo=timezone.utc)
                ts = int(dt.timestamp() * _USEC_PER_SECOND)
                return ts, _usec_to_iso(ts)
            except (TypeError, ValueError, OverflowError):
                pass

    return None, None


def _extract_events_from_json(json_path: Path) -> list[dict]:
    """
    Extract all events from a Plaso JSON output file.

    Psort's ``-o json`` format stores the event timestamp as a nested
    ``date_time`` dict rather than a flat integer ``timestamp`` field.
    This function normalises every event so that it always carries:

    * ``timestamp``  – microseconds since Unix epoch (int)
    * ``datetime``   – ISO-8601 UTC string, e.g. ``"2026-03-12T18:23:31.664Z"``
    * ``_source_file`` – stem of the originating JSON file

    Both fields are required downstream for sorting, NTP correction, and the
    ``JSONDatabase`` reader (which does ``pd.to_datetime(df['timestamp'], unit='us')``).

    Args:
        json_path: Path to the psort JSON file

    Returns:
        List of event dicts with normalised timestamp fields.
    """
    try:
        with open(json_path, 'r', encoding='utf-8') as f:
            data = json.load(f)

        raw_events: list[dict] = []

        # Handle both dict format (event_0, event_1, …) and array format
        if isinstance(data, dict):
            for key, value in data.items():
                if key.startswith('event_'):
                    raw_events.append(value)
        elif isinstance(data, list):
            raw_events = data

        events: list[dict] = []
        skipped = 0
        for event in raw_events:
            ts, dt_iso = _timestamp_from_event(event)
            if ts is None:
                skipped += 1
                logger.debug(
                    "Skipping event with no parseable timestamp in %s: %s",
                    json_path.name, str(event)[:120],
                )
                continue
            event['_source_file'] = json_path.stem
            event['timestamp'] = ts
            event['datetime'] = dt_iso
            events.append(event)

        if skipped:
            logger.warning(
                "%s: skipped %d event(s) with no parseable timestamp.",
                json_path.name, skipped,
            )
        return events
    except Exception as e:
        logger.warning("Failed to process %s: %s", json_path.name, e, exc_info=True)
        return []


def logevents_consolidate_all_events(results_dir: Path, 
                                     output_dir: Path,
                                     file_name: Path,
                                     sort_by_time: bool = True):
    """
    Consolidate all JSON event files into a single file.

    Args:
        results_dir: Directory containing individual parser JSON files
        output_dir: Directory to store consolidated JSON
        file_name: Name of the consolidated JSON file
        sort_by_time: Whether to sort events chronologically
    """
    all_events = []
    processed_files = []

    #store json files in events directory for consolidation
    for json_file in sorted(results_dir.glob('*.json')):
        # Move the JSON file to the events directory
        target_path = output_dir / json_file.name
        shutil.copy2(json_file, target_path)
        logger.info("Moved %s to %s", json_file.name, target_path)

    # Process all JSON files in events directory
    for json_file in sorted(output_dir.glob('*.json')):
        # if json_file.name == output_path.name:
        #     continue  # Skip the output file itself

        logger.info("Processing %s", json_file.name)
        events = _extract_events_from_json(json_file)
        logger.info("  Extracted %d events from %s", len(events), json_file.name)
        all_events.extend(events)
        logger.info("  Total events so far: %d", len(all_events))
        processed_files.append(json_file.stem)

    # Sort events by timestamp if requested
    if sort_by_time and all_events:
        try:
            all_events.sort(key=lambda e: e.get('timestamp', 0))
            logger.info("Sorted %d events chronologically", len(all_events))
        except Exception as e:
            logger.warning("Failed to sort events: %s", e, exc_info=True)

    # Correct timestamps for events recorded before NTP sync.
    # Devices may boot with a wrong clock; once NTP syncs the clock jumps
    # forward.  correct_ntp_timestamps detects this discontinuity and shifts
    # pre-NTP events so the entire timeline is coherent.
    all_events, ntp_corrected = correct_ntp_timestamps(all_events)
    if ntp_corrected:
        logger.info("Pre-NTP timestamps corrected in consolidated events.")

    logger.info("Writing consolidated events to output file: %s", file_name)
    # Write consolidated output - just the events array
    with open(file_name, 'w', encoding='utf-8') as f:
        json.dump(all_events, f, indent=2, ensure_ascii=False)

    logger.info("Consolidated %d events from %d files", len(all_events), len(processed_files))
    logger.info("Output file: %s", file_name)
    return all_events
    
def main():
    parser = argparse.ArgumentParser(
        description="Consolidate all Plaso parser JSON outputs into a single file"
    )
    parser.add_argument(
        '--results-dir',
        type=Path,
        default=Path('./results'),
        help='Directory containing parser JSON files (default: ./results)'
    )
    parser.add_argument(
        '--output',
        type=Path,
        default=Path('./results/consolidated_events.json'),
        help='Output file path (default: ./results/consolidated_events.json)'
    )
    parser.add_argument(
        '--no-sort',
        action='store_true',
        help='Do not sort events by timestamp'
    )

    args = parser.parse_args()

    if not args.results_dir.exists():
        logger.error("Results directory not found: %s", args.results_dir)
        return 1

    logevents_consolidate_all_events(
        results_dir=args.results_dir,
        output_dir=args.output.parent,
        file_name=args.output.name,
        sort_by_time=not args.no_sort
    )

    return 0


if __name__ == '__main__':
    exit(main())