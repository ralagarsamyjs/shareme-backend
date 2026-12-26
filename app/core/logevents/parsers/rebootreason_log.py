
# -*- coding: utf-8 -*-
"""Plaso parser for rebootreason logs (ISO8601/syslog/time-only variants)."""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager
from plaso.parsers import text_parser


class RebootReasonLogEventData(events.EventData):
    """rebootreason log event data."""
    DATA_TYPE = 'rebootreason:log:entry'

    def __init__(self):
        super(RebootReasonLogEventData, self).__init__(data_type=self.DATA_TYPE)
        self.process_name: Optional[str] = None
        self.pid: Optional[int] = None
        self.thread_id: Optional[int] = None
        self.level: Optional[str] = None
        self.module: Optional[str] = None
        self.lineno: Optional[int] = None
        self.function: Optional[str] = None
        self.message: Optional[str] = None
        self.raw: Optional[str] = None
        self.regex_name: Optional[str] = None
        self.recorded_time: Optional[dfdt_time_elements.TimeElementsInMicroseconds] = None


class RebootReasonLogParser(interface.FileObjectParser):
    """Parser for rebootreason logs."""
    NAME = 'rebootreason_log'
    DATA_FORMAT = 'rebootreason log (ISO8601/syslog/time-only variants)'

    # Variant 3: quoted key/value (JSON-ish)
    # Example:
    # 2026-01-21T07:38:05.429Z update_previous_reboot_info.sh[23851]:  "timestamp":"Wed Jan 21 07:28:26 UTC 2026",
    _RE_QUOTED_KV_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'"(?P<key>[^"]+)"\s*:\s*"(?P<value>[^"]*)"\s*,?\s*$'
    )

    # Variant 1: a path/script being executed, then ":" then message
    # Example:
    # ... reboot-checker.sh[6501]:  /lib/rdk/update_previous_reboot_info.sh: Reboot reason present ...
    _RE_EXECUTED_PATH_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<invoked>/\S+?):\s+'
        r'(?P<message>.+)$'
    )

    # Variant 2: command usage ("cat:" etc.), then message
    # Example:
    # ... reboot-checker.sh[6501]:  cat: can't open ...
    _RE_COMMAND_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<command>[A-Za-z0-9_.+-]+):\s+'
        r'(?P<message>.+)$'
    )

    # Generic fallback (keep last)
    _RE_SYSTEM_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<message>.+)$'
    )

    def __init__(self):
        super(RebootReasonLogParser, self).__init__()
        self._last_date = None  # remember ISO date for time-only lines
        self.recorded_time = None

    @staticmethod
    def _to_dfdatetime(py_dt: datetime):
        tpl = (py_dt.year, py_dt.month, py_dt.day,
               py_dt.hour, py_dt.minute, py_dt.second, py_dt.microsecond)
        return dfdt_time_elements.TimeElementsInMicroseconds(time_elements_tuple=tpl)

    def _parse_iso(self, line, m):
        iso = m.group('iso')
        py_dt = datetime.fromisoformat(iso.replace('Z', '+00:00'))
        self._last_date = py_dt.date()
        return self._to_dfdatetime(py_dt)

    def _parse_timeonly(self, line, m):
        if not self._last_date:
            return None  # no base date yet; skip or warn
        iso = f'{self._last_date.isoformat()}T{m.group("time_only")}Z'
        py_dt = datetime.fromisoformat(iso.replace('Z', '+00:00'))
        return self._to_dfdatetime(py_dt)

    def ParseFileObject(self, parser_mediator, file_object, **kwargs):
        """Parses the file-like object."""
        reader = text_parser.EncodedTextReader(file_object)  # safe text reader
        
        consecutive_empty_lines = 0
        MAX_CONSECUTIVE_EMPTY = 100  # Safety: treat 100 consecutive empty as EOF

        while True:
            line = reader.ReadLine()

            # Explicit None check (some readers do return None)
            if line is None:
                break

            # Strip line endings
            line = line.rstrip('\r\n')

            # If empty, check for EOF condition
            if not line:
                consecutive_empty_lines += 1
                if consecutive_empty_lines >= MAX_CONSECUTIVE_EMPTY:
                    # Assume EOF (stuck reader)
                    break
                continue
            
            # Reset counter when we get a non-empty line
            consecutive_empty_lines = 0

            # Skip whitespace-only lines
            if not line.strip():
                continue

            # Now parse the line...
            event_data = None
            date_time = None
            
            if m := self._RE_QUOTED_KV_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = RebootReasonLogEventData()
                event_data.regex_name = 'QUOTED_KV_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                # Reuse existing fields (no schema changes):
                event_data.function = m.group('key')
                event_data.message = m.group('value')

            elif m := self._RE_EXECUTED_PATH_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = RebootReasonLogEventData()
                event_data.regex_name = 'EXECUTED_PATH_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.module = m.group('invoked')     # the script/path being run
                event_data.message = m.group('message')

            elif m := self._RE_COMMAND_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = RebootReasonLogEventData()
                event_data.regex_name = 'COMMAND_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.module = m.group('command')     # e.g., cat
                event_data.message = m.group('message')

            elif m := self._RE_SYSTEM_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = RebootReasonLogEventData()
                event_data.regex_name = 'SYSTEM_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.message = m.group('message')
                
            # --- Catch-all for Unrecognized Formats ---
            else:
                event_data = RebootReasonLogEventData()
                event_data.message = line
                event_data.process_name = "UNSTRUCTURED"

            if event_data and date_time:
                # Provide raw for debugging (optional)
                event_data.recorded_time = date_time
                event_data.raw = line
                parser_mediator.ProduceEventData(event_data)
            # elif event_data and not date_time:
            #     parser_mediator.ProduceExtractionWarning(
            #         'rebootreason: could not determine timestamp for line: {}'.format(
            #             line[:120])
            #     )

# Register the parser with Plaso
manager.ParsersManager.RegisterParser(RebootReasonLogParser)