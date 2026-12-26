
# -*- coding: utf-8 -*-
"""Plaso parser for ripple logs (ISO8601/syslog/time-only variants)."""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager
from plaso.parsers import text_parser


class RippleLogEventData(events.EventData):
    """ripple log event data."""
    DATA_TYPE = 'ripple:log:entry'

    def __init__(self):
        super(RippleLogEventData, self).__init__(data_type=self.DATA_TYPE)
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


class RippleLogParser(interface.FileObjectParser):
    """Parser for ripple logs."""
    NAME = 'ripple_log'
    DATA_FORMAT = 'ripple log (ISO8601/syslog/time-only variants)'

    # ISO + proc[pid]: <level> [epoch] Module message
    # Example:
    # 2026-01-20T08:11:38.472Z System[6071]:  <info>  [1768896698.4402] System (version 1.43.7) is starting... (...)
    _RE_SYSTEM_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<message>.+)$'
    )
    
     # Matches:
    # 2026-01-20T08:11:51.705Z ripple[10852]: [INFO][ripple][gateway]-version 3.0.4
    # 2026-01-20T08:11:51.739Z ripple[10852]: [INFO][ripple_sdk::api::manifest::ripple_manifest_loader][gateway]-RIPPLE_...
    #
    # NOTE: [gateway] is a context/tag and is excluded from message.
    _RE_RIPPLE_BRACKETED_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s*'
        r'\[(?P<level>[A-Z]+)\]'
        r'\[(?P<target>[^\]]+)\]'
        r'\[(?P<context>[^\]]+)\]-'
        r'(?P<message>.+)$'
    )

    def __init__(self):
        super(RippleLogParser, self).__init__()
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
        line = reader.ReadLine()

        while line:
            event_data = None
            date_time = None
            
            # --- Pattern A0: Ripple [LEVEL][target][context]-message ---
            if m := self._RE_RIPPLE_BRACKETED_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = RippleLogEventData()
                event_data.regex_name = 'RIPPLE_BRACKETED_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.level = m.group('level')

                # Only keep the last bit as "module"
                # e.g. "ripple_sdk::api::...::ripple_manifest_loader" -> "ripple_manifest_loader"
                target = m.group('target')
                event_data.module = target.rsplit('::', 1)[-1]

                # Do not store context; it is excluded from message by regex.
                event_data.message = m.group('message')

            # --- Pattern A: fallback ---
            elif m := self._RE_SYSTEM_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = RippleLogEventData()
                event_data.regex_name = 'SYSTEM_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.message = m.group('message')
                
            # --- Catch-all for Unrecognized Formats ---
            else:
                event_data = RippleLogEventData()
                event_data.message = line
                event_data.process_name = "UNSTRUCTURED"

            if event_data and date_time:
                # Provide raw for debugging (optional)
                event_data.recorded_time = date_time
                event_data.raw = line.rstrip('\n')
                parser_mediator.ProduceEventData(event_data)
            # elif event_data and not date_time:
            #     parser_mediator.ProduceExtractionWarning(
            #         'ripple: could not determine timestamp for line: {}'.format(
            #             line.strip()[:120])
            #     )

            line = reader.ReadLine()

# Register the parser with Plaso
manager.ParsersManager.RegisterParser(RippleLogParser)