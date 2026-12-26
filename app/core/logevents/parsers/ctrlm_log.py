
# -*- coding: utf-8 -*-
"""Plaso parser for ctrlm logs (ISO8601/syslog/time-only variants)."""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager
from plaso.parsers import text_parser


class CtrlmLogEventData(events.EventData):
    """ctrlm log event data."""
    DATA_TYPE = 'ctrlm:log:entry'

    def __init__(self):
        super(CtrlmLogEventData, self).__init__(data_type=self.DATA_TYPE)
        self.process_name: Optional[str] = None
        self.process_pid: Optional[int] = None
        self.thread_id: Optional[int] = None
        self.level: Optional[str] = None
        self.module: Optional[str] = None
        self.lineno: Optional[int] = None
        self.function: Optional[str] = None
        self.message: Optional[str] = None
        self.raw: Optional[str] = None
        self.regex_name: Optional[str] = None
        self.recorded_time: Optional[dfdt_time_elements.TimeElementsInMicroseconds] = None


class CtrlmLogParser(interface.FileObjectParser):
    """Parser for ctrlm logs."""
    NAME = 'ctrlm_log'
    DATA_FORMAT = 'ctrlm log (ISO8601/syslog/time-only variants)'

    # ISO + proc[pid]: <level> [epoch] Module message
    # Example:
    # 2026-01-20T08:11:38.472Z System[6071]:  <info>  [1768896698.4402] System (version 1.43.7) is starting... (...)
    _RE_SYSTEM_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<message>.+)$'
    )

    # Strip ANSI color sequences like: \x1b[31m  \x1b[0m  \x1b[33;01m
    _RE_ANSI_ESCAPE = re.compile(r'\x1b\[[0-9;]*m')

    # ISO + proc[pid]:  YYYYMMDD HH:MM:SS:mmm SUBSYS : [LEVEL:] function: message
    # Examples:
    # 2026-01-20T08:11:47.875Z controlMgr[9400]:  20260120 08:11:47:862 BLE : ble_uuid_names_init: adding default uuid names
    # 2026-01-20T08:11:47.875Z controlMgr[9400]:  20260120 08:11:47:866 CTRLM : main: name <...>
    # 2026-01-20T08:11:56.838Z controlMgr[9400]:  20260120 08:11:56:838 CTRLM : ERROR: operator(): ... failed ...
    _RE_CTRLM_SUBSYS_FUNCTION_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<inner_date>\d{8})\s+'
        r'(?P<inner_time>\d{2}:\d{2}:\d{2}:\d{3})\s+'
        r'(?P<module>[A-Z0-9_]+)\s*:\s*'
        r'(?:(?P<level>[A-Z]+):\s+)?'     # optional "ERROR:" / "INFO:" / etc.
        r'(?P<function>[^:]+):\s+'
        r'(?P<message>.+)$'
    )

    def __init__(self):
        super(CtrlmLogParser, self).__init__()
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
            
            clean_line = self._RE_ANSI_ESCAPE.sub('', line)

             # --- Pattern A0: ctrlm "YYYYMMDD ... SUBSYS : [LEVEL:] func: msg" format ---
            if m := self._RE_CTRLM_SUBSYS_FUNCTION_LOG_FORMAT.match(clean_line):
                date_time = self._parse_iso(clean_line, m)
                event_data = CtrlmLogEventData()
                event_data.regex_name = 'CTRLM_SUBSYS_FUNCTION_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.process_pid = int(m.group('pid'))
                event_data.module = m.group('module')
                event_data.level = m.group('level') or None
                event_data.function = m.group('function').strip()
                event_data.message = m.group('message')

            # --- Pattern A: System "<info> [epoch] System ..." format ---
            elif m := self._RE_SYSTEM_LOG_FORMAT.match(clean_line):
                date_time = self._parse_iso(clean_line, m)
                event_data = CtrlmLogEventData()
                event_data.regex_name = 'SYSTEM_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.process_pid = int(m.group('pid'))
                event_data.message = m.group('message')
                
            # --- Catch-all for Unrecognized Formats ---
            else:
                event_data = CtrlmLogEventData()
                event_data.message = clean_line
                event_data.process_name = "UNSTRUCTURED"

            if event_data and date_time:
                # Provide raw for debugging (optional)
                event_data.recorded_time = date_time
                event_data.raw = line.rstrip('\n')
                parser_mediator.ProduceEventData(event_data)
            # elif event_data and not date_time:
            #     parser_mediator.ProduceExtractionWarning(
            #         'ctrlm: could not determine timestamp for line: {}'.format(
            #             line.strip()[:120])
            #     )

            line = reader.ReadLine()

# Register the parser with Plaso
manager.ParsersManager.RegisterParser(CtrlmLogParser)