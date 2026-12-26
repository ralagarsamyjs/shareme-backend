
# -*- coding: utf-8 -*-
"""Plaso parser for rfcscript logs (ISO8601/syslog/time-only variants)."""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager
from plaso.parsers import text_parser


class RfcScriptLogEventData(events.EventData):
    """rfcscript log event data."""
    DATA_TYPE = 'rfcscript:log:entry'

    def __init__(self):
        super(RfcScriptLogEventData, self).__init__(data_type=self.DATA_TYPE)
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


class RfcScriptLogParser(interface.FileObjectParser):
    """Parser for rfcscript logs."""
    NAME = 'rfcscript_log'
    DATA_FORMAT = 'rfcscript log (ISO8601/syslog/time-only variants)'

     # --- Legacy (no ISO prefix) variants ---
    # 1) yymmdd-HH:MM:SS.ffffff [mod=..., lvl=...] [tid=...] [Function][LineNo] Message
    # Example:
    # 260120-08:12:41.873885 [mod=RFCMGR, lvl=INFO] [tid=15313] [RFCManagerPostProcess][389] Script[...] Executed Successfully
    _RE_LEGACY_MOD_LVL_TID_FUNC_LINENO_LOG_FORMAT = re.compile(
        r'^(?P<legacy_stamp>\d{6}-\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)\s+'
        r'\[mod=(?P<module>[^,\]]+),\s*lvl=(?P<level>[A-Z]+)\]\s+'
        r'\[tid=(?P<thread_id>\d+)\]\s+'
        r'\[(?P<function>[^\]]+)\]\[(?P<lineno>\d+)\]\s+'
        r'(?P<message>.+)$'
    )

    # 2) yymmdd-HH:MM:SS.ffffff [mod=..., lvl=...] [tid=...] Function : Message
    # Example:
    # 260120-08:12:20.712782 [mod=COMMONUTILITIES, lvl=INFO] [tid=15313] getJsonRpcData : CURL: Setting For jsonrpc_auth_token
    _RE_LEGACY_MOD_LVL_TID_FUNCTION_COLON_LOG_FORMAT = re.compile(
        r'^(?P<legacy_stamp>\d{6}-\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)\s+'
        r'\[mod=(?P<module>[^,\]]+),\s*lvl=(?P<level>[A-Z]+)\]\s+'
        r'\[tid=(?P<thread_id>\d+)\]\s+'
        r'(?P<function>[^:\s]+)\s*:\s+'
        r'(?P<message>.+)$'
    )

    # ISO + proc[pid]: <level> [epoch] Module message
    # Example:
    # 2026-01-20T08:11:38.472Z System[6071]:  <info>  [1768896698.4402] System (version 1.43.7) is starting... (...)
    _RE_SYSTEM_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<message>.+)$'
    )

    def __init__(self):
        super(RfcScriptLogParser, self).__init__()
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

    def _parse_legacy_yymmdd_stamp(self, legacy_stamp: str):
        """Parses legacy yymmdd-HH:MM:SS(.ffffff) into dfDateTime (UTC-naive)."""
        # legacy_stamp example: "260120-08:11:54.946955"
        date_part, time_part = legacy_stamp.split('-', 1)

        year = 2000 + int(date_part[0:2])
        month = int(date_part[2:4])
        day = int(date_part[4:6])

        # time_part: "HH:MM:SS" or "HH:MM:SS.ffffff..."
        if '.' in time_part:
            hms, frac = time_part.split('.', 1)
            frac = (frac + '000000')[:6]  # right-pad / truncate to microseconds
            microsecond = int(frac)
        else:
            hms = time_part
            microsecond = 0

        hour, minute, second = [int(v) for v in hms.split(':')]
        py_dt = datetime(year, month, day, hour, minute, second, microsecond)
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
            
            
             # --- Pattern L1: legacy + [Function][LineNo] ---
            if m := self._RE_LEGACY_MOD_LVL_TID_FUNC_LINENO_LOG_FORMAT.match(line):
                date_time = self._parse_legacy_yymmdd_stamp(m.group('legacy_stamp'))

                event_data = RfcScriptLogEventData()
                event_data.regex_name = 'LEGACY_MOD_LVL_TID_FUNC_LINENO_LOG_FORMAT'
                event_data.module = m.group('module')
                event_data.level = m.group('level')
                event_data.thread_id = int(m.group('thread_id'))
                event_data.function = m.group('function')
                event_data.lineno = int(m.group('lineno'))
                event_data.message = m.group('message')

            # --- Pattern L2: legacy + Function : Message ---
            elif m := self._RE_LEGACY_MOD_LVL_TID_FUNCTION_COLON_LOG_FORMAT.match(line):
                date_time = self._parse_legacy_yymmdd_stamp(m.group('legacy_stamp'))

                event_data = RfcScriptLogEventData()
                event_data.regex_name = 'LEGACY_MOD_LVL_TID_FUNCTION_COLON_LOG_FORMAT'
                event_data.module = m.group('module')
                event_data.level = m.group('level')
                event_data.thread_id = int(m.group('thread_id'))
                event_data.function = m.group('function')
                event_data.message = m.group('message')

            # --- Pattern A: System "<info> [epoch] System ..." format ---
            elif m := self._RE_SYSTEM_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = RfcScriptLogEventData()
                event_data.regex_name = 'SYSTEM_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.message = m.group('message')
                
            # --- Catch-all for Unrecognized Formats ---
            else:
                event_data = RfcScriptLogEventData()
                event_data.message = line
                event_data.process_name = "UNSTRUCTURED"

            if event_data and date_time:
                # Provide raw for debugging (optional)
                event_data.recorded_time = date_time
                event_data.raw = line
                parser_mediator.ProduceEventData(event_data)
            # elif event_data and not date_time:
            #     parser_mediator.ProduceExtractionWarning(
            #         'rfcscript: could not determine timestamp for line: {}'.format(
            #             line[:120])
            #     )

# Register the parser with Plaso
manager.ParsersManager.RegisterParser(RfcScriptLogParser)