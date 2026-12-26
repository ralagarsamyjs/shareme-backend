
# -*- coding: utf-8 -*-
"""Plaso parser for tr69hostif logs (ISO8601/syslog/time-only variants)."""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager
from plaso.parsers import text_parser


class Tr69hostifLogEventData(events.EventData):
    """tr69hostif log event data."""
    DATA_TYPE = 'tr69hostif:log:entry'

    def __init__(self):
        super(Tr69hostifLogEventData, self).__init__(data_type=self.DATA_TYPE)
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


class Tr69hostifLogParser(interface.FileObjectParser):
    """Parser for tr69hostif logs."""
    NAME = 'tr69hostif_log'
    DATA_FORMAT = 'tr69hostif log (ISO8601/syslog/time-only variants)'

    # ISO + proc[pid]: + yymmdd-HH:MM:SS.ffffff + [mod=NAME, lvl=INFO] + [tid=NNN] + [function:line] + message
    # Example:
    # 2026-01-20T08:21:14.335Z "tr69hostif"[7405]:  260120-08:21:14.334964 [mod=TR69HOSTIF, lvl=INFO] [tid=7405] [getLock:284] Attempting to lock mutex
    _RE_MOD_LVL_TID_FUNC_LINENO_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'"?(?P<process>[^"\s]+)"?\[(?P<pid>\d+)\]:\s+'
        r'(?P<legacy_stamp>\d{6}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+'
        r'\[(?:mod|MOD)=(?P<module>[^\],]+),\s*(?:lvl|LVL)=(?P<level>[A-Za-z]+)\]\s+'
        r'\[(?:tid|TID)=(?P<thread>\d+)\]\s+'
        r'\[(?P<function>[^:\]]+):(?P<lineno>\d+)\]\s+'
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'
    )

    # ISO + proc[pid]: <level> [epoch] Module message
    # Example:
    # 2026-01-20T08:11:38.472Z System[6071]:  <info>  [1768896698.4402] System (version 1.43.7) is starting... (...)
    _RE_SYSTEM_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<message>.+)$'
    )

    # ISO + proc[pid]: + yymmdd-HH:MM:SS.ffffff + [mod=NAME, lvl=INFO] + [tid=NNN] + message
    # Example:
    # 2026-01-09T10:24:18.933Z WPEFramework[7448]:  260109-10:24:18.932319 [mod=RFCAPI, lvl=INFO] [tid=7520] getRFCParam data = {...}
    _RE_MOD_LVL_TID_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<legacy_stamp>\d{6}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+'
        r'\[(?:mod|MOD)=(?P<module>[^\],]+),\s*(?:lvl|LVL)=(?P<level>[A-Za-z]+)\]\s+'
        r'\[(?:tid|TID)=(?P<thread>\d+)\]\s+'
        r'(?:(?P<function>[^:]+):\s+)?' 
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'
    )

    # ISO + process/pid + optional [thread] + optional LEVEL + optional [module:line] + optional [function]+  message
    _RE_ISO = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'  # Timestamp
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'                             # process name and pid
        r'\[(?P<component>[A-Za-z]+)\]\s*' 
        r'(?:\[(?P<thread>\d+)\]\s+)?'                                      # thread id
        r'(?:(?P<level>[A-Za-z]+)\s+)?'                                     # Log level
        r'\[(?P<module>[^:]+):(?P<lineno>\d+)\]\s+'                         # Module and line number
        r'(?P<function>[^:]+):\s+'                                          # function
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'      # The actual event
    )

    def __init__(self):
        super(Tr69hostifLogParser, self).__init__()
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
            
            # --- Pattern C5: [mod=..., lvl=...] [tid=...] [function:lineno] variant ---
            if m := self._RE_MOD_LVL_TID_FUNC_LINENO_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = Tr69hostifLogEventData()
                event_data.regex_name = 'MOD_LVL_TID_FUNC_LINENO_LOG_FORMAT'

                event_data.process_name = (m.group('process') or '').strip('"')
                event_data.pid = int(m.group('pid'))
                event_data.thread_id = int(m.group('thread'))

                event_data.level = m.group('level').capitalize()
                event_data.module = m.group('module')

                event_data.function = m.group('function')
                event_data.lineno = int(m.group('lineno'))

                event_data.message = m.group('message')

            # --- Pattern C4: [mod=..., lvl=...] [tid=...] variant ---
            elif m := self._RE_MOD_LVL_TID_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = Tr69hostifLogEventData()
                event_data.regex_name = 'MOD_LVL_TID_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.thread_id = int(m.group('thread'))

                # Normalize e.g. INFO -> Info (optional, but matches other outputs that use Info).
                event_data.level = m.group('level').capitalize()

                event_data.module = m.group('module')
                event_data.function = m.group('function') or None
                event_data.message = m.group('message')

             # --- Pattern A: Standard ISO Modular Trace ---
            elif m := self._RE_ISO.match(line):
                date_time = self._parse_iso(line, m)
                event_data = Tr69hostifLogEventData()
                event_data.regex_name = 'ISO_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.level = m.group('level')
                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.function = m.group('function')
                event_data.message = m.group('message')
                pid = m.group('pid')
                thr = m.group('thread')
                event_data.pid = int(pid) if pid else None
                event_data.thread_id = int(thr) if thr else None

            # --- Pattern A: System "<info> [epoch] System ..." format ---
            elif m := self._RE_SYSTEM_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = Tr69hostifLogEventData()
                event_data.regex_name = 'SYSTEM_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid')) if m.group('pid') else None
                event_data.message = m.group('message')
                event_data.thread_id = int(m.group('thread')) if m.group('thread') else None
            # --- Catch-all for Unrecognized Formats ---
            else:
                event_data = Tr69hostifLogEventData()
                event_data.message = line
                event_data.process_name = "UNSTRUCTURED"

            if event_data and date_time:
                # Provide raw for debugging (optional)
                event_data.recorded_time = date_time
                event_data.raw = line
                parser_mediator.ProduceEventData(event_data)
            # elif event_data and not date_time:
            #     parser_mediator.ProduceExtractionWarning(
            #         'tr69hostif: could not determine timestamp for line: {}'.format(
            #             line[:120])
            #     )
                
# Register the parser with Plaso
manager.ParsersManager.RegisterParser(Tr69hostifLogParser)