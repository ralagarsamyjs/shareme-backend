
# -*- coding: utf-8 -*-
"""Plaso parser for syslog logs (ISO8601/syslog/time-only variants)."""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager
from plaso.parsers import text_parser


class SyslogEventData(events.EventData):
    """syslog event data."""
    DATA_TYPE = 'syslog:log:entry'

    def __init__(self):
        super(SyslogEventData, self).__init__(data_type=self.DATA_TYPE)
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


class SyslogParser(interface.FileObjectParser):
    """Parser for syslog logs."""
    NAME = 'syslog_log'
    DATA_FORMAT = 'syslog log (ISO8601/syslog/time-only variants)'

        # Regexes for three observed variants
    # ISO + process/pid + optional [thread] + optional [LEVEL] + optional [module:line] + optional [function] +
    # optional (context) + message
    #
    # Matches e.g.
    # 2026-01-20T08:11:45.508Z PluginActivator[8176]:  [INFO] WPEFramework running=1
    # 2026-01-20T08:11:45.508Z PluginActivator[8176]:  [NFO][COMRPCStarter.cpp:49][activatePlugin] (Monitor) Attempting...
    _RE_ISO = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s*'
        r'(?:(?:\[(?P<thread_id>\d+)\])\s*)?'                  # optional numeric thread id
        r'(?:\[(?P<level>[A-Za-z]+)\]\s*)?'                    # optional [INFO]/[NFO]/etc.
        r'(?:\[(?P<module>[^\]:]+):(?P<lineno>\d+)\]\s*)?'     # optional [file.cpp:49]
        r'(?:\[(?P<function>[^\]]+)\]\s*)?'                    # optional [activatePlugin]
        r'(?:\((?P<context>[^)]*)\)\s*)?'                      # optional (Monitor)
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'
    )

    # Strip ANSI color sequences like: \x1b[0m, \x1b[32m, \x1b[33;01m, ...
    _RE_ANSI_ESCAPE = re.compile(r'\x1b\[[0-9;]*m')

    # ISO + proc[pid]: + (ANSI)? [LEVEL]function:[thread_or_id] message (ANSI)?
    # Examples:
    # 2026-01-09T10:24:02.511Z mfrMgrMain[5962]:  \x1b[0m[DEBUG]mfrDisableWatchdogTimer:[786] ioctl ...\x1b[0m
    _RE_MFR_BRACKET_LEVEL_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'\[(?P<level>[A-Z]+)\]'
        r'(?P<function>[^:]+):'
        r'\[(?P<thread>\d+)\]\s+'
        r'(?P<message>.+)$'
    )

     # Matches both:
    # 1) 2026-...Z: /path/script.sh: message
    # 2) 2026-...Z proc[123]: /path/script.sh: message
    _RE_BOOT_SCRIPT_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z):?\s+'
        r'(?:(?P<process>\S+)\[(?P<pid>\d+)\]:\s+)?'
        r'(?P<message>.+)$'
    )

    def __init__(self):
        super(SyslogParser, self).__init__()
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
            
            if m := self._RE_MFR_BRACKET_LEVEL_LOG_FORMAT.match(self._RE_ANSI_ESCAPE.sub('', line)):
                date_time = self._parse_iso(line, m)
                event_data = SyslogEventData()
                event_data.regex_name = 'MFR_BRACKET_LEVEL_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.level = m.group('level').capitalize()
                event_data.function = m.group('function')

                # Per your requirement, treat the bracketed number as thread id.
                event_data.thread_id = int(m.group('thread'))
                event_data.message = m.group('message')
            
            # --- Pattern A: Standard ISO Modular Trace (extended) ---
            elif m := self._RE_ISO.match(line):
                date_time = self._parse_iso(line, m)
                event_data = SyslogEventData()
                event_data.regex_name = 'ISO_LOG_FORMAT'
                event_data.process_name = m.group('process')

                pid = m.group('pid')
                event_data.pid = int(pid) if pid else None

                thread_id = m.group('thread_id')
                event_data.thread_id = int(thread_id) if thread_id else None

                event_data.level = m.group('level') or None
                event_data.module = m.group('module') or None

                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None

                event_data.function = m.group('function') or None
                event_data.message = m.group('message')


             # --- Pattern A: boot script format ---
            elif m := self._RE_BOOT_SCRIPT_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = SyslogEventData()
                event_data.regex_name = 'BOOT_SCRIPT_LOG_FORMAT'
                event_data.process_name = m.group('process') or None

                pid = m.group('pid')
                event_data.pid = int(pid) if pid else None

                event_data.message = m.group('message')
                
            # --- Catch-all for Unrecognized Formats ---
            else:
                event_data = SyslogEventData()
                event_data.message = line
                event_data.process_name = "UNSTRUCTURED"

            if event_data and date_time:
                # Provide raw for debugging (optional)
                event_data.recorded_time = date_time
                event_data.raw = line
                parser_mediator.ProduceEventData(event_data)
            # elif event_data and not date_time:
            #     parser_mediator.ProduceExtractionWarning(
            #         'syslog: could not determine timestamp for line: {}'.format(
            #             line[:120])
            #     )

# Register the parser with Plaso
manager.ParsersManager.RegisterParser(SyslogParser)