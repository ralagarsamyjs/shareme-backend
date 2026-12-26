
# -*- coding: utf-8 -*-
"""Plaso parser for uimgrt logs (ISO8601/syslog/time-only variants)."""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager
from plaso.parsers import text_parser


class UIMgrLogEventData(events.EventData):
    """uimgr log event data."""
    DATA_TYPE = 'uimgr:log:entry'

    def __init__(self):
        super(UIMgrLogEventData, self).__init__(data_type=self.DATA_TYPE)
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


class UIMgrLogParser(interface.FileObjectParser):
    """Parser for uimgr logs."""
    NAME = 'uimgr_log'
    DATA_FORMAT = 'uimgr log (ISO8601/syslog/time-only variants)'
    
    _TV_LEVEL_TO_TEXT = {
        'D': 'Debug',
        'I': 'Info',
        'W': 'Warning',
        'E': 'Error',
    }

    # ISO + proc[pid]: + "YYYY-MM-DD HH:MM:SS:ms pid tid L CAT [Module]: [optional Function:] message"
    # Examples:
    # 2026-01-09T10:24:10.542Z dsMgrMain[9127]:  2026-01-09 05:24:10:541 9127 9127 D TV [TvClientWrapper]: GetInstance: start GetInstance.
    # 2026-01-09T10:24:10.542Z dsMgrMain[9127]:  2026-01-09 05:24:10:541 9127 9127 D TV [TvClient]: TvClient.
    _RE_TVCLIENT_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<inner_date>\d{4}-\d{2}-\d{2})\s+'
        r'(?P<inner_time>\d{2}:\d{2}:\d{2}:\d{3})\s+'
        r'(?P<pid_app>\d+)\s+'
        r'(?P<thread>\d+)\s+'
        r'(?P<level>[A-Z])\s+'
        r'(?P<category>\S+)\s+'              # e.g. TV (not used in JSON)
        r'\[(?P<module>[^\]]+)\]:\s+'
        r'(?:(?P<function>[^:\s]+):\s+)?'   # optional "GetInstance:" part
        r'(?P<message>.+)$'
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

     # Same as MOD_LVL_TID, but requires a numeric token right before ":" and ignores it.
    _RE_MOD_LVL_TID_WITH_NUMBER_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<legacy_stamp>\d{6}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+'
        r'\[(?:mod|MOD)=(?P<module>[^\],]+),\s*(?:lvl|LVL)=(?P<level>[A-Za-z]+)\]\s+'
        r'\[(?:tid|TID)=(?P<thread>\d+)\]\s+'
        r'(?:\d{1,4})(?:\s*|\\t)*:\s+'  # accept real whitespace OR literal "\t"
        r'(?P<function>[^:]+)\s+-\s+'     #function
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'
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

    # ISO + proc[pid]:  [tid=NNN]: yymmdd-HH:MM:SS:ffffff message
    # Example:
    # 2026-01-09T10:24:11.605Z sysMgrMain[6685]:  [tid=6798]: 260109-05:24:11:603877 _sysEventHandler invoked for stateid 10 of state 1 and error -1278240476
    _RE_SYSLOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'\[(?:tid|TID)=(?P<thread>\d+)\]:\s+'
        r'(?P<legacy_stamp>\d{6}-\d{2}:\d{2}:\d{2}:\d{1,9})\s+'
        r'(?P<message>.+)$'
    )

    _RE_PLATFORM_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<message>.+)$'
    )

    # ISO + proc[pid]: + yymmdd-HH:MM:SS:ffffff + [tag]message
    # Examples:
    # 2026-01-09T10:24:10.346Z dsMgrMain[9127]:  260109-05:24:10:346055 [dsHal]DS-HAL (InitHEADPHONE): Headphone disconnected
    # 2026-01-09T10:24:10.346Z dsMgrMain[9127]:  260109-05:24:10:346771 [dsHal]DSHAL: dsAudioPortInit: HDMI Atmos edid switch off successful !!!
    _RE_DSHAL_BRACKET_TAG_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<legacy_stamp>\d{6}-\d{2}:\d{2}:\d{2}:\d{1,9})\s+'
        r'\[(?P<module>[^\]]+)\]\s*'
        r'(?P<message>.+)$'
    )

    # ISO + proc[pid]: + EPOCH_MS: LEVEL: /path/file.ext:lineno message
    # Example:
    # 2026-01-09T10:24:27.983Z WPEFramework[7448]:  1767954267983: INFO: ../git/drm/westeros-gl/westeros-gl.c:4733 opened /dev/dri/card0: master 0
    _RE_WESTEROS_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<epoch_ms>\d{13}):\s+'
        r'(?P<level>[A-Z]+):\s+'
        r'(?P<module>[^:]+):(?P<lineno>\d+)\s+'
        r'(?:(?P<function>[^:\s]+):\s+)?'  # optional function token right after lineno
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'
    )

    def __init__(self):
        super(UIMgrLogParser, self).__init__()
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
            
            # Prefer the more specific pattern first.
            if m := self._RE_MOD_LVL_TID_WITH_NUMBER_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = UIMgrLogEventData()
                event_data.regex_name = 'MOD_LVL_TID_WITH_NUMBER_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.thread_id = int(m.group('thread'))
                event_data.level = m.group('level').capitalize()
                event_data.module = m.group('module')
                event_data.function = m.group('function')
                event_data.message = m.group('message')

            # --- Pattern C4: [mod=..., lvl=...] [tid=...] variant ---
            elif m := self._RE_MOD_LVL_TID_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = UIMgrLogEventData()
                event_data.regex_name = 'MOD_LVL_TID_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.thread_id = int(m.group('thread'))

                # Normalize e.g. INFO -> Info (optional, but matches other outputs that use Info).
                event_data.level = m.group('level').capitalize()

                event_data.module = m.group('module')
                event_data.message = m.group('message')

            elif m := self._RE_MFR_BRACKET_LEVEL_LOG_FORMAT.match(self._RE_ANSI_ESCAPE.sub('', line)):
                date_time = self._parse_iso(line, m)
                event_data = UIMgrLogEventData()
                event_data.regex_name = 'MFR_BRACKET_LEVEL_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.level = m.group('level').capitalize()
                event_data.function = m.group('function')

                # Per your requirement, treat the bracketed number as thread id.
                event_data.thread_id = int(m.group('thread'))
                event_data.message = m.group('message')

             # --- Pattern A: Standard ISO Modular Trace ---
            elif m := self._RE_ISO.match(line):
                date_time = self._parse_iso(line, m)
                event_data = UIMgrLogEventData()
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
            
            elif m := self._RE_DSHAL_BRACKET_TAG_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = UIMgrLogEventData()
                event_data.regex_name = 'DSHAL_BRACKET_TAG_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.module = m.group('module')   # e.g. dsHal
                event_data.message = m.group('message') # everything after [dsHal]

            # --- Pattern D1: Platform westeros log Format ---
            elif m := self._RE_WESTEROS_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = UIMgrLogEventData()
                event_data.regex_name = 'WESTEROS_LOG_FORMAT'
                event_data.process_name = m.group('process')

                pid = m.group('pid')
                event_data.pid = int(pid) if pid else None

                # Normalize "INFO"/"DEBUG"/"ERROR"/"WARNING" -> "Info"/"Debug"/"Error"/"Warning"
                event_data.level = m.group('level').capitalize()

                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                # Only set function if it exists on the line.
                event_data.function = m.group('function') or None
                event_data.message = m.group('message')

            # sysMgrMain "[tid=...]: legacy_stamp function message" lines
            elif m := self._RE_SYSLOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = UIMgrLogEventData()
                event_data.regex_name = 'SYSLOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.thread_id = int(m.group('thread'))
                event_data.message = m.group('message')
            
            elif m := self._RE_TVCLIENT_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = UIMgrLogEventData()
                event_data.regex_name = 'TVCLIENT_LOG_FORMAT'
                event_data.process_name = m.group('process')

                # Outer pid (dsMgrMain[9127]) is fine to keep as pid.
                event_data.pid = int(m.group('pid'))

                # Use the second numeric field as thread_id (matches your examples: 9127/9197).
                event_data.thread_id = int(m.group('thread'))

                raw_level = m.group('level')  # D/I/W/E
                event_data.level = self._TV_LEVEL_TO_TEXT.get(raw_level, raw_level)

                event_data.module = m.group('module')
                event_data.function = m.group('function') or None
                event_data.message = m.group('message')

            elif m := self._RE_PLATFORM_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = UIMgrLogEventData()
                event_data.regex_name = 'PLATFORM_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.message = m.group('message')

            # --- Catch-all for Unrecognized Formats ---
            else:
                event_data = UIMgrLogEventData()
                event_data.message = line
                event_data.process_name = "UNSTRUCTURED"

            if event_data and date_time:
                # Provide raw for debugging (optional)
                event_data.recorded_time = date_time
                event_data.raw = line 
                parser_mediator.ProduceEventData(event_data)
            # elif event_data and not date_time:
            #     parser_mediator.ProduceExtractionWarning(
            #         'uimgrt: could not determine timestamp for line: {}'.format(
            #             line[:120])
            #     )

# Register the parser with Plaso
manager.ParsersManager.RegisterParser(UIMgrLogParser)