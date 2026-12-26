# -*- coding: utf-8 -*-
"""Plaso parser for WPEFramework logs (ISO8601/syslog/time-only variants)."""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager
from plaso.parsers import text_parser


class WPELogEventData(events.EventData):
    """WPEFramework log event data."""
    DATA_TYPE = 'wpeframework:log:entry'

    def __init__(self):
        super(WPELogEventData, self).__init__(data_type=self.DATA_TYPE)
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


class WPELogParser(interface.FileObjectParser):
    """Parser for WPEFramework logs."""
    NAME = 'wpeframework_log'
    DATA_FORMAT = 'WPEFramework log (ISO8601/syslog/time-only variants)'

    _PIPE_LEVEL_TO_TEXT = {
        'I-|': 'INFO',
        'D-|': 'DEBUG',
        'E-|': 'ERROR',
        'W-|': 'WARNING',
    }

    # ISO + proc[pid]: + yymmdd-HH:MM:SS.mmm + [Info] + [pid=nnn,tid=nnn] + Action:File:Line + message
    # Example:
    # 2025-08-23T04:48:01.554Z WPEFramework[2865]:  250823-04:48:01.551 [Info] [pid=3282,tid=3282] Stop:SystemAudioPlayerImplementation.cpp:270 SAP: ...
    _RE_TTS_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<legacy_stamp>\d{6}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+'
        r'\[(?P<level>[^\]]+)\]\s+'
        r'\[(?:pid|PID)=(?P<pid_app>\d+),\s*(?:tid|TID)=(?P<thread>\d+)\]\s+'
        r'(?P<action>[^:]+):(?P<module>[^:]+):(?P<lineno>\d+)\s+'
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'
    )

     # ISO + process[pid]:  [thread] I-| [module:lineno] function: message
    # Examples:
    # 2026-01-09T10:24:17.440Z WPEFramework[7448]:  [7520] I-| [rtcontroller.cpp:140] init: Thunder security: DISABLED
    _RE_ISO_PIPE_LEVEL_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'\[(?P<thread>\d+)\]\s+'
        r'(?P<level>[A-Z]-\|)\s+'
        r'\[(?P<module>[^:]+):(?P<lineno>\d+)\]\s+'
        r'(?P<function>[^:]+):\s+'
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'
    )

    # Regexes for three observed variants
    # 1) ISO + process/pid + optional [thread] + optional LEVEL + optional [module:line] + optional [function]+  message
    _RE_ISO = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'  # Timestamp
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'                             # process name and pid
        r'(?:\[(?P<thread>\d+)\]\s+)?'                                      # thread id
        r'(?:(?P<level>[A-Za-z]+)\s+)?'                                     # Log level
        r'\[(?P<module>[^:]+):(?P<lineno>\d+)\]\s+'                         # Module and line number
        r'(?P<function>[^:]+):\s+'                                          # function
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'      # The actual event
    )

    # 4) WPEFramework startup log format
    _RE_WPE_STRAT_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+'      # Timestamp
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'                             # process name and pid
        r'\[(?P<category>SysLog)\]:'                                        # [SysLog]
        r'\[(?P<subcategory>Startup)\]:\s+'                                 # [Startup]
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'      # The actual event
    )

    # 3) Legacy NetworkManager log format
    _RE_LNM_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+'      # Timestamp
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'                             # process name and pid
        r'(?P<legacy_time>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+'                  # Inner Legacy Time
        r'\[(?P<level>[^\]]+)\]\s+'                                         # Log level
        r'\[PID=(?P<pid_app>\d+)\]\s+'                                      # [PID=2175]
        r'\[TID=(?P<thread>\d+)\]\s+'                                       # [TID=2322]
        r'\[(?P<module>[^ ]+)\s+\+(?P<lineno>\d+)\]\s+'                     # Module and line number
        r'(?P<function>[^:]+)\s+:\s+'                                       # function
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'      # The actual event
    )

   # Strip ANSI color sequences like: \x1b[32m  \x1b[00m  \x1b[33;01m
    _RE_ANSI_ESCAPE = re.compile(r'\x1b\[[0-9;]*m')

    # GStreamer-style logs forwarded via WPEFramework syslog prefix.
    # NOTE: this regex assumes ANSI has already been stripped.
    _RE_GSTREAMER_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<gst_time>\d+:\d{2}:\d{2}(?:\.\d+)?)\s+'
        r'(?P<pid_app>\d+)\s+'
        r'(?P<thread_hex>0x[0-9A-Fa-f]+)\s+'
        r'(?P<level>[A-Z]+)\s+'
        r'(?P<component>\S+)\s+'
        r'(?P<module>[^:\s]+):'
        r'(?:(?P<lineno>\d+):)?'
        r'(?P<function>[^:]+):'
        r'(?P<element><[^>]+>)?'
        r'\s*(?P<message>.+)$'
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
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'
    )

    # 5) Essos Log Format
    #   ISO proc[pid]:  [thread] <component> <level>: <path>:<lineno> <message>
    _RE_ESSOS_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'  # Timestamp
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'                             # process name and pid
        r'\[(?P<thread>\d+)\]\s+'                                           # thread id
        r'(?P<component>\S+)\s+(?P<level>[A-Za-z]+):\s+'                    # component and log level
        r'(?P<module>[^:]+):(?P<lineno>\d+)\s+'                             # Module and line number
        r'(?P<message>.+)$'                                                 # The actual event
    )

    # ISO + proc[pid]: + "YYYY-MM-DD HH:MM:SS.ffffff AM|PM [module:component] message"
    # Example:
    # 2026-01-09T10:24:41.600Z WPEFramework[7448]:  2026-01-09 05:24:41.600600 AM [AirPlayDaemon:CFUtils] CFPropertyListWriteToFilePath ...
    _RE_AIRPLAYDAEMON_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<inner_date>\d{4}-\d{2}-\d{2})\s+'
        r'(?P<inner_time>\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+'
        r'(?P<inner_ampm>AM|PM)\s+'
        r'\[(?P<module>[^\]:]+):(?P<component>[^\]]+)\]\s+'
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
        r'(?P<message>.+?)(?=\s+(?:Process:|PID:|Level:|Source:)\b|$)'
    )

    # 4) platform log format
    _RE_PLATFORM_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+'      # Timestamp
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'                             # process name and pid
        r'(?:'
        r'\[(?P<module_not_need_1>[^\]]+)\]:'
        r'\[(?P<module>[^\]:]+):(?P<lineno>\d+)\]:'                         # Module and line number
        r'\[(?P<function>[^\]]+)\]:'                                        # function
        r'\[(?P<level>[^\]]+)\]:\s+'                                        # Log level
        r')?'
        r'(?P<message>.+)$'                                                 # The actual event
    )

    def __init__(self):
        super(WPELogParser, self).__init__()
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
        # EncodedTextReader.lines_size is a monotonically-increasing byte counter;
        # ReadLines() only refills when lines_size < BUFFER_SIZE (65536), which is
        # only true on the very first call.  After the first 1 MB chunk the buffer
        # is never replenished and the parser silently stops mid-file.
        # Read the raw bytes directly and decode to avoid this.
        file_object.seek(0)
        raw_content = file_object.read()
        text_content = raw_content.decode('utf-8', errors='replace')

        for line in text_content.splitlines():
            line = line.strip('\r')

            # Skip blank / whitespace-only lines
            if not line.strip():
                continue

            # Now parse the line...
            event_data = None
            date_time = None

            # --- Pattern A0: ISO + [thread] I-| style level token ---
            if m := self._RE_ISO_PIPE_LEVEL_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'ISO_PIPE_LEVEL_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.thread_id = int(m.group('thread'))

                raw_level = m.group('level')
                event_data.level = self._PIPE_LEVEL_TO_TEXT.get(raw_level, raw_level)

                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.function = m.group('function')
                event_data.message = m.group('message')

            # --- Pattern A: Standard ISO Modular Trace ---
            elif m := self._RE_ISO.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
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

            # --- Pattern B: WPE Startup/SysLog Format ---
            elif m := self._RE_WPE_STRAT_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'WPE_STARTUP_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.message = m.group('message')
                pid = m.group('pid')
                event_data.pid = int(pid) if pid else None

            # --- Pattern C: Legacy NetworkManager Format ---
            elif m := self._RE_LNM_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'LNM_LOG_FORMAT'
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

            # --- Pattern C2: [pid=...,tid=...] + yymmdd-HH:MM:SS.mmm variant ---
            elif m := self._RE_TTS_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'TTS_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.level = m.group('level')
                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.function = m.group('action')
                event_data.message = m.group('message')

                pid_app = m.group('pid_app')
                thr = m.group('thread')
                event_data.pid = int(pid_app) if pid_app else int(m.group('pid'))
                event_data.thread_id = int(thr) if thr else None

            # --- Pattern C3: GStreamer-style embedded logs (ANSI-colored) ---
            elif m := self._RE_GSTREAMER_LOG_FORMAT.match(self._RE_ANSI_ESCAPE.sub('', line)):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'GSTREAMER_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.level = m.group('level')
                event_data.module = m.group('module')

                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.function = m.group('function')

                component = m.group('component')
                element = m.group('element')
                msg = m.group('message')

                prefix = component
                if element:
                    prefix = f'{prefix} {element}' if prefix else element

                event_data.message = f'{prefix} {msg}'.strip() if prefix else msg

                pid_app = m.group('pid_app')
                event_data.pid = int(pid_app) if pid_app else int(m.group('pid'))

                thread_hex = m.group('thread_hex')
                event_data.thread_id = int(thread_hex, 16) if thread_hex else None

            # --- Pattern C4: [mod=..., lvl=...] [tid=...] variant ---
            elif m := self._RE_MOD_LVL_TID_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'MOD_LVL_TID_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.pid = int(m.group('pid'))
                event_data.thread_id = int(m.group('thread'))
                event_data.level = m.group('level').capitalize()
                event_data.module = m.group('module')
                event_data.message = m.group('message')

            # --- Pattern D0: Essos format ---
            elif m := self._RE_ESSOS_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'ESSOS_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.level = m.group('level')
                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.message = m.group('message')

                pid = m.group('pid')
                thr = m.group('thread')
                event_data.pid = int(pid) if pid else None
                event_data.thread_id = int(thr) if thr else None

            # --- Pattern D1: Westeros format ---
            elif m := self._RE_WESTEROS_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'WESTEROS_LOG_FORMAT'
                event_data.process_name = m.group('process')

                pid = m.group('pid')
                event_data.pid = int(pid) if pid else None

                event_data.level = m.group('level').capitalize()
                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.message = m.group('message')

            # --- Pattern D2: AirPlayDaemon format ---
            elif m := self._RE_AIRPLAYDAEMON_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'AIRPLAYDAEMON_LOG_FORMAT'
                event_data.process_name = m.group('process')

                pid = m.group('pid')
                event_data.pid = int(pid) if pid else None

                event_data.module = m.group('module')
                event_data.message = m.group('message')

            # --- Pattern D: Platform bracketed format ---
            elif m := self._RE_PLATFORM_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = WPELogEventData()
                event_data.regex_name = 'PLATFORM_LOG_FORMAT'
                event_data.process_name = m.group('process')
                event_data.level = m.group('level')
                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.function = m.group('function')
                event_data.message = m.group('message')
                pid = m.group('pid')
                event_data.pid = int(pid) if pid else None

            else:
                event_data = WPELogEventData()
                event_data.regex_name = 'UNSTRUCTURED'
                event_data.message = line
                event_data.process_name = "UNSTRUCTURED"

            if event_data and date_time:
                event_data.recorded_time = date_time
                event_data.raw = line
                parser_mediator.ProduceEventData(event_data)
            # elif event_data and not date_time:
            #     parser_mediator.ProduceExtractionWarning(
            #         'WPEFramework: could not determine timestamp for line: {}'.format(
            #             line[:120])
            #     )
# Register the parser with Plaso
manager.ParsersManager.RegisterParser(WPELogParser)
