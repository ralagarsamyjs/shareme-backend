
# -*- coding: utf-8 -*-
"""Plaso parser for skymessages logs (ISO8601/syslog/time-only variants)."""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager


class SKYLogEventData(events.EventData):
    """skymessages log event data."""
    DATA_TYPE = 'skymessages:log:entry'

    def __init__(self):
        super(SKYLogEventData, self).__init__(data_type=self.DATA_TYPE)
        self.process_name: Optional[str] = None
        self.process_pid: Optional[int] = None
        self.thread_id: Optional[int] = None
        self.level: Optional[str] = None
        self.module: Optional[str] = None
        self.lineno: Optional[int] = None
        self.function: Optional[str] = None
        self.message: Optional[str] = None
        self.raw: Optional[str] = None
        self.recorded_time: Optional[dfdt_time_elements.TimeElementsInMicroseconds] = None


class SKYLogParser(interface.FileObjectParser):
    """Parser for skymessages logs."""
    NAME = 'skymessages_log'
    DATA_FORMAT = 'skymessages log (ISO8601/syslog/time-only variants)'

    # 1) skymessages log format
    _SKY_MESSAGES_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'  # Timestamp
        r'(?P<process>[^\[]+)\[(?P<pid>\d+)\]:\s+'                          # process name and pid
        r'(?P<level>[A-Z])\s+'                                              # Log level
        r'(?P<module>[^:]+):'                                               # Module
        r'(?P<function>[^:]+):'                                             # function      
        r'(?P<lineno>\d+)\s+'                                               # line number
        r'T:(?P<thread>[0-9a-fA-F]+)\s+'                                    # thread id
        r'(?P<message>.+)$'                                                 # The actual event   
    )

    _SKY_MSGS_EPG_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+'      # Timestamp
        r'(?P<process>[^\[]+)\[(?P<pid>\d+)\]:\s+'                          # process name and pid
        r'(?P<module>[^:]+):'                                               # Module
        r'(?P<lineno>\d+):'                                                 # line number  
        r'(?:(?P<level>[A-Z]+):)?'                                          # Log level (optional)
        r'(?P<message>.+)$'                                                 # The actual event
    )

    _SKY_MSGS_JSPP_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+'      # Timestamp
        r'(?P<process>[^\[]+)\[(?P<pid>\d+)\]:\s+'                          # process name and pid
        r'\d{6}-\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+'                             # time-only (ignored)
        r'\[(?P<level>[A-Za-z]+)\]\s+'                                      # Log level
        r'(?P<tag>[^:]+):'                                                  # Tag (ignored)
        r'(?P<module>[^:]+):'                                               # Module
        r'(?P<lineno>\d+)\s+'                                               # line number
        r'(?P<message>.+)$'                                                 # The actual event  
    )

    _SKY_MSGS_MF_LOG_FORMAT = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+'      # Timestamp
        r'(?P<process>[^\[]+)\[(?P<pid>\d+)\]:\s+'                          # process name and pid
        r'(?P<message>.+)$'                                                 # The actual event
    )

    def __init__(self):
        super(SKYLogParser, self).__init__()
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

            # --- Pattern A: skymessages Log Format ---
            if m := self._SKY_MESSAGES_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = SKYLogEventData()
                event_data.process_name = m.group('process')
                event_data.level = m.group('level')
                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.function = m.group('function')
                event_data.message = m.group('message')
                pid = m.group('pid')
                thr = m.group('thread')
                event_data.process_pid = int(pid) if pid else None
                try:
                    event_data.thread_id = int(thr, 16)
                except ValueError:
                    event_data.thread_id = None
                    
            # --- Pattern B: skymessages EPG Log Format ---
            elif m := self._SKY_MSGS_EPG_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = SKYLogEventData()
                event_data.process_name = m.group('process')
                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.message = m.group('message')
                level = m.group('level')
                event_data.level = level if level else None
                pid = m.group('pid')
                event_data.process_pid = int(pid) if pid else None
                # No thread id and log level in this format
                event_data.level = None
                event_data.thread_id = None

            # --- Pattern C: skymessages JSPP Log Format ---
            elif m := self._SKY_MSGS_JSPP_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = SKYLogEventData()
                event_data.process_name = m.group('process')
                event_data.level = m.group('level')
                event_data.module = m.group('module')
                lineno = m.group('lineno')
                event_data.lineno = int(lineno) if lineno else None
                event_data.message = m.group('message')
                pid = m.group('pid')
                event_data.process_pid = int(pid) if pid else None
                # No thread id in this format
                event_data.thread_id = None 

            # --- Pattern D: skymessages MF Log Format ---
            elif m := self._SKY_MSGS_MF_LOG_FORMAT.match(line):
                date_time = self._parse_iso(line, m)
                event_data = SKYLogEventData()
                event_data.process_name = m.group('process')
                event_data.message = m.group('message')
                pid = m.group('pid')
                event_data.process_pid = int(pid) if pid else None
                # No thread id and log level in this format
                event_data.level = None
                event_data.thread_id = None 

            # --- Catch-all for Unrecognized Formats ---
            else:
                event_data = SKYLogEventData()
                event_data.message = line
                event_data.process_name = "UNSTRUCTURED"

            if event_data and date_time:
                # Provide raw for debugging (optional)
                event_data.recorded_time = date_time
                event_data.raw = line
                parser_mediator.ProduceEventData(event_data)
            # elif event_data and not date_time:
            #     parser_mediator.ProduceExtractionWarning(
            #         'skymessages: could not determine timestamp for line: {}'.format(
            #             line[:120])
            #     )

# Register the parser with Plaso
manager.ParsersManager.RegisterParser(SKYLogParser)