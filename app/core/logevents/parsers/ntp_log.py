
# -*- coding: utf-8 -*-
"""Plaso parser for ntp.log (systemd-timesyncd format).

Expected log format
-------------------
2026-03-12T18:21:22.515Z systemd-timesyncd[6744]:  NTP Response received at 174397 ms
2026-03-12T18:21:22.515Z systemd-timesyncd[6744]:  NTP response:
2026-03-12T18:23:31.663Z systemd-timesyncd[6744]:    version      : 4
2026-03-12T18:23:31.664Z systemd-timesyncd[6744]:    adjust (jump): +129.148 sec
2026-03-12T18:23:31.664Z systemd-timesyncd[6744]:  Time response event, set the event flag

Key field: ``ntp_adjust_sec`` is set on the ``adjust (jump)`` line and carries
the authoritative NTP clock offset in seconds.  Positive means the device clock
was behind real time; negative means it was ahead.  The timestamp on that line
is already the post-NTP wall-clock time (the kernel clock was adjusted before
this line was written), so consumers can compute the pre-NTP cutoff as::

    pre_ntp_cutoff_usec = adjust_event.timestamp - int(ntp_adjust_sec * 1_000_000)
"""

import re
from datetime import datetime
from typing import Optional

from dfdatetime import time_elements as dfdt_time_elements

from plaso.containers import events
from plaso.parsers import interface
from plaso.parsers import manager
from plaso.parsers import text_parser


class NtpLogEventData(events.EventData):
    """ntp.log (systemd-timesyncd) event data."""

    DATA_TYPE = 'ntp:log:entry'

    def __init__(self):
        super(NtpLogEventData, self).__init__(data_type=self.DATA_TYPE)
        self.process_name: Optional[str] = None
        self.pid: Optional[int] = None
        self.message: Optional[str] = None
        self.raw: Optional[str] = None
        # Set only on the "adjust (jump)" line; carries the NTP offset in seconds.
        self.ntp_adjust_sec: Optional[float] = None
        self.recorded_time: Optional[dfdt_time_elements.TimeElementsInMicroseconds] = None


class NtpLogParser(interface.FileObjectParser):
    """Parser for ntp.log (systemd-timesyncd)."""

    NAME = 'ntp_log'
    DATA_FORMAT = 'ntp log (systemd-timesyncd)'

    # 2026-03-12T18:23:31.664Z systemd-timesyncd[6744]:    adjust (jump): +129.148 sec
    _RE_NTP = re.compile(
        r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\s+'
        r'(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<message>.+)$'
    )

    # Matches "adjust (jump): +129.148 sec" (leading spaces already stripped by _RE_NTP)
    _RE_ADJUST = re.compile(
        r'adjust\s*\(jump\)\s*:\s*([+-]?\d+(?:\.\d+)?)\s*sec',
        re.IGNORECASE,
    )

    @staticmethod
    def _to_dfdatetime(py_dt: datetime) -> dfdt_time_elements.TimeElementsInMicroseconds:
        tpl = (py_dt.year, py_dt.month, py_dt.day,
               py_dt.hour, py_dt.minute, py_dt.second, py_dt.microsecond)
        return dfdt_time_elements.TimeElementsInMicroseconds(time_elements_tuple=tpl)

    def ParseFileObject(self, parser_mediator, file_object, **kwargs):
        """Parse the ntp.log file object."""
        reader = text_parser.EncodedTextReader(file_object)

        consecutive_empty = 0
        MAX_CONSECUTIVE_EMPTY = 100

        while True:
            line = reader.ReadLine()
            if line is None:
                break

            line = line.rstrip('\r\n')

            if not line:
                consecutive_empty += 1
                if consecutive_empty >= MAX_CONSECUTIVE_EMPTY:
                    break
                continue

            consecutive_empty = 0

            if not line.strip():
                continue

            m = self._RE_NTP.match(line)
            if not m:
                # parser_mediator.ProduceExtractionWarning(
                #     'ntp_log: unrecognised line: {}'.format(line[:120])
                # )
                continue

            iso = m.group('iso')
            try:
                py_dt = datetime.fromisoformat(iso.replace('Z', '+00:00'))
            except ValueError:
                # parser_mediator.ProduceExtractionWarning(
                #     'ntp_log: could not parse timestamp: {}'.format(iso)
                # )
                continue

            msg = m.group('message').strip()

            event_data = NtpLogEventData()
            event_data.process_name = m.group('process')
            event_data.pid = int(m.group('pid'))
            event_data.message = msg
            event_data.raw = line
            event_data.recorded_time = self._to_dfdatetime(py_dt)

            # Extract NTP offset from "adjust (jump): +129.148 sec"
            adj_m = self._RE_ADJUST.search(msg)
            if adj_m:
                try:
                    event_data.ntp_adjust_sec = float(adj_m.group(1))
                except ValueError:
                    pass

            parser_mediator.ProduceEventData(event_data)


# Register with Plaso
manager.ParsersManager.RegisterParser(NtpLogParser)
