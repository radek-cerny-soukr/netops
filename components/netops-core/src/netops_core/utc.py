"""RFC 3339 UTC text of the tools and the store records: one seconds check and both conversions.

The text is ``YYYY-MM-DDTHH:MM:SS[.ffffff]Z``. ``time.strptime`` accepts the seconds 60 and 61 and
``calendar.timegm`` then moves them into the next minute, so the seconds field is checked (0-59) before any
conversion; every reader of a time argument (the window of ``history_changes``, ``client_inventory.as_of`` and
Auditor ``list_findings.since``) uses ``valid_seconds``. ``utc_text`` writes the inverse of ``parse_utc``: a
negative time is split into its floor and a non-negative fraction, and the year always has four digits.
"""

from __future__ import annotations

import calendar
import math
import re
import time

UTC_TEXT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")


def valid_seconds(value: object) -> bool:
    """The seconds field of a ``YYYY-MM-DDTHH:MM:SS`` text is 00-59 (60 and 61 are not accepted)."""
    if not isinstance(value, str):
        return False
    field = value[17:19]
    return len(field) == 2 and field.isdigit() and int(field) <= 59


def parse_utc(value: str) -> float:
    """Seconds since the epoch of an RFC 3339 UTC text; ValueError when it does not name a real instant."""
    if not isinstance(value, str) or UTC_TEXT.fullmatch(value) is None or not valid_seconds(value):
        raise ValueError("invalid UTC time")
    whole, _, fraction = value[:-1].partition(".")
    base = time.strptime(whole, "%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(base) + (int(fraction.ljust(6, "0")) / 1_000_000 if fraction else 0.0)


def utc_text(moment: float) -> str:
    """RFC 3339 UTC with microseconds and a four-digit year, as stored in records and returned by the tools."""
    seconds = math.floor(moment)
    micros = int(round((moment - seconds) * 1_000_000))
    if micros == 1_000_000:
        seconds, micros = seconds + 1, 0
    day = time.gmtime(seconds)
    return "%04d-%02d-%02dT%02d:%02d:%02d.%06dZ" % (day.tm_year, day.tm_mon, day.tm_mday, day.tm_hour, day.tm_min,
                                                    day.tm_sec, micros)
