"""RFC 3339 UTC text for tools and store records, with years 0001 through 9999.

The seconds API is shared by history, inventory and Auditor. Use integer microseconds for comparisons
and arithmetic on bounds: near either end of the calendar adjacent instants can share a float.
"""

from __future__ import annotations

from datetime import datetime, timedelta
import math
import re

UTC_TEXT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")
MICROS_PER_SECOND = 1_000_000
_EPOCH = datetime(1970, 1, 1)
MIN_UTC_US = (datetime.min - _EPOCH).days * 86400 * MICROS_PER_SECOND
_END_US = ((datetime.max - _EPOCH).days + 1) * 86400 * MICROS_PER_SECOND


class _ExactSeconds(float):
    """Keep the original instant only when the nearest float loses microseconds."""

    microseconds: int


def valid_seconds(value: object) -> bool:
    """The seconds field of a YYYY-MM-DDTHH:MM:SS text must be two ASCII digits in 00-59."""
    return isinstance(value, str) and re.fullmatch(r"[0-5][0-9]", value[17:19]) is not None


def _rounded_us(moment: float) -> int:
    seconds = math.floor(moment)
    return seconds * MICROS_PER_SECOND + round((moment - seconds) * MICROS_PER_SECOND)


def to_microseconds(moment: float) -> int:
    """UTC seconds to microseconds since the epoch, including a possible carry from rounding."""
    if isinstance(moment, _ExactSeconds):
        micros = moment.microseconds
    else:
        if not MIN_UTC_US // MICROS_PER_SECOND <= moment < _END_US // MICROS_PER_SECOND:
            raise ValueError("UTC time out of range")
        micros = _rounded_us(moment)
    if not MIN_UTC_US <= micros < _END_US:
        raise ValueError("UTC time out of range")
    return micros


def from_microseconds(micros: int) -> float:
    """Return seconds that can be converted back to the exact UTC instant."""
    if not MIN_UTC_US <= micros < _END_US:
        raise ValueError("UTC time out of range")
    moment = micros / MICROS_PER_SECOND
    if _rounded_us(moment) == micros:
        return moment
    exact = _ExactSeconds(moment)
    exact.microseconds = micros
    return exact


def parse_utc_us(value: str) -> int:
    """Exact microseconds since the epoch of an RFC 3339 UTC text, or ValueError for an invalid instant."""
    if not isinstance(value, str) or UTC_TEXT.fullmatch(value) is None or not valid_seconds(value):
        raise ValueError("invalid UTC time")
    delta = datetime.fromisoformat(value[:-1]) - _EPOCH
    seconds = delta.days * 86400 + delta.seconds
    return seconds * MICROS_PER_SECOND + delta.microseconds


def parse_utc(value: str) -> float:
    """Seconds since the epoch of an RFC 3339 UTC text, or ValueError for an invalid instant."""
    return from_microseconds(parse_utc_us(value))


def utc_text(moment: float) -> str:
    """RFC 3339 UTC with microseconds and a four-digit year, as stored in records and returned by the tools."""
    seconds, micros = divmod(to_microseconds(moment), MICROS_PER_SECOND)
    instant = _EPOCH + timedelta(seconds=seconds, microseconds=micros)
    return instant.isoformat(timespec="microseconds") + "Z"
