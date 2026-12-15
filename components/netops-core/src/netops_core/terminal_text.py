"""Show an untrusted value (from a device or a stored snapshot) in a terminal as data.

Control characters in such a value (ESC sequences, CR, BEL, C1, DEL, line separators and bidi overrides) would
change the display or the layout of the surrounding output (CWE-150). `terminal_safe` writes each of them as a
visible escape (`\\x1b`, `\\r`, `\\u202e`); every other character, including Czech and other scripts, stays as it is.
Structured data and JSON keep the original value; this applies to text printed for people only.
"""
from __future__ import annotations

import re

_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape(match) -> str:
    char = match.group()
    named = _NAMED.get(char)
    if named is not None:
        return named
    code = ord(char)
    return "\\x%02x" % code if code < 0x100 else "\\u%04x" % code


def terminal_safe(value) -> str:
    """Return `value` as text with control characters replaced by visible escapes."""
    return _UNSAFE.sub(_escape, value if isinstance(value, str) else str(value))
