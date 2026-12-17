"""The generic log grammar of the strict view: the record header stays, the body only for a closed list of
network states.

A log grammar reads one record per line.  On a line that the header pattern of the platform recognizes, the
header (time stamp, facility, severity and mnemonic, source) stays.  The body stays visible only when the record
is one of the listed network states: ``bodies`` maps ``FACILITY-MNEMONIC`` to the pattern the whole body must
match (the documented message text, with interfaces, addresses and states as the only variable parts); any other
body, a body that does not match its pattern and a body that holds a placeholder of the standard redaction become
``<UNVERIFIED:log-body>``.  A line that is not a recognized record (a continuation line of a multi-line message, a
summary line of the log command, a cut first line) becomes the log body marker whole.  Blank lines stay.

The projection is idempotent: a masked record is a record whose body is the marker, and a marker line stays.

The header pattern, the body table and the platforms are supplied by the platform plugin or adapter; the
pattern atoms below are the shared building blocks of those tables.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from . import strict_markers as markers
from .strict_projection import Decision, hide, keep, values

KIND = "log"
COVERAGE = "log"

MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
CLOCK = r"[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?"
ISO_STAMP = rf"[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T{CLOCK}(?:Z|[+-][0-9]{{2}}:?[0-9]{{2}})?"
TAG = r"%(?P<facility>[A-Z][A-Za-z0-9_]*)-(?P<severity>[0-7])-(?P<mnemonic>[A-Z0-9][A-Z0-9_]*):"
HOST = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"

# Variable parts of the listed message texts.
IF = r"[A-Za-z][A-Za-z-]{0,31}[0-9]{1,5}(?:[/:][0-9]{1,5}){0,3}(?:\.[0-9]{1,5})?"
IPV4 = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
IPV6 = r"[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]{1,45}"
ADDRESS = rf"(?:{IPV4}|{IPV6})"
MAC = r"(?:[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
NAME = r"[A-Za-z0-9_.:-]{1,64}"
NUMBER = r"[0-9]{1,10}"
# The reason a protocol prints after a state change ("Neighbor Down: Dead timer expired", "BGP Notification sent").
REASON = r"[A-Za-z0-9 ,.:;/()_+-]{0,160}"


class LogGrammar:
    """The log grammar of one platform family: a header pattern with a ``body`` group and the body table."""

    kinds = frozenset({KIND})
    coverage = COVERAGE

    def __init__(self, name: str, platforms: Sequence[str], header: str, bodies: Mapping[str, str],
                 body_suffix: str = ""):
        self.name = name
        self.platforms = tuple(platforms)
        self.tables: Mapping[str, Any] = {"header": header, "bodies": dict(bodies), "body_suffix": body_suffix}
        self._header = re.compile(header)
        if "body" not in self._header.groupindex:
            raise ValueError("a log header pattern needs a body group")
        self._bodies = {tag: re.compile("(?:" + pattern + ")" + body_suffix) for tag, pattern in bodies.items()}

    def decide(self, lines: Sequence[str], kind: str, meta: Mapping[str, Any]) -> list[Decision]:
        return [self._decide(number, line) for number, line in enumerate(lines)]

    def visible_body(self, tag: str, body: str) -> bool:
        """True when the body of a record with the tag ``FACILITY-MNEMONIC`` is a listed network state."""
        pattern = self._bodies.get(tag)
        return pattern is not None and pattern.fullmatch(body) is not None

    def _decide(self, number: int, line: str) -> Decision:
        if not line.strip():
            return keep(number, "blank")
        found = self._header.fullmatch(line)
        if found is None:
            return hide(number, reason="not-a-log-record", marker=markers.LOG_BODY)
        head, body = line[:found.start("body")], found["body"]
        if markers.contains_placeholder(head):
            return hide(number, reason="placeholder", marker=markers.LOG_BODY)
        if not body.strip() or body == markers.LOG_BODY:
            return keep(number, "log-header")
        groups = found.groupdict()
        tag = f"{groups['facility']}-{groups['mnemonic']}" if groups.get("facility") else ""
        if not markers.contains_placeholder(body) and self.visible_body(tag, body):
            return keep(number, "log-state")
        return values(number, head + markers.LOG_BODY, "log-body")
