"""Markers of the strict view that every platform shares and the registry the platform families plug into.

The standard redaction leaves placeholders (``<REDACTED>``, ``[REDACTED]``, ``<PRIVATE-KEY-REDACTED>`` ...); a
line that consists of nothing but a placeholder is already hidden, a line that holds one among other text is
hidden whole by the projection.  The class markers stand for a line or a log body without an allowlist.

A ``MarkerRegistry`` describes the marker families of the platforms: the exact marker strings of each family
(stored records carry them, so they must stay byte-equal), the platform of each family, the line marker, the
indentation the marker keeps and the whole marker lines of a stored record.  The registry reads its tables on
every call, so it always answers from the current tables.  The family data belong to the platform plugin or
adapter, not to this module.
"""

from __future__ import annotations

import re
from typing import Mapping, Sequence

from netops_core.secret_classes import PLACEHOLDER_STARTS

# Markers of the read visibility classes.
OPAQUE_LINE = "<UNVERIFIED:opaque-line>"
LOG_BODY = "<UNVERIFIED:log-body>"
CLASS_MARKERS = (OPAQUE_LINE, LOG_BODY)

# Markers of the generic decisions: a withheld section and a redacted field of a projected record.
WITHHELD = "[section withheld]"
UNNAMED_SECTION = "setting"
REDACTED_FIELD = "[redacted]"

# Placeholders of the standard redaction that the secret classes do not list as a value start: the private key
# block, the Linux Auditor mask and the masked form of the own-mark class.
EXTRA_PLACEHOLDERS = ("<PRIVATE-KEY-REDACTED>", "NETOPS_REDACTED", "********")
PLACEHOLDERS = tuple(PLACEHOLDER_STARTS) + EXTRA_PLACEHOLDERS
_PLACEHOLDER = re.compile("|".join(map(re.escape, PLACEHOLDERS)))
_PLACEHOLDER_LINE = re.compile(
    r'[ \t]*"?(?:\[REDACTED\]|<REDACTED(?::credential#[0-9]{1,6})?>|<redacted-secret>'
    r'|ENC <(?:REDACTED|redacted-secret)>|<PRIVATE-KEY-REDACTED>|NETOPS_REDACTED|\*{8})"?[ \t]*')


def withheld_line(name: str) -> str:
    """The line that stands for a withheld section."""
    return WITHHELD + " " + name


def contains_placeholder(line: str) -> bool:
    """True when the line holds a placeholder of the standard redaction or a vault reference."""
    return _PLACEHOLDER.search(line) is not None


def is_placeholder_line(line: str) -> bool:
    """True when the line is nothing but one placeholder of the standard redaction (indentation allowed)."""
    return _PLACEHOLDER_LINE.fullmatch(line) is not None


class MarkerRegistry:
    """The marker families of the platforms.

    ``family_markers`` maps a family to its exact marker strings, ``families`` a platform to its family,
    ``line_markers`` a family to the marker of one whole hidden line (other platforms use the opaque line marker),
    ``indented`` a family to the indentation after which the marker line starts with one space, ``v1_lines`` a
    family to the patterns of whole marker lines of a stored record, ``diff_prefixes`` a family to the diff signs a
    marker line may carry and ``value_prefixes`` the statement prefixes a family marker drops when it stands for a
    value inside a line.  The tables are kept by reference."""

    def __init__(self, family_markers: Mapping[str, Sequence[str]], families: Mapping[str, str], *,
                 line_markers: Mapping[str, str] | None = None,
                 indented: Mapping[str, Sequence[str]] | None = None,
                 v1_lines: Mapping[str, Sequence[str]] | None = None,
                 diff_prefixes: Mapping[str, Sequence[str]] | None = None,
                 value_prefixes: Sequence[str] = ()):
        if not set(families.values()) <= set(family_markers):
            raise ValueError("a platform names a marker family without markers")
        self.family_markers = family_markers
        self.families = families
        self.line_markers = {} if line_markers is None else line_markers
        self.indented = {} if indented is None else indented
        self.v1_lines = {} if v1_lines is None else v1_lines
        self.diff_prefixes = {} if diff_prefixes is None else diff_prefixes
        self.value_prefixes = tuple(value_prefixes)

    def family(self, platform: str) -> str | None:
        """The marker family of a platform; None for a platform without a family."""
        return self.families.get(platform)

    def markers(self, platform: str) -> tuple[str, ...]:
        """Every marker string the strict layer may emit for the platform: its family markers and the class
        markers."""
        name = self.family(platform)
        own = tuple(self.family_markers[name]) if name else ()
        line = self.line_marker(platform)
        return tuple(dict.fromkeys(own + ((line,) if line not in own else ()) + CLASS_MARKERS))

    def line_marker(self, platform: str) -> str:
        """The marker that replaces a whole hidden line of the platform."""
        return self.line_markers.get(self.family(platform) or "", OPAQUE_LINE)

    def marker_line(self, platform: str, source: str) -> str:
        """The line that replaces the hidden source line: the line marker, after one space where the family
        marks an indented line so."""
        marker = self.line_marker(platform)
        return " " + marker if source.startswith(tuple(self.indented.get(self.family(platform) or "", ()))) \
            else marker

    def marker_lines(self, platform: str) -> tuple[str, ...]:
        """Every whole line a grammar may emit for a hidden line of the platform."""
        marker = self.line_marker(platform)
        name = self.family(platform) or ""
        lines = [marker, *CLASS_MARKERS]
        if name in self.indented:
            lines.append(" " + marker)
        lines += [prefix + marker for prefix in self.diff_prefixes.get(name, ())]
        return tuple(lines)

    def is_v1_marker_line(self, platform: str, line: str) -> bool:
        """True when the line is a marker line a stored record of the family holds or a class marker line."""
        if line == self.line_marker(platform) or line in CLASS_MARKERS:
            return True
        return any(re.fullmatch(pattern, line) for pattern in self.v1_lines.get(self.family(platform) or "", ()))

    def is_hidden_line(self, platform: str, line: str) -> bool:
        """True when the line already carries no device content: a marker line or a placeholder line."""
        return self.is_v1_marker_line(platform, line) or is_placeholder_line(line)

    def value_markers(self, platform: str) -> tuple[str, ...]:
        """The marker strings that may stand for a hidden value inside a line of the platform."""
        own = []
        for marker in self.family_markers.get(self.family(platform) or "", ()):
            if marker == WITHHELD:
                continue
            for prefix in self.value_prefixes:
                marker = marker.removeprefix(prefix)
            own.append(marker)
        return tuple(dict.fromkeys((*own, self.line_marker(platform), *CLASS_MARKERS)))


# A registry without families: every platform hides a line with the opaque line marker.
CLASS_ONLY = MarkerRegistry({}, {})
