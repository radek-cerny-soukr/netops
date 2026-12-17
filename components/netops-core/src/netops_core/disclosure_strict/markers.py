"""Markers of the strict disclosure layer and the placeholders of the standard redaction.

The marker families of the platforms (the 1.0.17 tables below) plug into the marker registry of the Core
module ``netops_core.disclosure.strict_markers``; the placeholders, the class markers and the registry logic
live there and are re-exported here.

The strict layer reuses the marker strings of the 1.0.17 allowlist redactors exactly, so a stored 1.0.17
record (redaction version 1) already holds the strict form of its hidden lines and passes unchanged.  The
standard redaction leaves placeholders (``<REDACTED>``, ``[REDACTED]``, ``<PRIVATE-KEY-REDACTED>`` ...); a
line that consists of nothing but a placeholder is already hidden, a line that holds one among other text is
hidden whole by the projection (a 1.0.17 allowlist hid a line with a secret whole).
"""

from __future__ import annotations

import re

from netops_core.disclosure.strict_markers import (  # noqa: F401  (re-exported)
    CLASS_MARKERS, EXTRA_PLACEHOLDERS, LOG_BODY, OPAQUE_LINE, PLACEHOLDERS, REDACTED_FIELD, UNNAMED_SECTION, WITHHELD,
    MarkerRegistry, contains_placeholder, is_placeholder_line, withheld_line,
)
from netops_core.platforms import PLATFORMS

# Exact marker strings of the 1.0.17 allowlist redactors, per marker family.  The values must stay byte-equal
# to the released strings: stored version 1 records carry them.
IOS_MARKER = "<UNVERIFIED:cisco-ios-opaque-line>"
NXOS_MARKER = "<UNVERIFIED:cisco-nxos-opaque-line>"
EOS_MARKER = "<UNVERIFIED:arista-eos-opaque-line>"
EXOS_MARKER = "<UNVERIFIED:exos-opaque-line>"
JUNOS_MARKER = "<UNVERIFIED:juniper-junos-opaque-line>"
FORTI_UNCLASSIFIED = "<UNVERIFIED:unclassified-field>"
FORTI_UNSUPPORTED = "<UNVERIFIED:unsupported-format>"
# An edit name outside the public edit sections: 1.0.17 wrote "edit " and the unclassified field marker.
FORTI_EDIT = "edit " + FORTI_UNCLASSIFIED
RUCKUS_WITHHELD = WITHHELD
RUCKUS_UNNAMED_SECTION = UNNAMED_SECTION
FABRIC_REDACTED = REDACTED_FIELD

MARKERS_1_0_17 = {
    "cisco-ios": (IOS_MARKER,),
    "cisco-nxos": (NXOS_MARKER,),
    "arista-eos": (EOS_MARKER,),
    "exos": (EXOS_MARKER,),
    "juniper-junos": (JUNOS_MARKER,),
    "forti": (FORTI_UNCLASSIFIED, FORTI_UNSUPPORTED, FORTI_EDIT),
    "ruckus-unleashed": (RUCKUS_WITHHELD,),
    "fabric-engine": (FABRIC_REDACTED,),
}

# The markers of the read visibility classes (OPAQUE_LINE, LOG_BODY) have no 1.0.17 counterpart.

FAMILIES = {
    "cisco_ios": "cisco-ios",
    "cisco_xe": "cisco-ios",
    "cisco_nxos": "cisco-nxos",
    "arista_eos": "arista-eos",
    "exos": "exos",
    "juniper_junos": "juniper-junos",
    "juniper_junos_els": "juniper-junos",
    "fortios": "forti",
    "fortiadc": "forti",
    "ruckus_unleashed": "ruckus-unleashed",
    "fabric_engine": "fabric-engine",
}
if not set(FAMILIES) <= set(PLATFORMS) or set(FAMILIES.values()) != set(MARKERS_1_0_17):
    raise RuntimeError("a marker family names an unknown platform or has no markers")

# The marker that replaces one whole hidden line.  Platforms whose 1.0.17 allowlist had no line marker (Forti
# hides values, Ruckus withholds sections, Fabric Engine projects records) and platforms without an allowlist
# use the opaque line marker.
_LINE_MARKERS = {
    "cisco-ios": IOS_MARKER,
    "cisco-nxos": NXOS_MARKER,
    "arista-eos": EOS_MARKER,
    "exos": EXOS_MARKER,
    "juniper-junos": JUNOS_MARKER,
}

# Families whose 1.0.17 projection kept one leading space before the marker of an indented line (the IOS
# redactor also took a tab for indentation).
_INDENTED = {"cisco-ios": (" ", "\t"), "cisco-nxos": (" ",), "arista-eos": (" ",)}

# Whole lines of a stored version 1 record that a 1.0.17 allowlist emitted in place of hidden content.
_V1_LINES = {
    "cisco-ios": (" " + re.escape(IOS_MARKER),),
    "cisco-nxos": (" " + re.escape(NXOS_MARKER),),
    "arista-eos": (" " + re.escape(EOS_MARKER),),
    "juniper-junos": (r"[+-] " + re.escape(JUNOS_MARKER),),
    "forti": (r"[ \t]*" + re.escape(FORTI_EDIT),
              r"[ \t]*set [^ \t]+ (?:" + re.escape(FORTI_UNCLASSIFIED) + "|" + re.escape(FORTI_UNSUPPORTED) + ")"),
    "ruckus-unleashed": (re.escape(RUCKUS_WITHHELD) + r" [^\r\n]+",),
}

# The 1.0.17 marker families as a Core marker registry (the tables are kept by reference).
REGISTRY = MarkerRegistry(
    MARKERS_1_0_17, FAMILIES, line_markers=_LINE_MARKERS, indented=_INDENTED, v1_lines=_V1_LINES,
    diff_prefixes={"juniper-junos": ("+ ", "- ")}, value_prefixes=("edit ",),
)


def family(platform: str) -> str | None:
    """The marker family of a platform; None for a platform without a 1.0.17 allowlist."""
    return REGISTRY.family(platform)


def markers(platform: str) -> tuple[str, ...]:
    """Every marker string the strict layer may emit for the platform: its 1.0.17 markers and the class markers."""
    return REGISTRY.markers(platform)


def line_marker(platform: str) -> str:
    """The marker that replaces a whole hidden line of the platform."""
    return REGISTRY.line_marker(platform)


def marker_line(platform: str, source: str) -> str:
    """The line that replaces the hidden source line: the line marker, after one space where the 1.0.17
    projection of the platform marked an indented line so."""
    return REGISTRY.marker_line(platform, source)


def marker_lines(platform: str) -> tuple[str, ...]:
    """Every whole line a grammar may emit for a hidden line of the platform."""
    return REGISTRY.marker_lines(platform)


def is_v1_marker_line(platform: str, line: str) -> bool:
    """True when the line is a marker line of the 1.0.17 allowlist of the platform or a class marker line."""
    return REGISTRY.is_v1_marker_line(platform, line)


def is_hidden_line(platform: str, line: str) -> bool:
    """True when the line already carries no device content: a marker line or a placeholder line."""
    return REGISTRY.is_hidden_line(platform, line)


def value_markers(platform: str) -> tuple[str, ...]:
    """The marker strings that may stand for a hidden value inside a line of the platform."""
    return REGISTRY.value_markers(platform)
