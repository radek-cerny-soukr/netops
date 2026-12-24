"""Ruckus Unleashed ``show config``: the sections of the 1.0.17 allowlist, every other top-level block withheld.

The released allowlist cut the configuration into blocks at each top-level line (a line that does not start
with white space).  A block whose heading is one of the public sections, or a ``Protocol Mode=`` setting, was
kept; any other block, including a section a later firmware adds, became one ``[section withheld] <heading>``
line (``setting`` for a top-level line that is not a ``Name:`` heading).  The lines of a kept block still went
through the secret label rule: a label naming a key, passphrase, PSK, secret, password, community or token hid
the whole rest of its line, while the ``Dynamic PSK = Enabled|Disabled`` state stayed.

Here the input is the standard text, which is already redacted.  A line is decided on its own text only:

* the withheld name comes from the real heading line and nowhere else (a nested or indented line never starts
  or names a withheld block);
* a line of a kept block that the secret label rule would redact is hidden whole, also when the standard text
  still carries a value there;
* a line with terminal controls or a lone carriage return is hidden whole: the released allowlist matched
  headings and labels on the text without controls, and a kept line cannot be altered here;
* a marker line of an earlier projection does not open a block, so projecting a projection changes nothing;
* a text without any heading of a public section is not a readable configuration (a CLI error, an empty
  reply, a pager prompt or noise): the released configuration read refused it (the section parser found the
  public sections missing), so the stream is refused.  An indented line before the first heading of a readable
  configuration stays, as the released allowlist and its parser kept it as a global setting.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from netops_core.disclosure_strict import markers
from netops_core.disclosure_strict.projection import Decision, Refusal, hide, keep, withhold
from .tables.table_ruckus import TABLES

PLATFORM = "ruckus_unleashed"
# `show config` of the device and the one-line `config_settings` read use the same allowlist.
KINDS = frozenset({"config", "config_settings"})

_SECTIONS = frozenset(TABLES["sections"])
_PROTOCOL_SETTING = TABLES["protocol_setting"]
_SECRET_LINE = re.compile(TABLES["secret_line"]["pattern"], TABLES["secret_line"]["flags"])
_SECRET_STATE = re.compile(TABLES["secret_state"]["pattern"], TABLES["secret_state"]["flags"])

# Value of a label that is nothing but placeholders of the standard redaction.
_PLACEHOLDER_VALUE = re.compile(
    r"(?:<REDACTED>|<REDACTED:credential#[1-9][0-9]*>|\[REDACTED\]|<PRIVATE-KEY-REDACTED>)"
    r"(?:[ \t]+(?:<REDACTED>|<REDACTED:credential#[1-9][0-9]*>|\[REDACTED\]|<PRIVATE-KEY-REDACTED>))*")
# Terminal sequences, C0 controls except tab, and C1 controls: what the released allowlist removed before it
# looked at a line.
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[ -/]*[0-~])")
_C0 = re.compile(r"[\x00-\x08\x0b-\x1f]")
_C1 = re.compile(r"[\x80-\x9f]")

REASON_SECTION = "section-not-allowlisted"
REASON_SECRET = "secret-label"
REASON_CONTROLS = "terminal-controls"
REASON_UNREADABLE = "no-configuration-section"


def _without_controls(line: str) -> str:
    return _C0.sub("", _ANSI.sub("", _C1.sub(lambda match: "\x1b" + chr(ord(match[0]) - 0x40), line)))


def _secret_value_shown(line: str) -> bool:
    """True when the secret label rule would have redacted the value of this line (a value that is not already
    a placeholder and not a public state)."""
    match = _SECRET_LINE.match(line)
    if match is None:
        return False
    value = match[2]
    if not value or _PLACEHOLDER_VALUE.fullmatch(value):
        return False
    state = _SECRET_STATE.match(match[0])
    return not (state and not match[0][state.end():].strip(" \t"))


def _is_heading(clean: str) -> bool:
    return bool(clean) and not clean[0].isspace()


def _name(heading: str) -> str | None:
    return heading[:-1] if heading.endswith(":") else None


def _public(heading: str) -> bool:
    name = _name(heading)
    return name in _SECTIONS or ("=" in heading and heading.split("=", 1)[0].strip() == _PROTOCOL_SETTING)


class RuckusUnleashed:
    name = "ruckus-unleashed"
    platforms = (PLATFORM,)
    kinds = KINDS
    tables = TABLES

    def decide(self, lines: Sequence[str], kind: str, meta: Mapping[str, Any]) -> list[Decision] | Refusal:
        cleaned = [_without_controls(line) for line in lines]
        if not any(_opens_block(clean) and _name(clean.rstrip()) in _SECTIONS for clean in cleaned):
            return Refusal(REASON_UNREADABLE)
        decisions: list[Decision] = []
        public = True
        number = 0
        while number < len(lines):
            line, clean = lines[number], cleaned[number]
            echo = number == 0 and clean.strip().startswith("show ")
            if not echo and _opens_block(clean):
                public = _public(clean.rstrip())
                if not public:
                    end = number + 1
                    while end < len(lines) and not _opens_block(cleaned[end]):
                        end += 1
                    decisions += _withhold(number, end, line, clean)
                    number = end
                    continue
            decisions.append(_keep(number, line, clean))
            number += 1
        return decisions


def _opens_block(clean: str) -> bool:
    return _is_heading(clean) and not markers.is_v1_marker_line(PLATFORM, clean)


def _keep(number: int, line: str, clean: str) -> Decision:
    if line != clean:
        return hide(number, reason=REASON_CONTROLS)
    if _secret_value_shown(line):
        return hide(number, reason=REASON_SECRET)
    return keep(number)


def _withhold(start: int, end: int, line: str, clean: str) -> list[Decision]:
    """One withheld section; the name of the real heading, unless the heading holds a secret value or controls:
    then the lines are hidden one by one, so the heading text is never repeated."""
    heading = clean.rstrip()
    if line != clean or _secret_value_shown(heading):
        return [hide(number, reason=REASON_SECTION) for number in range(start, end)]
    return [withhold(start, end, _name(heading) or markers.RUCKUS_UNNAMED_SECTION, REASON_SECTION)]


GRAMMAR = RuckusUnleashed()
