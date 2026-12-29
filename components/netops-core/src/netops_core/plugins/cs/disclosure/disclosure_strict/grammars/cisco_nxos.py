"""Cisco NX-OS ``show running-config``: the 1.0.17 indentation allowlist over the standard text.

The input is the standard text of a capture (every line as the device printed it, secret values replaced by
placeholders).  The grammar decides line by line what the 1.0.17 allowlist kept:

* Structure comes from indentation only (two spaces per level).  Every non-blank line that is not a ``!`` line
  closes the open lines indented as deep or deeper; the nearest remaining line is its parent.  A line is
  interpreted only when its parent is a verified context and it is indented exactly one level deeper than the
  parent; every other line is hidden and opens an opaque context, so nothing below a hidden line is kept.
* Kept statements: ``hostname``; ``interface <name>`` with ``description``, ``ip address`` (prefix or netmask),
  ``ipv6 address``, ``switchport`` (mode, access/native vlan, allowed vlans), ``no switchport``,
  ``channel-group``, ``mtu``, ``speed``, ``duplex``, ``shutdown``/``no shutdown``, ``vrf member`` and
  ``spanning-tree`` lines; ``vlan <list>`` with ``name``; ``vrf context`` with static routes; static ``ip route``
  and ``ipv6 route``; ``router ospf|bgp`` with ``router-id``, ``network``, ``address-family`` (with ``network``)
  and ``neighbor <address>`` blocks with ``remote-as``; ``feature``; global ``spanning-tree`` lines; the
  ``!Command:`` frame, ``!`` separators outside opaque blocks and blank lines.
* A statement that would be kept is hidden (and opens an opaque context) when it holds a secret keyword (also as
  a token: ``key``, ``auth``, ``priv``, ``md5``, ``sha``, so a ``description`` naming them is hidden), a password
  hash, a reserved serialized marker or a placeholder of the standard redaction.
* Multi-line records are hidden up to their real end with the marker of their first line: a banner (delimiter
  as written), a PEM block (the exact ``-----BEGIN <label>-----`` line up to the ``-----END`` line of the same
  label) and an open quoted value or a trailing-backslash continuation.
* The stream is refused when the first non-blank line is not the exact ``!Command: show running-config`` frame,
  on a tab in the indentation, a nesting deeper than 64 levels, an indented banner or an unknown banner form, a
  ``-----BEGIN``/``-----END`` line that is not an exact PEM boundary, a device error line, a control character,
  a pager prompt or a multi-line record left open at the end.

A marker line of a stored 1.0.17 record changes no context, so a stored record projects to itself.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from netops_core.disclosure.strict_projection import Decision, Refusal
from netops_core.disclosure_strict.grammars.indented import (
    PATTERNS as SHARED_PATTERNS, SHARED_TABLES, IndentedStream, _LEAF, _NAME, _T, _Refused, _neighbor_match,
)

PLATFORM = "cisco_nxos"
UNIT = 2
_NXOS_PATTERNS = {
    "header": (r"!Command: show running-config[ ]*", 0),
    "banner": (r"banner[ ]+[a-z][a-z0-9-]{0,31}[ ]+(.+)", re.S),
    "caret": (r"\^[@A-Z\[\\\]^_]", 0),
    "printable": (r"[\x21-\x7e]", 0),
    "vrf_context": (r"vrf context " + _NAME + _T, 0),
    "feature": (r"feature [a-z0-9][a-z0-9+_-]{0,31}" + _T, 0),
}
PATTERNS = {**SHARED_PATTERNS, **_NXOS_PATTERNS}
TABLES = {"unit": UNIT, "patterns": PATTERNS, **SHARED_TABLES}
_NXOS = {name: re.compile(pattern, flags) for name, (pattern, flags) in _NXOS_PATTERNS.items()}


class _Stream(IndentedStream):
    PLATFORM = PLATFORM
    UNIT = UNIT
    HEADER = _NXOS["header"]

    def _dialect_global(self, body: str) -> str | None:
        if _NXOS["feature"].fullmatch(body):
            return _LEAF
        if _NXOS["vrf_context"].fullmatch(body):
            return "vrf"
        return None

    def _neighbor(self, body: str) -> str | None:
        # NX-OS prints its BGP neighbors as blocks, with an indented remote-as command.
        return "neighbor" if _neighbor_match(body) is not None else None

    def _banner(self, number: int, line: str) -> None:
        match = _NXOS["banner"].fullmatch(line)
        if match is None:
            raise _Refused("unknown-banner-form")
        rest = match.group(1)
        if _NXOS["caret"].match(rest):
            delimiter = rest[:2]
        elif _NXOS["printable"].match(rest):
            delimiter = rest[0]
        else:
            raise _Refused("unknown-banner-delimiter")
        self._open(number, line, "banner")
        if delimiter in rest[len(delimiter):]:
            self.block = None
        else:
            self.delimiter = delimiter


class NxosGrammar:
    """The strict grammar of Cisco NX-OS configuration texts."""

    name = "cisco-nxos"
    platforms = (PLATFORM,)
    kinds = frozenset({"config"})
    tables: Mapping[str, Any] = TABLES

    def decide(self, lines: Sequence[str], kind: str, meta: Mapping[str, Any]) -> Sequence[Decision] | Refusal:
        return _Stream().decide(lines)


GRAMMAR = NxosGrammar()
