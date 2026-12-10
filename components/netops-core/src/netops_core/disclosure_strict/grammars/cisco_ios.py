"""Strict grammar of Cisco IOS and IOS XE running configurations: the 1.0.17 IOS allowlist over the standard text.

The input is the standard redaction of ``show running-config`` (every line, secret values replaced by
placeholders, non-ASCII and terminal controls written as backslash escapes) or a stored 1.0.17 record.  The
decisions follow the released 1.0.17 stream redactor line by line:

* Contexts: global, ``interface <token>``, ``vlan <n>``, an unknown stanza and a crypto/key stanza.  An exact
  global ``!`` ends a stanza.  Globally only ``version`` and ``hostname`` are kept.
* In an interface only ``description`` (plain ASCII), ``ip address`` IPv4 + netmask, ``ipv6 address``
  IPv6/prefix, ``shutdown``/``no shutdown``, ``switchport``, ``switchport mode access|trunk``, ``switchport
  access vlan N`` and ``switchport trunk allowed vlan`` with a plain number/range list are kept; in a VLAN only
  ``name`` with a plain token.  Every other line is hidden.  An unknown global statement opens an opaque stanza
  up to the next global ``!`` or ``end``; an unknown sub-line in an interface/VLAN is hidden and the context
  continues.
* A banner is hidden from its header up to the closing delimiter, ``macro name`` up to a global ``@``,
  ``crypto``/``key`` stanzas up to their own ``!`` (an ``end`` inside is hidden, not the global end) and an
  open quoted value or a trailing-backslash continuation up to its end.  An indented banner or ``macro name``
  header, an unknown banner delimiter and a ``menu`` header refuse the stream, and so does an unclosed block,
  a missing global ``end`` or data after it.
* The ``Building configuration...`` / ``Current configuration : N bytes`` preamble and a command echo are kept
  only before the body; after the global ``end`` only blank lines and a prompt may follow.
* A line that would be kept but holds a placeholder of the standard redaction or a reserved serialized
  marker is hidden whole; an interface or VLAN header hidden so opens an unknown stanza.
* The marker of a hidden line keeps one leading space when the line is indented, as the 1.0.17 projection
  did; the lines of a banner, macro or continuation carry the marker form of their first line.
* A marker line of a stored 1.0.17 record stands for a line that is already hidden and changes no context,
  so the projection of a stored record or of its own output is the same text.

The 1.0.17 IOS allowlist had no word heuristic for secrets: only the known secrets of the target and the
reserved markers hid a line that the grammar kept.  The standard text already carries placeholders for both.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Mapping, Sequence

from .. import markers
from ..projection import Decision, Refusal, hide, keep
from ..tables.cisco_ios import TABLES as _GENERATED

# Frames (only before the configuration body, or a prompt after the global end).
_HOST = r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}'
_ECHO = re.compile(_HOST + r'#[ ]?show[ ]+run(?:ning-config)?[ ]*')
_PREAMBLE = re.compile(r'Building configuration\.\.\.[ ]*|Current configuration : [0-9]{1,12} bytes[ ]*')
_PROMPT = re.compile(_HOST + r'#[ ]*')
_PAGER = re.compile(r'--\s*More\s*--', re.I)
_BLANK = re.compile('[ \t]*')
_AUTOCOMMAND = re.compile(r'Line has invalid autocommand "[^"\r\n]{0,256}"[ \t]*')

# Global statements.
_VERSION = re.compile(r'version [0-9]{1,3}(?:\.[0-9]{1,3}){1,3}[ ]*')
_HOSTNAME = re.compile(r'hostname ' + _HOST + r'[ ]*')
# The header of a full configuration read: an interface name without a qualifier such as point-to-point.
_INTERFACE = re.compile(r'interface [A-Za-z0-9][\x21\x23-\x5b\x5d-\x7e]{0,63}[ ]*')
_VLAN = re.compile(r'vlan ([1-9][0-9]{0,3})[ ]*')
_CRYPTO = re.compile(r'(?:crypto|key)(?:[ \t]|$)')
_BANNER_WORD = re.compile(r'banner(?:[ \t]|$)')
_BANNER = re.compile(r'banner[ ]+[a-z][a-z0-9-]{0,31}[ ]+(.+)', re.S)
_CARET = re.compile(r'\^[@A-Z\[\\\]^_]')
_RAW_DELIMITER = re.compile('[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]')
_PRINTABLE = re.compile(r'[\x21-\x7e]')
_MACRO = re.compile(r'macro[ ]+name(?:[ \t]|$)')
_MENU = re.compile(r'menu(?:[ \t]|$)')

# Interface and VLAN sub-lines (exactly one leading space; trailing spaces tolerated).
_DESCRIPTION = re.compile(r' description [\x20\x21\x23-\x5b\x5d-\x7e]{1,240}')
_OCTET = r'(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
_IPV4 = _OCTET + r'(?:\.' + _OCTET + '){3}'
_IP_ADDRESS = re.compile(r' ip address (' + _IPV4 + ') (' + _IPV4 + r')[ ]*')
_IPV6_ADDRESS = re.compile(r' ipv6 address ([0-9A-Fa-f:.]{2,45})/(12[0-8]|1[01][0-9]|[1-9]?[0-9])[ ]*')
_ACCESS_VLAN = re.compile(r' switchport access vlan ([1-9][0-9]{0,3})[ ]*')
_ITEM = r'[1-9][0-9]{0,3}(?:-[1-9][0-9]{0,3})?'
_ALLOWED_VLANS = re.compile(r' switchport trunk allowed vlan (' + _ITEM + '(?:,' + _ITEM + r'){0,255})[ ]*')
_VLAN_NAME = re.compile(r' name [A-Za-z0-9][A-Za-z0-9._-]{0,31}[ ]*')

_FIXED_SUBLINES = frozenset(_GENERATED["fixed_sublines"])
# Serialized secret forms that the 1.0.17 content builder refused to emit; a kept line holding one is hidden.
_RESERVED = ('-----BEGIN', 'ENC ', '$6$', '$9$')

# The standard text writes a non-ASCII character or a terminal control as a backslash escape and then doubles
# the backslashes of that line.  Delimiters and quotes are read on the decoded line.
_ESCAPE = re.compile(r'\\(?:(\\)|x([0-9a-f]{2})|u([0-9a-f]{4})|U([0-9a-f]{8})|(.?))', re.S)
_DECODED_ONLY = re.compile('[^\x20-\x7e\t]')
_QUOTED_STOP = re.compile(r'[\\"]')

_PATTERNS = {
    name: {"pattern": pattern.pattern, "flags": int(pattern.flags)}
    for name, pattern in (
        ("echo", _ECHO), ("preamble", _PREAMBLE), ("prompt", _PROMPT), ("pager", _PAGER), ("blank", _BLANK),
        ("autocommand", _AUTOCOMMAND), ("version", _VERSION), ("hostname", _HOSTNAME), ("interface", _INTERFACE),
        ("vlan", _VLAN), ("crypto", _CRYPTO), ("banner_word", _BANNER_WORD), ("banner", _BANNER),
        ("caret", _CARET), ("raw_delimiter", _RAW_DELIMITER), ("printable", _PRINTABLE), ("macro", _MACRO),
        ("menu", _MENU), ("description", _DESCRIPTION), ("ip_address", _IP_ADDRESS),
        ("ipv6_address", _IPV6_ADDRESS), ("access_vlan", _ACCESS_VLAN), ("allowed_vlans", _ALLOWED_VLANS),
        ("vlan_name", _VLAN_NAME), ("escape", _ESCAPE),
    )
}

TABLES: Mapping[str, Any] = {
    **_GENERATED,
    "patterns": _PATTERNS,
    "reserved": _RESERVED,
    "vlan_ids": (1, 4094),
}

# IOS and IOS XE share the marker family; the marker functions take a platform name.
_PLATFORM = "cisco_ios"

REFUSED_MENU = "menu"
REFUSED_INDENTED_BLOCK = "indented-block-header"
REFUSED_BANNER_DELIMITER = "banner-delimiter"
REFUSED_DEVICE = "device-refused"
REFUSED_AFTER_END = "data-after-end"
REFUSED_INCOMPLETE = "stream-incomplete"
REFUSED_PAGER = "pager-prompt"
REFUSED_LINE_ENDING = "line-ending"


class _Refused(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _vlan_id(text: str) -> bool:
    return 1 <= int(text) <= 4094


def _netmask(text: str) -> bool:
    value = int.from_bytes(bytes(int(part) for part in text.split('.')), 'big')
    inverted = ~value & 0xffffffff
    return inverted & (inverted + 1) == 0


def _ipv6(text: str) -> bool:
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True


def _vlan_list(text: str) -> bool:
    for item in text.split(','):
        low, _, high = item.partition('-')
        if not _vlan_id(low) or (high and (not _vlan_id(high) or int(high) < int(low))):
            return False
    return True


def interface_line(line: str) -> bool:
    """True only when the whole line is one of the small set of verified interface sub-lines."""
    if line.rstrip(' ') in _FIXED_SUBLINES or _DESCRIPTION.fullmatch(line):
        return True
    match = _IP_ADDRESS.fullmatch(line)
    if match:
        return _netmask(match.group(2))
    match = _IPV6_ADDRESS.fullmatch(line)
    if match:
        return _ipv6(match.group(1))
    match = _ACCESS_VLAN.fullmatch(line)
    if match:
        return _vlan_id(match.group(1))
    match = _ALLOWED_VLANS.fullmatch(line)
    if match:
        return _vlan_list(match.group(1))
    return False


def decoded(line: str) -> str:
    """The line as the device printed it when the standard text escaped it, otherwise the line itself."""
    if '\\' not in line:
        return line
    parts, position = [], 0
    for match in _ESCAPE.finditer(line):
        if match.group(5) is not None:
            return line  # a backslash that is no escape: the line was not escaped
        parts.append(line[position:match.start()])
        parts.append('\\' if match.group(1) else chr(int(match.group(2) or match.group(3) or match.group(4), 16)))
        position = match.end()
    parts.append(line[position:])
    text = ''.join(parts)
    return text if _DECODED_ONLY.search(text) else line


def _banner_delimiter(line: str) -> tuple[str, str] | None:
    """The delimiter of a banner header (as printed by the device) and the text after it, or None."""
    match = _BANNER.fullmatch(line)
    if match is None:
        return None
    rest = match.group(1)
    if _CARET.match(rest):
        delimiter = rest[:2]
    elif _RAW_DELIMITER.match(rest) or _PRINTABLE.match(rest):
        delimiter = rest[0]
    else:
        return None
    return delimiter, rest[len(delimiter):]


def _quote_state(line: str, in_quote: bool) -> str | None:
    """``'quote'`` when a quoted value stays open after the line, ``'escape'`` when the line ends in a backslash
    outside a quoted value, otherwise None.  Inside a quoted value a backslash escapes the next character."""
    position = 0
    while True:
        if in_quote:
            found = _QUOTED_STOP.search(line, position)
            if found is None:
                return 'quote'
            if found.group() == '"':
                in_quote = False
                position = found.end()
            else:
                position = found.end() + 1
        else:
            found = line.find('"', position)
            if found < 0:
                return 'escape' if line.endswith('\\') else None
            in_quote = True
            position = found + 1


class _Parser:
    """One pass of the 1.0.17 IOS line grammar over the lines of a standard text."""

    def __init__(self, lines: Sequence[str]):
        self.lines = lines
        self.decisions: list[Decision] = []
        self.phase = 'preamble'   # preamble -> body -> ended
        self.context = 'global'   # global | interface | vlan | unknown | crypto
        self.block: str | None = None  # None | 'banner' | 'macro' | 'continuation'
        self.block_marker: str | None = None
        self.delimiter: str | None = None
        self.in_quote = False

    def run(self) -> list[Decision] | Refusal:
        try:
            for number, line in enumerate(self.lines):
                self._line(number, line)
            if self.block is not None or self.phase != 'ended':
                raise _Refused(REFUSED_INCOMPLETE)
        except _Refused as refused:
            return Refusal(refused.reason)
        return self.decisions

    # -- decisions --

    def _keep(self, number: int, line: str) -> bool:
        """Keep a verified line unless it holds a reserved marker or a placeholder (the frame hides it then)."""
        if any(reserved in line for reserved in _RESERVED):
            self.decisions.append(hide(number, reason='reserved-marker'))
            return False
        self.decisions.append(keep(number))
        return not markers.contains_placeholder(line)

    def _hide(self, number: int, reason: str, marker: str | None = None) -> None:
        self.decisions.append(hide(number, reason=reason, marker=marker))

    # -- line grammar --

    def _line(self, number: int, line: str) -> None:
        if '\r' in line:
            raise _Refused(REFUSED_LINE_ENDING)
        if _PAGER.search(line):
            raise _Refused(REFUSED_PAGER)
        if self.block == 'banner':
            self._hide(number, 'banner', self.block_marker)
            if self.delimiter in decoded(line):
                self.block = self.delimiter = None
        elif self.block == 'macro':
            self._hide(number, 'macro', self.block_marker)
            if line == '@':
                self.block = None
        elif self.block == 'continuation':
            self._hide(number, 'continuation', self.block_marker)
            state = _quote_state(decoded(line), self.in_quote)
            if state is None:
                self.block = None
            self.in_quote = state == 'quote'
        elif markers.is_v1_marker_line(_PLATFORM, line):
            self._hide(number, 'v1-marker')
        else:
            self._logical(number, line)

    def _open(self, block: str, line: str) -> None:
        self.block = block
        self.block_marker = markers.marker_line(_PLATFORM, line)

    def _logical(self, number: int, line: str) -> None:
        indented = line[:1] in (' ', '\t')
        body = line.lstrip(' \t')
        if _MENU.match(body):
            raise _Refused(REFUSED_MENU)
        if indented:
            if _BANNER_WORD.match(body) or _MACRO.match(body):
                raise _Refused(REFUSED_INDENTED_BLOCK)
        elif self.phase != 'ended':
            if _BANNER_WORD.match(line):
                self._banner(number, line)
                return
            if _MACRO.match(line):
                self.phase = 'body'
                self._hide(number, 'macro')
                self._open('macro', line)
                return
        if not indented and line.startswith('%'):
            raise _Refused(REFUSED_DEVICE)
        if self.phase == 'preamble' and not indented and _AUTOCOMMAND.fullmatch(line):
            raise _Refused(REFUSED_DEVICE)
        state = _quote_state(decoded(line), False)
        if state is not None:
            if self.phase == 'ended':
                raise _Refused(REFUSED_AFTER_END)
            self.phase = 'body'
            if not indented and self.context != 'crypto':
                self.context = 'unknown'
            self._hide(number, 'continuation')
            self._open('continuation', line)
            self.in_quote = state == 'quote'
            return
        self._record(number, line, indented)

    def _banner(self, number: int, line: str) -> None:
        parsed = _banner_delimiter(decoded(line))
        if parsed is None:
            raise _Refused(REFUSED_BANNER_DELIMITER)
        delimiter, rest = parsed
        self.phase = 'body'
        self._hide(number, 'banner')
        if delimiter not in rest:
            self._open('banner', line)
            self.delimiter = delimiter

    def _record(self, number: int, line: str, indented: bool) -> None:
        blank = _BLANK.fullmatch(line) is not None
        if self.phase == 'preamble':
            if blank or _ECHO.fullmatch(line) or _PREAMBLE.fullmatch(line):
                self._keep(number, line)
                return
            self.phase = 'body'
        elif self.phase == 'ended':
            if blank or _PROMPT.fullmatch(line):
                self._keep(number, line)
                return
            raise _Refused(REFUSED_AFTER_END)
        if blank:
            self._keep(number, line)
        elif indented:
            self._subline(number, line)
        elif line == '!':
            self.context = 'global'
            self._keep(number, line)
        elif self.context == 'crypto':
            self._hide(number, 'opaque-block')
        elif line == 'end':
            self.context = 'global'
            self.phase = 'ended'
            self._keep(number, line)
        elif self.context == 'unknown':
            self._hide(number, 'unsupported-mode-line')
        else:
            self._global(number, line)

    def _global(self, number: int, line: str) -> None:
        self.context = 'global'
        if _VERSION.fullmatch(line) or _HOSTNAME.fullmatch(line):
            self._keep(number, line)
        elif _INTERFACE.fullmatch(line):
            self.context = 'interface' if self._keep(number, line) else 'unknown'
        elif (match := _VLAN.fullmatch(line)) and _vlan_id(match.group(1)):
            self.context = 'vlan' if self._keep(number, line) else 'unknown'
        elif _CRYPTO.match(line):
            self.context = 'crypto'
            self._hide(number, 'opaque-block')
        else:
            self.context = 'unknown'
            self._hide(number, 'unsupported-statement')

    def _subline(self, number: int, line: str) -> None:
        if self.context == 'interface' and line[1:2] not in (' ', '\t') and interface_line(line):
            self._keep(number, line)
        elif self.context == 'vlan' and _VLAN_NAME.fullmatch(line):
            self._keep(number, line)
        elif self.context in ('interface', 'vlan'):
            self._hide(number, 'unsupported-interface-or-vlan-line')
        elif self.context == 'crypto':
            self._hide(number, 'opaque-block')
        else:
            self._hide(number, 'unsupported-mode-line')


class CiscoIosGrammar:
    """The strict allowlist of IOS and IOS XE ``config`` texts (full running or startup configuration)."""

    name = "cisco-ios"
    platforms = ("cisco_ios", "cisco_xe")
    kinds = frozenset({"config"})
    tables = TABLES

    def decide(self, lines: Sequence[str], kind: str, meta: Mapping[str, Any]) -> list[Decision] | Refusal:
        return _Parser(lines).run()


GRAMMAR = CiscoIosGrammar()
