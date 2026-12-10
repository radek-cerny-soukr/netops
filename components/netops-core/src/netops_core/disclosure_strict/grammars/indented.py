"""Shared statement rules and stream parsing for indented NX-OS and EOS configurations."""

from __future__ import annotations

import ipaddress
import re
from typing import Sequence

from ..markers import contains_placeholder, is_v1_marker_line, marker_line
from ..projection import Decision, Refusal, hide, keep
from ..tables.indented import TABLES as INDENTED

MAX_DEPTH = 64
# Serialized markers the 1.0.17 content builder rejected: a statement holding one was hidden.
RESERVED = ("-----BEGIN", "ENC ", "$6$", "$9$")
PEM_BEGIN, PEM_END = "-----BEGIN", "-----END"

_HOST = r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}"
_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}"
_IFNAME = r"[A-Za-z][A-Za-z-]{0,31}[0-9][0-9/.:]{0,31}"
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_IPV4 = _OCTET + r"(?:\." + _OCTET + "){3}"
_LEN4 = r"(?:3[0-2]|[12]?[0-9])"
_V6 = r"[0-9A-Fa-f:.]{2,45}"
_LEN6 = r"(?:12[0-8]|1[01][0-9]|[1-9]?[0-9])"
_ASN = r"[0-9]{1,10}(?:\.[0-9]{1,5})?"
_ITEM = r"[1-9][0-9]{0,3}(?:-[1-9][0-9]{0,3})?"
_VLANS = _ITEM + "(?:," + _ITEM + "){0,255}"
_T = "[ ]*"  # trailing spaces are tolerated on every kept statement
_ROUTE_OPTION = r"(?: [0-9]{1,3}| tag [0-9]{1,10}| name " + _NAME + "| vrf " + _NAME + r"| track [0-9]{1,4})"
_PEM_LABEL = r"[\x21-\x2c\x2e-\x7e]{1,32}(?: [\x21-\x2c\x2e-\x7e]{1,32}){0,7}"

PATTERNS = {
    # Frame, separators and stream checks.
    "blank": (r"[ \t]*", 0),
    "separator": (r"![ ]*", 0),
    "control": ("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd]", 0),
    "pager": (r"--\s*More\s*--", re.I),
    # Multi-line records.
    "banner_word": (r"banner(?:[ \t]|$)", 0),
    "quoted_stop": (r'[\\"]', 0),
    "pem_begin_line": ("-----BEGIN (" + _PEM_LABEL + ")-----", 0),
    # Global statements.
    "hostname": (r"hostname " + _HOST + _T, 0),
    "interface": (r"interface " + _IFNAME + _T, 0),
    "vlan": (r"vlan (" + _VLANS + ")" + _T, 0),
    "spanning_tree": (r"spanning-tree(?: [a-z0-9][a-z0-9,-]{0,63}){1,8}" + _T, 0),
    "router": (r"router (?:ospf " + _NAME + "(?: vrf " + _NAME + ")?|bgp " + _ASN + ")" + _T, 0),
    "ifname_token": (_IFNAME, 0),
    "distance": (r"[0-9]{1,3}", 0),
    "ip_route": (r"ip route(?: vrf " + _NAME + ")? " + _IPV4 + "/" + _LEN4 + "(?: (?:" + _IPV4 + "|" + _IFNAME
                 + ")){1,2}" + _ROUTE_OPTION + "{0,6}" + _T, 0),
    "ipv6_route": (r"ipv6 route(?: vrf " + _NAME + ")? (" + _V6 + ")/" + _LEN6 + "((?: (?:" + _V6 + "|" + _IFNAME
                   + ")){1,2})" + _ROUTE_OPTION + "{0,6}" + _T, 0),
    # Interface statements.
    "description": (r"description [\x20\x21\x23-\x5b\x5d-\x7e]{1,240}", 0),
    "ip_prefix": (r"ip address " + _IPV4 + "/" + _LEN4 + "(?: secondary)?" + _T, 0),
    "ip_mask": (r"ip address " + _IPV4 + " (" + _IPV4 + ")(?: secondary)?" + _T, 0),
    "ipv6_address": (r"ipv6 address (" + _V6 + ")/" + _LEN6 + _T, 0),
    "access_vlan": (r"switchport (?:access|trunk native) vlan ([1-9][0-9]{0,3})" + _T, 0),
    "allowed_vlans": (r"switchport trunk allowed vlan (?:none|all|(?:(?:add|remove|except) )?(" + _VLANS + "))"
                      + _T, 0),
    "channel_group": (r"channel-group [0-9]{1,4}(?: mode (?:active|passive|on))?" + _T, 0),
    "mtu": (r"mtu ([0-9]{2,5})" + _T, 0),
    "speed": (r"speed(?: [a-z0-9-]{1,16}){1,2}" + _T, 0),
    "duplex": (r"duplex (?:auto|full|half)" + _T, 0),
    "vrf_member": (r"vrf (?:member )?" + _NAME + _T, 0),
    # VLAN and routing protocol statements.
    "vlan_name": (r"name [A-Za-z0-9][A-Za-z0-9._-]{0,31}" + _T, 0),
    "router_id": (r"router-id " + _IPV4 + _T, 0),
    "network": (r"network " + _IPV4 + "/" + _LEN4 + "(?: area (?:" + _IPV4 + "|[0-9]{1,10}))?" + _T, 0),
    "network6": (r"network (" + _V6 + ")/" + _LEN6 + _T, 0),
    "neighbor": (r"neighbor (" + _IPV4 + "|" + _V6 + ")( remote-as " + _ASN + ")?" + _T, 0),
    "remote_as": (r"remote-as " + _ASN + _T, 0),
    "address_family": (r"address-family [a-z0-9]{2,12}(?: [a-z0-9-]{2,20})?" + _T, 0),
}

# The shared secret heuristic and interface keywords (generated from the 1.0.17 source).
_SHARED = ("fixed_sublines", "secret_text", "secret_tokens", "token_split", "crypt_hash", "type7")
SHARED_TABLES = {
    "max_depth": MAX_DEPTH,
    "reserved": RESERVED,
    **{key: INDENTED[key] for key in _SHARED},
}

_P = {name: re.compile(pattern, flags) for name, (pattern, flags) in PATTERNS.items()}
_FIXED_SUBLINES = frozenset(SHARED_TABLES["fixed_sublines"])
_SECRET_TEXT = tuple(SHARED_TABLES["secret_text"])
_SECRET_TOKENS = frozenset(SHARED_TABLES["secret_tokens"])
_TOKEN_SPLIT, _CRYPT_HASH, _TYPE7 = (re.compile(SHARED_TABLES[key]["pattern"], SHARED_TABLES[key]["flags"])
                                     for key in ("token_split", "crypt_hash", "type7"))

_GLOBAL, _LEAF, _OPAQUE = "global", "leaf", "opaque"


class _Refused(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _vlan_id(text: str) -> bool:
    return 1 <= int(text) <= 4094


def _vlan_list(text: str) -> bool:
    for item in text.split(","):
        low, _, high = item.partition("-")
        if not _vlan_id(low) or (high and (not _vlan_id(high) or int(high) < int(low))):
            return False
    return True


def _netmask(text: str) -> bool:
    value = int.from_bytes(bytes(int(part) for part in text.split(".")), "big")
    inverted = ~value & 0xffffffff
    return inverted & (inverted + 1) == 0


def _ipv6(text: str) -> bool:
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True


def _address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _static_route(body: str) -> bool:
    if _P["ip_route"].fullmatch(body):
        return True
    match = _P["ipv6_route"].fullmatch(body)
    if match is None or not _ipv6(match.group(1)):
        return False
    # Every next-hop token is an interface name, a valid IPv6 address or a plain distance.
    return all(_ipv6(hop) or _P["ifname_token"].fullmatch(hop) or _P["distance"].fullmatch(hop)
               for hop in match.group(2).split())


def _interface_line(body: str) -> bool:
    if body.rstrip(" ") in _FIXED_SUBLINES:
        return True
    if any(_P[name].fullmatch(body) for name in ("description", "ip_prefix", "channel_group", "speed", "duplex",
                                                 "vrf_member", "spanning_tree")):
        return True
    if match := _P["ip_mask"].fullmatch(body):
        return _netmask(match.group(1))
    if match := _P["ipv6_address"].fullmatch(body):
        return _ipv6(match.group(1))
    if match := _P["access_vlan"].fullmatch(body):
        return _vlan_id(match.group(1))
    if match := _P["allowed_vlans"].fullmatch(body):
        return match.group(1) is None or _vlan_list(match.group(1))
    if match := _P["mtu"].fullmatch(body):
        return 64 <= int(match.group(1)) <= 65535
    return False


def _network(body: str) -> bool:
    if _P["network"].fullmatch(body):
        return True
    match = _P["network6"].fullmatch(body)
    return match is not None and _ipv6(match.group(1))


def _neighbor_match(body: str) -> re.Match[str] | None:
    match = _P["neighbor"].fullmatch(body)
    return match if match is not None and _address(match.group(1)) else None


def _withheld(line: str) -> str | None:
    """Why a statement the grammar allows is hidden all the same; None when it may be kept."""
    if contains_placeholder(line):
        return "placeholder"
    lowered = line.lower()
    if any(word in lowered for word in _SECRET_TEXT) or any(
            token in _SECRET_TOKENS for token in _TOKEN_SPLIT.split(lowered)):
        return "secret-keyword"
    if _CRYPT_HASH.search(line) or _TYPE7.search(line):
        return "password-hash"
    if any(marker in line for marker in RESERVED) or not line.isascii():
        return "reserved-marker"
    return None


def _quote_state(line: str, in_quote: bool) -> str | None:
    """``'quote'`` when a quoted value stays open after ``line``, ``'escape'`` when the line ends in a backslash
    outside a quoted value, otherwise None.  Inside a quoted value a backslash escapes the next character."""
    position = 0
    while True:
        if in_quote:
            found = _P["quoted_stop"].search(line, position)
            if found is None:
                return "quote"
            if found.group() == '"':
                in_quote = False
                position = found.end()
            else:
                position = found.end() + 1
        else:
            found = line.find('"', position)
            if found < 0:
                return "escape" if line.endswith("\\") else None
            in_quote = True
            position = found + 1


class IndentedStream:
    """Track indentation and opaque blocks for one configuration text."""

    PLATFORM: str
    UNIT: int
    HEADER: re.Pattern | None = None
    END: re.Pattern | None = None
    HEREDOC: re.Pattern | None = None
    EOF = "EOF"

    def __init__(self):
        self.decisions: list[Decision] = []
        self.header = self.HEADER is None
        self.ended = False
        self.stack: list[tuple[int, str]] = []  # (indentation, context) of the open lines
        self.block: str | None = None           # banner, eof, heredoc, pem or continuation
        self.block_marker = ""
        self.delimiter = ""
        self.pem_end = ""
        self.in_quote = False

    def decide(self, lines: Sequence[str]) -> Sequence[Decision] | Refusal:
        try:
            return self._run(lines)
        except _Refused as refused:
            return Refusal(refused.reason)

    def _run(self, lines: Sequence[str]) -> list[Decision]:
        for number, line in enumerate(lines):
            if "\r" in line or _P["control"].search(line):
                raise _Refused("control-character")
            if _P["pager"].search(line):
                raise _Refused("pager-prompt")
            if self.block is not None:
                self.decisions.append(hide(number, reason="opaque-block", marker=self.block_marker))
                self._block_line(line)
            else:
                self._logical(number, line)
        if self.block is not None or not self.header or (self.END is not None and not self.ended):
            raise _Refused("stream-incomplete")
        return self.decisions

    def _keep(self, number: int, line: str) -> bool:
        reason = _withheld(line)
        self.decisions.append(keep(number) if reason is None else hide(number, reason=reason))
        return reason is None

    def _hide(self, number: int, reason: str) -> None:
        self.decisions.append(hide(number, reason=reason))

    def _open(self, number: int, line: str, block: str) -> None:
        self.block, self.block_marker = block, marker_line(self.PLATFORM, line)
        self.decisions.append(hide(number, reason="opaque-block", marker=self.block_marker))

    def _block_line(self, line: str) -> None:
        if self.block == "banner":
            if self.delimiter in line:
                self.block = None
        elif self.block == "eof":
            if line == self.EOF:
                self.block = None
        elif self.block == "heredoc":
            if line.strip(" ") == self.EOF:
                self.block = None
        elif self.block == "pem":
            if line.lstrip(" ") == self.pem_end:
                self.block = None
            elif PEM_END in line or PEM_BEGIN in line:
                raise _Refused("unverifiable-pem-boundary")
        else:
            state = _quote_state(line, self.in_quote)
            if state is None:
                self.block = None
            self.in_quote = state == "quote"

    def _parent(self, indent: int) -> str:
        """The context of the innermost open line indented less than ``indent``."""
        for opened, context in reversed(self.stack):
            if opened < indent:
                return context
        return _GLOBAL

    def _logical(self, number: int, line: str) -> None:
        if _P["blank"].fullmatch(line):
            self._keep(number, line)
            return
        if self.ended:
            raise _Refused("data-after-end")
        if is_v1_marker_line(self.PLATFORM, line):
            # Already hidden in a stored record: no context to open, nothing below it was kept.
            if not self.header:
                raise _Refused("missing-header")
            self._hide(number, "v1-marker")
            return
        body = line.lstrip(" ")
        indent = len(line) - len(body)
        if body[:1] == "\t":
            raise _Refused("tab-indentation")
        if not indent and body.startswith("%"):
            raise _Refused("device-refused")
        if self.HEADER is not None and not self.header:
            if not self.HEADER.fullmatch(line):
                raise _Refused("missing-header")
            self.header = True
            self._keep(number, line)
            return
        if _P["banner_word"].match(body):
            if indent:
                # Hiding only the header would let the body be read as configuration.
                raise _Refused("indented-banner")
            self.stack = [(0, _OPAQUE)]
            self._banner(number, line)
            return
        if body.startswith("!"):
            # A separator is kept unless it lies inside an opaque block; a comment is hidden.  Neither changes
            # the context.
            if not _P["separator"].fullmatch(body):
                self._hide(number, "comment")
            elif indent and self._parent(indent) in (_OPAQUE, _LEAF):
                self._hide(number, "opaque-context")
            else:
                self._keep(number, line)
            return
        if not indent and self.END is not None and self.END.fullmatch(body):
            self.ended = True
            self._keep(number, line)
            return
        while self.stack and self.stack[-1][0] >= indent:
            self.stack.pop()
        parent_indent, parent = self.stack[-1] if self.stack else (-self.UNIT, _GLOBAL)
        self.stack.append((indent, _OPAQUE))
        if len(self.stack) > MAX_DEPTH:
            raise _Refused("nesting-too-deep")
        if PEM_BEGIN in body or PEM_END in body:
            match = _P["pem_begin_line"].fullmatch(body)
            if match is None:
                raise _Refused("unverifiable-pem-boundary")
            self._open(number, line, "pem")
            self.pem_end = PEM_END + " " + match.group(1) + "-----"
            return
        if self.HEREDOC is not None and self.HEREDOC.fullmatch(body):
            self._open(number, line, "heredoc")
            return
        state = _quote_state(line, False)
        if state is not None:
            self._open(number, line, "continuation")
            self.in_quote = state == "quote"
            return
        if parent in (_OPAQUE, _LEAF) or indent != parent_indent + self.UNIT:
            self._hide(number, "opaque-context")
            return
        context = self._classify(parent, body)
        if context is None:
            self._hide(number, "not-allowlisted")
        elif self._keep(number, line):
            self.stack[-1] = (indent, context)

    def _global(self, body: str) -> str | None:
        if _P["hostname"].fullmatch(body) or _P["spanning_tree"].fullmatch(body) or _static_route(body):
            return _LEAF
        if _P["interface"].fullmatch(body):
            return "interface"
        if (match := _P["vlan"].fullmatch(body)) and _vlan_list(match.group(1)):
            return "vlan"
        if _P["router"].fullmatch(body):
            return "router"
        return self._dialect_global(body)

    def _classify(self, parent: str, body: str) -> str | None:
        """The context opened by an allowed ``body`` under ``parent``, or None when the statement is not allowed."""
        if parent == _GLOBAL:
            return self._global(body)
        if parent == "interface":
            return _LEAF if _interface_line(body) else None
        if parent == "vlan":
            return _LEAF if _P["vlan_name"].fullmatch(body) else None
        if parent == "vrf":
            return _LEAF if _static_route(body) else None
        if parent == "router":
            if _P["router_id"].fullmatch(body) or _network(body):
                return _LEAF
            if _P["address_family"].fullmatch(body):
                return "family"
            return self._neighbor(body)
        if parent == "family":
            return _LEAF if _network(body) else None
        if parent == "neighbor":
            return _LEAF if _P["remote_as"].fullmatch(body) else None
        return None
