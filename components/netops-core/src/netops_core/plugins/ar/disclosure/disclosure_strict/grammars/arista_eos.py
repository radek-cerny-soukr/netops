"""Arista EOS configuration: the 1.0.17 allowlist over standard text."""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from netops_core.disclosure_strict.projection import Decision, Refusal
from netops_core.disclosure_strict.tables.indented import TABLES as INDENTED
from netops_core.disclosure_strict.grammars.indented import (
    PATTERNS as SHARED_PATTERNS, SHARED_TABLES, IndentedStream, _IFNAME, _IPV4, _LEAF,
    _LEN4, _LEN6, _NAME, _T, _V6, _Refused, _address, _ipv6, _neighbor_match,
)

PLATFORM = "arista_eos"
UNIT = 3
_ACL_SERVICE = r"(?:[0-9]{1,5}|http|https|ssh|domain|bgp|ntp|snmp)"
_ACL_PORT = rf"(?:(?:eq|neq|gt|lt) {_ACL_SERVICE}|range {_ACL_SERVICE} {_ACL_SERVICE})"
_ACL_ACTION = r"(?:[0-9]{1,10} )?(?:permit|deny) "
_ACL_ADDRESS4 = rf"(?:any|host {_IPV4}|{_IPV4}/{_LEN4})"
_ACL_ADDRESS6 = rf"(?:any|(?:host )?[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*(?:/{_LEN6})?)"


def _acl_rule(address: str, protocol: str) -> str:
    return (_ACL_ACTION + rf"(?:(?:tcp|udp) {address}(?: {_ACL_PORT})? {address}(?: {_ACL_PORT})?"
            rf"|(?:{protocol}) {address} {address}|{address})(?: log)?" + _T)


_EOS_PATTERNS = {
    "end": (r"end[ ]*", 0),
    "banner": (r"banner (?:login|motd)[ ]*", 0),
    "heredoc": (r"(?:action bash|comment)[ ]*", 0),
    "vrf_instance": (r"vrf instance " + _NAME + _T, 0),
    "access_list": (r"(ip|ipv6) access-list (?:standard )?" + _NAME + _T, 0),
    "acl-ip": (_acl_rule(_ACL_ADDRESS4, r"ip|icmp|ospf|gre|[0-9]{1,3}"), 0),
    "acl-ipv6": (_acl_rule(_ACL_ADDRESS6, r"ipv6|icmpv6|ospf|[0-9]{1,3}"), 0),
    "acl_binding": (r"(?:ip|ipv6) access-group " + _NAME + r" (?:in|out)" + _T, 0),
    "prefix_list": (rf"(?:ip prefix-list {_NAME} seq [0-9]{{1,5}} (?:permit|deny) {_IPV4}/{_LEN4}"
                    rf"|ipv6 prefix-list {_NAME} seq [0-9]{{1,5}} (?:permit|deny) ({_V6})/{_LEN6})"
                    r"(?:(?: eq| ge| le) [0-9]{1,3}){0,2}" + _T, 0),
    "route_map": (r"route-map " + _NAME + r" (?:permit|deny) [0-9]{1,5}" + _T, 0),
    "route_map_line": (r"(?:match (?:ip|ipv6) address prefix-list " + _NAME
                       + r"|set (?:local-preference|metric|weight) [0-9]{1,10})" + _T, 0),
    "management": (r"management (?:ssh|console|api http-commands)" + _T, 0),
    "management_line": (r"(?:(?:no )?shutdown|idle-timeout [0-9]{1,6})" + _T, 0),
    "management_vrf": (r"vrf " + _NAME + _T, 0),
    "name_server": (rf"ip name-server(?: vrf {_NAME})? {_IPV4}" + _T, 0),
    "router_line": (rf"(?:(?:no )?passive-interface (?:default|{_IFNAME})"
                    r"|maximum-paths [0-9]{1,4}(?: ecmp [0-9]{1,4})?"
                    rf"|redistribute (?:connected|static)(?: route-map {_NAME})?"
                    rf"|neighbor ({_IPV4}|{_V6}) (?:activate|route-map {_NAME} (?:in|out)))" + _T, 0),
    "interface_routing": (rf"ip ospf (?:area (?:{_IPV4}|[0-9]{{1,10}})|cost [0-9]{{1,5}}"
                          r"|network (?:broadcast|point-to-point))" + _T, 0),
}
TABLES = {
    "unit": UNIT,
    "patterns": {**SHARED_PATTERNS, **_EOS_PATTERNS},
    "eof": IndentedStream.EOF,
    "acl_counters": "counters per-entry",
    "eos_local_statements": INDENTED["eos_local_statements"],
    **SHARED_TABLES,
}
_EOS = {name: re.compile(pattern, flags) for name, (pattern, flags) in _EOS_PATTERNS.items()}
_LOCAL_STATEMENTS = frozenset(TABLES["eos_local_statements"])


class _Stream(IndentedStream):
    PLATFORM = PLATFORM
    UNIT = UNIT
    END = _EOS["end"]
    HEREDOC = _EOS["heredoc"]

    def _banner(self, number: int, line: str) -> None:
        if not _EOS["banner"].fullmatch(line):
            raise _Refused("unknown-banner-form")
        # An EOS banner ends only at an exact, unindented EOF line.
        self._open(number, line, "eof")

    def _dialect_global(self, body: str) -> str | None:
        if _EOS["vrf_instance"].fullmatch(body):
            return "vrf"
        if match := _EOS["access_list"].fullmatch(body):
            return "acl-" + match[1]
        if _EOS["route_map"].fullmatch(body):
            return "route-map"
        if _EOS["management"].fullmatch(body):
            return "management"
        if match := _EOS["prefix_list"].fullmatch(body):
            return _LEAF if match[1] is None or _ipv6(match[1]) else None
        if _EOS["name_server"].fullmatch(body) or body.rstrip(" ") in _LOCAL_STATEMENTS:
            return _LEAF
        return None

    def _classify(self, parent: str, body: str) -> str | None:
        if parent in ("acl-ip", "acl-ipv6"):
            if body.rstrip(" ") == TABLES["acl_counters"]:
                return _LEAF
            if not _EOS[parent].fullmatch(body):
                return None
            if parent == "acl-ipv6" and not all(_ipv6(token.partition("/")[0])
                                                for token in body.split() if ":" in token):
                return None
            return _LEAF
        if parent == "route-map":
            return _LEAF if _EOS["route_map_line"].fullmatch(body) else None
        if parent in ("management", "management-vrf"):
            if parent == "management" and _EOS["management_vrf"].fullmatch(body):
                return "management-vrf"
            return _LEAF if (_EOS["management_line"].fullmatch(body) or _EOS["acl_binding"].fullmatch(body)) else None
        if parent == "interface" and (_EOS["acl_binding"].fullmatch(body) or _EOS["interface_routing"].fullmatch(body)):
            return _LEAF
        if parent in ("router", "family") and (match := _EOS["router_line"].fullmatch(body)):
            return _LEAF if match[1] is None or _address(match[1]) else None
        return super()._classify(parent, body)

    def _neighbor(self, body: str) -> str | None:
        match = _neighbor_match(body)
        return _LEAF if match is not None and match[2] is not None else None


class EosGrammar:
    """Project a three-space-indented EOS configuration with a final global end."""

    name = "arista-eos"
    platforms = (PLATFORM,)
    kinds = frozenset({"config"})
    tables: Mapping[str, Any] = TABLES

    def decide(self, lines: Sequence[str], kind: str, meta: Mapping[str, Any]) -> Sequence[Decision] | Refusal:
        return _Stream().decide(lines)


GRAMMAR = EosGrammar()
