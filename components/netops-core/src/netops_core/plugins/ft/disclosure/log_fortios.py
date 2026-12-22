"""Strict projection of FortiOS raw key/value log records."""

import re

from netops_core.disclosure_strict.markers import LOG_BODY, OPAQUE_LINE, contains_placeholder
from netops_core.disclosure.strict_projection import hide, keep, values

# Fortinet FortiOS Log Message Reference, Log ID numbers and Log ID definitions:
# https://docs.fortinet.com/document/fortigate/7.6.8/fortios-log-message-reference/34314/log-id-numbers
# https://docs.fortinet.com/document/fortigate/8.0.2/fortios-log-message-reference/656858/log-id-definitions
# The first four digits encode the event type and subtype, and the last six encode the message ID.
_ROUTER_FIELDS = frozenset({"logdesc", "msg"})
_LINK_FIELDS = _ROUTER_FIELDS | {"intf", "status"}
_EVENTS = {
    "0100020090": ("system", _LINK_FIELDS),  # Interface link status changed
    "0100020099": ("system", _LINK_FIELDS | {"action"}),  # Interface status changed
    "0103020300": ("router", _ROUTER_FIELDS),  # BGP neighbor state
    "0103020302": ("router", _ROUTER_FIELDS),  # OSPF neighbor state
    "0103020303": ("router", _ROUTER_FIELDS),  # OSPFv3 neighbor state
    "0100032701": ("system", _ROUTER_FIELDS),  # Duplicate IP address
    "0100046900": ("system", _ROUTER_FIELDS),  # PoE device status
}
_SOURCE = r"[A-Za-z0-9][A-Za-z0-9_.:/-]*"
_HEADERS = {
    "date": r"[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])",
    "time": r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]",
    "eventtime": r"[0-9]{1,20}",
    "tz": r"[+-][0-9]{4}",
    "logid": r"[0-9]{10}",
    "type": r"[a-z][a-z0-9-]*",
    "subtype": r"[a-z][a-z0-9-]*",
    "level": r"emergency|alert|critical|error|warning|notice|information|info|debug",
    "devid": _SOURCE,
    "devname": _SOURCE,
    "vd": _SOURCE,
}
_REQUIRED = frozenset({"date", "time", "logid", "type", "subtype", "level"})
_NUMBER = re.compile(r"[0-9]+:[ \t]+")
_FIELD = re.compile(
    r'[ \t]*(?:(?P<key>[a-zA-Z_][a-zA-Z0-9_-]*)=(?P<value>"(?:[^"\\\r\n]|\\[^\r\n])*"|[^ \t"\r\n]+)|'
    rf'(?P<marker>{re.escape(LOG_BODY)}))(?=[ \t]|$)'
)


def _record(line):
    """Return validated header fields and body spans from one physical record."""
    number = _NUMBER.match(line)
    end = number.end() if number else 0
    headers, body = {}, []
    while end < len(line):
        field = _FIELD.match(line, end)
        if field is None:
            if line[end:].strip(" \t"):
                return None
            break
        end = field.end()
        key = field["key"]
        if key in _HEADERS:
            value = field["value"].strip('"')
            if key in headers or not re.fullmatch(_HEADERS[key], value):
                return None
            headers[key] = value
        else:
            start = field.start("key" if key else "marker")
            body.append((key, start, end))
    if _REQUIRED <= headers.keys():
        return headers, body
    return None


def _masked_body(line, body):
    parts = []
    end = 0
    for _, start, stop in body:
        gap = line[end:start]
        if not parts or gap.strip(" \t"):
            parts.extend((gap, LOG_BODY))
        end = stop
    return "".join((*parts, line[end:]))


class FortiosLog:
    name = "log_fortios"
    platforms = ("fortios",)
    kinds = frozenset({"log"})
    tables = {
        "number": _NUMBER.pattern, "field": _FIELD.pattern, "headers": _HEADERS, "required": _REQUIRED,
        "events": _EVENTS,
    }

    def decide(self, lines, kind, meta):
        for number, line in enumerate(lines):
            record = _record(line)
            if record is None:
                yield hide(number, reason="unrecognized-log", marker=OPAQUE_LINE)
                continue
            headers, body = record
            subtype, fields = _EVENTS.get(headers["logid"], (None, ()))
            if not body or (
                headers["type"] == "event" and headers["subtype"] == subtype
                and all(key in fields for key, _, _ in body) and not contains_placeholder(line)
            ):
                yield keep(number, "network-log")
                continue
            yield values(number, _masked_body(line, body), "log-body")


GRAMMAR = FortiosLog()
