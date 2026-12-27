"""Junos interface patterns and reserved VLAN words of the typed slots, shared by the read policy and the proxy."""

from __future__ import annotations

_JUNOS_LINE = r"(?:(?:et|fe|ge|xe)-[0-9]{1,2}/[0-9]{1,2}/[0-9]{1,2})"
_JUNOS_BASE = (
    rf"(?:{_JUNOS_LINE}|ae[0-9]{{1,4}}|reth[0-9]{{1,4}}|lo0|irb|"
    r"em[0-9]{1,2}|fxp[0-9]{1,2}|me[0-9]{1,2}|vme)"
)
_JUNOS_INTERFACE = rf"{_JUNOS_BASE}(?:\.[0-9]{{1,5}})?"
_JUNOS_LOGICAL = rf"{_JUNOS_BASE}\.[0-9]{{1,5}}"
_JUNOS_LACP = (
    rf"(?:ae[0-9]{{1,4}}|(?:et|fe|ge|xe)-[0-9]{{1,2}}/"
    r"[0-9]{1,2}/[0-9]{1,2})"
)

_JUNOS_VLAN_KEYWORDS = frozenset({
    "all", "brief", "detail", "extensive", "instance", "interface", "logical-system",
    "object-summary", "operational", "satellite", "vlan-groups",
})
