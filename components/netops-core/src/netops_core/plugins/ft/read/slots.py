"""Fortinet facts of the proxy slot validation: interface names, slot-kind patterns and the checks of their kinds.

The role gathers them into the `SlotRules` of `netops_core.read.proxy_contract`; the contract itself knows no family.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from netops_core.read.proxy_contract import canonical_decimal, lookup_network, valid_typed_inventory_value

SAFE_FORTIADC_OBJECT_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,34}")

_FORTIOS_INTERFACE_PATTERN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
_FORTIOS_INTERFACE_RESERVED = frozenset({
    "all", "any", "none", "clear", "list", "packet-rate", "speed-test",
    "speed-test-result", "speed-test-result-clear", "speed-test-shaping-reset",
    "speed-test-tunnel",
})


def canonical_fortios_interface(value: str) -> str | None:
    if (
        _FORTIOS_INTERFACE_PATTERN.fullmatch(value)
        and value.casefold() not in _FORTIOS_INTERFACE_RESERVED
    ):
        return value
    return None


INTERFACE_CANONICALIZERS = {
    "fortios_interface": canonical_fortios_interface,
    "fortios_physical_interface": canonical_fortios_interface,
    "fortiadc_interface": lambda value: (
        canonical_fortios_interface(value) if value[:1].isalnum() else None
    ),
}

SLOT_KIND_PATTERNS = {
    "flow_port": re.compile(r"(?:0|[1-9][0-9]{0,4})"),
    "ip_protocol": re.compile(r"(?:0|[1-9][0-9]{0,2})"),
    "fortiadc_member_id": re.compile(r"[1-9][0-9]{0,9}"),
    "fortiadc_vdom": SAFE_FORTIADC_OBJECT_VALUE,
    "fortiadc_virtual_server": SAFE_FORTIADC_OBJECT_VALUE,
    "managed_switch_serial": re.compile(r"S[A-Z0-9]{11,15}"),
    "managed_switch_port": re.compile(r"port[1-9][0-9]{0,2}"),
    "managed_switch_trunk": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,34}"),
    "certificate_name": re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,78}"),
    "fortios_address_object": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,78}"),
    "fortios_station_mac": re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}"),
    "fortios_wtp_id": re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,34}"),
    "wifi_log_lines": re.compile(r"[1-9][0-9]?|1[0-9]{2}|200"),
    "fortios_policy_type": re.compile(r"(?:policy|proxy)"),
    "fortios_nat_pool": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,78}"),
    "fortios_extender_serial": re.compile(r"FX[A-Z0-9]{12,14}"),
    "fortios_extender_modem": re.compile(r"[12]"),
}

TEMPLATE_KINDS = frozenset({"fortios_sdwan_health_check", "fortios_link_monitor", "fortios_ipsec_tunnel",
                            "fortios_sdwan_member", "fortios_sdwan_rule"})


def _named_object(kind: str):
    def valid(value: str) -> bool:
        return (
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,34}", value) is not None
            and not (kind == "fortios_link_monitor" and value.casefold() == "all")
        )
    return valid


def _numbered_object(maximum: int):
    def valid(value: str) -> bool:
        return len(value) <= len(str(maximum)) and canonical_decimal(value, 1, maximum) is not None
    return valid


def _decimal(maximum: int):
    def valid(value: str) -> bool:
        return canonical_decimal(value, 0, maximum) is not None
    return valid


# Kinds with their own check, kind -> (value -> bool); the contract asks for them before any pattern.
VALIDATORS = {
    "flow_port": _decimal(65535),
    "ip_protocol": _decimal(255),
    "fortios_sdwan_health_check": _named_object("fortios_sdwan_health_check"),
    "fortios_link_monitor": _named_object("fortios_link_monitor"),
    "fortios_ipsec_tunnel": _named_object("fortios_ipsec_tunnel"),
    "fortios_sdwan_member": _numbered_object(512),
    "fortios_sdwan_rule": _numbered_object(4000),
}


def verified_by_listing(kind):
    from .costs import LISTED_SLOT_KINDS

    return kind in LISTED_SLOT_KINDS


def refused(value: str, kind: str) -> bool:
    """True for a value that matches the pattern of its kind but is a word the FortiOS CLI reserves."""
    return kind == "certificate_name" and value.casefold() in {"all", "any", "none", "detail", "details"}


def diagnostic_filter_valid(value: object, recipe: object, rules: Any) -> bool:
    """A unicast IPv4 address; for the sessions and flow recipes also a canonical prefix whose ends are unicast."""
    def unicast(ip: Any) -> bool:
        return not (ip.is_multicast or ip.is_unspecified or int(ip) == 4294967295)
    if isinstance(value, str) and "/" in value:
        network = lookup_network(value, 4) if recipe in ("sessions", "flow") else None
        return network is not None and unicast(network.network_address) and unicast(network.broadcast_address)
    return valid_typed_inventory_value(value, "ipv4_address", rules) and unicast(ipaddress.IPv4Address(value))


def probe_target_kind(value: object, rules: Any) -> object:
    """A FortiOS ping/traceroute target: 6 for a canonical unicast IPv6 address, "name" for a DNS name in
    the diagnostic_names syntax, 4 for a unicast IPv4 address; None otherwise. `rules` is the `SlotRules`."""
    if isinstance(value, str) and ":" in value:
        try:
            address = ipaddress.IPv6Address(value)
        except ValueError:
            return None
        return 6 if str(address) == value and not (address.is_multicast or address.is_unspecified) else None
    try:
        if rules.validate_item("diagnostic_names", value) == value:
            return "name"
    except (ValueError, TypeError):
        pass
    return 4 if diagnostic_filter_valid(value, "ping", rules) else None


PROBE_RECIPES = ("ping", "traceroute")


def probe_recorded(ssh_platform: str | None, recipe: object) -> bool:
    """True when the destination of a diagnostic recipe is a probe target on this SSH platform (FortiOS ping and
    traceroute). The role passes it to `AuditRules.probe_recorded`."""
    return ssh_platform == "fortinet" and recipe in PROBE_RECIPES
