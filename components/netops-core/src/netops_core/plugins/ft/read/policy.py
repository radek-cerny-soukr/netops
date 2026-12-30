"""Fortinet branches of the read policy: slot kinds of FortiOS and FortiADC, command and sequence shapes, the
enrolled diagnostic recipes and the rendering of a command sequence.

Every function is pure. The role keeps the dispatch (platform, parameters, enrolled inventory) and calls these for the
Fortinet part; the reviewed command sets (`commands.py` of this package) and the services of the role are passed in,
so this module imports no role. A refusal is a `ValueError` or `RuntimeError` with the text of the Helper read policy
of 1.0.23.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
import ipaddress
import re
from typing import Any

from netops_core.plugins.ft.read import slots
from netops_core.read.policy import normalize_platform
from netops_core.read.proxy_contract import canonical_decimal
from netops_core.read.query import LITERAL, Query, SequenceQuery

SAFE_FORTIADC_OBJECT = slots.SAFE_FORTIADC_OBJECT_VALUE
FORTINET_PLATFORMS = frozenset({"fortinet", "fortiadc"})
BGP_PREFIX_QUERIES = frozenset({"bgp_prefix_paths", "ipv6_bgp_prefix_paths"})

# Keep the catalogue order when the role combines the families. Some inventory
# categories are used only by diagnostics and have no corresponding query slot.
SWITCH_INVENTORY = {
    "managed_switch_serial": "managed_switches",
    "managed_switch_port": "managed_switch_ports",
    "managed_switch_trunk": "managed_switch_trunks",
}
DEVICE_INVENTORY = {
    "certificate_name": "certificates",
    "fortios_address_object": "firewall_addresses",
    "fortios_station_mac": "wireless_clients",
    "fortios_wtp_id": "wtp_ids",
}
_POLICY_INVENTORY = {
    "fortios_policy_type": "policy_types",
    "fortios_nat_pool": "nat_pools",
    "fortios_extender_serial": LITERAL,
    "fortios_extender_modem": LITERAL,
    "fortios_sdwan_health_check": "sdwan_health_checks",
    "fortios_link_monitor": "link_monitors",
    "fortios_ipsec_tunnel": "ipsec_tunnels",
    "fortios_sdwan_member": "sdwan_members",
    "fortios_sdwan_rule": "sdwan_rules",
}
_ADC_INVENTORY = {
    "fortiadc_member_id": None,
    "fortiadc_vdom": "adc_vdoms",
    "fortiadc_virtual_server": "adc_virtual_servers",
}
KIND_INVENTORY = {**_POLICY_INVENTORY, **_ADC_INVENTORY}
DEVICE_KINDS = {
    **{category: kind for kind, category in SWITCH_INVENTORY.items()},
    "managed_switch_trunk_bindings": "managed_switch_trunk_binding",
    **{category: kind for kind, category in DEVICE_INVENTORY.items()},
}
POLICY_KINDS = {
    **{category: kind for kind, category in _POLICY_INVENTORY.items() if category != LITERAL},
    "schema_paths": "fortios_config_path",
    "diagnostic_recipes": "fortios_diagnostic_recipe",
    "diagnostic_vdoms": "fortios_diagnostic_vdom",
}
DIAGNOSTIC_KINDS = {
    "adc_health_checks": "fortiadc_health_check",
    "diagnostic_virtual_servers": "fortiadc_virtual_server",
}
ADC_KINDS = {category: kind for kind, category in _ADC_INVENTORY.items() if category is not None}

# Diagnostic recipes of FortiOS and FortiADC that are not FortiADC log recipes.
FORTIOS_RECIPES = frozenset({"ping", "traceroute", "sniffer", "sessions", "flow", "logs", "speedtest"})
FORTIADC_RECIPES = frozenset({"ping", "traceroute", "nslookup", "http_probe", "health_check_verify", "session_list",
                              "persistence_list", "disk_usage", "ntp_status", "packet_capture", "admin_sessions"})
_SLOT_RECIPES = FORTIOS_RECIPES | FORTIADC_RECIPES

# Patterns of the kinds the Fortinet slots module does not carry.
_EXTRA_PATTERNS = {
    "managed_switch_trunk_binding": re.compile(r"S[A-Z0-9]{11,15}:[A-Za-z0-9_][A-Za-z0-9_-]{0,34}"),
    "fortios_ipsec_tunnel": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,34}"),
}
# flow_port, ip_protocol and wifi_log_lines are decided by their own rules before any pattern.
_PATTERNS = {kind: pattern for kind, pattern in {**slots.SLOT_KIND_PATTERNS, **_EXTRA_PATTERNS}.items()
             if kind not in {"flow_port", "ip_protocol", "wifi_log_lines"}}
_OWN_KINDS = frozenset({
    "fortios_sdwan_health_check", "fortios_link_monitor", "fortios_sdwan_member", "fortios_sdwan_rule",
    "wifi_log_lines", "flow_port", "ip_protocol", "fortios_diagnostic_vdom", "fortiadc_virtual_server",
    "fortios_diagnostic_recipe", "diagnostic_http_url", "fortiadc_health_check", "fortios_config_path",
})
SLOT_KINDS = _OWN_KINDS | frozenset(_PATTERNS) | frozenset(slots.INTERFACE_CANONICALIZERS)


def validate_slot(value: str, kind: str, *, fortiadc_log_recipes: Collection[str]) -> str | None:
    """The value when it is valid for a Fortinet slot kind, a `ValueError` when it is not, None for another kind.

    The role calls it from its template validator after the kinds it shares between the families; `value` is a string.
    fortiadc_log_recipes: the names of the FortiADC log recipes (`RECIPES` of the role's FortiADC diagnostics)."""
    if kind in {"fortios_sdwan_health_check", "fortios_link_monitor"}:
        if (
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,34}", value)
            and not (kind == "fortios_link_monitor" and value.casefold() == "all")
        ):
            return value
        raise ValueError(f"invalid typed {kind} value")
    if kind in {"fortios_sdwan_member", "fortios_sdwan_rule"}:
        maximum = 512 if kind == "fortios_sdwan_member" else 4000
        if len(value) <= len(str(maximum)) and canonical_decimal(value, 1, maximum) is not None:
            return value
        raise ValueError(f"invalid typed {kind} value")
    if kind == "wifi_log_lines":
        if len(value) <= 3 and canonical_decimal(value, 1, 200) is not None:
            return value
        raise ValueError(f"invalid typed {kind} value")
    if kind in {"flow_port", "ip_protocol"}:
        maximum = 65535 if kind == "flow_port" else 255
        if canonical_decimal(value, 0, maximum) is not None:
            return value
        raise ValueError(f"invalid typed {kind} value")
    if kind == "fortios_diagnostic_vdom":
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,30}", value):
            return value
        raise ValueError("invalid diagnostic VDOM")
    if kind == "fortiadc_virtual_server":
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", value):
            return value
        raise ValueError("invalid FortiADC virtual server name")
    if kind == "fortios_diagnostic_recipe":
        if value in fortiadc_log_recipes or value in _SLOT_RECIPES:
            return value
        raise ValueError("invalid diagnostic recipe")
    if kind == "diagnostic_http_url":
        match = re.fullmatch(r"http://([0-9.]{7,15})(?::([1-9][0-9]{0,4}))?((?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,63})+|/)",
                             value)
        if match is not None and len(value) <= 128:
            host, port = match.group(1), match.group(2)
            try:
                ip = ipaddress.IPv4Address(host)
            except ValueError:
                ip = None
            if (ip is not None and str(ip) == host and not ip.is_multicast and not ip.is_unspecified
                    and int(ip) != 4294967295 and (port is None or (port != "80" and int(port) <= 65535))):
                return value
        raise ValueError("invalid diagnostic HTTP endpoint")
    if kind == "fortiadc_health_check":
        if SAFE_FORTIADC_OBJECT.fullmatch(value):
            return value
        raise ValueError("invalid FortiADC health check name")
    if kind == "fortios_config_path":
        if len(value) <= 128 and re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_.+-]*(?: [A-Za-z0-9][A-Za-z0-9_.+-]*){0,31}", value):
            return value
        raise ValueError("invalid measured configuration path")
    canonicalizer = slots.INTERFACE_CANONICALIZERS.get(kind)
    if canonicalizer is not None:
        canonical = canonicalizer(value)
        if canonical is not None:
            return canonical
        raise ValueError(f"invalid typed {kind} value")
    if kind == "certificate_name" and value.casefold() in {"all", "any", "none", "detail", "details"}:
        raise ValueError("reserved certificate selector")
    pattern = _PATTERNS.get(kind)
    if pattern is not None and pattern.fullmatch(value):
        return value
    if pattern is not None:
        raise ValueError(f"invalid typed {kind} value")
    return None


def validate_recipes(platform: str, inventory: Mapping[str, tuple[str, ...]], fortiadc_log_recipes: Collection[str]) -> frozenset[str]:
    """Refuse an enrolled diagnostic recipe the platform lacks; `platform` is the normalized catalogue name.

    Returns the enrolled interface names that only a recipe takes, so no interface query has to accept them."""
    allowed = {"fortinet": FORTIOS_RECIPES, "fortiadc": frozenset(fortiadc_log_recipes) | FORTIADC_RECIPES}
    if not set(inventory.get("diagnostic_recipes", ())) <= allowed.get(platform, set()):
        raise ValueError("enrolled diagnostic recipe does not exist on this platform")
    if platform == "fortinet" and "sniffer" in inventory.get("diagnostic_recipes", ()):
        return frozenset({"any"})  # the FortiOS sniffer interface any, enrolled like an interface (firewall resources FP-06, verification)
    return frozenset()


def validate_fortiadc_only(platform: str, inventory: Mapping[str, tuple[str, ...]]) -> None:
    """Refuse enrolled HTTP endpoints, health checks and virtual servers on a platform other than FortiADC."""
    if (inventory.get("diagnostic_http_endpoints") or inventory.get("adc_health_checks")) and platform != "fortiadc":
        raise ValueError("enrolled diagnostic HTTP endpoints and health checks exist only on FortiADC")
    if inventory.get("diagnostic_virtual_servers") and platform != "fortiadc":
        raise ValueError("enrolled virtual servers exist only on FortiADC")


def validate_command(platform: str, inspected: str, *, fortinet_commands: Collection[str], fortiadc_commands: Collection[str],
                     top_prefix: str, top_snapshot: str) -> bool:
    """Check a catalogue command of a Fortinet platform; False when the platform is not one.

    inspected: the command after the generic whitespace, control character and shell metacharacter checks.
    The reviewed command sets and the fixed process snapshot come from the role (`commands.py` of this package)."""
    if platform == "fortinet":
        if inspected.startswith(top_prefix) and inspected != top_snapshot:
            raise RuntimeError("FortiOS process snapshot must be the fixed single-iteration form")
        if inspected not in fortinet_commands:
            raise RuntimeError("Fortinet query is outside the reviewed templates")
        return True
    if platform == "fortiadc":
        if inspected not in fortiadc_commands:
            raise RuntimeError("FortiADC query is outside the reviewed templates")
        return True
    return False


def validate_query_sequence(platform: str, query: SequenceQuery, *, fortiadc_summary: tuple[str, ...],
                            fortinet_sequences: Collection[tuple[str, ...]]) -> None:
    if platform == "fortiadc":
        if query.commands != fortiadc_summary or query.slots:
            raise RuntimeError("FortiADC command sequence is outside the reviewed shape")
    elif query.commands not in fortinet_sequences:
        raise RuntimeError("Fortinet command sequence is outside the reviewed shapes")
    if query.command != "; ".join(query.commands):
        raise RuntimeError("sequence display form must be the joined commands")


def render_bgp_prefix(prefix: str | None, canonical_prefix: Callable[[str], Any], *, platform: str = "fortinet",
                      query_name: str = "bgp_prefix_paths") -> str | None:
    """The prefix of a BGP path query as the device takes it: an enrolled network stays intact (canonical_prefix is
    the role's), an address is written canonically. None for another query or platform."""
    if platform != "fortinet" or query_name not in BGP_PREFIX_QUERIES:
        return None
    return str(canonical_prefix(prefix) if "/" in prefix else ipaddress.ip_address(prefix))


def render_read_sequence(
    catalog: Mapping[str, Mapping[str, Query]],
    platform: str,
    query_name: str,
    parameters: Mapping[str, str] | None,
    inventory: Mapping[str, tuple[str, ...]],
    *,
    render_slots: Callable[..., dict[str, str]],
    fortiadc_summary: tuple[str, ...],
    require_sequence: Callable[[tuple[str, ...]], Any],
) -> tuple[str, tuple[str, ...], dict[str, str]]:
    """Render a SequenceQuery into its exact commands and the filters the Helper applies to the output.

    render_slots(query, parameters, inventory) is the role's slot validation; require_sequence the reviewed shape check
    of a FortiOS sequence (`require_fortinet_sequence`)."""
    normalized = normalize_platform(platform)
    if not isinstance(query_name, str):
        raise ValueError("query name must be a string")
    if parameters is not None and (
        not isinstance(parameters, dict)
        or len(parameters) > 16
        or any(not isinstance(name, str) or not isinstance(value, str) for name, value in parameters.items())
    ):
        raise ValueError("query parameters must be a bounded string mapping")
    query = catalog[normalized].get(query_name)
    if not isinstance(query, SequenceQuery):
        raise ValueError(f"unknown read sequence for platform: {normalized}")
    rendered = render_slots(query, parameters, inventory)
    commands = tuple(command.format_map(rendered) for command in query.commands)
    if normalized == "fortiadc":
        if commands != fortiadc_summary:
            raise ValueError("FortiADC command sequence is outside the reviewed shape")
    else:
        require_sequence(commands)
    return normalized, commands, {name: rendered[name] for name in query.filter_slots if name in rendered}
