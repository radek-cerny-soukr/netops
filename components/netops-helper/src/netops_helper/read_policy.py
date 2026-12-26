"""Typed, inventory-bound templates for read-only troubleshooting queries."""

from __future__ import annotations

import ipaddress
import re
from string import Formatter
from typing import Mapping

from netops_core.platforms import HELPER_CATALOGS
from netops_core.read import policy as _policy, query as _query
from netops_core.read.policy import (LOG_SEVERITIES, LOOKUP_KINDS, MAX_SHOWN_PLATFORM,
                                     canonical_address as _canonical_address, check_log_range, normalize_platform)

from . import family_cisco_policy as _cisco, family_eos_policy as _eos, family_junos_policy as _junos, plugin_host
from .family_cisco_slots import _CISCO_CANONICALIZERS
from .family_eos_slots import _EOS_ETHERNET, _EOS_INTERFACE, _EOS_PHYSICAL, _EOS_PHYSICAL_OR_PC
from .family_junos_slots import _JUNOS_INTERFACE, _JUNOS_LACP, _JUNOS_LINE, _JUNOS_LOGICAL
from .query_catalog import READ_QUERIES
from .query_catalog.model import DEVICE_TYPES, LITERAL, Query, SequenceQuery, Slot
from .query_catalog.table_sources import CANDIDATES


PLATFORM_MAP = HELPER_CATALOGS
CATALOG_PLATFORM_FILTER = re.compile(r"(?:[A-Za-z0-9_.-]{0,64}|fabric engine)")


SAFE_INTERFACE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}")
SAFE_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}")
SAFE_SWITCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")

_ft = plugin_host.read_catalogue()
_xt = plugin_host.xt_layer("read.read_policy_extreme")
_lx = plugin_host.lx_layer("read.read_policy_linux")
_ru = plugin_host.ru_layer("read.read_policy_ruckus")
_DNS_NAME_KINDS = frozenset({"diagnostic_dns_name"}) | _eos.DNS_NAME_KINDS | _junos.DNS_NAME_KINDS
_DNS_NAME_PLATFORMS = _ft.platforms | _eos.DNS_NAME_PLATFORMS | _xt.DNS_NAME_PLATFORMS | _junos.DNS_NAME_PLATFORMS
_LOG_WINDOW_LIMITS = {**_eos.LOG_WINDOW_LIMITS, **_cisco.LOG_WINDOW_LIMITS}
_LOG_RANGE_QUERIES = _eos.LOG_RANGE_QUERIES | _xt.LOG_RANGE_QUERIES
_canonical_fortios_interface = _ft.interfaces["fortios_interface"]


def _canonical_decimal(value: str, minimum: int, maximum: int) -> int | None:
    if not value.isascii() or not value.isdecimal():
        return None
    number = int(value)
    if not minimum <= number <= maximum or str(number) != value:
        return None
    return number


_VENDOR_INTERFACE_CANONICALIZERS = {**_ft.interfaces, **_CISCO_CANONICALIZERS}


# The short and the full IOS name of one port are the same enrolled port (router ports r3): both sides are
# canonicalized by the slot's own validator; other kinds keep the exact comparison.
_CANONICAL_MEMBERSHIP_KINDS = frozenset({"cisco_ios_interface", "cisco_ios_physical_interface", "cisco_ios_switchport", "cisco_xe_switchport"})


def enrolled_interface(value: object, kind: str, listed: object) -> bool:
    if value in listed:
        return True
    if kind not in _CANONICAL_MEMBERSHIP_KINDS or not isinstance(value, str):
        return False
    canonicalize = _VENDOR_INTERFACE_CANONICALIZERS[kind]
    canonical = canonicalize(value)
    return canonical is not None and any(
        isinstance(item, str) and canonicalize(item) == canonical for item in listed
    )


FORTIOS_EXTENDER_SERIAL = _ft.extender_serial
SAFE_FORTIADC_OBJECT = _ft.safe_adc_object
_TOKEN_PATTERNS: Mapping[str, re.Pattern[str]] = {
    "acl_policy": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}"),
    "nxos_image_name": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,123}\.bin"),
    "nxos_acl_name": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}"),
    "interface": SAFE_INTERFACE,
    "service": SAFE_SERVICE,
    "switch": SAFE_SWITCH,
    "vlan_name": re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}"),
    "junos_vlan_name": re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}"),
    "c9800_ap_name": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"),
    "ruckus_wlan_name": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"),
    "wifi_mac_literal": re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}"),
    "extreme_physical_port": re.compile(
        r"[1-9][0-9]{0,2}(?:(?::[1-9][0-9]{0,2}){1,2}|"
        r"/[1-9][0-9]{0,2})?"
    ),
    "eos_interface": re.compile(_EOS_INTERFACE),
    "eos_physical_interface": re.compile(_EOS_PHYSICAL),
    "eos_lldp_interface": re.compile(_EOS_PHYSICAL),
    "eos_lacp_interface": re.compile(_EOS_ETHERNET),
    "eos_stp_interface": re.compile(_EOS_PHYSICAL_OR_PC),
    "eos_switchport_interface": re.compile(_EOS_PHYSICAL_OR_PC),
    "eos_ospf_interface": re.compile(_EOS_INTERFACE),
    "junos_interface": re.compile(_JUNOS_INTERFACE),
    "junos_physical_interface": re.compile(_JUNOS_LINE),
    "junos_logical_interface": re.compile(_JUNOS_LOGICAL),
    "junos_filter_interface": re.compile(_JUNOS_LOGICAL),
    "junos_firewall_filter": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}"),
    "junos_security_zone": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,62}"),
    "junos_lacp_interface": re.compile(_JUNOS_LACP),
}

_KIND_INVENTORY = {
    "acl_policy": None, "nxos_acl_name": None, "nxos_image_name": None, "diagnostic_dns_name": None,
    "eos_dns_name": "diagnostic_names", "junos_dns_name": "diagnostic_names",
    "junos_log_time": LITERAL, "junos_log_severity": LITERAL,
    "fabric_engine_port": "interfaces", "fabric_engine_vrf": "vrfs",
    "fabric_engine_vlan": None, "fabric_engine_mlt": None,
    "fabric_engine_account": None, "fabric_engine_syslog_host": None,
    "vlan_id": None, "vpc_id": None, "etherchannel_group_id": None, "mac_literal": None, "ip_literal": None,
    "ipv4_neighbor": None, "ipv6_neighbor": None,
    "route_map": "route_maps", "vrf": "vrfs", "vr": "virtual_routers", "routing_instance": "routing_instances",
    "interface": "interfaces",
    "service": "services",
    "switch": "switches",
    "vlan_name": "vlans",
    "junos_vlan_name": "vlans",
    "managed_switch_serial": "managed_switches",
    "managed_switch_port": "managed_switch_ports",
    "managed_switch_trunk": "managed_switch_trunks",
    "c9800_ap_name": None,
    "certificate_name": "certificates",
    "fortios_address_object": "firewall_addresses",
    "fortios_station_mac": "wireless_clients",
    "fortios_wtp_id": "wtp_ids",
    "ruckus_wlan_name": "wlan_names",
    "wifi_log_lines": LITERAL,
    "eos_log_minutes": None, "nxos_log_count": None, "log_severity": None, "log_date": None, "log_time": None,
    "exos_log_source": None, "exos_log_severity": None,
    "wifi_mac_literal": LITERAL,
    "flow_port": "flow_ports",
    "ip_protocol": "ip_protocols",
    "fortios_policy_type": "policy_types",
    "fortios_nat_pool": "nat_pools",
    "fortios_extender_serial": LITERAL,
    "fortios_extender_modem": LITERAL,
    "fortios_sdwan_health_check": "sdwan_health_checks",
    "fortios_link_monitor": "link_monitors",
    "fortios_ipsec_tunnel": "ipsec_tunnels",
    "fortios_sdwan_member": "sdwan_members",
    "fortios_sdwan_rule": "sdwan_rules",
    "fortiadc_member_id": None,
    "fortiadc_vdom": "adc_vdoms",
    "fortiadc_virtual_server": "adc_virtual_servers",
    "address": "addresses",
    "ipv4_address": "addresses",
    "ipv6_address": "addresses",
    "ipv4_lookup": "addresses",
    "ipv6_lookup": "addresses",
    "lookup_prefix": "lookup_prefixes", "ipv4_prefix": "lookup_prefixes",
    **{
        kind: "interfaces"
        for kind in _TOKEN_PATTERNS
        if kind.startswith(("extreme_", "eos_")) or kind in {
            "junos_interface", "junos_physical_interface", "junos_logical_interface",
            "junos_filter_interface", "junos_lacp_interface",
        }
    },
    "junos_firewall_filter": "firewall_filters",
    "junos_security_zone": "security_zones",
    **{kind: "interfaces" for kind in _VENDOR_INTERFACE_CANONICALIZERS},
}
_INVENTORY_KINDS = {
    "route_maps": "route_map", "vrfs": "vrf", "virtual_routers": "vr", "routing_instances": "routing_instance",
    "interfaces": "interface",
    "services": "service",
    "addresses": "address",
    "lookup_prefixes": "lookup_prefix",
    "switches": "switch",
    "vlans": "vlan_name",
    "managed_switches": "managed_switch_serial",
    "managed_switch_ports": "managed_switch_port",
    "managed_switch_trunks": "managed_switch_trunk",
    "managed_switch_trunk_bindings": "managed_switch_trunk_binding",
    "certificates": "certificate_name",
    "firewall_addresses": "fortios_address_object",
    "wireless_clients": "fortios_station_mac",
    "wtp_ids": "fortios_wtp_id",
    "wlan_names": "ruckus_wlan_name",
    "flow_ports": "flow_port",
    "firewall_filters": "junos_firewall_filter",
    "security_zones": "junos_security_zone",
    "ip_protocols": "ip_protocol",
    "policy_types": "fortios_policy_type",
    "nat_pools": "fortios_nat_pool",
    "sdwan_health_checks": "fortios_sdwan_health_check",
    "link_monitors": "fortios_link_monitor",
    "ipsec_tunnels": "fortios_ipsec_tunnel",
    "sdwan_members": "fortios_sdwan_member",
    "sdwan_rules": "fortios_sdwan_rule",
    "schema_paths": "fortios_config_path",
    "diagnostic_recipes": "fortios_diagnostic_recipe",
    "diagnostic_vdoms": "fortios_diagnostic_vdom",
    "diagnostic_names": "diagnostic_dns_name",
    "diagnostic_http_endpoints": "diagnostic_http_url",
    "adc_health_checks": "fortiadc_health_check",
    "diagnostic_virtual_servers": "fortiadc_virtual_server",
    "config_access": "config_permission",
    "adc_vdoms": "fortiadc_vdom",
    "adc_virtual_servers": "fortiadc_virtual_server",
}

_EXPECTED_PLATFORMS = frozenset(PLATFORM_MAP.values())
_FORBIDDEN_SHOW_SECOND = re.compile(
    r"(?:run(?:ning-config)?|start(?:up-config)?|full-configuration|"
    r"conf(?:ig(?:uration)?)?|tech(?:-support)?|file|key-chain|"
    r"log(?:ging|s)?|debug(?:ging)?|support|capture|bash|shell)",
    re.IGNORECASE,
)
# IOS and IOS XE display the device buffer. NX-OS accepts a bounded count.
# Client-side NX-OS filters do not change the CLI template.
_NETWORK_LOG_COMMANDS = {
    "cisco_ios": frozenset({"show logging"}),
    "cisco_xe": frozenset({"show logging"}),
    "cisco_nxos": frozenset({"show logging last 200", "show logging last {count}", "show logging info"}),
    "arista_eos": frozenset({
        "show logging 200",
        # eos health: only typed slots (bounded minutes, calendar date/time, severity keyword) reach the device.
        "show logging last {minutes} minutes threshold {severity}",
        "show logging time-range {begin_date} {begin_time} {end_date} {end_time} threshold {severity}",
    }),
}
_QUERY_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SLOT_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SHELL_METACHARACTERS = frozenset({
    ";",
    "&",
    "|",
    chr(96),
    "$",
    ">",
    "<",
    chr(92),
    chr(34),
    chr(39),
    "*",
    "?",
    "[",
    "]",
    "(",
    ")",
    "!",
    "#",
    "~",
})


def require_fortinet_sequence(commands: object) -> tuple[str, ...]:
    """Final sequence check retained for the engine."""
    return plugin_host.plugin_call("read.commands.require_fortinet_sequence", "fortinet", {"commands": commands})


def canonical_prefix(value: object, version: int | None = None):
    """Return a canonical CIDR network; refuse /0, multicast, unspecified and limited broadcast."""
    if not isinstance(value, str) or value.count("/") != 1 or "%" in value:
        raise ValueError("invalid typed lookup prefix")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError("invalid typed lookup prefix") from exc
    if str(network) != value or network.prefixlen == 0 or (version is not None and network.version != version):
        raise ValueError("invalid typed lookup prefix")
    address = network.network_address
    if address.is_multicast or address.is_unspecified or (network.version == 4 and int(address) == 4294967295):
        raise ValueError("invalid typed lookup prefix")
    return network


def enrolled_lookup(value: object, version: int, inventory: Mapping[str, tuple[str, ...]]):
    """Return the network of an enrolled address (as /32 or /128) or of a prefix inside an enrolled lookup prefix."""
    if not isinstance(value, str):
        raise ValueError("invalid typed lookup value")
    if "/" not in value:
        kind = "ipv4_address" if version == 4 else "ipv6_address"
        address = _canonical_address(value, kind)
        if value not in inventory.get("addresses", ()):
            raise ValueError("lookup value is not enrolled in target inventory")
        return ipaddress.ip_network(address)
    network = canonical_prefix(value, version)
    for enrolled in inventory.get("lookup_prefixes", ()):
        try:
            outer = canonical_prefix(enrolled, version)
        except ValueError:
            continue
        if network.subnet_of(outer):
            return network
    raise ValueError("lookup value is not enrolled in target inventory")


def _validate_slot(value: str, kind: str, *, lookup_only: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid typed {kind} value")
    if kind in {"lookup_prefix", "ipv4_prefix"}:
        canonical_prefix(value, 4 if kind == "ipv4_prefix" else None)
        return value
    if kind in LOOKUP_KINDS:
        if "/" in value:
            canonical_prefix(value, LOOKUP_KINDS[kind])
            return value
        return _canonical_address(value, "ipv4_address" if kind == "ipv4_lookup" else "ipv6_address")
    validated = _xt.validate_slot(value, kind)
    if validated is not None:
        return validated
    if kind == "etherchannel_group_id":
        if len(value) <= 3 and _canonical_decimal(value, 1, 128) is not None:
            return value
        raise ValueError("invalid typed etherchannel_group_id value")
    validated = _cisco.validate_slot(value, kind, lookup_only=lookup_only)
    if validated is not None:
        return validated
    validated = _ft.validate_slot(value, kind, fortiadc_log_recipes=_ft.adc_log_recipes)
    if validated is not None:
        return validated
    if kind in LOG_WINDOW_KINDS:
        if _valid_log_window_value(value, kind):
            return value
        raise ValueError(f"invalid typed {kind} value")
    if kind == "config_permission":
        if value in {"read", "compare"}:
            return value
        raise ValueError("invalid configuration permission")
    if kind in _DNS_NAME_KINDS:
        if len(value) <= 253 and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", value):
            return value
        raise ValueError("invalid diagnostic DNS name")
    validated = _junos.validate_slot(value, kind)
    if validated is not None:
        return validated
    if kind in {"ipv4_neighbor", "ipv6_neighbor"}:
        return _canonical_address(value, kind.replace("neighbor", "address"))
    if kind in {"address", "ipv4_address", "ipv6_address"}:
        return _canonical_address(value, kind)
    canonicalizer = _VENDOR_INTERFACE_CANONICALIZERS.get(kind)
    if canonicalizer is not None:
        canonical = canonicalizer(value)
        if canonical is not None:
            return canonical
        raise ValueError(f"invalid typed {kind} value")
    if kind == "acl_policy" and value.casefold() in {"all", "any", "none", "detail", "dynamic", "profile", "rule"}:
        raise ValueError("reserved policy selector")
    for rules in (_cisco, _ru, _junos, _eos):
        rules.refuse_reserved(value, kind)
    if kind == "vlan_name" and value.casefold() in {
        "all", "any", "none", "detail", "ipv4", "ipv6", "tag", "ports",
        "virtual-router", "statistics",
    }:
        raise ValueError("reserved VLAN selector")
    pattern = _TOKEN_PATTERNS.get(kind)
    if pattern is not None and pattern.fullmatch(value):
        return value
    raise ValueError(f"invalid typed {kind} value")


def validate_inventory_item(category: str, value: str) -> str:
    if not isinstance(category, str) or category not in _INVENTORY_KINDS:
        raise ValueError("unknown inventory category")
    if not isinstance(value, str):
        raise ValueError("inventory value must be a string")
    return _validate_slot(value, _INVENTORY_KINDS[category])


def validate_query_inventory(
    platform: str | None,
    query_names: tuple[str, ...],
    inventory: Mapping[str, tuple[str, ...]],
) -> None:
    """Reject enrolled interfaces unusable by every enabled interface query and recipes the platform lacks."""
    if platform is None:
        return
    normalized = normalize_platform(platform)
    recipe_interfaces = _ft.validate_recipes(normalized, inventory, _ft.adc_log_recipes)
    if inventory.get("diagnostic_names") and normalized not in _DNS_NAME_PLATFORMS:
        raise ValueError("enrolled diagnostic DNS names exist only on FortiADC, FortiOS, EOS, Extreme Switch Engine (EXOS) and Junos")
    _ft.validate_fortiadc_only(normalized, inventory)
    _xt.validate_inventory(normalized, inventory)
    interface_kinds = {
        slot.kind
        for query_name in query_names
        for slot in read_query_definition(normalized, query_name).slots.values()
        if slot.inventory == "interfaces"
    }
    if not interface_kinds:
        return
    for value in inventory.get("interfaces", ()):
        if value in recipe_interfaces:
            continue
        for kind in interface_kinds:
            try:
                _validate_slot(value, kind)
            except ValueError:
                continue
            break
        else:
            raise ValueError(
                "enrolled interface is invalid for every enabled interface query"
            )


def _validate_query_command(platform: str, command: object) -> None:
    if not isinstance(command, str) or not command:
        raise RuntimeError("query command must be a non-empty string")
    if command != command.strip() or "  " in command:
        raise RuntimeError("query command whitespace is not canonical")
    if any(ord(character) < 32 or ord(character) == 127 for character in command):
        raise RuntimeError("query command contains a control character")

    if any(rules.fixed_command(platform, command) for rules in (_ru, _xt, _eos, _lx)):
        return
    inspected = _junos.inspected_command(platform, command)
    if inspected is None:
        return
    if _SHELL_METACHARACTERS.intersection(inspected):
        raise RuntimeError("query command contains a shell metacharacter")

    if _ft.validate_command(platform, inspected):
        return

    if any(rules.reviewed_command(platform, inspected) for rules in (_cisco, _xt, _eos, _junos, _ru)):
        return
    words = inspected.split(" ")
    if len(words) < 2 or words[0] != "show":
        raise RuntimeError("network query must use the exact show prefix")
    if _xt.reviewed_show(platform, inspected):
        return
    if inspected in _NETWORK_LOG_COMMANDS.get(platform, ()):
        return
    if _cisco.reviewed_show(platform, inspected):
        return
    if _FORBIDDEN_SHOW_SECOND.fullmatch(words[1]) or (
        len(words) >= 3
        and [word.casefold() for word in words[1:3]] == ["key", "chain"]
    ):
        raise RuntimeError("network query uses a forbidden show family")


_validate_query_sequence = _ft.validate_query_sequence


def _validate_query_catalogs(
    catalogs: Mapping[str, Mapping[str, Query]],
) -> None:
    for platform, queries in catalogs.items():
        if platform not in _EXPECTED_PLATFORMS:
            raise RuntimeError("query catalogue contains an unknown platform")
        if not isinstance(queries, Mapping) or not queries:
            raise RuntimeError("query catalogue must be a non-empty mapping")
        for name, query in queries.items():
            if not isinstance(name, str) or not _QUERY_NAME.fullmatch(name):
                raise RuntimeError("query name is not canonical")
            if not isinstance(query, Query):
                raise RuntimeError("query catalogue contains an invalid query")
            if (
                not isinstance(query.description, str)
                or not query.description
                or query.description != query.description.strip()
            ):
                raise RuntimeError("query description must be non-empty and canonical")
            if type(query.high_volume) is not bool:
                raise RuntimeError("query high_volume must be a boolean")
            prompt_allowed = platform in _ft.platforms or _cisco.prompt_allowed(platform, name, query)
            if type(query.pty) is not bool or (query.pty and not prompt_allowed):
                raise RuntimeError("query pty is reserved for reviewed prompt-read platforms")
            if type(query.empty_allowed) is not bool:
                raise RuntimeError("query empty_allowed must be a boolean")
            if query.group is not None and query.group not in DEVICE_TYPES:
                raise RuntimeError("query group must be a device type or absent")
            _ru.validate_query(platform, query)
            if len(query.slots) > 16:
                raise RuntimeError("query declares too many parameters")
            if not isinstance(query.optional_slots, frozenset) or not query.optional_slots <= set(query.slots):
                raise RuntimeError("query optional parameters must be declared parameters")
            sequence = isinstance(query, SequenceQuery)
            if sequence and (platform not in _ft.platforms or query.pty):
                raise RuntimeError("command sequences are reserved for reviewed Fortinet queries")
            filter_only = query.filter_slots
            required_filters = not sequence and (_junos.required_log_filters(platform, query)
                                                 or _cisco.required_log_filters(platform, name, query))
            if not required_filters and not filter_only <= query.optional_slots:
                raise RuntimeError("output filter parameters must be optional")
            if not sequence and filter_only and not (
                _eos.log_interface_filter(platform, name, query) or _xt.log_interface_filter(platform, name, query)
                or required_filters or _cisco.reviewed_log_filters(platform, name, query)
            ):
                raise RuntimeError("single-command output filters are reserved for reviewed log queries")
            for slot_name, slot in query.slots.items():
                if (
                    not isinstance(slot_name, str)
                    or not _SLOT_NAME.fullmatch(slot_name)
                    or not isinstance(slot, Slot)
                    or slot.kind not in _KIND_INVENTORY
                    or _KIND_INVENTORY[slot.kind] != slot.inventory
                    or type(slot.lookup_only) is not bool
                    or (slot.lookup_only and (slot.kind != "ip_literal" or not query.command.startswith("show ")))
                ):
                    raise RuntimeError("query declares an invalid typed parameter")

            if sequence:
                _validate_query_sequence(platform, query)
            else:
                _validate_query_command(platform, query.command)
                for slot_name in query.optional_slots - filter_only:
                    tail = " {" + slot_name + "}"
                    if not query.command.endswith(tail) or query.command.count("{" + slot_name + "}") != 1:
                        raise RuntimeError("optional parameter must be the trailing template field")
                    _validate_query_command(platform, query.command.removesuffix(tail))
            fields: list[str] = []
            templates = query.commands if sequence else (query.command,)
            try:
                for _, field, format_spec, conversion in (
                    part for template in templates for part in Formatter().parse(template)
                ):
                    if field is None:
                        continue
                    if (
                        not _SLOT_NAME.fullmatch(field)
                        or format_spec
                        or conversion
                    ):
                        raise RuntimeError("query template field is not canonical")
                    fields.append(field)
            except ValueError as exc:
                raise RuntimeError("query template is invalid") from exc
            if (
                len(fields) != len(set(fields))
                or set(fields) | filter_only != set(query.slots)
                or set(fields) & filter_only
            ):
                raise RuntimeError("query template and slot declaration differ")


if set(READ_QUERIES) != _EXPECTED_PLATFORMS:
    raise RuntimeError("canonical query platforms do not match the reviewed set")
_validate_query_catalogs(READ_QUERIES)


LOG_WINDOW_KINDS = frozenset({
    "eos_log_minutes", "nxos_log_count", "log_severity", "log_date", "log_time", "exos_log_source", "exos_log_severity",
})


def _valid_log_window_value(value: str, kind: str) -> bool:
    """Validate typed log source, severity, minutes, date or time selectors."""
    if kind in _LOG_WINDOW_LIMITS:
        return len(value) <= 4 and _canonical_decimal(value, 1, _LOG_WINDOW_LIMITS[kind]) is not None
    if kind == "log_severity":
        return value in LOG_SEVERITIES
    valid = _xt.valid_log_value(value, kind)
    if valid is not None:
        return valid
    pattern = r"20[0-9]{2}-[01][0-9]-[0-3][0-9]" if kind == "log_date" else r"[0-2][0-9]:[0-5][0-9]:[0-5][0-9]"
    if not re.fullmatch(pattern, value):
        return False
    from datetime import datetime
    try:
        datetime.strptime(value, "%Y-%m-%d" if kind == "log_date" else "%H:%M:%S")
    except ValueError:
        return False
    return True


def render_read_query(
    platform: str,
    query_name: str,
    parameters: Mapping[str, str] | None,
    inventory: Mapping[str, tuple[str, ...]],
) -> tuple[str, str]:
    normalized = normalize_platform(platform)
    if not isinstance(query_name, str):
        raise ValueError("query name must be a string")
    if parameters is not None and (
        not isinstance(parameters, dict)
        or len(parameters) > 16
        or any(
            not isinstance(name, str) or not isinstance(value, str)
            for name, value in parameters.items()
        )
    ):
        raise ValueError("query parameters must be a bounded string mapping")
    # Internal identity aliases are not enrolled/renderable public queries.
    query = read_query_definition(normalized, query_name)
    if query is None:
        raise ValueError(f"unknown read query for platform: {normalized}")
    if isinstance(query, SequenceQuery):
        raise ValueError("query is a command sequence; use render_read_sequence")
    rendered = _render_slots(query, parameters, inventory)
    prefix = _ft.render_bgp_prefix((parameters or {}).get("prefix"), canonical_prefix, platform=normalized, query_name=query_name)
    if prefix is not None:
        rendered["prefix"] = prefix
    if (normalized, query_name) in _LOG_RANGE_QUERIES:
        check_log_range(rendered)
    for rules in (_cisco, _xt, _junos):
        rules.render(normalized, query_name, rendered)
    command = query.command
    for name in query.optional_slots - query.filter_slots:
        if name not in rendered:
            command = command.removesuffix(" {" + name + "}")
    return normalized, command.format_map(rendered)


def _render_slots(
    query: Query,
    parameters: Mapping[str, str] | None,
    inventory: Mapping[str, tuple[str, ...]],
) -> dict[str, str]:
    supplied = dict(parameters or {})
    required = set(query.slots) - query.optional_slots
    if not required <= set(supplied) <= set(query.slots):
        raise ValueError(f"query parameters must be exactly: {sorted(required)}"
                         + (f" plus optionally {sorted(query.optional_slots)}" if query.optional_slots else ""))
    rendered: dict[str, str] = {}
    for name, supplied_value in supplied.items():
        slot = query.slots[name]
        value = _validate_slot(supplied_value, slot.kind, lookup_only=slot.lookup_only)
        if slot.kind in LOOKUP_KINDS:
            try:
                network = enrolled_lookup(value, LOOKUP_KINDS[slot.kind], inventory)
            except ValueError:
                raise ValueError(f"{name} is not enrolled in target inventory") from None
            rendered[name] = str(network.network_address)
            continue
        if slot.inventory not in (None, LITERAL) and not enrolled_interface(
                supplied_value, slot.kind, inventory.get(slot.inventory, ())):
            raise ValueError(f"{name} is not enrolled in target inventory")
        rendered[name] = _junos.rendered_slot(value, slot.kind)
    return rendered


def render_read_sequence(
    platform: str,
    query_name: str,
    parameters: Mapping[str, str] | None,
    inventory: Mapping[str, tuple[str, ...]],
) -> tuple[str, tuple[str, ...], dict[str, str]]:
    """Render a SequenceQuery into its exact commands and the filters the Helper applies to the output."""
    return plugin_host.plugin_call("policy.render_read_sequence", "fortinet", dict(
        catalog=READ_QUERIES, platform=platform, query_name=query_name, parameters=parameters,
        inventory=inventory, render_slots=_render_slots))


def is_read_sequence(platform: str, query_name: str) -> bool:
    return _policy.is_read_sequence(READ_QUERIES, platform, query_name)


def overview_read_cost(platform: str, query: str, parameters: dict, read_inventory: Mapping) -> int:
    return _policy.overview_read_cost(READ_QUERIES, platform, query, parameters, read_inventory,
                                      render_sequence=render_read_sequence, render_query=render_read_query)


def is_private_table_query(platform, name):
    return _query.is_private_table_query(platform, name, CANDIDATES)


def _private_definition(platform, name):
    from .tables import private_query_definition
    return private_query_definition(platform, name)


def read_query_definition(platform, name, *, catalogue=None):
    public = READ_QUERIES if catalogue is None else catalogue
    return _policy.read_query_definition(public, CANDIDATES, _private_definition, platform, name)


def public_query_catalog() -> dict[str, dict[str, list[str]]]:
    return _policy.public_query_catalog(READ_QUERIES, CANDIDATES)


def public_query_metadata() -> dict[str, dict[str, dict[str, object]]]:
    return _policy.public_query_metadata(READ_QUERIES, CANDIDATES)
