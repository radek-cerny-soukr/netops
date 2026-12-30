"""Argument options of the Fortinet proxy tools: the FortiOS and FortiADC part of `Proxy._validate_tool_arguments`.

Pure functions. They check what the family adds to the common validation (`netops_core.read.argument_checks`):
`triage_flow`, `triage_vpn`, `triage_slb`, `schema_read`, `fortios_diagnostics` and the Wi-Fi and policy reads, and the
FortiOS and FortiADC branch of `config_read`. The role keeps the inventory and the slot rules and passes them in
`OptionRules`; it calls `validate` in the place of the family checks and `config_branch` in the place of the platform
branch of the configuration tools. Every refusal is a `netops_core.tools.PlanArgumentError(field, hint)`; the role
turns it into its own answer. Behaviour, including the original refusals, is that of the Helper proxy 1.0.23.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import re
from typing import Any

from netops_core.read.proxy_contract import ARGUMENT_HINTS
from netops_core.tools import PlanArgumentError, check_limits

from . import adc_monitoring, fortiadc_diagnostics, fortios_diagnostics, triage_flow, wifi_rest

TOOLS = frozenset({"triage_flow", "triage_vpn", "triage_slb", "schema_read", "fortios_diagnostics", "wifi_clients",
                   "wifi_aps_live", "wifi_rogue", "wifi_triage", "firewall_policy_hits"})
# fortios_diagnostics checks timeout, count and max_bytes against the bounds of its recipe.
CUSTOM_LIMIT_TOOLS = frozenset({"fortios_diagnostics"})
PAGED_READS = frozenset({"wifi_clients", "wifi_aps_live", "wifi_rogue", "firewall_policy_hits"})
CONFIG_PLATFORMS = ("fortios", "fortinet", "fortiadc")
_TUNNEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,34}")
_VDOM = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,30}")
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
_ADC_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
_SCHEMA_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*(?: [A-Za-z0-9][A-Za-z0-9_.+-]*){0,31}")
_ADC_RECIPES = ("ping", "traceroute", "nslookup", "http_probe", "health_check_verify")
_FORTIOS_RECIPES = ("ping", "traceroute", "sniffer", "sessions", "flow", "nslookup", "http_probe",
                    "health_check_verify", "logs")


class RedactionProfileRemoved(PlanArgumentError):
    """config_read redaction minimal on FortiOS: the role answers with its own removed-profile refusal."""


@dataclass(frozen=True)
class OptionRules:
    """What the role gives the Fortinet checks.

    valid: (value, kind) -> bool, the typed inventory value check of the role.
    inventory_item: (category, value) -> value, raises ValueError for a refused value.
    canonical_interface: FortiOS interface name -> canonical name, or None.
    fortiadc_interface: FortiADC interface name -> canonical name.
    probe_target_kind, diagnostic_filter_valid: the ping target and the session filter checks.
    validate_speedtest: the speedtest check (the diagnostics mixin of the role binds it).
    read_command: (platform, section, include_all, include_defaults) -> command, raises ValueError.
    filter_arguments: the configuration filter check, raises ValueError.
    """

    valid: Callable[[object, str], bool]
    inventory_item: Callable[[str, object], object]
    canonical_interface: Callable[[str], str | None]
    fortiadc_interface: Callable[[str], str]
    probe_target_kind: Callable[[object], object]
    diagnostic_filter_valid: Callable[[object, object], bool]
    validate_speedtest: Callable[..., Any]
    read_command: Callable[[str, str, bool, bool], str]
    filter_arguments: Callable[..., None]


def _refuse(field: str, hint: str | None = None) -> PlanArgumentError:
    return PlanArgumentError(field, hint)


def _limits(arguments: dict[str, Any], limits) -> None:
    """The bounds of one fortios_diagnostics recipe: (name, default, minimum, maximum) per numeric field."""
    recipe = arguments["recipe"]
    for name, default, low, high in limits:
        value = arguments.get(name, default)
        if type(value) is not int or not low <= value <= high:
            bound = "is %d" % low if low == high else "is a whole number from %d to %d" % (low, high)
            raise _refuse(name, "%s %s for recipe %s" % (name, bound, recipe))


def _named(rules: OptionRules, category: str, value: object) -> bool:
    try:
        return rules.inventory_item(category, value) == value
    except ValueError:
        return False


def validate(tool: str, normalized: dict[str, Any], rules: OptionRules) -> dict[str, Any] | None:
    """The Fortinet checks of one tool in the order of the original; None for a tool of another family."""
    if tool not in TOOLS:
        return None
    if tool == "triage_flow":
        interface = normalized.get("interface")
        if interface is not None and not rules.valid(interface, "interface"):
            raise _refuse("interface")
        try:
            triage_flow.validate(normalized["src"], normalized["dst"], normalized["port"], normalized["proto"],
                                 normalized.get("source_port"))
        except ValueError:
            raise _refuse('src/dst/port/proto/source_port', 'Provide canonical IPv4 src/dst, port 1..65535, proto tcp, udp or icmp and, for tcp or udp, an optional source_port 1..65535 (omit it when unknown)') from None
    if tool == "triage_vpn" and (not isinstance(normalized["tunnel"], str)
                                 or not _TUNNEL.fullmatch(normalized["tunnel"])):
        raise _refuse('tunnel', 'tunnel is 1 to 35 letters, digits or _.- and starts with a letter or digit')
    if tool in PAGED_READS:
        check_limits(normalized, (("limit", 100, 1, 500), ("offset", 0, 0, 8_000_000), ("max_bytes", 16_000, 1_000, 48_000)))
    if tool == "firewall_policy_hits" and type(normalized.get("unused_only", False)) is not bool:
        raise _refuse("unused_only", "unused_only must be true or false")
    if tool in {"wifi_aps_live", "wifi_triage"} and type(normalized.get("summary", False)) is not bool:
        raise _refuse("summary", "summary must be true or false")
    if tool == "wifi_rogue":
        _wifi_rogue(normalized)
    if tool == "wifi_clients":
        _wifi_clients(normalized, rules)
    if tool == "wifi_triage":
        _wifi_triage(normalized, rules)
    if tool == "fortios_diagnostics":
        return _diagnostics(normalized, rules)
    if tool == "triage_slb":
        for name, category in (("virtual_server", "adc_virtual_servers"), ("vdom", "adc_vdoms")):
            if not _named(rules, category, normalized.get(name, "root")):
                raise _refuse(name, name + " must be a documented enrolled FortiADC object name")
    if tool == "schema_read":
        _schema_read(normalized)
    return None


def _wifi_rogue(normalized: dict[str, Any]) -> None:
    try:
        wifi_rest.checked_filters(ap=normalized.get("ap"), mac=normalized.get("mac"))
    except ValueError:
        raise _refuse('ap/mac', 'AP must be 1..128 bytes of printable text; MAC must be lower-case aa:bb:cc:dd:ee:ff') from None
    if type(normalized.get("full", False)) is not bool:
        raise _refuse('full', 'full must be true or false')
    try:
        wifi_rest.checked_rogue_filters(normalized.get("limit", 100), normalized.get("min_signal"))
    except ValueError:
        limit = normalized.get("limit", 100)
        raise _refuse("limit" if type(limit) is not int or not 1 <= limit <= 500 else "min_signal",
                      "limit: 1..500; min_signal: -150..0 dBm") from None


def _wifi_clients(normalized: dict[str, Any], rules: OptionRules) -> None:
    try:
        wifi_rest.checked_filters(normalized.get("ssid"), normalized.get("ap"), normalized.get("mac"),
                                  normalized.get("name"))
    except ValueError:
        mac = normalized.get("mac")
        bad_mac = mac is not None and not rules.valid(mac, "wifi_mac_literal")
        field = "mac" if bad_mac else "ssid"
        if not bad_mac:
            for candidate in ("ssid", "ap", "name"):
                try:
                    wifi_rest.checked_filters(**{candidate: normalized.get(candidate)})
                except ValueError:
                    field = candidate
                    break
        hint = "MAC must use lower-case aa:bb:cc:dd:ee:ff" if bad_mac else "SSID/AP/name must be 1..128 bytes of printable text"
        raise _refuse(field, hint) from None


def _wifi_triage(normalized: dict[str, Any], rules: OptionRules) -> None:
    check_limits(normalized, (("history_limit", 100, 1, 500), ("history_offset", 0, 0, 8_000_000)))
    mac, ip, name = normalized.get("mac"), normalized.get("ip"), normalized.get("name")
    try:
        wifi_rest.checked_filters(name=name)
    except ValueError:
        raise _refuse("name", "name must be bounded printable text") from None
    if sum(value is not None for value in (mac, ip, name)) != 1:
        raise _refuse("mac/ip/name", "Provide exactly one of mac/ip/name")
    if mac is not None and not rules.valid(mac, "wifi_mac_literal"):
        raise _refuse("mac", "MAC must use lower-case aa:bb:cc:dd:ee:ff")
    if ip is not None and not rules.valid(ip, "ipv4_address"):
        raise _refuse("ip", "Provide one canonical IPv4 address")


def _schema_read(normalized: dict[str, Any]) -> None:
    path = normalized["path"]
    if not isinstance(path, str) or len(path) > 128 or not _SCHEMA_PATH.fullmatch(path):
        raise _refuse('path', 'path contains at most 32 schema words using letters, digits and _.+-; total length at most 128')
    if normalized.get("view", "show") not in ("show", "get"):
        raise _refuse('view', 'view must be show or get')
    vdom = normalized.get("vdom")
    if vdom is not None and (not isinstance(vdom, str) or not vdom or len(vdom.encode("utf-8")) > 128
                             or not vdom.isprintable()):
        raise _refuse('vdom', 'vdom is null or 1..128 bytes of printable text')
    owners = normalized.get("owners")
    if owners is not None and (not isinstance(owners, list) or len(owners) > 64
                               or any(not isinstance(k, str) or not k or len(k.encode("utf-8")) > 128
                                      or not k.isprintable() for k in owners)):
        raise _refuse('owners', 'owners is null or a list of at most 64 nonempty printable names of at most 128 bytes each')


def _diagnostics(normalized: dict[str, Any], rules: OptionRules) -> dict[str, Any]:
    recipe = normalized["recipe"]
    if normalized.get("real_server") is not None and recipe not in fortiadc_diagnostics.STATE_RECIPES:
        raise _refuse("real_server", fortiadc_diagnostics.REAL_SERVER_HINT)
    if recipe == fortios_diagnostics.SPEEDTEST:
        forbidden = {"vdom", "health_check", "source_port", "protocol", "since", "until", "start_line",
                     "log_category", "log_subtype", "log_action", "policy_id", "sniffer_filter"}
        if any(normalized.get(name) is not None for name in forbidden):
            raise _refuse("recipe", "speedtest accepts a source address and destination port")
        try:
            rules.validate_speedtest(
                normalized["address"], normalized["interface"], normalized.get("source_address"),
                normalized.get("destination_port"), normalized.get("count", 3),
                normalized.get("timeout", 10), normalized.get("max_bytes", 16000))
        except ValueError as error:
            raise _refuse("address/interface/source_address/destination_port/count/timeout/max_bytes",
                          str(error)) from None
        return normalized
    if recipe in fortiadc_diagnostics.RECIPES:
        return _adc_logs(normalized, rules)
    if normalized.get("start_line") is not None:
        raise _refuse('start_line', 'start_line applies only to the FortiADC log recipes')
    if recipe in adc_monitoring.RECIPES:
        if (normalized["address"] != "" or normalized["interface"] != ""
                or any(normalized.get(name) is not None for name in
                       ("vdom", "since", "until", "health_check", "source_address",
                        "source_port", "destination_port", "protocol"))):
            raise _refuse('recipe', 'FortiADC monitoring reads require empty address/interface and no filters')
        read_timeout = adc_monitoring.NTP_TIMEOUT if recipe == "ntp_status" else 10
        _limits(normalized, (("count", 3, 3, 3), ("timeout", read_timeout, 1, read_timeout),
                             ("max_bytes", 16000, 1000, 16384)))
        return normalized
    if recipe == fortiadc_diagnostics.PACKET_CAPTURE:
        return _adc_capture(normalized, rules)
    if recipe in fortiadc_diagnostics.STATE_RECIPES:
        return _adc_state(normalized)
    if recipe not in _FORTIOS_RECIPES:
        raise _refuse('recipe', 'Use a diagnostic recipe listed in the tool schema')
    return _fortios_recipe(normalized, rules)


def _adc_logs(normalized: dict[str, Any], rules: OptionRules) -> dict[str, Any]:
    if any(normalized.get(name) is not None for name in
           ("vdom", "health_check", "source_port", "destination_port", "protocol")):
        raise _refuse('recipe', 'FortiADC logs do not accept VDOM, health checks or port/protocol filters')
    _limits(normalized, (("count", 3, 1, 20), ("timeout", 10, 1, 20), ("max_bytes", 16000, 1000, 16384)))
    try:
        fortiadc_diagnostics.validate(
            normalized["recipe"], normalized["address"], normalized["interface"],
            normalized.get("count", 3), normalized.get("timeout", 10), normalized.get("max_bytes", 16000),
            source_address=normalized.get("source_address"), since=normalized.get("since"),
            until=normalized.get("until"), start_line=normalized.get("start_line"),
            valid_log_stamp=fortios_diagnostics.valid_log_stamp)
    except ValueError as error:
        raise _refuse('address/interface/source_address/since/until/start_line', str(error)) from None
    return normalized


def _adc_capture(normalized: dict[str, Any], rules: OptionRules) -> dict[str, Any]:
    # adc objects ADC-firewall routing: FortiADC capture on one enrolled interface with a fixed host/port filter.
    if any(normalized.get(name) is not None for name in
           ("vdom", "since", "until", "health_check", "source_port", "protocol")):
        raise _refuse('recipe', 'packet_capture takes no VDOM, timestamps, health check, source port or protocol')
    _limits(normalized, (("count", 3, 1, fortiadc_diagnostics.CAPTURE_MAX_PACKETS),
                         ("timeout", 10, 1, fortiadc_diagnostics.CAPTURE_MAX_SECONDS),
                         ("max_bytes", 16000, 1000, 16384)))
    interface = normalized["interface"]
    if not isinstance(interface, str) or not interface or rules.fortiadc_interface(interface) != interface:
        raise _refuse('interface', 'packet_capture requires one FortiADC interface name')
    try:
        fortiadc_diagnostics.validate_capture(
            normalized["address"], interface, normalized.get("count", 3), normalized.get("timeout", 10),
            normalized.get("max_bytes", 16000), normalized.get("source_address"),
            normalized.get("destination_port"), validate_inventory_item=rules.inventory_item)
    except ValueError as error:
        raise _refuse('address/source_address/destination_port', str(error)) from None
    return normalized


def _adc_state(normalized: dict[str, Any]) -> dict[str, Any]:
    if not fortiadc_diagnostics.valid_real_server(normalized.get("recipe"), normalized.get("real_server")):
        raise _refuse("real_server", fortiadc_diagnostics.REAL_SERVER_HINT)
    if (not isinstance(normalized["address"], str) or _ADC_NAME.fullmatch(normalized["address"]) is None
            or normalized["interface"] != "" or normalized.get("vdom") is not None
            or normalized.get("since") is not None or normalized.get("until") is not None
            or any(name in normalized for name in ("health_check", "source_port", "destination_port", "protocol"))):
        raise _refuse('address/interface/vdom/since/until', 'session/persistence list requires a virtual-server name as address, empty interface and no vdom, timestamps or port/protocol filters')
    if "source_address" in normalized:
        try:
            fortiadc_diagnostics.client_range(normalized["source_address"])
        except ValueError:
            raise _refuse('source_address', 'source_address is one client IPv4 address or a canonical IPv4 prefix /16../32') from None
    _limits(normalized, (("count", 3, 1, 50), ("timeout", 10, 1, 10), ("max_bytes", 16000, 1000, 16384)))
    return normalized


def _fortios_recipe(normalized: dict[str, Any], rules: OptionRules) -> dict[str, Any]:
    recipe = normalized["recipe"]
    adc = normalized["interface"] == ""
    verify = recipe == "health_check_verify"
    # firewall resources: FortiOS log category, session and sniffer filters, as the Helper checks them.
    diagnostic_filters = {name: normalized.get(name) for name in
                          ("log_category", "log_subtype", "log_action", "policy_id", "sniffer_filter")}
    if any(value is not None for value in diagnostic_filters.values()):
        if adc:
            raise _refuse('log_category/log_subtype/log_action/policy_id/sniffer_filter',
                          'These filters apply only to FortiOS logs, sessions and sniffer recipes')
        try:
            fortios_diagnostics.validate_filters(recipe, **diagnostic_filters)
        except ValueError as error:
            raise _refuse('log_category/log_subtype/log_action/policy_id/sniffer_filter', str(error)) from None
    partial = fortios_diagnostics.session_partial(
        recipe, normalized.get("source_address"), normalized.get("source_port"),
        normalized.get("destination_port"), normalized.get("protocol"), diagnostic_filters["policy_id"])
    sniffer_filter = diagnostic_filters["sniffer_filter"] if recipe == "sniffer" else None
    open_address = not adc and normalized["address"] == "" and (
        (recipe == "logs" and diagnostic_filters["log_category"] is not None)
        or (partial and normalized.get("source_address") is not None)
        or sniffer_filter in ("port", "arp"))
    any_interface = recipe == "sniffer" and normalized["interface"] == "any"
    if any_interface and open_address and sniffer_filter != "arp":
        raise _refuse('interface', 'The sniffer on the interface any needs an enrolled host address, except for arp')
    if adc and recipe not in _ADC_RECIPES:
        raise _refuse('recipe/interface', 'An empty interface selects FortiADC and supports ping, traceroute, nslookup, http_probe or health_check_verify')
    if adc:
        _limits(normalized, (("count", 3, 1, 5) if verify else ("count", 3, 3, 3),))
    if not adc and not any_interface and (
            recipe in ("nslookup", "http_probe", "health_check_verify") or not isinstance(normalized["interface"], str)
            or rules.canonical_interface(normalized["interface"]) is None):
        raise _refuse('interface', 'Provide an allowed FortiOS interface; ADC-only recipes require an empty interface')
    if verify != ("health_check" in normalized):
        raise _refuse('health_check', 'health_check is required only for health_check_verify')
    if verify and not _named(rules, "adc_health_checks", normalized["health_check"]):
        raise _refuse('health_check', 'Provide one enrolled FortiADC health-check name')
    if recipe in ("nslookup", "http_probe"):
        category = "diagnostic_names" if recipe == "nslookup" else "diagnostic_http_endpoints"
        if not _named(rules, category, normalized["address"]):
            raise _refuse('address', 'Provide one enrolled diagnostic DNS name or HTTP endpoint for this recipe')
    elif not adc and recipe in ("ping", "traceroute"):
        if rules.probe_target_kind(normalized["address"]) is None:
            raise _refuse('address', 'Provide one IPv4 or IPv6 address literal or an enrolled DNS name')
    elif not open_address and not rules.diagnostic_filter_valid(normalized["address"], recipe):
        raise _refuse('address', 'Provide one address literal or an allowed recipe filter')
    vdom = normalized.get("vdom")
    if vdom is not None and (not isinstance(vdom, str) or not _VDOM.fullmatch(vdom)):
        raise _refuse('vdom', 'vdom is null or 1..31 letters, digits or _.- starting with a letter or digit')
    _tuple(normalized, rules, recipe, partial, sniffer_filter)
    for stamp in (normalized.get("since"), normalized.get("until")):
        if stamp is not None and (not isinstance(stamp, str) or not _STAMP.fullmatch(stamp)):
            raise _refuse('since/until', 'Timestamps must use YYYY-MM-DD HH:MM:SS')
    _limits(normalized, (("count", 3, 1, 3 if recipe == "traceroute" else 8),
                         ("timeout", 10, 1, 60 if recipe in ("traceroute", "health_check_verify") else 10),
                         ("max_bytes", 16000, 1000, 16000)))
    return normalized


def _tuple(normalized: dict[str, Any], rules: OptionRules, recipe: str, partial: bool, sniffer_filter: object) -> None:
    tuple_names = ("source_address", "source_port", "destination_port", "protocol")
    tuple_values = tuple(normalized.get(name) for name in tuple_names)
    if (recipe in ("ping", "traceroute") and tuple_values[0] is not None
            and all(value is None for value in tuple_values[1:])):
        # Ping/traceroute from an explicit IPv4 source address of the FortiGate.
        if (rules.probe_target_kind(normalized["address"]) == 6
                or rules.probe_target_kind(tuple_values[0]) != 4 or "/" in tuple_values[0]):
            raise _refuse('source_address', 'source_address of ping or traceroute is one IPv4 address literal and needs an IPv4 or DNS name target')
    elif partial:
        source, destination_port = tuple_values[0], tuple_values[2]
        if source is not None and not rules.diagnostic_filter_valid(source, "sessions"):
            raise _refuse('source_address', 'source_address must be a valid recipe address literal')
        if destination_port is not None and (type(destination_port) is not int or not 1 <= destination_port <= 65535):
            raise _refuse('destination_port', 'destination_port is a whole number 1..65535')
        if normalized["address"] == "" and source is None:
            raise _refuse('address/source_address', 'A sessions filter needs an address or a source_address')
    elif sniffer_filter not in (None, "icmp"):
        source, source_port, destination_port, protocol = tuple_values
        if source is not None or source_port is not None:
            raise _refuse('source_address/source_port', 'A host, port or ARP sniffer filter takes no source address or source port')
        if sniffer_filter == "port":
            if type(destination_port) is not int or not 1 <= destination_port <= 65535 or protocol not in (None, 6, 17):
                raise _refuse('destination_port/protocol', 'The sniffer port filter needs destination_port 1..65535; protocol is null, 6 or 17')
        elif destination_port is not None or protocol is not None:
            raise _refuse('destination_port/protocol', 'destination_port and protocol apply to the sniffer port filter only')
    elif any(value is not None for value in tuple_values):
        if recipe not in ("sessions", "sniffer", "flow") or any(value is None for value in tuple_values):
            raise _refuse('source_address/source_port/destination_port/protocol', 'Provide all four tuple fields only for sessions, sniffer or flow')
        if not rules.diagnostic_filter_valid(tuple_values[0], recipe):
            raise _refuse('source_address', 'source_address must be a valid recipe address literal')
        source_port, destination_port, protocol = tuple_values[1:]
        if (type(source_port) is not int or not 0 <= source_port <= 65535 or
                type(destination_port) is not int or not 0 <= destination_port <= 65535 or
                type(protocol) is not int or protocol not in (6, 17)):
            raise _refuse('source_port/destination_port/protocol', 'Ports are whole numbers 0..65535; protocol is 6 or 17')


def config_branch(tool: str, normalized: dict[str, Any], rules: OptionRules) -> None:
    """The FortiOS and FortiADC branch of config_read and config_diff, after the common page and snapshot checks.

    The role takes its other families first (their platforms and the config_diff of them); this is what is left:
    a platform that is none of the three is refused, config_diff of the three has nothing more to check here."""
    if normalized.get("platform") not in CONFIG_PLATFORMS:
        raise _refuse("platform", "config_read/config_diff supports fortios, fortinet and fortiadc")
    if tool != "config_read":
        return
    platform = normalized["platform"]
    field, hint = "redaction", "Use full; FortiADC requires redaction full explicitly"
    try:
        mode = normalized.get("redaction", None if platform == "fortiadc" else "full")
        if mode == "minimal" and platform != "fortiadc":
            raise RedactionProfileRemoved("redaction", "redaction minimal was removed; use redaction='full'")
        defaults = normalized.get("include_defaults", False)
        if mode != "full" and (mode != "minimal" or platform == "fortiadc"):
            raise ValueError()
        field, hint = "include_defaults", "include_defaults must be true or false"
        if type(defaults) is not bool:
            raise ValueError()
        field, hint = "include_all", "include_all must be true only for section all, false for a specific section"
        include_all = normalized.get("include_all", False)
        if type(include_all) is not bool or include_all != (normalized["section"] == "all"):
            raise ValueError()
        field, hint = "section", "Provide a documented configuration section; section all requires include_all true"
        if not isinstance(normalized["section"], str):
            raise ValueError()
        rules.read_command(platform, normalized["section"], include_all, defaults)
        field, hint = "contains", "contains is 1 to 64 printable ASCII characters or null"
        rules.filter_arguments(normalized.get("contains"))
        field, hint = "context", "context is a whole number from 0 to 10 and requires contains when nonzero"
        rules.filter_arguments(normalized.get("contains"), normalized.get("context", 0))
        field, hint = "filter_sha256", "Copy filter_sha256 from the first filtered page: 64 lower-case hexadecimal characters"
        rules.filter_arguments(normalized.get("contains"), normalized.get("context", 0),
                               normalized.get("content_sha256"), normalized.get("filter_sha256"))
        if normalized.get("offset", 0) and (
                normalized.get("contains") is not None or normalized.get("filter_sha256") is not None):
            if normalized.get("content_sha256") is None:
                field, hint = "content_sha256", ARGUMENT_HINTS["content_sha256"]
                raise ValueError()
            if normalized.get("filter_sha256") is None:
                raise ValueError()
        field, hint = "snapshot_id", "Configuration fingerprints require snapshot_id from the first page"
        if not normalized.get("snapshot_id") and (
                normalized.get("content_sha256") is not None or normalized.get("filter_sha256") is not None):
            raise ValueError()
    except RedactionProfileRemoved:
        raise
    except ValueError:
        raise _refuse(field, hint) from None
