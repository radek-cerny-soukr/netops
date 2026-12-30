"""FortiOS and FortiADC rules of the proxy for one read: the permission of a tool and its cost in rate-limit slots.

The role keeps the dispatcher (the order of the families, the locks and the windows of the rate limit) and calls these
functions for the Fortinet part of each mixed unit; a function that answers `None` says the rule is not Fortinet's.
Services of the role arrive as parameters (`probe_target_kind`, the managed-table data), so the plugin imports only
its own modules and the contracts of Core. Refusals are `netops_core.read.authorize.ScopeRefused` (scope) and
`netops_core.tools.PlanArgumentError` (argument); the role converts them to its own errors with the same text and
details. Behaviour, including the original refusals, is that of the Helper proxy 1.0.23.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from netops_core import tools
from netops_core.read import proxy_contract
from netops_core.read.authorize import port_allowed, refuse, require
from netops_core.read.proxy_contract import lookup_enrolled

from . import adc_monitoring, fortiadc_diagnostics, fortilink_tables, fortiswitch_ports
from .commands import _DHCP_SOURCES, _DHCP_USAGE
from .fortios_diagnostics import ADC_RECIPES, PROBE_RECIPES
from .proxy_tools import TRIAGE_FLOW_READS, TRIAGE_SLB_REQUIRED_QUERIES, WIFI_REST_TOOLS
from .triage_vpn import DETAIL_STEPS, STEPS

TRIAGE_IDENTITY = {"fortinet": "system_status"}
WIFI_TRIAGE_PROFILES = ("fortinet",)
LEASE_PROFILES = ("fortinet",)
# The profiles whose switch_read and locate_endpoint tables the plugin parses.
TABLE_PROFILES = frozenset({"fortinet"})
# The platforms whose ssh_read has a certificate inventory read over REST.
CERTIFICATE_PLATFORMS = ("fortiadc",)
# A value outside the enrolled list that the Helper engine verifies against what the target itself listed.
LISTED_SLOT_KINDS = ("fortios_wtp_id",)


def configuration_arguments(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """The arguments under which a configuration tool is authorized and charged."""
    if tool == "config_backup":
        # The complete redacted capture: every section, full redaction, defaults only where the platform
        # stores its history with them (FortiADC).
        return {"target": args["target"], "platform": args["platform"], "section": "all", "include_all": True,
                "redaction": "full", "include_defaults": args["platform"] == "fortiadc"}
    if tool == "config_drift":
        return {"target": args["target"], "platform": args["platform"],
                **{name: args[name] for name in ("base_snapshot", "other_snapshot") if name in args}}
    return args


def adc_read_command(platform: str, section: Any, include_all: Any, defaults: Any, *,
                     read_command: Callable[..., str]) -> str | None:
    """The FortiADC capture command, or None for another platform; `read_command` is that of the FortiADC grammar."""
    if platform == "fortiadc":
        return read_command(section, include_all, defaults)
    return None


def recipe_limits(arguments: dict[str, Any], limits) -> None:
    """The bounds of one fortios_diagnostics recipe: (name, default, minimum, maximum) per numeric field."""
    recipe = arguments["recipe"]
    for name, default, low, high in limits:
        value = arguments.get(name, default)
        if type(value) is not int or not low <= value <= high:
            bound = "is %d" % low if low == high else "is a whole number from %d to %d" % (low, high)
            raise tools.PlanArgumentError(name, "%s %s for recipe %s" % (name, bound, recipe))


# --- permission -------------------------------------------------------------------------------------------------

def authorize_config(tool: str, args: dict[str, Any], entry: Any, section: Any) -> None:
    """A FortiOS or FortiADC configuration read or comparison (the branch after the other families' platforms)."""
    listed = section.read_inventory.get
    expected = "fortiadc" if args.get("platform") == "fortiadc" else "fortinet"
    require(args.get("platform") in ("fortios", "fortinet", "fortiadc")
            and section.catalog_platform() == expected, "platform")
    permission = "read" if tool == "config_read" else "compare"
    require(permission in listed("config_access", ()), "config_access")
    require(port_allowed(entry.port, section.egress, "tcp"), "egress")


def authorize_triage_slb(args: dict[str, Any], entry: Any, section: Any) -> None:
    listed = section.read_inventory.get
    require(section.catalog_platform() == "fortiadc", "platform")
    require("read" in listed("config_access", ()), "config_access")
    require(args["virtual_server"] in listed("adc_virtual_servers", ()), "adc_virtual_servers")
    require(args.get("vdom", "root") in listed("adc_vdoms", ()), "adc_vdoms")
    require(all(query in section.enabled_queries for query in TRIAGE_SLB_REQUIRED_QUERIES), "enabled_queries")
    require(port_allowed(entry.port, section.egress, "tcp"), "egress")


def authorize_fortios_diagnostics(args: dict[str, Any], section: Any, *,
                                  probe_target_kind: Callable[[object], object],
                                  adc_validate: Callable[..., None]) -> None:
    """`fortios_diagnostics` on a FortiADC (monitoring, state, packet capture, probes) or a FortiGate.

    `probe_target_kind` is the role's classifier of a ping or traceroute target (6, "name", 4 or None);
    `adc_validate` is `Diagnostics.adc_validate` bound to the role's read policy."""
    egress = section.egress
    inventory = section.read_inventory

    def listed(category: str) -> Any:
        return inventory.get(category, ())

    if args.get("real_server") is not None:
        require(fortiadc_diagnostics.valid_real_server(args["recipe"], args["real_server"]), "real_server")
    if (args["recipe"] in fortiadc_diagnostics.RECIPES or args["recipe"] in fortiadc_diagnostics.STATE_RECIPES
            or args["recipe"] in adc_monitoring.RECIPES):
        require(section.catalog_platform() == "fortiadc", "platform")
        require("system_status" in section.enabled_queries, "enabled_queries")
        require(args["recipe"] in listed("diagnostic_recipes"), "diagnostic_recipes")
        if args["recipe"] in fortiadc_diagnostics.STATE_RECIPES or (
            args["recipe"] in fortiadc_diagnostics.VS_LOG_RECIPES and args["address"]
        ):
            require(args["address"] in listed("diagnostic_virtual_servers"), "diagnostic_virtual_servers")
        require(args.get("source_address") is None
                or lookup_enrolled(args["source_address"], 4, inventory),
                "lookup_prefixes" if "/" in (args.get("source_address") or "") else "addresses")
        return
    if args["recipe"] == fortiadc_diagnostics.PACKET_CAPTURE:
        require(section.catalog_platform() == "fortiadc", "platform")
        require("system_status" in section.enabled_queries, "enabled_queries")
        require(args["recipe"] in listed("diagnostic_recipes"), "diagnostic_recipes")
        require(args["interface"] in listed("interfaces"), "interfaces")
        for name in ("address", "source_address"):
            require(args.get(name) is None or lookup_enrolled(args[name], 4, inventory), "addresses")
        return
    if section.catalog_platform() == "fortiadc":
        require(args["recipe"] in ADC_RECIPES, "platform")
        category = {"nslookup": "diagnostic_names", "http_probe": "diagnostic_http_endpoints"}.get(args["recipe"], "addresses")
        host_egress = {"ping": "allow_icmp", "nslookup": "allow_dns"}.get(args["recipe"])
        require("system_status" in section.enabled_queries, "enabled_queries")
        require(args["interface"] == "" or args["recipe"] in PROBE_RECIPES, "platform")
        require(args["recipe"] in listed("diagnostic_recipes"), "diagnostic_recipes")
        require(args["address"] in listed(category), category)
        for name in ("source_port", "destination_port", "protocol", "since", "until",
                     "log_category", "log_subtype", "log_action", "policy_id", "sniffer_filter"):
            if args.get(name) is not None:
                raise tools.PlanArgumentError(name, "This filter is unavailable for FortiADC ping, traceroute and target probes")
        try:
            adc_validate(args["recipe"], args["address"], args["interface"], args.get("count", 3),
                         args.get("timeout", 10), args.get("max_bytes", 16000), args.get("vdom"),
                         args.get("health_check"), source_address=args.get("source_address"))
        except ValueError as error:
            raise tools.PlanArgumentError("recipe", str(error)) from None
        require(not args["interface"] or args["interface"] in listed("interfaces"), "interfaces")
        require(args.get("source_address") is None or args["source_address"] in listed("addresses"), "addresses")
        require(args["recipe"] != "health_check_verify"
                or args.get("health_check") in listed("adc_health_checks"), "adc_health_checks")
        require(host_egress is None or bool(egress[host_egress]), "egress")
        return
    require(section.catalog_platform() == "fortinet", "platform")
    if args.get("timeout", 10) > 10:
        raise tools.PlanArgumentError("timeout", "FortiOS diagnostics allow a timeout of at most 10 seconds")
    require("system_status" in section.enabled_queries, "enabled_queries")
    require(args.get("vdom") is None or args["vdom"] in listed("diagnostic_vdoms"),
            "diagnostic_vdoms")

    def enrolled_address(name: str) -> None:
        if (name == "address" and args["recipe"] in ("ping", "traceroute")
                and probe_target_kind(args[name]) == "name"):
            require(args[name] in listed("diagnostic_names"), "diagnostic_names")
            return
        require(args.get(name) in (None, "") or lookup_enrolled(args[name], 4, inventory),
                "lookup_prefixes" if "/" in (args.get(name) or "") else "addresses")

    require(args["recipe"] in listed("diagnostic_recipes"), "diagnostic_recipes")
    if args["recipe"] == "speedtest":
        require(str(args["destination_port"]) in listed("flow_ports"), "flow_ports")
    enrolled_address("address")
    # The target must explicitly enroll `any` to use it for a sniffer.
    # The sniffer's host or ARP-only filter is validated above.
    require(args["interface"] in listed("interfaces")
            and (args["interface"] != "any" or args["recipe"] == "sniffer"), "interfaces")
    enrolled_address("source_address")


def authorize_diagnostics_tool(tool: str, args: dict[str, Any], section: Any, *,
                               probe_target_kind: Callable[[object], object], diagnostics: Callable[[], Any]) -> bool:
    """True when the tool is `fortios_diagnostics` and it is permitted; `diagnostics` builds the role's `Diagnostics`."""
    if tool == "fortios_diagnostics":
        authorize_fortios_diagnostics(
            args, section, probe_target_kind=probe_target_kind, adc_validate=diagnostics().adc_validate)
        return True
    return False


def authorize_wifi_rest(section: Any) -> None:
    """A Wi-Fi or FortiSwitch REST tool (`WIFI_REST_TOOLS`)."""
    require(section.catalog_platform() == "fortinet", "platform")
    if section.fortios_rest_credential:
        require(port_allowed(section.fortios_rest_port, section.egress, "tcp"), "egress")


def authorize_wifi_triage(section: Any) -> None:
    """The FortiOS branch of `wifi_triage` (the other profiles are refused or handled before it)."""
    require("system_status" in section.enabled_queries, "enabled_queries")
    if section.fortios_rest_credential:
        require(port_allowed(section.fortios_rest_port, section.egress, "tcp"), "egress")


def authorize_triage_flow(section: Any) -> None:
    require(section.catalog_platform() == "fortinet", "platform")
    require({"system_status", "route_lookup", "policy_lookup_ipv4"} <= set(section.enabled_queries),
            "enabled_queries")


def authorize_schema_read(args: dict[str, Any], section: Any) -> None:
    require(section.catalog_platform() == "fortinet", "platform")
    require("system_status" in section.enabled_queries, "enabled_queries")
    require(args["path"] in section.read_inventory.get("schema_paths", ()), "schema_paths")


def refuse_table_selector(profile: str, args: dict[str, Any], message: str) -> None:
    """The refused selector of a FortiGate-local table."""
    if profile == 'fortinet' and args.get('managed_switch') is None and args['table'] != 'route':
        # FortiGate-local tables: the fixed message of fortigate_tables.request names the cause.
        raise tools.PlanArgumentError('address_family' if 'address_family' in message else
                                      'interface' if 'interface' in message else 'table', message)


def authorize_managed_switch(profile: str, table: object, args: dict[str, Any], entry: Any, section: Any, *,
                             step_queries: Mapping[str, Any], readers: Mapping[str, Any],
                             sources: Callable[[object, object, Any], Any], authorize: Callable[..., None]) -> bool:
    """True when every read of a multi-read FortiLink table is permitted; False leaves its one query to the role.

    `step_queries`, `readers` and `sources` are the role's managed-table data, `authorize` its check of one tool."""
    if profile == 'fortinet' and args.get('managed_switch') is not None and table in step_queries:
        # Every further FortiLink read of a multi-read table must be enabled; its slots are checked by the
        # reader against the enrolled values before each read.
        require(all(name in section.enabled_queries for name in step_queries[table]),
                "enabled_queries")
    if profile == 'fortinet' and args.get('managed_switch') is not None and table in readers:
        try:
            plan = sources(table, args['managed_switch'], section.read_inventory)
        except ValueError:
            refuse("managed_switches")
        for source in plan:
            authorize("ssh_read", {"platform": profile, "query": source["query"],
                                   "parameters": source["parameters"]}, entry, section,
                      table_source=True)
        return True
    return False


def authorize_query(platform: str, query: str, section: Any) -> None:
    """Additional permissions required by composed reads."""
    if platform in ("fortinet", "fortios") and query == _DHCP_USAGE:
        require(all(name in section.enabled_queries for name in (query, *_DHCP_SOURCES)), "enabled_queries")
    if platform == "fortiadc" and query == "certificate_inventory":
        require(section.fortios_rest_certificate_sha256 is not None, "fortios_rest_certificate_sha256")
        require(port_allowed(section.fortios_rest_port, section.egress, "tcp"), "egress")


# --- cost -------------------------------------------------------------------------------------------------------

WIFI_TRIAGE_REST_READS = 8


def _wifi_port_enabled(queries, inventory):
    return (fortilink_tables.LLDP_DETAIL in queries and fortiswitch_ports.STATS in queries
            and bool(inventory.get("managed_switches") and inventory.get("managed_switch_ports")))


def rest_surcharge(tool: str, rest_token: str | None, section: Any = None) -> int:
    """Reserve the REST and optional SSH reads independently before dispatch."""
    if tool != "wifi_triage":
        return 0
    extra = WIFI_TRIAGE_REST_READS if rest_token else 0
    if (section is not None and section.catalog_platform() == "fortinet"
            and _wifi_port_enabled(section.enabled_queries, section.read_inventory)):
        extra += 2
    return extra


def rate_cost(tool: str, rest_token: str | None, section: Any = None, args: dict[str, Any] | None = None) -> int | None:
    """The cost of a read that a Fortinet rule prices, or None when none does (the role asks its other families)."""
    if (tool == "ssh_read" and args and args.get("platform") in ("fortinet", "fortios")
            and args.get("query") == _DHCP_USAGE):
        return len(_DHCP_SOURCES)
    if tool == "firewall_policy_hits":
        return 1
    if tool == "triage_vpn" and section is not None:
        queries = section.enabled_queries
        steps = (*STEPS, *DETAIL_STEPS) if "ipsec_summary" in queries else STEPS
        return sum(query in queries for _, query in steps)
    if (tool == "ssh_read" and args and args.get("platform") == "fortinet" and args.get("query") == "lldp_details"
            and section is not None and "interface_vlan_ids" in section.enabled_queries):
        return 2  # A multi-VDOM read may include the interface ownership table.
    if tool == "ssh_read" and args and args.get("platform") == "fortinet" and args.get("query") == "interface_list":
        # The listing plus three telemetry reads, each preceded by an identity check.
        return 8
    if tool in WIFI_REST_TOOLS:
        return (4 if tool == "wifi_rogue" else 3 if tool == "wifi_clients" else proxy_contract.WIFI_REST_READS) if rest_token else 1
    if tool == "triage_flow" and section is not None and args is not None and section.catalog_platform() == "fortinet":
        # Reserve the enrolled tuple lookup even when a missing source port, protocol or ingress skips it.
        optional = {"policy_routes_ipv4", "policy_route_match_ipv4"}
        return TRIAGE_FLOW_READS + len(optional.intersection(section.enabled_queries))
    return None


def locate_trunk_reads(profile: str, section: Any) -> int:
    """The FortiLink reads of `locate_endpoint` on a FortiGate: one status per enrolled trunk and one detail per
    enrolled port of each enrolled FortiSwitch; 0 for another profile or when the trunk queries are not all enabled."""
    trunk_reads = 0
    if profile == 'fortinet' and {fortilink_tables.TRUNK_STATUS, fortilink_tables.LLDP_DETAIL, 'managed_switch_lldp'} <= set(section.enabled_queries):
        enrolled = section.read_inventory
        for serial in enrolled.get('managed_switches', ()):
            trunks = fortilink_tables.enrollments(enrolled, serial)
            if trunks:
                # LLDP summary and FDB are already included in the caller's plan. The execution caches one
                # status per enrolled trunk and one detail per enrolled port on this serial.
                trunk_reads += len(trunks) + len(enrolled.get('managed_switch_ports', ()))
    return trunk_reads


def locate_switch_reads(profile: str, section: Any) -> int:
    """The per-FortiSwitch reads of `locate_endpoint`: MAC/LLDP and two VLAN reads for every enrolled managed
    switch, plus the port statistics and VLAN ownership reads of a FortiGate that enabled them."""
    return (2 + (profile == 'fortinet' and 'managed_switch_port_stats' in section.enabled_queries)
            + 2 * (profile == 'fortinet' and all(q in section.enabled_queries for q in (
                'managed_switch_port_vlans', 'interface_vlan_ids')))) * len(section.read_inventory.get("managed_switches", ()))


def switch_read_cost(profile: str, table: object, args: dict[str, Any], section: Any, *,
                     managed_readers: Mapping[str, Any], managed_costs: Mapping[str, Callable[[Any], int]],
                     managed_sources: Callable[[object, object, Any], Any],
                     lease_selectors: Callable[[str, Any, object], Any]) -> int | None:
    """The cost of a `switch_read` on a FortiGate, or None when the table has no FortiGate rule (the role then
    prices it as for the other profiles). `managed_*` and `lease_selectors` are the role's table services."""
    if profile != 'fortinet':
        return None
    if (serial := args.get('managed_switch')) is not None:
        if table in managed_readers:
            minimum = len(managed_sources(table, serial, section.read_inventory))
            measured = managed_costs.get(table)
            return max(minimum, measured(section.read_inventory)) if measured else minimum
        if table in managed_costs:
            return managed_costs[table](section.read_inventory)
    if table == "dhcp_binding":
        return 1 * len(lease_selectors(profile, section.read_inventory, args.get("interface")))
    if table == 'port_vlan':
        return 2
    if table == 'interface_errors':
        return 1
    return None
