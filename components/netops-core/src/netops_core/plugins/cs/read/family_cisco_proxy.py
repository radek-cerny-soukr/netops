"""Cisco IOS, IOS XE and NX-OS rules of the proxy for one read: its arguments, its permission and its cost.

The proxy keeps the order of the checks and calls these functions at the place of each rule; a function that answers
`None` or `False` says the rule is not of Cisco. This module never imports the proxy: the
proxy's services arrive as parameters (`authorize` is `Proxy._authorize_tool`, `valid` checks one typed inventory
value), and the refusals are those of `netops_core`, which the proxy converts."""

from __future__ import annotations

from netops_core import tools
from netops_core.read.authorize import ScopeRefused, require

CONFIG_PLATFORMS = ("cisco_ios", "cisco_xe", "cisco_nxos")
# The reads of config_diff startup against running: two identity/capture pairs and the native diff status;
# NX-OS has the identical plan plus a device line count for each capture.
STARTUP_DIFF_READS = {"cisco_ios": 5, "cisco_xe": 5, "cisco_nxos": 7}
TRIAGE_IDENTITY = dict.fromkeys(("cisco_ios", "cisco_xe", "cisco_nxos"), "version")
TRIAGE_PORT_KINDS = ("cisco_ios_interface", "cisco_xe_interface")
WIFI_TRIAGE_PROFILES = ("cisco_xe",)
# The switches that locate_endpoint asks for the port details of an access point.
AP_PORT_PROFILES = ("cisco_ios", "cisco_xe")


# --- arguments --------------------------------------------------------------------------------------------------

def config_adapter(platform):
    from . import config_cisco_ios_adapter, config_cisco_nxos_adapter, config_cisco_xe_adapter

    return {"cisco_ios": config_cisco_ios_adapter, "cisco_xe": config_cisco_xe_adapter,
            "cisco_nxos": config_cisco_nxos_adapter}.get(platform)


def projects_sections(platform):
    """True for a platform whose configuration capture has named sections besides `all`."""
    from .config_cisco_projection import PLATFORMS as CISCO_PROJECTION_PLATFORMS

    return platform in CISCO_PROJECTION_PLATFORMS


def validate_arguments(tool, normalized, *, valid, valid_alias):
    if tool == "triage_nxos_path":
        if not valid(normalized["interface"], "cisco_nxos_interface"):
            raise tools.PlanArgumentError("interface")
        if not valid(normalized["address"], "ipv4_address"):
            raise tools.PlanArgumentError("address", "address is one IPv4 address literal")

    if tool == "vpc_compare":
        targets = normalized["targets"]
        if (not isinstance(targets, list) or len(targets) != 2
                or any(not valid_alias(target) for target in targets) or targets[0] == targets[1]):
            raise tools.PlanArgumentError("targets", "Provide two distinct enrolled NX-OS target aliases")
        if not valid(normalized["vpc_id"], "vpc_id"):
            raise tools.PlanArgumentError("vpc_id", "Provide the vPC number as a decimal string from 1 to 4096")


def table_candidates(table, guessed):
    """The Cisco profiles whose request rules may accept a switch_read, in the order after the guessed profile."""
    from .ios_ports import TABLES as IOS_TABLES
    # router ports: the same tables exist for IOS with IOS interface names; either profile's rules may accept.
    candidates = ['cisco_ios'] if table in IOS_TABLES | {'mac_entry', 'neighbor_l3', 'dhcp_binding'} and guessed != 'cisco_ios' else []
    if table == 'ip_interface_v6' and guessed != 'cisco_nxos':
        candidates.append('cisco_nxos')
    if table in IOS_TABLES and 'cisco_nxos' not in (guessed, *candidates):
        candidates.append('cisco_nxos')
    if table in IOS_TABLES | {'mac_entry', 'neighbor_l3', 'dhcp_binding'} and 'cisco_xe' not in (guessed, *candidates):
        candidates.append('cisco_xe')
    return candidates


# --- permission -------------------------------------------------------------------------------------------------

def authorize_account(tool, args, section, *, ADMIN_BOUNDED_ROLE):
    from .query_catalog.cisco import IOS_ADMIN_READS, IOS_XE_ADMIN_READS

    if section.catalog_platform() == "cisco_ios" and section.account_role == ADMIN_BOUNDED_ROLE:
        require(tool == "ssh_read" and args.get("query") in IOS_ADMIN_READS, "account_role")
    if section.catalog_platform() == "cisco_xe" and section.account_role == ADMIN_BOUNDED_ROLE:
        require(tool in ("config_read", "config_diff")
                or tool == "ssh_read" and args.get("query") in IOS_XE_ADMIN_READS
                or tool == "switch_read" and args.get("table") in {"mac_entry", "neighbor_l3", "dhcp_binding"},
                "account_role")


def authorize_wifi_triage(args, section):
    if section.catalog_platform() != "cisco_xe":
        return False
    if args.get("mac") is None:
        raise tools.PlanArgumentError("mac", "Catalyst 9800 requires one client MAC")
    require({"version", "c9800_client_detail"} <= set(section.enabled_queries), "enabled_queries")
    return True


def authorize_runbook(tool, args, entry, section, *, authorize, valid):
    """True when the target runs the Cisco runbook of triage_port, triage_routing or triage_flow and it is permitted."""
    from . import hdiag

    profile = section.catalog_platform()
    if profile not in hdiag.triage_routing__CISCO_RUNBOOK_TESTED:
        return False
    require("version" in section.enabled_queries, "enabled_queries")
    if tool == "triage_port" and args.get("domain", "s0") != "s0":
        raise tools.PlanArgumentError("domain", "domain applies only to Switch Engine triage_port")
    if tool == "triage_flow" and args.get("interface") is None:
        raise tools.PlanArgumentError("interface", "interface is required for Cisco triage_flow")
    for field, category, kind in (
        ("interface", "interfaces", "interface" if tool == "triage_flow" else profile + "_interface"),
        ("vrf", "vrfs", "vrf"),
        ("address", "addresses", "ipv4_address"), ("src", "addresses", "ipv4_address"),
        ("dst", "addresses", "ipv4_address"),
    ):
        if (value := args.get(field)) is not None:
            if not valid(value, kind):
                raise tools.PlanArgumentError(field)
            require(value in section.read_inventory.get(category, ()), category)
    for query, parameters in hdiag.triage_routing__cisco_runbook_plan(tool, args):
        if query in section.enabled_queries:
            authorize("ssh_read", {"platform": profile, "query": query,
                                   "parameters": parameters}, entry, section)
    return True


def _nxos_path_plan(args, normalization):
    from . import hdiag

    services = {} if normalization is None else {"normalization": normalization}
    return hdiag.triage_flow__nxos_path_plan(args["interface"], args["address"], **services)


def authorize_nxos_tool(tool, args, entry, section, *, authorize, normalization=None):
    """True when the tool is triage_nxos_path or vpc_compare and it is permitted."""
    if tool == "triage_nxos_path":
        from . import hdiag

        profile = "cisco_nxos"
        require(section.catalog_platform() == profile, "platform")
        for query, parameters in _nxos_path_plan(args, normalization):
            if query in hdiag.triage_flow__NXOS_PATH_REQUIRED or query in section.enabled_queries:
                authorize("ssh_read", {"platform": profile, "query": query,
                                       "parameters": parameters}, entry, section)
        return True
    if tool == "vpc_compare":
        for query, parameters in (("vpc_status", {}), ("vpc_member_consistency", {"vpc_id": args["vpc_id"]})):
            authorize("ssh_read", {"platform": "cisco_nxos", "query": query,
                                   "parameters": parameters}, entry, section)
        if section.rate_limit["requests"] < 2:
            raise ScopeRefused({
                "hint": "Set helper.rate_limit.requests to at least 2 for the two vpc_compare queries.",
            })
        return True
    return False


def refuse_table_selector(profile, table, message):
    """The refused selector of an IOS or IOS XE MAC or neighbor table."""
    if profile in ('cisco_ios', 'cisco_xe') and table in ('mac_entry', 'neighbor_l3'):
        field = next((name for name in ('interface', 'address_family', 'vrf') if name in message), 'table')
        raise tools.PlanArgumentError(field, message)


def refuse_missing_port(profile, args, message):
    if profile == 'cisco_nxos' and args['table'] in ('lag_member', 'optics_port') and args.get('interface') is None:
        raise tools.PlanArgumentError('interface', message)


def authorize_port_errors(profile, table, args, entry, section, query, parameters, *, authorize, enrolled):
    """The query and parameters that interface_errors still has to authorize, or None when all its reads are permitted.

    `enrolled` is the proxy's `enrolled_interface`. Another table or profile gets its query and parameters back."""
    if profile == 'cisco_nxos' and table == 'interface_errors' and args.get('interface') is not None:
        from . import hport
        scope = hport.port_errors__nxos_detail_scope(args['interface'], section.enabled_queries, section.read_inventory)
        if scope is not None:
            query, parameters = 'interface_details', scope
    if profile == 'cisco_xe' and table == 'interface_errors' and args.get('interface') is not None:
        from . import hport
        queries = hport.port_errors__bounded_queries(profile, args['interface'], section.enabled_queries,
                                                     section.read_inventory)
        if queries:
            for name, query_parameters in queries.items():
                authorize('ssh_read', {'platform': profile, 'query': name,
                                       'parameters': query_parameters}, entry, section)
            return None
    if profile == 'cisco_ios' and table == 'interface_errors' and args.get('interface') is not None:
        # Authorize the queries port_errors.read can use for an enrolled IOS port.
        from . import hport
        queries = hport.port_errors__bounded_queries(profile, args['interface'], section.enabled_queries,
                                                     section.read_inventory)
        if not queries and enrolled(args['interface'], 'cisco_ios_physical_interface',
                                    section.read_inventory.get('interfaces', ())):
            queries = {query: parameters, 'interfaces_details': {}}
        if queries:
            for name, query_parameters in queries.items():
                authorize('ssh_read', {'platform': profile, 'query': name,
                                       'parameters': query_parameters}, entry, section)
            return None
    return query, parameters


def authorize_reset_reason(profile, table, entry, section, *, authorize):
    if profile == 'cisco_nxos' and table == 'redundancy_status' and 'reset_reason' in section.enabled_queries:
        authorize('ssh_read', {'platform': profile, 'query': 'reset_reason', 'parameters': {}},
                  entry, section, table_source=True)


def _xe_history(platform, query):
    from .query_catalog.cisco import XE_LOG_HISTORY

    return platform in {"cisco_ios", "cisco_xe"} and query == XE_LOG_HISTORY


def authorize_query(platform, query, section):
    if _xe_history(platform, query):
        require("clock" in section.enabled_queries, "enabled_queries")


def check_xe_log_window(platform, query, parameters):
    if _xe_history(platform, query):
        from .query_catalog.cisco import xe_log_window
        try:
            xe_log_window(parameters)
        except (TypeError, ValueError) as exc:
            raise tools.PlanArgumentError("parameters", str(exc)) from None


def check_nxos_log_window(platform, query, parameters):
    from .query_catalog.cisco import NXOS_LOG_HISTORY, nxos_log_window

    if platform == "cisco_nxos" and query == NXOS_LOG_HISTORY:
        nxos_log_window(parameters)


# --- cost -------------------------------------------------------------------------------------------------------

def rate_cost(tool, args, section, *, normalization=None):
    if tool == "ssh_read" and args and _xe_history(args.get("platform"), args.get("query")):
        return 2  # Includes the independent read of the enrolled clock.
    if tool in {"triage_port", "triage_routing", "triage_flow"} and section is not None and args is not None:
        from . import hdiag

        profile = section.catalog_platform()
        if profile in hdiag.triage_routing__CISCO_RUNBOOK_TESTED:
            queries = set(section.enabled_queries)
            plan = {query for query, _ in hdiag.triage_routing__cisco_runbook_plan(tool, args)} - {"version"}
            if tool == "triage_flow" and profile == "cisco_ios":
                global_reads = {"route_lookup", "cef_lookup"}
                vrf_reads = {"vrf_route_lookup", "vrf_cef_lookup"} if section.read_inventory.get("vrfs") else set()
                routing_reads = (max(len(queries & global_reads), len(queries & vrf_reads))
                                 if "ip_interface_details" in queries else 0)
                return 1 + 2 * (routing_reads + len(queries & (plan - global_reads)))
            if tool == "triage_flow":
                # Each scoped read substitutes for one global read.
                if "vrf_route_lookup" in queries:
                    queries.add("route_lookup")
                if "vrf_cef_lookup" in queries:
                    queries.add("cef_lookup")
            return 1 + 2 * len(queries & plan)
    if tool == "triage_nxos_path" and section is not None and args is not None:
        # Fresh catalogue reads each check identity; the version read itself costs one.
        return 1 + 2 * sum(query != "version" and query in section.enabled_queries
                           for query, _ in _nxos_path_plan(args, normalization))
    if tool == "vpc_compare":
        # Reserve both vPC queries and as many of their identity checks as the rate limit allows.
        return min(4, section.rate_limit["requests"]) if section is not None else 4
    return None


def switch_read_cost(profile, table, args, section):
    if (profile in ('cisco_ios', 'cisco_xe') and table == 'route'
            and isinstance(args.get('ip'), str) and ':' not in args['ip']):
        return 1 + ('route_table' in section.enabled_queries)
    if table == 'vlan' and profile in ('cisco_ios', 'cisco_xe'):
        return 1 + ('interfaces_trunk' in section.enabled_queries)
    if profile == 'cisco_nxos' and table == 'redundancy_status':
        # Reserve the companion read before dispatch. The engine can skip it on incomplete status.
        return 1 + ('reset_reason' in section.enabled_queries)
    if profile == "cisco_nxos" and table == "ip_interface" and args.get("vrf") is not None:
        return 1 + ("route_table_vrf" in section.enabled_queries)
    return None
