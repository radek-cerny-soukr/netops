"""Switch Engine (EXOS) and Fabric Engine rules of the Helper proxy for one read: arguments, permission and cost.

The role keeps the order of the checks and calls these functions at the place of each rule; a function that answers
`None` or `False` says the rule is not of Extreme. Services of the role arrive as parameters. Refusals are
`netops_core.read.authorize.ScopeRefused` and `netops_core.tools.PlanArgumentError`; the role converts them.
"""
from __future__ import annotations

import re

from netops_core import tools
from netops_core.read.authorize import port_allowed, require

from .fabric_engine_tables import BINDINGS as FABRIC_ENGINE_TABLES
from .query_catalog.catalog_fabric_engine import SNAPSHOT_QUERIES

CONFIG_PLATFORMS = ("exos",)
TRIAGE_IDENTITY = dict.fromkeys(("exos", "fabric_engine"), "version")
# triage_port: the slot kind of the port and the query that the target must enable.
TRIAGE_PORT = {"exos": ("extreme_physical_port", "stp_port_detail"),
               "fabric_engine": ("fabric_engine_port", "port_state")}
# triage_routing: the queries that the target must enable. Extreme has no lookup of one address.
TRIAGE_ROUTING = dict.fromkeys(("exos", "fabric_engine"), ("version", "route_table"))
TRIAGE_PORT_PROFILES = tuple(TRIAGE_PORT)
TRIAGE_PORT_KINDS = ("extreme_physical_port", "fabric_engine_port")
LEASE_PROFILES = ("exos",)
SWITCH_ENGINE_PROFILES = ("exos",)
ROLE_PATTERNS = {
    "extreme_physical_port": re.compile(
        r"(?:[1-9][0-9]{0,2}(?::[1-9][0-9]{0,2}){0,2}|"
        r"[1-9][0-9]{0,2}/[1-9][0-9]{0,2})"
    ),
}
TEMPLATE_KINDS = ("fabric_engine_port", "fabric_engine_vrf", "fabric_engine_vlan", "fabric_engine_mlt",
                  "fabric_engine_account", "fabric_engine_syslog_host")


def guess_platform(table):
    if table in ("poe_budget", "poe_port", "optics_port", "port_utilization", "port_packets", "lacp_member"):
        return "exos"
    return None


def vr_error(message):
    # A vrf error belongs to the routing selector, not to the EXOS virtual router.
    return re.search(r"\bvr\b", message) is not None


def secondary_vlan_query(profile):
    return "ports" if profile in SWITCH_ENGINE_PROFILES else None


def locate_extra_reads(profile):
    return int(profile in SWITCH_ENGINE_PROFILES)


def check_triage_domain(profile, domain, services):
    """The STP domain of triage_port: enrolled on Switch Engine, only the default on Fabric Engine."""
    if profile in SWITCH_ENGINE_PROFILES:
        require(domain in services, "services")
    elif profile in TRIAGE_PORT_PROFILES and domain != "s0":
        raise tools.PlanArgumentError("domain", "domain applies only to Switch Engine triage_port")


def require_port_query(profile, section):
    """triage_port of Fabric Engine checks the port through a query that takes it, so one of them must be enabled."""
    if profile == "fabric_engine":
        from . import triage_port_fabric_engine

        require(any(takes_port and query in section.enabled_queries
                    for _, query, takes_port in triage_port_fabric_engine.READS), "enabled_queries")


def config_adapter(platform):
    from ..disclosure import config_exos_adapter

    return config_exos_adapter if platform in CONFIG_PLATFORMS else None


def live_comparison(platform, base, other):
    from ..disclosure import config_exos_adapter

    return platform == "exos" and config_exos_adapter.live_comparison(base, other)


def own_tables(profile):
    """The switch_read tables of a profile with its own request rules, or None for the common tables."""
    return FABRIC_ENGINE_TABLES if profile == "fabric_engine" else None


# --- permission -------------------------------------------------------------------------------------------------

def authorize_config_read(tool, args, entry, section):
    if tool == "config_read" and args.get("platform") == "exos":
        require(section.catalog_platform() == "exos", "platform")
        require("read" in section.read_inventory.get("config_access", ()), "config_access")
        require(port_allowed(entry.port, section.egress, "tcp"), "egress")
        return True
    return False


def refuse_table_selector(profile, message):
    if profile == "fabric_engine":
        field = next((name for name in ("interface", "address_family", "managed_switch", "vrf", "vlan_id",
                                         "mac", "ip") if name in message), "table")
        raise tools.PlanArgumentError(field, message)


def authorize_query(platform, query, section):
    if platform == "fabric_engine" and query in SNAPSHOT_QUERIES:
        require(section.account_role == "admin-bounded"
                and "read" in section.read_inventory.get("config_access", ()), "config_access")


def check_log_window(platform, query, parameters, check_log_range):
    if platform == "exos" and query == "log_history":
        check_log_range(parameters)


# --- cost -------------------------------------------------------------------------------------------------------

# Switch Engine triage_port: the catalogue query of each table and raw read. `interface` and `interface_errors` have
# more than one read.
_PORT_TABLES = ("lldp_interface_details", "inline_power_port", "interface_transceiver", "lacp_member")
_PORT_RAW = ("stp_port_detail", "mlag_peer", "mlag_ports")


def triage_cost(tool, section):
    """The most commands that the diagnostic sends to the switch with the enabled queries of the target.

    triage_health of Switch Engine is not here: it sends at most the ten reads that the role reserves for the tool."""
    enabled = section.enabled_queries
    if section.catalog_platform() == "fabric_engine":
        from . import triage_health_fabric_engine, triage_port_fabric_engine, triage_routing_fabric_engine

        if tool == "triage_health":
            queries = triage_health_fabric_engine.FABRIC_ENGINE_HEALTH_QUERIES
        elif tool == "triage_routing":
            queries = triage_routing_fabric_engine.READS.values()
        else:
            queries = [query for _, query, _ in triage_port_fabric_engine.READS]
        # Identity, enable, boot flags, account role and software of the one session come before the queries.
        return 5 + sum(query in enabled for query in queries)
    if tool == "triage_routing":
        from . import triage_routing_exos

        return 1 + sum(query in enabled for query in triage_routing_exos.READS.values())
    reads = sum(query in enabled for query in (*_PORT_TABLES, *_PORT_RAW))
    if "ports" in enabled:
        reads += switch_read_cost("exos", "interface", {}, section, lease_selectors=None)
    if "vlan_detail" in enabled:
        reads += 1 + ("ports" in enabled)  # port_vlan
    if "ports_rx_errors" in enabled:
        reads += 1 + ("ports_tx_errors" in enabled)
    # One login confirms the identity once. On a build that was not tested the raw reads look up the model once.
    return 1 + reads + any(query in enabled for query in _PORT_RAW)


def rate_cost(tool, args, section):
    if tool in ("triage_port", "triage_routing") and section is not None and section.catalog_platform() in TRIAGE_PORT:
        return triage_cost(tool, section)
    if tool == "triage_health" and section is not None and section.catalog_platform() == "fabric_engine":
        return triage_cost(tool, section)
    if tool == "ssh_read" and args and args.get("platform") == "fabric_engine":
        if args.get("offset"):
            return 0
        return 2 if args.get("query") == "version" else 6
    if tool == "config_read" and args is not None and args.get("platform") == "exos":
        # Fresh capture: show version, show switch and show configuration; a cached page reads nothing.
        return 0 if args.get("snapshot_id") else 3
    if tool == "config_diff" and args is not None and args.get("platform") == "exos":
        if live_comparison("exos", args.get("base_snapshot"), args.get("other_snapshot")):
            return 4 + args["base_snapshot"].startswith("saved:")
    return None


def switch_read_cost(profile, table, args, section, *, lease_selectors):
    if profile == 'fabric_engine':
        return 6  # Identity, enable, boot flags, account role, table, and software evidence.
    if profile == "exos" and table == "dhcp_binding":
        return 2 * len(lease_selectors(profile, section.read_inventory, args.get("interface")))
    if profile == 'exos' and table == 'interface':
        return 1 + ('vlan_detail' in section.enabled_queries) + ('ports_description' in section.enabled_queries)
    return None
