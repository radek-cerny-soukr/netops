"""Junos rules of the proxy for one read: the reserved slot words, the permission of a tool and its cost.

The proxy keeps the order of the checks and calls these functions at the place of each rule; a function that answers
`None` or `False` says the rule is not of Junos. Only proxy.py imports this module. It never imports the proxy: the
proxy's services arrive as parameters, and the refusals are those of `netops_core`, which the proxy converts."""

from __future__ import annotations

from netops_core import tools
from netops_core.read.authorize import require

from .family_junos_slots import _JUNOS_VLAN_KEYWORDS
from .family_junos_config_rules import PLATFORMS as JUNOS_PROFILES

CONFIG_PLATFORMS = ("juniper_junos", "juniper_junos_els")
TRIAGE_IDENTITY = dict.fromkeys(JUNOS_PROFILES, "version")
TRIAGE_PORT_PROFILES = ("juniper_junos_els",)
TRIAGE_PORT_KINDS = ("junos_physical_interface",)
# The profiles whose MAC table is joined with a second read of the VLAN table.
MAC_VLAN_PROFILES = ("juniper_junos_els",)


def refused_slot(folded, kind):
    if kind == "junos_vlan_name":
        return any(word.startswith(folded) for word in _JUNOS_VLAN_KEYWORDS)
    if kind == "junos_firewall_filter":
        return any(word.startswith(folded) for word in ("regex", "version"))
    return None


def config_adapter(platform):
    from . import config_junos_adapter

    return config_junos_adapter if platform in CONFIG_PLATFORMS else None


def live_comparison(platform, base, other):
    from . import config_junos_adapter

    return platform in config_junos_adapter.PLATFORMS and config_junos_adapter.live_comparison(base, other)


def authorize_triage_port(args, section, *, valid):
    """True when the target is Junos and its `triage_port` is permitted; `valid` checks one typed inventory value."""
    if section.catalog_platform() != "juniper_junos_els":
        return False
    if not valid(args["interface"], "junos_physical_interface"):
        raise tools.PlanArgumentError("interface")
    if args.get("domain", "s0") != "s0":
        raise tools.PlanArgumentError("domain", "domain applies only to Switch Engine triage_port")
    require("interface_details" in section.enabled_queries, "enabled_queries")
    require(args["interface"] in section.read_inventory.get("interfaces", ()), "interfaces")
    return True


def authorize_query(platform, query, section):
    from .query_catalog.junos import CONFIG_READ_QUERIES as JUNOS_CONFIG_READS, LOG_HISTORY_QUERY
    if platform in JUNOS_PROFILES and query in JUNOS_CONFIG_READS:
        require("read" in section.read_inventory.get("config_access", ()), "config_access")
    if platform in JUNOS_PROFILES and query == LOG_HISTORY_QUERY:
        require("uptime" in section.enabled_queries, "enabled_queries")


def check_log_window(platform, query, parameters):
    from .query_catalog.junos import LOG_HISTORY_QUERY, log_window
    if platform in JUNOS_PROFILES and query == LOG_HISTORY_QUERY:
        try:
            log_window(parameters)
        except ValueError as exc:
            raise tools.PlanArgumentError("parameters", str(exc)) from None


def rate_cost(tool, args, section):
    from .query_catalog.junos import LOG_HISTORY_QUERY
    if tool == "ssh_read" and args and args.get("platform") in JUNOS_PROFILES and args.get("query") == LOG_HISTORY_QUERY:
        return 2  # The log read can also read the enrolled device clock.
    if tool == "config_diff" and args is not None and args.get("platform") in ("juniper_junos",
                                                                               "juniper_junos_els"):
        from .config_junos_adapter import live_comparison
        if live_comparison(args.get("base_snapshot"), args.get("other_snapshot")):
            # show version, the visibility probe and show configuration | compare rollback <n> (junos config).
            return 3
    return None
