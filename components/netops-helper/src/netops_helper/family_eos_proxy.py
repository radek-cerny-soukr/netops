"""Arista EOS rules of the proxy for one read: the permission of a tool and the facts of the family.

The proxy keeps the order of the checks and calls these functions at the place of each rule. Only proxy.py imports
this module. It never imports the proxy: the refusals are those of `netops_core`, which the proxy converts."""

from __future__ import annotations

from netops_core import tools
from netops_core.read.authorize import ScopeRefused

CONFIG_PLATFORMS = ("arista_eos",)
# The reads of config_diff startup against running: two identity/capture pairs and the native diff status.
STARTUP_DIFF_READS = {"arista_eos": 5}
# triage_port: the slot kind of the port and the query that the target must enable.
TRIAGE_PORT = {"arista_eos": ("eos_stp_interface", "stp_interface_detail")}
TRIAGE_PORT_PROFILES = tuple(TRIAGE_PORT)
TRIAGE_PORT_KINDS = ("eos_stp_interface",)


def config_adapter(platform):
    from netops_helper import config_arista_eos_adapter

    return config_arista_eos_adapter if platform in CONFIG_PLATFORMS else None


def check_triage_domain(profile, domain):
    if profile == "arista_eos" and domain != "s0":
        raise tools.PlanArgumentError("domain", "domain applies only to Switch Engine triage_port")


def authorize_mac_table(profile, table, query, args, section):
    if profile == 'arista_eos' and table == 'mac_entry' and query not in section.enabled_queries:
        from netops_helper.eos_ports import mac_queries
        raise ScopeRefused({"field": "enabled_queries", "queries": mac_queries(
            args.get('vlan_id'), args.get('mac'), args.get('interface'))})
