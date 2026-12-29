from __future__ import annotations

from types import SimpleNamespace

from netops_core.api import Family
from netops_core.registry import layer

from .triage_health import _hdiag, Unparsed, UnsupportedPlatform, _lines, _parse  # noqa: F401  (the refusals of the calls below)


def _fortios():
    """The routing rules of the Fortinet plugin, loaded on first use."""
    from . import plugin_host
    return plugin_host.family_layer("fortinet", "read.routing_parsers")


def vdom_mode(text):
    return _parse(_fortios().vdom_mode, text)


def route_lookup(text):
    return _parse(_fortios().route_lookup, text)


def policy_routes(text, address, *, include_tuple_criteria=False):
    return _parse(_fortios().policy_routes, text, address, include_tuple_criteria=include_tuple_criteria)


def arp_table(text):
    return _parse(_fortios().arp_table, text)


def run(read, clock, address, alias):
    from . import plugin_host
    return _fortios().run(read, clock, address, alias, plugin_host=plugin_host)


def route_database(text, start, end):
    return _parse(_fortios().route_database, text, start, end)


def bgp_neighbors(text, start, end):
    return _parse(_fortios().bgp_neighbors, text, start, end)


def _ar_tables():
    from . import tables
    rules = layer(Family.ARISTA, "read.htab")
    return SimpleNamespace(
        route_eos=rules.route_eos,
        ospf_neighbors=tables.ospf_neighbors, EOS_OSPF_HEADER=rules.EOS_OSPF_HEADER, bgp_peers=tables.bgp_peers)


def _ju_tables():
    from . import tables
    rules = layer(Family.JUNIPER, "read.htab")
    return SimpleNamespace(
        route_junos=rules.route_junos, ospf_neighbors=tables.ospf_neighbors, junos_bgp_peers=rules.junos_bgp_peers)


_DIAGNOSTICS = {
    "IOS_TABLES", "ios_vrfs", "ios_vrf_interfaces", "ios_read", "ios_vrf_routes", "CISCO_RUNBOOK_TESTED",
    "cisco_runbook_plan", "CiscoRunbook", "_CISCO_LINK", "cisco_interface_line", "run_cisco_port",
    "cisco_route", "run_cisco_routing", "nxos_path_route",
}


def __getattr__(name):
    if name in _DIAGNOSTICS:
        return getattr(_hdiag(), "triage_routing__" + name)
    raise AttributeError(name)
