"""IPv6 route parsing: EXOS and EOS route tables and one FortiOS IPv6 route lookup ("get router info6 routing-table <address>") as route records.

For FortiOS, only the grammar measured on FortiGate-60F 7.6.8 build 3744 (VDOM disabled, VRF 0) is recognized:
one "Routing entry for <IPv6 prefix>" block of a best connected route whose next hop is
"* directly connected, <interface>" (one next hop), and the exact answer "% Network not in table" (no route).
Every other shape (gateways, several entries, non-best or other protocols, another VRF, IPv4 or mixed
notation, refusals, a lone header) is returned whole as unparsed lines with no records, so it is
never reported as an empty table. This is no qualification of IPv6 forwarding, static, BGP, ECMP,
recursive routes or multi-VDOM operation.
"""
from __future__ import annotations

from types import SimpleNamespace

from netops_core import registry
from netops_core.api import Family
from netops_core.registry import layer
from . import deferred


# (profile, table, query) whose blank capture is not the recognized no-route answer.
@deferred.once
def _queries():
    from . import plugin_host
    local = plugin_host.family_layer("fortinet", "read.tables_fortinet")
    switch = plugin_host.family_layer("exos", "read.tables_hooks_extreme")
    return frozenset().union(local.IPV6_ROUTE_QUERIES, switch.IPV6_ROUTE_QUERIES,
                             layer(Family.ARISTA, "read.hdiag").QUERIES)


def _plugin(name, **request):
    from . import plugin_host
    return plugin_host.plugin_call('fortios_routes.' + name, 'fortinet', request)


def blank(text):
    """True when nothing but the known CLI prompt framing and blank lines remains: no answer at all."""
    return _plugin('blank', text=text)


def routes(table, text):
    """(rows, unparsed) of one FortiOS lookup (the rule is `fortios_routes.routes` of the plugin)."""
    return _plugin('routes', table=table, text=text)


def exos_routes(table, text):
    from . import plugin_host, tables
    return plugin_host.xt_layer('read.routes_ipv6_exos').exos_routes(
        table, text, tables=SimpleNamespace(record=tables.record, matches=tables.matches, EXOS_HEADINGS=tables.EXOS_HEADINGS))


def _tables():
    from . import tables
    return tables


@deferred.once
def _route_parsers():
    parsers = registry.layer(Family.CISCO, "read.route_ipv6")
    parsers.bind(_tables)
    return parsers


def fortios_table(table, text):
    from . import plugin_host
    return plugin_host.plugin_call('fortios_routes.fortios_table', 'fortinet', dict(table=table, text=text))


__getattr__ = deferred.attributes(
    __name__, QUERIES=_queries, _parsers=_route_parsers,
    ios_table=lambda: _route_parsers().route_ipv6__ios_table, nxos=lambda: _route_parsers().route_ipv6__nxos)
