"""Normalized `ip_interface` table: IPv4 address, prefix length, SVI VLAN and state of each interface.

One record per IPv4 address the output prints; an interface without an address is no record
(its state is in the `interface` table). The parsers are bound per (profile, table, query) in
`tables.QUERY_PARSERS`. IOS, IOS XE and NX-OS print no mask: `join` takes the prefix length from
the connected route of the same interface in a second read (`route_table`), and EXOS the VLAN tag
from `vlan_summary`. A value no output gives stays null; nothing is guessed from a name or a
subinterface number. On an IOS/IOS XE router the `interface` table comes from the same
`show ip interface brief` (name, Status, Protocol), because the router has no `show interfaces status`.
"""
from __future__ import annotations

import ipaddress
import re

from netops_core.api import Family
from netops_core.registry import layer
from netops_core.read.ip_interfaces import (  # noqa: F401  (the same code of the Core, under the names this module has always had)
    TABLE, gateways, masks,
)
from netops_core.read.ip_interfaces import address as _address

from . import deferred, plugin_host


@deferred.once
def _ar():
    return layer(Family.ARISTA, "read.hport")


@deferred.once
def _ju():
    return layer(Family.JUNIPER, "read.hport")


@deferred.once
def _cs():
    from . import port_errors  # noqa: F401  (binds the shared parsers of the role to the layer)
    return layer(Family.CISCO, "read.hport")


# The catalogue output each profile reads for the table.
@deferred.once
def _queries():
    return {**_cs().ip_interfaces___queries(), **_ar().QUERIES, 'exos': 'ipconfig', **_ju().QUERIES, 'fortinet': 'system_interfaces'}


SVI = re.compile(r'(?:Vlan|Vl|vlan|irb\.)([0-9]+)')
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}')


def name(value):
    """Canonical interface name: the shared port normalizer, else the safe name as printed (EXOS VLAN, FortiOS)."""
    from . import tables as t

    try:
        return t.port(value)
    except ValueError:
        if NAME.fullmatch(value):
            return value
        raise


def address(row, ip, vrf=None):
    """A record for one IPv4 address (the rule is the Core's, over the record shape of this role)."""
    from . import tables as t

    return _address(row, ip, vrf, tables=t)


def _ip_parsers(parsers, *, logical=False):
    # Bind once per parser, including profiles that share the same parser.
    def bind(parser):
        def parse(table, text):
            from . import tables as t

            if logical:
                return parser(table, text, scan=t.scan, address=address, name=name, record=t.record,
                              JUNOS_NAME=layer(Family.JUNIPER, 'read.htab').JUNOS_NAME)
            return parser(table, text, scan=t.scan, address=address, name=name)
        return parse

    bound = {parser: bind(parser) for parser in set(parsers.values())}
    return {profile: bound[parser] for profile, parser in parsers.items()}


def exos(table, text):
    from . import tables as t

    return plugin_host.xt_layer('read.ip_interfaces_exos').exos(table, text, tables=t, address=address, name=name)


def fortinet(table, text):
    return plugin_host.family_layer('fortinet', 'read.ip_interfaces_fortinet').fortinet(table, text, plugin_host=plugin_host)


@deferred.once
def _parsers():
    return {**_cs().ip_interfaces___parsers(), **_ip_parsers(_ar().PARSERS), 'exos': exos,
            **_ip_parsers(_ju().PARSERS, logical=True), 'fortinet': fortinet}


def tags(rows, vlans):
    """EXOS: the routed interface is the VLAN itself; its tag comes from the VLAN table by name."""
    for row in rows:
        ids = {vlan['vlan_id'] for vlan in vlans if vlan['name'] == row['interface']}
        if len(ids) == 1 and row['vlan_id'] is None:
            row['vlan_id'] = ids.pop()


# The second read that supplies what the main output lacks: (query, table, fill).
@deferred.once
def _joins():
    return {'linux': ('routes', 'route', gateways), **_cs().ip_interfaces__JOINS, 'exos': ('vlan_summary', 'vlan', tags)}


# Platforms with additional reads that a layer of their plugin names.
PLUGIN_LAYERS = {'linux': 'read.ip_interfaces_linux'}


def _family(profile):
    return plugin_host.family_layer(profile, PLUGIN_LAYERS[profile]) if profile in PLUGIN_LAYERS else None


def join_query(profile, enabled_queries):
    """The query of the second read when it will run (for the rate cost), else None."""
    query = _joins().get(profile, (None,))[0]
    return query if query in enabled_queries else None


def link_addresses(rows, links):
    """Join the printed MAC and administrative state by the Linux interface name."""
    for row in rows:
        matches = [link for link in links if link['name'] == row['interface']]
        if len(matches) == 1:
            row['mac'] = matches[0]['mac']
            row['admin_status'] = matches[0]['admin_status']


def join_queries(profile, enabled_queries):
    """All enrolled auxiliary queries, also used to charge the proxy read budget."""
    if (family := _family(profile)) is not None:
        return family.join_queries(enabled_queries)
    query = join_query(profile, enabled_queries)
    return (query,) if query else ()


def join(profile, result, enabled_queries, read):
    """Complete addresses within this read, using only enrolled catalogue queries."""
    from . import tables as t

    if profile not in _joins() or not result['records']:
        return result
    family = _family(profile)
    joins = [(*family.LINKS, link_addresses), _joins()[profile]] if family is not None else [_joins()[profile]]
    for query, table, fill in joins:
        if query not in enabled_queries:
            result['warnings'].append(query + '_join_not_enabled')
            continue
        other = read(query, table)
        result['sources'].extend(other['sources'])
        # Keep recognized gateways even when other routes cannot be parsed.
        # Only unknown defaults can affect the gateway join.
        partial_routes = family is not None and query == family.PARTIAL_QUERY and other['status'] == 'unparsed'
        if other['status'] in ('ok', 'empty') or partial_routes:
            fill(result['records'], other['records'])
            if partial_routes:
                defaults = [line['text'].strip() for line in other['unparsed']
                            if re.match(r'default(?:\s|$)', line['text'].strip())]
                if defaults:
                    result['warnings'].append('routes_partial')
                    devices = [set(re.findall(r'(?:^|\s)dev\s+(\S+)', line)) for line in defaults]
                    affected = set().union(*devices)
                    # A multipath default has no device in its header. Its unreadable hop
                    # can affect any IPv4 interface, including one with a known next hop.
                    unscoped = any(not names for names in devices)
                    ipv4_rows = [row for row in result['records'] if ipaddress.ip_address(row['ip']).version == 4]
                    if unscoped:
                        for row in ipv4_rows:
                            row['gateway'] = None
                    if any(row['gateway'] is None and (unscoped or row['interface'] in affected) for row in ipv4_rows):
                        result['coverage'].setdefault('warnings', []).append('routes_partial')
        elif result['status'] in ('ok', 'empty'):
            result['status'] = other['status']
            # The failed join read names its cause, as a direct read would.
            result.update({key: other[key] for key in ('error_code', 'error') if key in other})
        if not partial_routes:
            result['unparsed'].extend({**line, 'query': query} for line in other['unparsed'])
        coverage = result['coverage']
        coverage['unparsed_lines'] = len(result['unparsed'])
        warnings = list(dict.fromkeys(coverage.get('warnings', []) + ([] if partial_routes else other['coverage'].get('warnings', []))))
        if warnings:
            coverage['warnings'] = warnings
        coverage['missing_fields'] = sorted(field for field in t.FIELDS[TABLE] if field not in t.optional_fields(profile, TABLE)
                                            and all(row.get(field) is None for row in result['records']))
        result['warnings'] = [warning for warning in dict.fromkeys(result['warnings'] + ([] if partial_routes else other['warnings']))
                              if warning != 'fields_absent_in_catalogue_output' or coverage['missing_fields']]
        coverage['complete'] = (result['status'] in ('ok', 'empty') and not coverage['missing_fields']
                                and not result['unparsed'] and not coverage.get('warnings'))
    return result


def _moved(name):
    """The loader of a name whose code is in the plugin, for the modules that read it here."""
    return lambda: getattr(_cs(), "ip_interfaces__" + name)


__getattr__ = deferred.attributes(
    __name__, QUERIES=_queries, PARSERS=_parsers, JOINS=_joins,
    **{name: _moved(name) for name in ("ROUTER_INTERFACES", "ios", "nxos", "ios_addresses", "NXOS_ADDRESS_TABLES",
                                       "NXOS_ADDRESS_HEADING", "nxos_address_inventory")})
