"""Switch Engine (EXOS) and Fabric Engine hooks of the common table dispatcher (`netops_core.read.tables`), asked by
the adapter object of the role at the place of each rule.

A hook that answers None says the rule is not of Extreme. `s` holds the services of the dispatcher, `ask` the request
and `ctx` the state of one parse."""
from __future__ import annotations

import re

from netops_core.read import tables as k

from .tables_exos import EXOS_ROUTING_QUERIES


# The order also determines the order of the two route parsers in the catalogue.
IPV6_ROUTE_QUERIES = (('exos', 'route', 'ipv6_route_table'), ('exos', 'route', 'ipv6_route_table_vr'))


def register_tables(bindings, parsers, parse):
    bindings['exos'] = {
        'interface': 'ports', 'vlan': 'vlan_summary', 'mac_entry': 'mac_table',
        'neighbor_l3': 'arp_table', 'neighbor_l3_v6': 'ipv6_neighbors', 'lldp_neighbor': 'lldp_neighbors_detail',
        'route': 'route_table', 'route_all': 'route_table', 'route_v6': 'ipv6_route_table',
        'aggregate': 'lacp', 'lag': 'lag_summary',
    }
    parsers['exos'] = parse


def register_routing(parsers, *, routes, ospf, bgp):
    for key in IPV6_ROUTE_QUERIES:
        parsers[key] = routes
    parsers['exos', 'ospf_neighbor', 'ospf_neighbors'] = lambda table, text: ospf(table, text, family='ipv4')
    parsers['exos', 'ospf_neighbor', 'ospfv3_neighbors'] = lambda table, text: ospf(table, text, family='ipv6')
    parsers['exos', 'bgp_peer', 'bgp_summary'] = bgp


# ---- request --------------------------------------------------------------------------------------------------

def claim(s, ask):
    if ask.profile == 'fabric_engine':
        return s.fabric_engine_tables.request(
            ask.table, ask.vlan_id, ask.mac, ask.ip, ask.interface, ask.managed_switch, ask.vr, ask.vrf,
            ask.address_family, enabled_queries=ask.enabled_queries)
    return None


def vr_applies(ask):
    return ask.profile == 'exos' and ask.table in ('route', 'neighbor_l3')


def address_family_served(ask, *, routing_query):
    """`routing_query` is the role's `exos_routing_query`, which knows the registered parsers."""
    profile, table, family = ask.profile, ask.table, ask.address_family
    return (profile == 'exos' and table == 'neighbor_l3' and family in ('ipv4', 'ipv6')
            or profile == 'exos' and routing_query(table, family) is not None)


def lease_request(s, ask):
    """The dhcp_binding request."""
    if ask.profile == 'exos':
        if ask.managed_switch is not None or ask.vlan_id is not None:
            raise ValueError('Switch Engine DHCP bindings apply to enrolled local VLAN names')
        return 'dhcp_server', {'vlan': s.validate_slot(ask.interface, 'vlan_name')} if ask.interface is not None else {}, {
            **({'mac': s.validate_slot(ask.mac, 'mac_literal')} if ask.mac is not None else {}),
            **({'ip': s.validate_slot(ask.ip, 'ipv4_neighbor')} if ask.ip is not None else {}),
        }
    return None


def port_tables(s, ask):
    table, interface = ask.table, ask.interface
    if ask.profile == 'exos' and table in s.exos_ports.BINDINGS:
        if any(v is not None for v in (ask.vlan_id, ask.mac, ask.ip, ask.managed_switch)):
            raise ValueError('filter does not apply to this table')
        if table == 'poe_budget':
            if interface is not None:
                raise ValueError('interface does not apply to the switch power budget')
            return 'inline_power', {}, {}
        if interface is None:
            raise ValueError('interface is required for this Switch Engine port table')
        return s.exos_ports.BINDINGS[table], {'interface': s.validate_slot(interface, 'extreme_physical_port')}, {}
    return None


def scoped_query(ask, query, key, filters):
    if ask.profile == 'exos' and ask.vr is None:
        # Keep combined filters local after choosing the most selective supported
        # device-side lookup. No device-wide FDB/ARP read for a scoped request.
        scoped_parameters = {}
        if ask.table == 'mac_entry' and ask.mac is not None:
            query, scoped_parameters = 'mac_address', {'mac': filters['mac']}
        elif ask.table in ('mac_entry', 'neighbor_l3') and key != 'neighbor_l3_v6' and ask.vlan_id is not None:
            query = 'mac_vlan' if ask.table == 'mac_entry' else 'arp_vlan'
            scoped_parameters = {'vlan_id': str(filters['vlan_id'])}
        return query, scoped_parameters
    return None


def routing_query(s, ask):
    if ask.profile == 'exos' and ask.table in ('ospf_neighbor', 'bgp_peer'):
        return (s.exos_routing_query(ask.table, ask.address_family),)
    return None


def vr_query(s, ask, query, parameters):
    if ask.profile == 'exos' and ask.vr is not None:
        # A VR-qualified read is already scoped to one VR; vlan/mac filters stay local.
        query += '_vr'
        parameters['vr'] = ask.vr
        return query, s.READ_QUERIES[ask.profile][query]
    return None


# ---- parse ----------------------------------------------------------------------------------------------------

def parse_state(ctx):
    profile, query, facts = ctx.profile, ctx.query, ctx.facts
    facts['exos_dhcp'] = exos_dhcp = (profile, ctx.table, query) == ('exos', 'dhcp_binding', 'dhcp_server')
    exos_routes = profile == 'exos' and ctx.table == 'route' and query in (
        'route_table', 'route_table_vr', 'ipv6_route_table', 'ipv6_route_table_vr')
    if ctx.state == 'empty' and (exos_dhcp or exos_routes):
        if exos_routes and query.startswith('ipv6_'):
            facts['exos_blank_ipv6_route'] = True
        ctx.state = 'unparsed'
    facts['exos_routing'] = exos_routing = profile == 'exos' and query in EXOS_ROUTING_QUERIES.values()
    if exos_routing and ctx.state in ('empty', 'not_applicable'):
        # The only blank answer qualified for these tables is the EXOS OSPFv2
        # newline with exit 250, recognized by the engine after checking stderr.
        if not (ctx.state == 'empty' and query == 'ospf_neighbors' and ctx.rc == 250 and ctx.text == '\n'):
            ctx.state = 'unparsed'


def late_answer(s, ctx):
    # Exact EXOS negative answers are evidence of absence, not failed reads.
    # Keep transport/pager failures and every unrecognized error fail-closed.
    if (ctx.profile == 'exos' and ctx.rc in (0, None, 250)
            and ctx.state not in ('truncated', 'timeout')
            and s.exos_ports.not_applicable(ctx.table, ctx.text, ctx.command)):
        return k.answer(s, ctx, 'not_applicable')
    return None


def parser_for(s, ctx, parser):
    if ctx.facts['exos_dhcp']:
        command = ctx.command
        parser = lambda _table, output: s.switch_dhcp.exos_leases(output, command)
    return parser


def rows_fixup(ctx):
    if ctx.facts['exos_routing'] and ctx.query == 'bgp_summary':
        all_peers = len(ctx.rows)
        ctx.rows = [row for row in ctx.rows if row['address_family'] == 'ipv4']
        ctx.facts['excluded_ipv6_peers'] = all_peers - len(ctx.rows)


def scope_checks(ctx):
    if ctx.profile == 'exos' and ctx.table == 'route' and ctx.command:
        selected_vr = re.search(r' vr ([A-Za-z0-9][A-Za-z0-9_.:-]{0,63})$', ctx.command)
        if selected_vr:
            for row in ctx.rows:
                row['vrf'] = selected_vr[1]


def optional(ctx, fields):
    if ctx.facts['exos_dhcp']:
        fields.add('vlan_id')
    if ctx.facts['exos_routing'] and ctx.query == 'ospfv3_neighbors':
        fields.add('address')


def result_early(ctx, result):
    # The Helper checks for blank lookups after parse_state, when this reply is already unparsed.
    if ctx.facts.get('exos_blank_ipv6_route'):
        ctx.facts['blank_lookup'] = True
    if ctx.facts['exos_routing'] and ctx.query == 'bgp_summary':
        result['coverage']['address_family'] = 'ipv4'
        if ctx.facts.get('excluded_ipv6_peers'):
            result['coverage']['excluded_ipv6_peers'] = ctx.facts['excluded_ipv6_peers']
            result['warnings'].append('ipv6_peers_outside_address_family')
    if ctx.facts['exos_routing'] and ctx.state not in ('ok', 'empty'):
        result['reason'] = 'source_limit'
