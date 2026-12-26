"""Cisco: the steps of the normalized table reads that only IOS, IOS XE and NX-OS have.

engine_tables.py asks for a step by its name at a fixed point and hands over the engine, whose names are read at each
use, and the state `p` of one read, or the services `s` and the request `ask` of a whole table. STEPS lists the platforms
that each step serves. Only engine_tables.py imports this module."""

from __future__ import annotations

from .query_catalog.cisco import IOS_XE_PORT_QUERIES

PLATFORMS = frozenset({"cisco_ios", "cisco_xe", "cisco_nxos"})
_NXOS = frozenset({"cisco_nxos"})
STEPS = {
    "mark_scope": PLATFORMS, "raw_text": PLATFORMS, "row_filters": PLATFORMS, "firmware": PLATFORMS,
    "join_early": _NXOS, "join_late": PLATFORMS, "narrow": _NXOS,
}


def mark_scope(engine, p):
    if p.profile == 'cisco_ios' and p.entry is not None and p.entry.empty_allowed:
        p.holder['ios_empty_allowed'] = True
    p.ios_security = p.query in engine._IOS_SECURITY_QUERIES.get(p.profile, {})
    if p.ios_security:
        p.holder['ios_security_read'] = True


def raw_text(engine, p):
    if p.query in {'boot_variables', 'boot_switch'}:
        from .cisco_system_state import redact_boot_urls
        return redact_boot_urls(p.output)
    return None


def row_filters(engine, p):
    if (p.parameters and 'interface' in p.parameters and (
            p.profile == 'cisco_nxos' and p.query in engine._NXOS_LINK_READS or
            p.profile == 'cisco_xe' and p.query in IOS_XE_PORT_QUERIES.keys() | {'interface_transceiver'})):
        field = 'local_port' if p.table.endswith('_neighbor') else 'port'
        return {field: p.tables.port(p.parameters['interface'])}
    return None


def firmware(engine, p):
    if p.ios_security:
        return engine._ios_security_firmware(p.holder, p.profile, p.query)
    if p.profile == 'cisco_nxos':
        return engine._nxos_firmware(p.holder, p.query)
    if p.profile == 'cisco_xe':
        return engine._ios_xe_port_firmware(p.holder, p.query)
    return None


def join_early(engine, s, ask, result, read):
    if (ask.table == 'redundancy_status' and result['coverage']['complete']
            and result['records'] and 'reset_reason' in ask.auth.enabled_queries):
        from .cisco_system_state import add_reset_history
        return add_reset_history(result, read('reset_reason', 'supervisor_reset_history'))
    return None


def join_late(engine, s, ask, result, read):
    auth, profile, table = ask.auth, ask.profile, ask.table
    if (profile in ('cisco_ios', 'cisco_xe') and table == 'route' and ask.query == 'route_lookup'
            and result['status'] == 'empty'):
        from . import route_fallback

        def read_route_table():
            if 'route_table' not in auth.enabled_queries:
                return s.tables.parse(profile, table, 'route_table', '', status='permission_denied')
            return read('route_table', table)

        return route_fallback.lookup(result, s.tables.literal(ask.ip)[1], read_route_table)
    if table == 'ip_interface' and profile == 'cisco_nxos' and ask.vrf is not None:
        # A management/customer interface must never borrow a mask from the default VRF.
        enabled = ('route_table',) if 'route_table_vrf' in auth.enabled_queries else ()
        return s.ip_interfaces.join(profile, result, enabled,
                                    lambda name, other: read(name + '_vrf', other, {'vrf': ask.vrf}))
    return None


def narrow(engine, s, ask, result):
    if ask.table == 'ip_interface_v6' and 'vlan_id' in ask.filters:
        selected_vlan = ask.filters.pop('vlan_id')
        result['records'] = [row for row in result['records'] if s.tables.vlan(row['interface']) == selected_vlan]
        return result
    return None
