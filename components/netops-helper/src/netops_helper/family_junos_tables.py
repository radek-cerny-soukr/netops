"""Junos: the steps of the normalized table reads that only Junos has.

engine_tables.py asks for a step by its name at a fixed point and hands over the engine, whose names are read at each
use, and the state `p` of one read, or the services `s` and the request `ask` of a whole table. STEPS lists the platforms
that each step serves. Only engine_tables.py imports this module."""

from __future__ import annotations

PLATFORMS = frozenset({"juniper_junos", "juniper_junos_els"})
_JUNOS, _ELS = frozenset({"juniper_junos"}), frozenset({"juniper_junos_els"})
STEPS = {
    "prepare": _JUNOS, "mark_scope": _JUNOS, "limited_result": _JUNOS, "identity_refused": _JUNOS,
    "join_late": _ELS,
}


def prepare(engine, p):
    from .read_policy import is_private_table_query

    p.private = is_private_table_query(p.profile, p.query)
    if p.private and p.query not in p.tables.PRIVATE_BINDINGS.get((p.profile, p.table), ()):
        raise engine.PolicyScopeError('the query is reserved for its qualified normalized table')


def mark_scope(engine, p):
    if p.private:
        p.holder['junos_non_els_source'] = p.query


def limited_result(engine, p, result):
    if p.private and (p.state in ('unsupported', 'empty') or result['status'] == 'unparsed'):
        result.update(status='incomplete', ok=False, error_code='source_limit')
        result['coverage']['complete'] = False
        return result
    return None


def identity_refused(engine, p, exc):
    if p.private and exc.reason == 'junos_non_els_identity_unqualified':
        result = p.tables.parse(p.profile, p.table, p.query, '', status='incomplete')
        return dict(result, error_code='source_limit', warnings=[exc.reason])
    return None


def join_late(engine, s, ask, result, read):
    if ask.table == 'mac_entry' and result['records']:
        if 'vlans' in ask.auth.enabled_queries:
            vlans = read('vlans', 'vlan')
            result['sources'].extend(vlans['sources'])
            for row in result['records']:
                ids = {v['vlan_id'] for v in vlans['records'] if v['name'] == row.get('vlan_name')}
                if len(ids) == 1:
                    row['vlan_id'] = ids.pop()
            if vlans['status'] not in ('ok', 'empty'):
                result['status'] = vlans['status']
                # The failed join read names its cause, as a direct read would.
                result.update({key: vlans[key] for key in ('error_code', 'error') if key in vlans})
            result['unparsed'].extend({**line, 'query': 'vlans'} for line in vlans['unparsed'])
            result['coverage']['unparsed_lines'] = len(result['unparsed'])
            result['warnings'] = list(dict.fromkeys(result['warnings'] + vlans['warnings']))
            coverage_warnings = list(dict.fromkeys(result['coverage'].get('warnings', []) + vlans['coverage'].get('warnings', [])))
            if coverage_warnings:
                result['coverage']['warnings'] = coverage_warnings
            result['coverage']['missing_fields'] = sorted({k for row in result['records'] for k, v in row.items() if v is None})
            if not result['coverage']['missing_fields']:
                result['warnings'] = [warning for warning in result['warnings'] if warning != 'fields_absent_in_catalogue_output']
            result['coverage']['complete'] = vlans['coverage']['complete'] and result['status'] in ('ok', 'empty') and not result['coverage']['missing_fields'] and not result['unparsed'] and not result['coverage'].get('warnings')
        else:
            result['warnings'].append('vlan_tag_join_not_enabled')
        return result
    return None
