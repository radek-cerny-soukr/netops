"""Read-only EXOS port triage with query-level evidence and explicit gaps."""
from __future__ import annotations

from . import switch_mlag_exos


def _read(item, rows):
    """The envelope of an MLAG reply that was read whole: its rows, or `empty` when the switch lists none."""
    status, normalized = 'ok' if rows else 'empty', item['normalized']
    return {**item, 'status': status, 'normalized': {
        **normalized, 'status': status, 'coverage': {**normalized['coverage'], 'complete': True},
        'records': [{key: value for key, value in row.items() if key != 'missing_fields'} for row in rows],
        'sources': [{**source, 'status': status} for source in normalized['sources']]}}


def run(interface, domain, read_table, read_raw):
    evidence, missing, findings = {}, [], []
    for table in ('interface', 'port_vlan', 'interface_errors', 'lldp_neighbor', 'poe_port', 'optics_port', 'lacp_member'):
        item = read_table(table)
        if item.get('status') not in ('ok', 'empty', 'not_applicable') or not item.get('coverage', {}).get('complete'):
            missing.append(table)
        elif 'exit_status_250' in item.get('warnings', ()):
            # `show vlan detail` ends with exit status 250 also after a complete answer.
            item = {**item, 'warnings': [warning for warning in item['warnings'] if warning != 'exit_status_250']}
        evidence[table] = item
    for query, parameters in (('stp_port_detail', {'interface': interface, 'domain': domain}),
                              ('mlag_peer', None), ('mlag_ports', None)):
        item = read_raw(query, parameters)
        evidence[query] = item
        # Unsupported MLAG is optional on standalone switches. Preserve the raw
        # refusal and its status so a caller can distinguish it from a read error.
        if (query in ('mlag_peer', 'mlag_ports') and item.get('status') in ('unsupported', 'not_applicable')
                and item.get('rc') in (0, 250, 254) and not item.get('truncated') and item.get('next_offset') is None):
            item = {**item, 'status': 'not_applicable', 'original_status': item['status'], 'ok': True}
            evidence[query] = item
            continue
        import re
        cli_error = re.search(r'(?m)^\s*(?:Error:|%% |Invalid input|Incomplete command)', item.get('untrusted_device_output', ''))
        if cli_error or not item.get('ok') or item.get('truncated') or item.get('next_offset') is not None or item.get('status') in ('truncated', 'permission_denied', 'transport_error', 'timeout', 'unsupported', 'not_applicable'):
            missing.append(query)
        elif query in ('mlag_peer', 'mlag_ports'):
            mlag = item['mlag']
            if query == 'mlag_peer':
                mlag = switch_mlag_exos.finished_peer(mlag, item['untrusted_device_output'])
                item = evidence[query] = {**item, 'mlag': mlag}
            # The list of ports is proven by its printed count, the list of peers by `finished_peer`.
            if mlag['state'] in ('measured', 'not_configured'):
                evidence[query] = _read(item, mlag['peers' if query == 'mlag_peer' else 'members'])
            else:
                missing.append(query)
    for row in evidence['interface'].get('records', []):
        if row.get('oper_status') == 'down':
            findings.append({'code': 'link_down', 'source': 'interface', 'port': interface})
    for row in evidence['interface_errors'].get('records', []):
        counters = {key: row[key] for key in ('crc', 'rx_errors', 'tx_errors') if row.get(key)}
        if counters:
            findings.append({'code': 'cumulative_errors_present', 'source': 'interface_errors', 'counters': counters,
                             'meaning': 'Cumulative counters do not prove an ongoing fault; compare another measurement.'})
    for row in evidence['lacp_member'].get('records', []):
        if row.get('mux_state') != 'Collect-Dist':
            findings.append({'code': 'lacp_not_collecting_distributing', 'source': 'lacp_member'})
    for row in evidence['poe_port'].get('records', []):
        if row.get('fault'):
            findings.append({'code': 'poe_fault', 'source': 'poe_port', 'fault': row['fault']})
    for row in evidence['optics_port'].get('records', []):
        if row.get('alerts'):
            findings.append({'code': 'optical_alarm', 'source': 'optics_port', 'alerts': row['alerts']})
        if row.get('state') == 'partial':
            findings.append({'code': 'dom_incomplete', 'source': 'optics_port'})
    detail = evidence['stp_port_detail']
    if 'stp_port_detail' not in missing:
        import re
        if re.search(r'Port State\s*:\s*(BLOCKING|DISCARDING|LEARNING|LISTENING)\b', detail.get('untrusted_device_output', ''), re.I):
            findings.append({'code': 'stp_not_forwarding', 'source': 'stp_port_detail'})
    # No causal assertion based only on missing/empty evidence or cumulative errors.
    return {'ok': not missing, 'interface': interface, 'domain': domain, 'evidence': evidence,
            'findings': findings, 'missing': missing,
            'verdict': 'incomplete' if missing else 'findings' if findings else 'no_fault_observed'}
