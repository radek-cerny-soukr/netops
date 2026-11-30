"""Qualified FortiLink table decoders and the bounded LAG read."""
from __future__ import annotations

import re

from . import fortios_vdom, fortiswitch_ports, switch_mclag
from .switch_managed import SERIAL

CONFIG = fortiswitch_ports.CONFIG
TRUNK_STATUS = 'switch_trunk_status'
STP = 'switch_stp'
MODULES = 'switch_modules'
LLDP_DETAIL = 'switch_lldp_port'
MAX_TRUNKS = 8

_PORT = r'port[1-9][0-9]{0,2}'
_NAME = r'[A-Za-z0-9_][A-Za-z0-9_-]{0,34}'
_SCOPE = re.compile(r'(?m)^(' + SERIAL + r'):\s*$')
_STP_HEADER = r'Port\s+Speed\s+Cost\s+Priority\s+Role\s+State\s+HelloTime\s+Flags'
_STP_PORT = re.compile(
    rf'({_NAME})\s+(?:-|\d+[MG])\s+(\d+)\s+(\d+)\s+'
    r'(ROOT|DESIGNATED|ALTERNATE|BACKUP|DISABLED|MASTER)\s+'
    r'(FORWARDING|LEARNING|DISCARDING|LISTENING|BLOCKING)\s+\d+(?:\s+[A-Z]{2})*')
_BRIDGE_MAC = r'[0-9a-fA-F]{12}'
_MODULE_HEADER = r'Portname\s+State\s+Type\s+DMI\s+Transceiver\s+RX\s+Vendor\s+Part Number\s+Serial Number'


def enrollments(inventory, serial):
    pairs = set(inventory.get('managed_switch_trunk_bindings', ()))
    return sorted({trunk for trunk in inventory.get('managed_switch_trunks', ())
                   if f'{serial}:{trunk}' in pairs})


def _problem(detail):
    return {'line': 1, 'text': detail}


def _source_limit(result):
    result.update(status='incomplete', ok=False, reason='source_limit')
    result['coverage']['complete'] = False
    return result


def unavailable_vlan(auth, parameters, read):
    from . import tables

    return _source_limit(tables.parse('fortinet', 'vlan', None, '', status='incomplete'))


def _bridge_id(priority, mac):
    return f'{int(priority)}.' + ':'.join(mac[index:index + 2] for index in range(0, 12, 2)).lower()


def spanning_tree(table, text):
    from . import tables

    if (len(_SCOPE.findall(text)) != 1 or not re.search(r'(?m)^Instance ID 0 \(CST\)\s*$', text)
            or not re.search(rf'(?m)^\s*{_STP_HEADER}\s*$', text)):
        return [], [_problem('unrecognized FortiLink CST output')]

    rows, unknown = tables.lines(text, lambda line: _stp_row(line), (
        r'Vdom:\s*\S+', SERIAL + r':', r'MST Instance Information, primary-Channel:',
        r'Instance ID 0 \(CST\)', r'Config\s+Priority \d+', rf'Bridge MAC {_BRIDGE_MAC}, MD5 Digest [0-9a-fA-F]+',
        rf'Root\s+MAC {_BRIDGE_MAC}, Priority \d+, Path Cost \d+, Remaining Hops \d+',
        rf'Regional Root\s+MAC {_BRIDGE_MAC}, Priority \d+, Path Cost \d+',
        r'\(This bridge is the (?:regional )?root\)',
        r'Active Times\s+Forward Time \d+, Max Age \d+, Remaining Hops \d+',
        r'TCN Events\s+Triggered \d+(?: \([^()]+\))?, Received \d+(?: \([^()]+\))?',
        _STP_HEADER, r'[_ ]+', r'Flags: EN\(STP enable\), ED\(Edge\), LP\(Loop Protection Triggered\)',
        r'RG\(Root Guard Triggered\), BG\(BPDU Guard Triggered\), IC\(PVST Port Inconsistent\)',
        r'MV\(PVST Port Vlan Mismatch\)',
    ))
    if not rows or len(rows) != len({row['port'] for row in rows}):
        unknown.append(_problem('missing or duplicate FortiLink CST ports'))
    if table == 'stp_port':
        return rows, unknown
    bridges = re.findall(rf'(?m)^\s*Config\s+Priority (\d+)\s+Bridge MAC ({_BRIDGE_MAC}),', text)
    roots = re.findall(rf'(?m)^\s*Root\s+MAC ({_BRIDGE_MAC}), Priority (\d+), Path Cost (\d+),', text)
    root_ports = [row['port'] for row in rows if row['role'] == 'root']
    if len(bridges) != 1 or len(roots) != 1:
        return [], [*unknown, _problem('missing or duplicate FortiLink CST bridge identifiers')]
    bridge_id = _bridge_id(*bridges[0])
    mac, priority, cost = roots[0]
    root_id = _bridge_id(priority, mac)
    if ((bridge_id == root_id and (root_ports or int(cost) != 0))
            or (bridge_id != root_id and len(root_ports) != 1)):
        unknown.append(_problem('FortiLink CST root port is unproven'))
    return [tables.record(table, bridge_id=bridge_id, root_id=root_id, root_cost=int(cost),
                          root_port=root_ports[0] if len(root_ports) == 1 else None)], unknown


def _stp_row(line):
    from . import tables

    if match := _STP_PORT.fullmatch(line):
        port, cost, priority, role, state = match.groups()
        return {**tables.record('stp_port', instance='0', port=port, cost=int(cost),
                                role=role.lower(), state=state.lower()), 'priority': int(priority)}
    return None


def transceivers(table, text):
    # Both measured families explicitly show EMPTY cages. An occupied module/DOM layout requires its own qualification.
    if (len(_SCOPE.findall(text)) != 1 or not re.search(rf'(?m)^\s*{_MODULE_HEADER}\s*$', text)
            or not re.search(rf'(?m)^\s*{_PORT}\s+EMPTY\s*$', text)):
        return [], [_problem('unrecognized FortiLink module summary')]
    from . import tables

    rows, unknown = tables.lines(text, lambda line: None, (
        r'Vdom:\s*\S+', SERIAL + r':', _MODULE_HEADER, r'[_ ]+', rf'{_PORT}\s+EMPTY',
    ))
    # The CLI gives no cage count or terminator. The reported empty cages do not prove the full population.
    return rows, [*unknown, _problem('FortiLink module census is unverified')]


def finalized(query, command, text, result):
    """Map unqualified formats and missing sources to a gap; preserve refusal and transport statuses."""
    serial = command.split()[4 if query == STP else 5] if command and query in (STP, MODULES) else None
    if command and (fortios_vdom.diagnose_refused(command, text)
                    or re.search(r'(?mi)^\s*(?:permission denied|access denied)\b', text)):
        result.update(status='permission_denied', ok=False, records=[])
        result['coverage'].update(complete=False, parsed_records=0)
    elif (result['status'] in ('unparsed', 'unsupported', 'not_applicable')
          or result['status'] == 'permission_denied' and re.search(r"(?mi)^\s*command parse error before '", text)
          or result['status'] == 'empty' and not text.strip()):
        _source_limit(result)
    if serial and _SCOPE.findall(text) != [serial] and result['status'] in ('ok', 'empty', 'incomplete'):
        result.update(records=[], unparsed=[_problem('FortiLink output identifies a different switch')])
        result['coverage'].update(parsed_records=0, unparsed_lines=1)
        _source_limit(result)
    return result


def trunk_config(text, serial):
    """Project one selected managed configuration to its explicitly configured trunks."""
    entries, unknown = fortiswitch_ports._entries(text, ('switch-controller managed-switch',))
    if len(entries) != 1 or (entries[0][1].get('sn', [entries[0][0]]) != [serial]):
        return [], [*unknown, _problem('FortiLink configuration identifies a different switch')]
    ports, malformed = fortiswitch_ports._entries(text, ('switch-controller managed-switch', 'ports'))
    if not ports or malformed or unknown:
        return [], [*malformed, *unknown, _problem('incomplete FortiLink port configuration')]
    trunks = []
    for name, fields in ports:
        if fields.get('type') != ['trunk'] and not fields.get('members') and not fields.get('member'):
            continue
        members = fields.get('members', fields.get('member', []))
        if (not re.fullmatch(_NAME, name) or not all(re.fullmatch(_PORT, member) for member in members)
                or len(set(members)) != len(members)):
            unknown.append(_problem('invalid FortiLink trunk configuration'))
            continue
        mode = fields.get('mode', [None])[0]
        trunks.append({'name': name, 'protocol': _protocol(mode), 'status': None,
                       'members': [{'port': member, 'status': None} for member in members]})
    return trunks, unknown


def configuration_view(text, serial):
    """Keep the existing raw VLAN projection private to its callers; LAG only needs projected trunk attributes."""
    import json

    entries, unknown = fortiswitch_ports._entries(text, ('switch-controller managed-switch',))
    if len(entries) != 1 or entries[0][1].get('sn', [entries[0][0]]) != [serial]:
        return 'FortiLink configuration identifies a different switch\n'
    ports, malformed = fortiswitch_ports._entries(text, ('switch-controller managed-switch', 'ports'))
    lines = ['config switch-controller managed-switch', f'    edit "{serial}"', '        config ports']
    for name, fields in ports:
        lines.append('            edit ' + json.dumps(name))
        for field in ('type', 'member', 'members', 'mode'):
            if values := fields.get(field):
                lines.append('                set ' + field + ' ' + ' '.join(json.dumps(value) for value in values))
        lines.append('            next')
    lines.extend(('        end', '    next', 'end'))
    if unknown or malformed:
        lines.append('unrecognized FortiLink configuration syntax')
    return '\n'.join(lines) + '\n'


def _protocol(mode):
    return 'lacp' if mode in ('lacp-active', 'lacp-passive') else 'static' if mode == 'static' else None


def lag_rows(text, command):
    if not command:
        return [], [_problem('FortiLink LAG read lacks its selector')]
    args = command.split()
    if args[:3] == ['show', 'switch-controller', 'managed-switch']:
        return trunk_config(text, args[-1])
    serial, trunk = args[-2:]
    scopes = _SCOPE.findall(text)
    if scopes != [serial] or re.findall(r'(?m)^\s*Trunk Name:\s+(\S+)\s*$', text) != [trunk]:
        return [], [_problem('FortiLink trunk output does not match the enrolled switch and trunk')]
    found = switch_mclag.summarize(TRUNK_STATUS, text, {'mclag_trunk': trunk})
    if found['state'] not in ('ok', 'down', 'degraded'):
        return [], [_problem('incomplete FortiLink trunk status')]
    members = found['members']
    if len({member['port'] for member in members}) != len(members):
        return [], [_problem('duplicate FortiLink trunk members')]
    mode = re.search(r'(?m)^\s*Mode:\s+(\S+)', text)
    failures = {}
    for block in re.split(r'(?m)^slave:\s+', text)[1:]:
        if count := re.search(r'(?m)^\s+link failure count:\s+(\d+)\s*$', block):
            failures[block.splitlines()[0].strip()] = int(count[1])
    for member in members:
        member['link_failure_count'] = failures.get(member['port'])
    return [{'name': trunk, 'protocol': _protocol(mode[1] if mode else None),
             'status': found['trunk_status'], 'role': found['role'], 'members': members}], []


def read_lag(auth, parameters, read):
    serial = parameters['managed_switch']
    result = read(CONFIG, 'lag', parameters)
    if result['status'] not in ('ok', 'empty'):
        return result
    configured = {row['name']: row for row in result['records']}
    enrolled = enrollments(auth.read_inventory, serial)
    allowed = set(enrolled[:MAX_TRUNKS])
    names = list(dict.fromkeys((*enrolled, *configured)))
    rows, gaps = [], []
    for name in names:
        row = configured.get(name)
        if name not in enrolled:
            gaps.append({'trunk': name, 'reason': 'permission_denied'})
            continue
        if name not in allowed:
            gaps.append({'trunk': name, 'reason': 'read_limit'})
        else:
            status = read(TRUNK_STATUS, 'lag', {**parameters, 'mclag_trunk': name})
            result['sources'].extend(status['sources'])
            result['unparsed'].extend({**line, 'query': TRUNK_STATUS} for line in status['unparsed'])
            actual = status['records']
            if status['status'] != 'ok' or len(actual) != 1:
                gaps.append({'trunk': name, 'reason': status.get('reason') or (
                    'source_limit' if status['status'] == 'empty' else status['status'])})
            elif row and row['members'] and {member['port'] for member in row['members']} != {
                    member['port'] for member in actual[0]['members']}:
                gaps.append({'trunk': name, 'reason': 'membership_mismatch'})
            else:
                row = actual[0]
        if row is not None:
            rows.append(row)
    coverage = result['coverage']
    result.update(records=rows, trunk_gaps=gaps, trunk_scope='enrolled', source='operational', table='lag')
    coverage.update(parsed_records=len(rows), unparsed_lines=len(result['unparsed']))
    if not gaps:
        coverage['missing_fields'] = []
        if any(row['protocol'] is None for row in rows):
            coverage['missing_fields'] = ['protocol']
        else:
            result['warnings'] = [warning for warning in result['warnings'] if warning != 'fields_absent_in_catalogue_output']
    # Managed port configuration can omit automatically created ISL and MCLAG trunks.
    result['warnings'].append('trunk_inventory_unverified')
    _source_limit(result)
    if gaps:
        result['reason'] = gaps[0]['reason']
    return result


def lldp_serial(text, command):
    """Return a remote switch serial only when explicitly advertised in the qualified detail block."""
    local, port = command.split()[-2:]
    heads = re.findall(rf'(?m)^Managed Switch\s*:[ \t]*({SERIAL})[ \t]+\d+[ \t]*$', text)
    blocks = re.split(r'(?m)^Neighbor learned on port (\S+) by LLDP protocol[ \t]*$', text)
    if heads == [local] and len(blocks) == 3 and blocks[1] == port:
        detail = blocks[2]
        remotes = re.findall(r'(?m)^System Serial-num:[ \t]*(\S+)[ \t]*$', detail)
        ports = re.findall(r'(?m)^Port ID:[ \t]*(\S+)[ \t]*$', detail)
        capabilities = re.findall(r'(?m)^Enabled Capabilities:[ \t]*([A-Z]+)[ \t]*$', detail)
        if (len(remotes) == len(ports) == len(capabilities) == 1 and 'B' in capabilities[0]
                and re.fullmatch(SERIAL, remotes[0]) and re.fullmatch(_PORT, ports[0])):
            return [{'local_port': port, 'neighbor': remotes[0], 'neighbor_port': ports[0]}], []
    return [], [_problem('FortiLink LLDP detail lacks a unique switch serial and physical port on the requested port')]
