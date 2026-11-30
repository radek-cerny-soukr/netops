"""Redacted FortiOS 7.6/8.0 responses through the policy, transport and parser."""
import json
import re
from itertools import count
from pathlib import Path
from threading import Event

import pytest

from netops_helper import engine, fortilink_tables as fl, sources, tables
from netops_helper.auth import TargetAuth
from netops_helper.read_policy import public_query_catalog, read_query_definition
from review_replay_support import configure, device, locate
import test_proxy_contracts as contracts

EVIDENCE = Path(__file__).parent / 'fixtures' / 'real' / 'fortinet' / 'fortilink_tables'


def bundle(family):
    data = json.loads((EVIDENCE / (family + '.json')).read_text())
    serials = {index: re.search(r'(?m)^(S[A-Z0-9]+):$', data[f'{index}_stp'])[1]
               for index in (1, 2) if f'{index}_stp' in data}
    outputs = {'get system status': data['status']}
    for index, serial in serials.items():
        params = {'managed_switch': serial}
        for name, query in [('config', fl.CONFIG), ('stp', fl.STP), ('modules', fl.MODULES),
                            ('mac', 'managed_switch_mac'), ('lldp', 'managed_switch_lldp')]:
            outputs[command(query, params)] = data[f'{index}_{name}']
        for key, text in data.items():
            if match := re.fullmatch(rf'{index}_trunk_\d+', key):
                name = re.search(r'(?m)^\s*Trunk Name:\s+(\S+)\s*$', text)[1]
                outputs[command(fl.TRUNK_STATUS, {**params, 'mclag_trunk': name})] = text
            if key == f'{index}_lldp_port' or re.fullmatch(rf'{index}_lldp_port\d+', key):
                port = 'port1' if key == f'{index}_lldp_port' else key.rsplit('_', 1)[1]
                outputs[command(fl.LLDP_DETAIL, {**params, 'port': port})] = text
        outputs[command(fl.fortiswitch_ports.STATS, {**params, 'port': 'port1'})] = data[f'{index}_stats']
        outputs[command(fl.fortiswitch_ports.STATS, params)] = data[f'{index}_stats']
    return serials, outputs


def command(query, params):
    template = read_query_definition('fortinet', query)
    return ' '.join(template.command.format(**{key: params.get(key, '') for key in template.slots}).split())


def setup_gate(tmp_path, monkeypatch, serials, outputs, bindings, queries=(), *, requests=60):
    gate = device('gate', 'fortinet',
                  ['system_status', fl.CONFIG, fl.STP, fl.MODULES, fl.TRUNK_STATUS, *queries],
                  managed_switches=list(serials.values()), managed_switch_trunks=sorted({t for _, t in bindings}),
                  managed_switch_trunk_bindings=[f'{s}:{t}' for s, t in bindings],
                  managed_switch_ports=['port1', 'port13', 'port14'])
    gate['helper']['rate_limit'] = {'requests': requests, 'window_seconds': 60}
    gate['helper']['egress']['tcp_ports'].append(gate['port'])
    # Let pytest restore transport bindings replaced by review_replay_support.switch().
    for module, attributes in ((engine, ('host_key_line', '_lane_directory')),
                               (engine.core_ssh, ('run_command',)),
                               (engine.core_session, ('fortinet_session',))):
        for name in attributes:
            monkeypatch.setattr(module, name, getattr(module, name))
    return configure(tmp_path, monkeypatch, [gate], {'gate': outputs})


REQUESTS = count(10)


def switch(proxy, code, arguments):
    exec(code, {})
    data = proxy.request(contracts._request(next(REQUESTS), 'switch_read', {'target': 'gate', **arguments}))
    if data is None:
        return None
    args = json.loads(data)['params']['arguments']
    auth = TargetAuth.decode(args.pop('target'), args.pop('auth_context'))
    return engine.switch_read(auth, **args)


def commands(wire):
    return [json.loads(line)['command'] for line in wire.read_text().splitlines()] if wire.exists() else []


@pytest.mark.parametrize(('family', 'trunks'), [('fos76', ('trunk-1',)), ('fos80', ('trunk-1', 'trunk-2', 'trunk-3'))])
def test_managed_tables_with_captured_fortios_answers(tmp_path, monkeypatch, family, trunks):
    serials, answers = bundle(family)
    serial = serials[1]
    proxy, code, wire = setup_gate(tmp_path, monkeypatch, serials, answers, [(serial, t) for t in trunks],
                                   (fl.fortiswitch_ports.STATS,))
    results = {table: switch(proxy, code, {'table': table, 'managed_switch': serial})
               for table in ('stp_port', 'stp_bridge', 'transceiver', 'vlan', 'lag', 'interface_errors')}
    stp = results['stp_port']
    assert stp['status'] == ('incomplete' if family == 'fos80' else 'ok'), stp['unparsed']
    assert any(row['port'] == 'internal' and row['priority'] == 128 for row in stp['records'])
    bridge = results['stp_bridge']
    assert bridge['status'] == ('incomplete' if family == 'fos80' else 'ok'), bridge
    assert bridge['coverage']['complete'] == (family == 'fos76')
    root, = bridge['records']
    assert root['root_id'] == root['bridge_id'] and root['root_port'] is None and root['root_cost'] == 0
    modules = results['transceiver']
    assert modules['status'] == 'incomplete' and not modules['coverage']['complete']
    vlan = results['vlan']
    assert vlan['reason'] == 'source_limit' and not vlan['sources'] and not vlan['coverage']['complete']
    lag = results['lag']
    assert lag['status'] == 'incomplete' and lag['reason'] == 'source_limit', lag
    assert tuple(row['name'] for row in lag['records']) == trunks
    assert lag['records'][0]['members'][0]['link_failure_count'] == (12 if family == 'fos76' else 0)
    counters = results['interface_errors']['records'][0]
    assert counters['rx_octets'] >= 0 and counters['tx_octets'] >= 0
    assert counters['crc'] is None and results['interface_errors']['source_limits']['crc'] == 'source_limit'
    assert not any('switch-info vlan ' in item for item in commands(wire))


def test_lag_enrolled_status_does_not_prove_full_inventory(tmp_path, monkeypatch):
    serials, answers = bundle('fos80')
    serial = serials[1]
    proxy, code, wire = setup_gate(tmp_path, monkeypatch, serials, answers, [(serial, 'trunk-1')])
    result = switch(proxy, code, {'table': 'lag', 'managed_switch': serial})
    assert result['status'] == 'incomplete' and result['reason'] == 'source_limit'
    assert not result['ok'] and not result['coverage']['complete']
    assert result['warnings'] == ['trunk_inventory_unverified']
    assert result['trunk_gaps'] == []
    assert [row['name'] for row in result['records']] == ['trunk-1']
    assert [item for item in commands(wire) if 'trunk status' in item] == [
        command(fl.TRUNK_STATUS, {'managed_switch': serial, 'mclag_trunk': 'trunk-1'})]


@pytest.mark.parametrize(('table', 'query'), [('stp_bridge', fl.STP), ('transceiver', fl.MODULES)])
def test_managed_sources_stay_outside_the_public_catalogue(tmp_path, monkeypatch, capsys, table, query):
    from netops_helper.query_catalog import READ_QUERIES

    serials, answers = bundle('fos76')
    serial = serials[1]
    proxy, code, wire = setup_gate(tmp_path, monkeypatch, serials, answers, ())
    assert query not in READ_QUERIES['fortinet'] and query not in public_query_catalog()['fortinet']
    assert len(READ_QUERIES['fortinet']) == 136
    parameters = {'managed_switch': serial}
    assert proxy.request(contracts._request(next(REQUESTS), 'ssh_read', {
        'target': 'gate', 'platform': 'fortinet', 'query': query, 'parameters': parameters,
    })) is None
    assert json.loads(capsys.readouterr().out)['error']['data']['field'] == 'enabled_queries'
    assert not commands(wire)
    result = switch(proxy, code, {'table': table, **parameters})
    assert result['status'] == ('incomplete' if query == fl.MODULES else 'ok')
    assert command(query, parameters) in commands(wire)
    events = [json.loads(line) for line in (tmp_path / 'audit.jsonl').read_text().splitlines()]
    assert [event['query'] for event in events if event['event'] == 'normalized_query'] == [query, query]


@pytest.mark.parametrize(('body', 'status', 'reason'), [
    ('Unknown action 0\n', 'permission_denied', None),
    ("command parse error before 'stp'\nCommand fail. Return code -61\n", 'incomplete', 'source_limit'),
    ('different format', 'incomplete', 'source_limit'),
])
def test_stp_distinguishes_refusal_and_unrecognized_output(tmp_path, monkeypatch, body, status, reason):
    serials, answers = bundle('fos76')
    serial = serials[1]
    answers[command(fl.STP, {'managed_switch': serial})] = body
    proxy, code, _ = setup_gate(tmp_path, monkeypatch, serials, answers, ())
    result = switch(proxy, code, {'table': 'stp_port', 'managed_switch': serial})
    assert result['status'] == status, result
    assert result.get('reason') == reason and not result['records']


def test_lag_only_reads_eight_serial_bound_trunks(tmp_path, monkeypatch, capsys):
    serials, answers = bundle('fos80')
    local, remote = serials.values()
    sample = answers[command(fl.TRUNK_STATUS, {'managed_switch': local, 'mclag_trunk': 'trunk-1'})]
    names = [f'link-{n:02}' for n in range(10)]
    for name in names:
        answers[command(fl.TRUNK_STATUS, {'managed_switch': local, 'mclag_trunk': name})] = sample.replace('trunk-1', name)
    proxy, code, wire = setup_gate(tmp_path, monkeypatch, serials, answers,
                                   [(local, name) for name in names] + [(remote, 'link-00'), (remote, 'outside')])
    assert switch(proxy, code, {'table': 'lag', 'managed_switch': 'S224EP9999999999'}) is None
    assert json.loads(capsys.readouterr().out)['error']['data']['field'] == 'managed_switches'
    assert not commands(wire)
    result = switch(proxy, code, {'table': 'lag', 'managed_switch': local})
    assert result['status'] == 'incomplete' and result['reason'] == 'read_limit'
    assert result['trunk_gaps'] == [{'trunk': name, 'reason': 'read_limit'} for name in names[8:]]
    assert [item.split()[-1] for item in commands(wire) if 'trunk status' in item] == names[:8]
    assert len(tables.managed_sources('lag', local, {'managed_switches': (local,),
               'managed_switch_trunks': names, 'managed_switch_trunk_bindings': [f'{local}:{n}' for n in names]})) == 9


def test_trunk_observed_on_other_serial_is_not_read(tmp_path, monkeypatch):
    serials, answers = bundle('fos80')
    local, remote = serials.values()
    config = command(fl.CONFIG, {'managed_switch': local})
    extra = '            edit "trunk-1"\n                set type trunk\n                set member "port13"\n            next\n'
    answers[config] = answers[config].replace('        end\n', extra + '        end\n', 1)
    proxy, code, wire = setup_gate(tmp_path, monkeypatch, serials, answers, [(remote, 'trunk-1')])
    result = switch(proxy, code, {'table': 'lag', 'managed_switch': local})
    assert result['trunk_gaps'] == [{'trunk': 'trunk-1', 'reason': 'permission_denied'}]
    assert result['records'] == []
    assert not any('trunk status' in item for item in commands(wire))


def test_planned_stp_records_only_the_selected_source(tmp_path, monkeypatch):
    serials, answers = bundle('fos76')
    serial = serials[1]
    proxy, code, _ = setup_gate(tmp_path, monkeypatch, serials, answers, ())
    exec(code, {})
    args = {'target': 'gate', 'table': 'stp_bridge', 'managed_switch': serial}
    forwarded = json.loads(proxy.request(contracts._request(17, 'switch_read', args)))
    token = forwarded['params']['arguments']['auth_context']
    auth = TargetAuth.decode('gate', token)
    spec = {'tool': 'switch_read', 'arguments': {key: value for key, value in args.items() if key != 'target'},
            'cost': 2, 'sources': [sources.source('fortinet', 'system_status'),
                                   sources.source('fortinet', fl.STP, {'managed_switch': serial})]}
    result = engine.read_planned_step(auth, spec, Event(), engine._now() + 10)
    assert result['ok'] and result['sessions'] == 1
    assert {record['query'] for record in result['source_scope']} == {'system_status', fl.STP}


def test_planned_lag_reserves_all_commands_and_stops_before_overspend(tmp_path, monkeypatch):
    serials, answers = bundle('fos80')
    serial, other = serials.values()
    trunks = ['trunk-1', 'trunk-2', 'trunk-3']
    bindings = [(serial, trunk) for trunk in trunks] + [(other, 'trunk-1')]
    proxy, code, wire = setup_gate(tmp_path, monkeypatch, serials, answers, bindings)
    exec(code, {})
    request = proxy.request(contracts._request(next(REQUESTS), 'history_capture', {
        'targets': ['gate'], 'kinds': ['lag'], 'managed_switches': [serial],
    }))
    row, = json.loads(request)['params']['arguments']['overview_plan']['rows']
    stage, = row['steps']
    assert stage['reason'] is None
    spec = stage['spec']
    assert spec['cost'] == 8
    data_sources = [source for source in spec['sources'] if source['query'] != 'system_status']
    assert [(source['query'], source['parameters']) for source in data_sources] == [
        (fl.CONFIG, {'managed_switch': serial}),
        *((fl.TRUNK_STATUS, {'managed_switch': serial, 'mclag_trunk': trunk}) for trunk in trunks),
    ]
    expected = [item for source in data_sources for item in (
        'get system status', command(source['query'], source['parameters']))]
    auth = TargetAuth.decode('gate', row['context'])
    result = engine.read_planned_step(auth, spec, Event(), engine._now() + 10)
    assert result['status'] == 'incomplete' and result['reason'] == 'source_limit'
    assert result['sessions'] == 1 and result['commands'] == spec['cost']
    assert commands(wire) == expected

    wire.unlink()
    with pytest.raises(engine.PlannedCostExceeded) as error:
        engine.read_planned_step(auth, {**spec, 'cost': 7}, Event(), engine._now() + 10)
    assert error.value.sent == 7 and commands(wire) == expected[:7]


def test_locate_follows_icl_only_with_a_proven_peer_serial(tmp_path, monkeypatch):
    serials, answers = bundle('fos80')
    local, remote = serials.values()
    # Both ICL members advertise the same switch. Only port13 has a captured serial TLV.
    lldp = command('managed_switch_lldp', {'managed_switch': local})
    answers[lldp] = re.sub(r'(?m)^\s*port14\s+Up[^\n]*', '  port14      Up       -                           -     -           -         -', answers[lldp])
    proxy, _, wire = setup_gate(tmp_path, monkeypatch, serials, answers, [(local, 'trunk-1')],
                                 (fl.LLDP_DETAIL, 'managed_switch_mac', 'managed_switch_lldp', fl.fortiswitch_ports.STATS))
    found = locate(proxy, '00:00:5e:00:53:05', ['gate'])
    path = next(path for path in found['trunk_paths'] if path['vantage'].endswith(local))
    assert path['status'] == 'source_limit', found
    assert any(item['reason'] == 'trunk_members_unverified' for item in found['missing'])
    assert command(fl.LLDP_DETAIL, {'managed_switch': local, 'port': 'port13'}) in commands(wire)


@pytest.mark.parametrize('scenario', ['loop', 'multiple_branches'])
def test_locate_trunk_ambiguity_keeps_serial_branches(tmp_path, monkeypatch, scenario):
    serials, answers = bundle('fos80')
    local, remote = serials.values()
    mac = '00:00:5e:00:53:05'
    lldp = command('managed_switch_lldp', {'managed_switch': local})
    bindings = [(local, 'trunk-1')]
    for serial in (local, remote):
        detail13 = command(fl.LLDP_DETAIL, {'managed_switch': serial, 'port': 'port13'})
        answers[detail13] = answers[detail13].replace('Port ID: leaf2', 'Port ID: port13')
        detail14 = command(fl.LLDP_DETAIL, {'managed_switch': serial, 'port': 'port14'})
        answers[detail14] = answers[detail13].replace('Neighbor learned on port port13',
                                                     'Neighbor learned on port port14').replace('Port ID: port13',
                                                                                                 'Port ID: port14')
    if scenario == 'multiple_branches':
        third = serials[3] = 'S224EP0000000009'
        remote_mac = command('managed_switch_mac', {'managed_switch': remote})
        answers[command('managed_switch_mac', {'managed_switch': third})] = (
            answers[remote_mac].replace(remote, third).replace(mac, '00:00:5e:00:53:ff'))
        answers[lldp] = re.sub(r'(?m)(port14\s+Up\s+)' + remote, r'\g<1>' + third, answers[lldp])
        detail13 = command(fl.LLDP_DETAIL, {'managed_switch': local, 'port': 'port13'})
        answers[command(fl.LLDP_DETAIL, {'managed_switch': local, 'port': 'port14'})] = (
            answers[detail13].replace(remote, third).replace('Neighbor learned on port port13',
                                                               'Neighbor learned on port port14')
            .replace('Port ID: port13', 'Port ID: port14'))
    else:
        bindings.append((remote, 'trunk-1'))
        remote_mac = command('managed_switch_mac', {'managed_switch': remote})
        answers[remote_mac] = re.sub(
            r'(MAC: '+mac+r'\s+VLAN: 100 )Port: port3\(port-id 3\)\n  Flags: [^\n]+',
            r'\g<1>Trunk: trunk-1(trunk-id 0)\n  Flags: 0x00000cc1 [ hit trunk dynamic src-hit dst-hit ]',
            answers[remote_mac])
    proxy, _, _ = setup_gate(tmp_path, monkeypatch, serials, answers, bindings,
                              (fl.LLDP_DETAIL, 'managed_switch_mac', 'managed_switch_lldp', fl.fortiswitch_ports.STATS))
    found = locate(proxy, mac, ['gate'])
    assert found['verdict'] == 'ambiguous', found
    path = next(path for path in found['trunk_paths'] if path['vantage'].endswith(local))
    assert path['reason'] == scenario
    assert {branch['to_switch'] for branch in path['branches']} == (
        {remote, serials[3]} if scenario == 'multiple_branches' else {local})


# One identity read, six FDBs, then four hops of trunk status, LLDP summary and two port details.
@pytest.mark.parametrize("requests", [60, 23, 22])
def test_locate_caps_each_trunk_path_at_four_hops(tmp_path, monkeypatch, requests):
    original, captured = bundle('fos80')
    local, remote = original.values()
    serials = {index: f'S224EP{index:010d}' for index in range(11, 17)}
    answers = {'get system status': captured['get system status']}
    bindings = []
    mac = '00:00:5e:00:53:05'
    for index, serial in serials.items():
        member = {'managed_switch': serial}
        if index == 16:
            old = command('managed_switch_mac', {'managed_switch': remote})
            answers[command('managed_switch_mac', member)] = captured[old].replace(remote, serial).replace(
                mac, '00:00:5e:00:53:ff')
            continue
        peer = serials[index + 1]
        bindings.append((serial, 'trunk-1'))
        for query, extra in (
                ('managed_switch_mac', {}), ('managed_switch_lldp', {}),
                (fl.TRUNK_STATUS, {'mclag_trunk': 'trunk-1'}), (fl.LLDP_DETAIL, {'port': 'port13'})):
            old = command(query, {'managed_switch': local, **extra})
            output = captured[old].replace(local, serial).replace(remote, peer)
            if query == fl.LLDP_DETAIL:
                output = output.replace('Port ID: leaf2', 'Port ID: port13')
                answers[command(query, {**member, 'port': 'port14'})] = (
                    output.replace('Neighbor learned on port port13', 'Neighbor learned on port port14')
                          .replace('Port ID: port13', 'Port ID: port14'))
            answers[command(query, {**member, **extra})] = output
    proxy, _, wire = setup_gate(tmp_path, monkeypatch, serials, answers, bindings,
                                 (fl.LLDP_DETAIL, 'managed_switch_mac', 'managed_switch_lldp'), requests=requests)
    found = locate(proxy, mac, ['gate'])
    root = next(path for path in found['trunk_paths'] if path['vantage'].endswith(serials[11]))
    sent = commands(wire)
    assert sent and len(sent) <= found['limits']['target_reads']['gate'] <= requests
    assert wire.with_suffix('.sessions').read_text().splitlines() == ['connect', 'close']
    detail = [item for item in sent if 'lldp neighbors-detail' in item]
    assert len(detail) == len(set(detail))
    if requests >= 23:
        assert root['status'] == 'read_limit' and len(root['hops']) == 4, found
        assert {hop['to_switch'] for hop in root['hops'][-1]} == {serials[15]}
        assert len(root['hops'][-1]) == 2 and len(sent) > 19
        if requests == 23:
            assert len(sent) == 23
    else:
        assert root['status'] == 'source_limit' and len(root['hops']) < 4, found
        assert len(sent) == requests



@pytest.mark.parametrize("case", ["truncated_modules", "cst_mismatch"])
def test_fortilink_unproven_module_or_conflicting_cst_is_incomplete(tmp_path, monkeypatch, case):
    serials, answers = bundle('fos80')
    serial = serials[1]
    query, table = (fl.MODULES, 'transceiver') if case == 'truncated_modules' else (fl.STP, 'stp_port')
    read = command(query, {'managed_switch': serial})
    full = answers[read]
    if case == 'truncated_modules':
        head, tail = full.split('port26', 1)
        assert tail.lstrip().startswith('EMPTY')
        answers[read] = full
        damaged = head + 'port26     EM\n'
    else:
        conflict, = (row for row in full.splitlines(keepends=True) if '>>>' in row)
        answers[read] = full.replace(conflict, '', 1)
        damaged = full
    control_path = tmp_path / 'control'
    control_path.mkdir()
    proxy, code, control_wire = setup_gate(control_path, monkeypatch, serials, answers, [])
    control = switch(proxy, code, {'table': table, 'managed_switch': serial})

    damaged_path = tmp_path / 'damaged'
    damaged_path.mkdir()
    answers[read] = damaged
    proxy, code, wire = setup_gate(damaged_path, monkeypatch, serials, answers, [])
    result = switch(proxy, code, {'table': table, 'managed_switch': serial})
    assert result['status'] == 'incomplete' and not result['coverage']['complete'], result
    if case == 'truncated_modules':
        assert control['status'] == 'incomplete'
        assert [row['text'] for row in control['unparsed']] == ['FortiLink module census is unverified']
        assert any('port26     EM' in row['text'] for row in result['unparsed']), result
    else:
        assert control['status'] == 'ok' and control['coverage']['complete'], control
        assert any('mismatches trunk' in row['text'] for row in result['unparsed']), result
    assert commands(control_wire).count(read) == commands(wire).count(read) == 1


@pytest.mark.parametrize("scenario", ["inconsistent_port", "two_fdb_ports"])
def test_locate_rejects_conflicting_trunk_evidence(tmp_path, monkeypatch, scenario):
    serials, answers = bundle('fos80')
    local, remote = serials.values()
    mac = '00:00:5e:00:53:05'
    detail13 = command(fl.LLDP_DETAIL, {'managed_switch': local, 'port': 'port13'})
    answers[detail13] = answers[detail13].replace('Port ID: leaf2', 'Port ID: port13')
    detail14 = command(fl.LLDP_DETAIL, {'managed_switch': local, 'port': 'port14'})
    answers[detail14] = (answers[detail13].replace('Neighbor learned on port port13',
                                                  'Neighbor learned on port port14')
                         .replace('Port ID: port13', 'Port ID: port14'))
    if scenario == "inconsistent_port":
        answers[detail14] = answers[detail14].replace('Port ID: port14', 'Port ID: port13')
    else:
        fdb = command('managed_switch_mac', {'managed_switch': remote})
        row = re.search(r'(?m)^.*MAC: ' + mac + r'[^\n]*VLAN: 100 Port: port3\(port-id 3\)\n[^\n]+',
                        answers[fdb])[0]
        duplicate = row.replace('port3(port-id 3)', 'port4(port-id 4)')
        answers[fdb] = re.sub(r'Total Displayed: (\d+)', lambda count: f'Total Displayed: {int(count[1]) + 1}',
                              answers[fdb].replace(row, row + '\n' + duplicate))
    proxy, _, wire = setup_gate(tmp_path, monkeypatch, serials, answers, [(local, 'trunk-1')],
                                 (fl.LLDP_DETAIL, 'managed_switch_mac', 'managed_switch_lldp'))
    found = locate(proxy, mac, ['gate'])
    path = next(path for path in found['trunk_paths'] if path['vantage'].endswith(local))
    assert detail13 in commands(wire) and detail14 in commands(wire)
    if scenario == "inconsistent_port":
        assert path['status'] == 'source_limit' and len(path['branches']) == 1, path
    else:
        assert path['status'] == 'ambiguous' and path['observed_ports'] == ['port3', 'port4'], path
