"""Replay Juniper's documented table layouts through the production read path."""
import asyncio
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import _target
from netops_core.plugins.ju.read import junos_non_els
from netops_helper import engine, server, tables
from netops_helper.auth import PolicyScopeError
from netops_helper.query_catalog import READ_QUERIES
from netops_helper.read_policy import public_query_catalog, public_query_metadata
from test_network_overview import device, setup  # noqa: F401

VERSION = 'show version | no-more'

# Earlier regression cases use synthetic data for identity and filter policy.
# Vendor output replays are kept separately with their provenance.
FIXTURES = Path(__file__).parent / 'fixtures/docs/juniper_junos/non-els'

CASES = [
    ('srx240h2', 'vlan', 'non_els_srx_vlans', 'show vlans | no-more',
     'Name Tag Interfaces\nbranch 10 ge-0/0/1.0*\n          ge-0/0/2.0\n',
     {'name': 'branch', 'vlan_id': 10, 'ports': ['ge-0/0/1.0', 'ge-0/0/2.0']}),
    ('ex4200-24t', 'mac_entry', 'non_els_srx_mac', 'show ethernet-switching table | no-more',
     'Ethernet-switching table: 2 entries, 1 learned\n'
     'VLAN MAC address Type Age Interfaces\n'
     'branch * Flood - All-members\nbranch 00:00:5e:00:53:02 Learn 10 ge-0/0/1.0\n',
     {'mac': '00:00:5e:00:53:02', 'vlan_name': 'branch', 'vlan_id': None,
      'type': 'dynamic', 'port': 'ge-0/0/1.0'}),
    ('mx480', 'vlan', 'non_els_mx_vlans', 'show bridge domain extensive | no-more',
     (FIXTURES / 'mx-domains.out').read_text(),
     {'name': 'customer1', 'vlan_id': None, 'ports': ['ge-2/0/0.0', 'ge-2/0/1.0', 'ge-2/0/2.0'],
      'routing_instance': 'default-switch'}),
    ('mx480', 'mac_entry', 'non_els_mx_mac', 'show bridge mac-table | no-more',
     'Routing instance : default-switch\n'
     'Bridging domain : transit, VLAN : 20\n'
     'MAC address MAC flags Logical interface NH Index RTR ID\n'
     '00:00:5e:00:53:03 D ge-0/0/2.0\n',
     {'mac': '00:00:5e:00:53:03', 'vlan_name': 'transit', 'vlan_id': 20,
      'type': 'dynamic', 'port': 'ge-0/0/2.0'}),
    ('ex4200-24t', 'stp_port', 'non_els_stp_ports', 'show spanning-tree interface | no-more',
     'Spanning tree interface parameters for instance 0\n'
     'Interface Port ID Designated Designated Port State Role\n'
     '                  port ID    bridge ID  Cost\n'
     'ge-0/0/3.0 128:1010 128:1011 4096.00005e005302 2000 FWD ROOT\n',
     {'instance': '0', 'port': 'ge-0/0/3.0', 'role': 'root', 'state': 'forwarding', 'cost': 2000}),
]


def test_enrollment_selects_exactly_one_private_source():
    for _, table, query, *_ in CASES:
        assert query not in READ_QUERIES['juniper_junos']
        assert tables.request('juniper_junos', table)[0] is None
        assert tables.request('juniper_junos', table, enabled_queries=(query,))[0] == query
    assert tables.request('juniper_junos', 'mac_entry', enabled_queries=('non_els_srx_mac', 'non_els_mx_mac'))[0] is None


def version(model):
    return f'Hostname: switch\nModel: {model}\nJunos: 12.3R12.4\n'


def read_switch(monkeypatch, model, table, queries, outputs):
    calls = []
    monkeypatch.setattr(engine, 'record', lambda *args, **kwargs: None)
    auth = replace(_target('juniper_junos', 'version'), enabled_queries=('version', *queries))

    def read(_auth, profile, command):
        assert profile == 'juniper_junos'
        calls.append(command)
        return (0, version(model)) if command == VERSION else outputs[command]

    monkeypatch.setattr(engine, 'read_from_device', read)
    return engine.switch_read(auth, table), calls


@pytest.mark.parametrize('model,table,query,command,output,expected', CASES)
def test_documented_source_runs_through_switch_read(monkeypatch, model, table, query, command, output, expected):
    result, calls = read_switch(monkeypatch, model, table, (query,), {command: (0, output)})
    assert result['status'] == 'ok'
    assert result['records'] == [expected]
    assert [source['query'] for source in result['sources']] == [query]
    assert calls == [VERSION, command]


@pytest.mark.parametrize('model,query', [
    ('srx300', 'non_els_srx_mac'),
    ('ex4300-48t', 'non_els_srx_mac'),
    ('vjunos-switch', 'non_els_srx_mac'),
    ('mx480', 'non_els_srx_mac'),
    ('srx240h2', 'non_els_mx_mac'),
    ('unknown', 'non_els_mx_mac'),
    ('', 'non_els_srx_mac'),
])
def test_mismatched_identity_stops_before_the_table(monkeypatch, model, query):
    result, calls = read_switch(monkeypatch, model, 'mac_entry', (query,), {})
    assert result['status'] == 'incomplete'
    assert result['error_code'] == 'source_limit'
    assert not result['records'] and calls == [VERSION]


@pytest.mark.parametrize('queries', [(), ('non_els_srx_mac', 'non_els_mx_mac')])
def test_source_requires_exactly_one_policy_binding(monkeypatch, queries):
    result, calls = read_switch(monkeypatch, 'mx480', 'mac_entry', queries, {})
    assert result['status'] == 'unsupported' and not calls


@pytest.mark.parametrize('reply', [
    (1, 'error: syntax error'),
    (0, 'Routing instance : default-switch\n'
        'Vlan MAC MAC Logical\nname address flags interface\n'
        'branch 00:00:5e:00:53:02 D ge-0/0/1.0\n'),
    (0, ''),
])
def test_command_error_or_els_output_does_not_fall_back(monkeypatch, reply):
    command = 'show ethernet-switching table | no-more'
    result, calls = read_switch(monkeypatch, 'srx240h2', 'mac_entry', ('non_els_srx_mac',), {command: reply})
    assert result['status'] == 'incomplete'
    assert result['error_code'] == 'source_limit'
    assert not result['records'] and calls == [VERSION, command]


def test_private_source_requires_its_table_even_inside_engine(monkeypatch):
    monkeypatch.setattr(engine, 'record', lambda *args, **kwargs: None)
    auth = _target('juniper_junos', 'non_els_mx_mac')
    with pytest.raises(PolicyScopeError):
        engine.normalized_query(auth, 'juniper_junos', 'non_els_mx_mac', 'vlan')


@pytest.mark.parametrize('model,table,query,command,output,expected', CASES)
def test_proxy_enrolls_source_for_switch_read_and_refuses_raw_read(
    setup, monkeypatch, model, table, query, command, output, expected,
):
    # The overview transport fixture accepts a ten-second timeout.
    monkeypatch.setattr(engine, '_SSH_READ_TIMEOUT_SECONDS', 10)
    entry = device('edge', 10, enabled=('version', query))
    entry['helper']['ssh_platform'] = 'juniper_junos'
    setup.configure(entry)
    setup.handlers['192.0.2.10'] = lambda read, _: {VERSION: version(model), command: output}[read]

    reply = asyncio.run(setup.bridge.call(server.mcp, 'switch_read', {'target': 'edge', 'table': table}))
    assert not reply['isError'], reply
    assert reply['structuredContent']['records'] == [expected], reply
    assert setup.calls == [('192.0.2.10', VERSION), ('192.0.2.10', command)]

    reply = asyncio.run(setup.bridge.call(server.mcp, 'ssh_read', {
        'target': 'edge', 'platform': 'juniper_junos', 'query': query,
    }))
    assert reply['isError']
    assert len(setup.calls) == 2
    for catalog in (public_query_catalog(), public_query_metadata()):
        assert all(case[2] not in catalog['juniper_junos'] for case in CASES)


@pytest.mark.parametrize('query', ['non_els_srx_mac'])
def test_vlan_id_filter_is_refused_for_the_name_only_source(monkeypatch, query):
    """Regression: the SRX/EX source has no vlan_id, so the filter used to return ok with no rows."""
    command = 'show ethernet-switching table | no-more'
    output = CASES[1][4]
    monkeypatch.setattr(engine, 'record', lambda *args, **kwargs: None)
    auth = replace(_target('juniper_junos', 'version'), enabled_queries=('version', query))
    calls = []
    monkeypatch.setattr(engine, 'read_from_device', lambda *args: calls.append(args) or (0, output))
    with pytest.raises(ValueError, match='vlan_id filter does not apply'):
        engine.switch_read(auth, 'mac_entry', vlan_id='10')
    assert calls == []
    # Other filters and the unfiltered read keep working.
    result, _ = read_switch(monkeypatch, 'ex4200-24t', 'mac_entry', (query,), {command: (0, output)})
    assert result['status'] == 'ok' and len(result['records']) == 1


def test_vlan_id_filter_still_works_for_the_bridge_source(monkeypatch):
    model, _, query, command, output, expected = CASES[3]
    monkeypatch.setattr(engine, 'record', lambda *args, **kwargs: None)
    auth = replace(_target('juniper_junos', 'version'), enabled_queries=('version', query))
    monkeypatch.setattr(engine, 'read_from_device',
                        lambda _a, _p, cmd: (0, version(model)) if cmd == VERSION else (0, output))
    hit = engine.switch_read(auth, 'mac_entry', vlan_id='20')
    miss = engine.switch_read(auth, 'mac_entry', vlan_id='30')
    assert hit['status'] == 'ok' and hit['records'] == [expected]
    assert miss['records'] == []


def test_locate_endpoint_does_not_read_the_non_els_sources():
    from netops_helper import locate
    auth = replace(_target('juniper_junos', 'version'), device_types=('switch',),
                   enabled_queries=('version', 'non_els_srx_mac', 'non_els_mx_mac'))
    assert not locate.mac_reader(auth)


@pytest.mark.parametrize('model,table,query,command,name,status,fields,expected', [
    ('ex4200-24t', 'vlan', 'non_els_srx_vlans', 'show vlans', 'ex-vlans.out',
     'ok', ('name', 'vlan_id'), [('default', None), ('sales', 100), ('support', 200), ('mgmt', None)]),
    ('ex4200-24t', 'mac_entry', 'non_els_srx_mac', 'show ethernet-switching table', 'ex-mac-excerpt.out',
     'incomplete', ('mac', 'vlan_name', 'type', 'port'), [
         ('00:00:5e:00:53:01', 'F2', 'dynamic', 'xe-0/0/44.0'),
         ('00:00:5e:00:53:02', 'F2', 'static', None),
         ('00:00:5e:00:53:02', 'Linux', 'static', None),
         ('00:00:5e:00:53:03', 'Linux', 'dynamic', 'xe-0/0/47.0'),
     ]),
    ('mx480', 'mac_entry', 'non_els_mx_mac', 'show bridge mac-table', 'mx-mac.out',
     'ok', ('mac', 'type', 'port'), [
         ('00:00:5e:00:53:01', 'static', None),
         ('00:00:5e:00:53:02', 'static', None),
         ('00:00:5e:00:53:03', 'static', None),
         ('00:00:5e:00:53:04', 'dynamic', 'ae0.1'),
         ('00:00:5e:00:53:05', 'dynamic', 'ae0.1'),
     ]),
    ('ex4200-24t', 'stp_port', 'non_els_stp_ports', 'show spanning-tree interface', 'stp-ports.out',
     'ok', ('instance', 'port', 'role', 'state', 'cost'), [
         ('0', 'et-0/0/3', 'root', 'forwarding', 1000),
         ('0', 'xe-0/0/9:0', 'alternate', 'blocking', 1000),
     ]),
])
def test_vendor_captures(monkeypatch, model, table, query, command, name, status, fields, expected):
    command += ' | no-more'
    result, calls = read_switch(monkeypatch, model, table, (query,), {command: (0, (FIXTURES / name).read_text())})
    assert result['status'] == status, result
    assert not result['coverage']['complete'] if status == 'incomplete' else result['coverage']['complete']
    assert calls == [VERSION, command]
    assert [tuple(row[field] for field in fields) for row in result['records']] == expected
    if name == 'ex-vlans.out':
        assert result['records'][1]['ports'] == ['xe-0/0/0.0', 'xe-0/0/3.0', 'xe-0/0/20.0', 'xe-0/0/22.0']


def test_switch_model_pattern_covers_only_documented_variants():
    for model in ('srx240', 'srx240b', 'srx240b2', 'srx240h', 'srx240h2', 'ex4200-24t'):
        assert junos_non_els.matches_identity('non_els_srx_mac', {'model': model})
    for model in ('srx240h-poe', 'srx240h2-poe', 'srx240h-dc', 'srx240m'):
        assert not junos_non_els.matches_identity('non_els_srx_mac', {'model': model})


def test_positive_mac_count_without_rows_is_not_empty(monkeypatch):
    model, table, query, command, output, _ = CASES[1]
    result, calls = read_switch(monkeypatch, model, table, (query,), {command: (0, output.splitlines()[0])})
    assert (result['status'], result.get('error_code')) == ('incomplete', 'source_limit')
    assert not result['records'] and calls == [VERSION, command]


def test_invalid_vlan_continuation_keeps_a_gap(monkeypatch):
    model, table, query, command, output, _ = CASES[0]
    result, calls = read_switch(monkeypatch, model, table, (query,), {
        command: (0, output + '    error: output truncated\n    ge-0/0/3.0\n'),
    })
    assert (result['status'], result.get('error_code')) == ('incomplete', 'source_limit')
    assert [row['name'] for row in result['records']] == ['branch']
    assert [item['text'].strip() for item in result['unparsed']] == ['error: output truncated', 'ge-0/0/3.0']
    assert calls == [VERSION, command]


def test_bridge_vlans_keep_same_named_domains_distinct(monkeypatch):
    model, table, query, command, output, _ = CASES[2]
    result, _ = read_switch(monkeypatch, model, table, (query,), {
        command: (0, output + output.replace('default-switch', 'customer-switch')),
    })
    assert result['status'] == 'ok'
    assert [(row['routing_instance'], row['name']) for row in result['records']] == [
        ('default-switch', 'customer1'), ('customer-switch', 'customer1')]


def test_srx_mac_keeps_normalized_types_compatible(monkeypatch):
    model, table, query, command, output, _ = CASES[1]
    output = output.replace('2 entries', '4 entries') + (
        'branch 00:00:5e:00:53:03 Persistent - ge-0/0/2.0\n'
        'branch 00:00:5e:00:53:04 Replicated - ge-0/0/3.0\n')
    result, _ = read_switch(monkeypatch, model, table, (query,), {command: (0, output)})
    assert result['status'] == 'ok'
    assert [row['type'] for row in result['records']] == ['dynamic', 'static', None]


def test_mx_mac_flags_classify_whole_tokens(monkeypatch):
    model, table, query, command, _, _ = CASES[3]
    output = (FIXTURES / 'mx-mac.out').read_text().replace('S,NM     NULL', 'SE       NULL', 1)
    result, _ = read_switch(monkeypatch, model, table, (query,), {command: (0, output)})
    assert result['status'] == 'ok'
    assert [(row['type'], row['port']) for row in result['records']] == [
        (None, None), ('static', None), ('static', None), ('dynamic', 'ae0.1'), ('dynamic', 'ae0.1')]
