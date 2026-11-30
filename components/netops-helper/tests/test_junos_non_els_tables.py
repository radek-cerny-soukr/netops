"""Replay Juniper's documented table layouts through the production read path."""
import asyncio
from dataclasses import replace

import pytest

from conftest import _target
from netops_helper import engine, junos_non_els, server, tables
from netops_helper.auth import PolicyScopeError
from netops_helper.query_catalog import READ_QUERIES
from netops_helper.read_policy import public_query_catalog, public_query_metadata
from test_network_overview import device, setup  # noqa: F401

VERSION = 'show version | no-more'

# PROVENANCE (checked 2026-11-25). The fixtures are synthetic values in layouts
# attributed to the Juniper pages below; each URL is the page the author cited for that command. The pages
# redirect to networkingdocs.hpe.com and, in the converted text retrieved on 2026-11-25, the command output
# blocks are absent (show vlans page: only the sentence "The show vlans command lists the VLANs configured on
# the switch"; show ethernet-switching table page: sample titles without output). So the column layouts are NOT
# confirmed by a vendor excerpt and were never measured on a non-ELS device. What is derived rather than quoted:
# every whitespace run is collapsed to one space, no multi-line header or legend is replicated, and the values
# (names, MACs, ports) are invented. Shapes the author could not attribute (untagged VLAN, a continuation line
# ending in a comma, MX multi-line headers or legend) are not parsed; see the *_is_unparsed tests.
PROVENANCE = {
    'non_els_srx_vlans': 'https://www.juniper.net/documentation/us/en/software/junos/multicast-l2/topics/topic-map/bridging-and-vlans.html',
    'non_els_srx_mac': 'https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-ethernet-switching-table-qfx-series.html',
    'non_els_mx_vlans': 'https://www.juniper.net/documentation/en_US/day-one-books/DO_RIFT.pdf',
    'non_els_mx_mac': 'https://www.juniper.net/documentation/us/en/software/junos/bridging-learning/topics/topic-map/config-layer2-bridging.html',
    'non_els_stp_ports': 'https://www.juniper.net/documentation/us/en/software/junos/stp-l2/stp-l2.pdf',
}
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
    ('mx480', 'vlan', 'non_els_mx_vlans', 'show bridge domain | no-more',
     'Routing instance Bridge domain VLAN ID Interfaces\n'
     'default-switch transit 20 ge-0/0/2.0\n                          ge-0/0/3.0\n',
     {'name': 'transit', 'vlan_id': 20, 'ports': ['ge-0/0/2.0', 'ge-0/0/3.0']}),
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


def test_documentation_sources_are_unavailable_in_the_default_build():
    for _, table, query, *_ in CASES:
        assert query not in READ_QUERIES['juniper_junos']
        assert tables.request('juniper_junos', table, enabled_queries=(query,))[0] is None


@pytest.fixture
def qualified_sources(monkeypatch):
    profile = 'juniper_junos'
    for table in {case[1] for case in CASES}:
        monkeypatch.setitem(tables.PRIVATE_BINDINGS, (profile, table), set())
    for _, table, query, *_ in CASES:
        monkeypatch.setitem(tables.PRIVATE_QUERIES, (profile, query), None)
        monkeypatch.setitem(tables.QUERY_PARSERS, (profile, table, query), None)
    junos_non_els.register(tables.register_private_table, tables.junos_stp)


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


@pytest.mark.usefixtures('qualified_sources')
@pytest.mark.parametrize('model,table,query,command,output,expected', CASES)
def test_documented_source_runs_through_switch_read(monkeypatch, model, table, query, command, output, expected):
    result, calls = read_switch(monkeypatch, model, table, (query,), {command: (0, output)})
    assert result['status'] == 'ok'
    assert result['records'] == [expected]
    assert [source['query'] for source in result['sources']] == [query]
    assert calls == [VERSION, command]


@pytest.mark.usefixtures('qualified_sources')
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


@pytest.mark.usefixtures('qualified_sources')
@pytest.mark.parametrize('queries', [(), ('non_els_srx_mac', 'non_els_mx_mac')])
def test_source_requires_exactly_one_policy_binding(monkeypatch, queries):
    result, calls = read_switch(monkeypatch, 'mx480', 'mac_entry', queries, {})
    assert result['status'] == 'unsupported' and not calls


@pytest.mark.usefixtures('qualified_sources')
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


@pytest.mark.usefixtures('qualified_sources')
def test_private_source_requires_its_table_even_inside_engine(monkeypatch):
    monkeypatch.setattr(engine, 'record', lambda *args, **kwargs: None)
    auth = _target('juniper_junos', 'non_els_mx_mac')
    with pytest.raises(PolicyScopeError):
        engine.normalized_query(auth, 'juniper_junos', 'non_els_mx_mac', 'vlan')


@pytest.mark.usefixtures('qualified_sources')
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


def test_every_fixture_names_its_documentation_url():
    assert {case[2] for case in CASES} == set(PROVENANCE)
    assert all(url.startswith('https://www.juniper.net/documentation/') for url in PROVENANCE.values())


@pytest.mark.usefixtures('qualified_sources')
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


@pytest.mark.usefixtures('qualified_sources')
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


@pytest.mark.usefixtures('qualified_sources')
@pytest.mark.parametrize('output,names', [
    # Untagged VLAN (no Tag value) and a list continued after a trailing comma: shapes not attributed to the
    # documentation, so the lines stay unparsed instead of being guessed.
    ('Name Tag Interfaces\ndefault ge-0/0/0.0, ge-0/0/1.0,\n          ge-0/0/2.0\nbranch 10 ge-0/0/3.0\n',
     ['branch']),
])
def test_legacy_vlan_without_tag_or_with_comma_continuation_is_unparsed(monkeypatch, output, names):
    command = 'show vlans | no-more'
    result, _ = read_switch(monkeypatch, 'ex4200-24t', 'vlan', ('non_els_srx_vlans',), {command: (0, output)})
    assert (result['status'], result['error_code']) == ('incomplete', 'source_limit')
    assert [row['name'] for row in result['records']] == names
    assert result['unparsed'] and not result['coverage']['complete']


def test_switch_model_pattern_covers_only_documented_variants():
    for model in ('srx240', 'srx240b', 'srx240b2', 'srx240h', 'srx240h2', 'ex4200-24t'):
        assert junos_non_els.matches_identity('non_els_srx_mac', {'model': model})
    for model in ('srx240h-poe', 'srx240h2-poe', 'srx240h-dc', 'srx240m'):
        assert not junos_non_els.matches_identity('non_els_srx_mac', {'model': model})


@pytest.mark.usefixtures('qualified_sources')
def test_positive_mac_count_without_rows_is_not_empty(monkeypatch):
    model, table, query, command, output, _ = CASES[1]
    result, calls = read_switch(monkeypatch, model, table, (query,), {command: (0, output.splitlines()[0])})
    assert (result['status'], result.get('error_code')) == ('incomplete', 'source_limit')
    assert not result['records'] and calls == [VERSION, command]


@pytest.mark.usefixtures('qualified_sources')
def test_invalid_vlan_continuation_keeps_a_gap(monkeypatch):
    model, table, query, command, output, _ = CASES[0]
    result, calls = read_switch(monkeypatch, model, table, (query,), {
        command: (0, output + '    error: output truncated\n'),
    })
    assert (result['status'], result.get('error_code')) == ('incomplete', 'source_limit')
    assert [row['name'] for row in result['records']] == ['branch']
    assert result['unparsed'] and calls == [VERSION, command]
