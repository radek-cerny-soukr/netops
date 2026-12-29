"""SWITCH-ROUTING: real redacted EXOS captures through fake transport, never fake parsers."""
from dataclasses import replace
import json
from pathlib import Path
import re

import pytest

from conftest import _target
from netops_helper import engine, plugin_host, tables
from netops_helper.auth import EgressPolicy
from netops_helper.read_policy import render_read_query, _validate_query_command

QUERIES = plugin_host.xt_layer('read.query_catalog.extreme').QUERIES

EVIDENCE = Path(__file__).resolve().parent / 'fixtures/real/switch_routing_exos_20261117'
FIXTURES = EVIDENCE
NEIGHBORS = EVIDENCE.parent / 'exos' / 'routing-neighbors'
INVENTORY = {'virtual_routers': ('VR-Default', 'VR-Mgmt'), 'addresses': ('192.0.2.4', '192.0.2.1')}
CASES = {
    'ping_source': 'ping', 'traceroute_source': 'trace_source',
    'ospf_neighbors': 'ospf', 'ospf_interfaces': 'ospf_interfaces', 'ospf_lsdb': 'ospf_lsdb',
    'ospfv3_neighbors': 'ospfv3', 'ospfv3_interfaces': 'ospfv3_interfaces',
    'bgp_summary': 'bgp', 'bgp_neighbor': 'bgp_detail', 'bgp_routes': 'bgp_routes',
    'vrrp': 'vrrp', 'bfd_sessions': 'bfd_sessions',
    'route_table_vr': 'routes', 'ipv6_route_table_vr': 'routes6',
    'arp_table_vr': 'arp', 'ipv6_neighbors_vr': 'nd',
}
EMPTY_ROUTING = ('ospf_neighbors', 'ospf_interfaces', 'ospf_lsdb', 'bfd_sessions')


def auth(query):
    return replace(_target('exos', query), read_inventory=INVENTORY, device_types=('switch',),
                   egress=EgressPolicy(addresses=('127.0.0.1',), tcp_ports=(2222,)))


def params(query):
    values = {'vr': 'VR-Default', 'address': '192.0.2.4', 'source': '192.0.2.1'}
    return {name: values[name] for name in QUERIES[query].slots}


def transport(monkeypatch, device, query, text, rc):
    expected = render_read_query('exos', query, params(query), INVENTORY)[1]
    calls = []
    def execute(auth, platform, command, **kwargs):
        calls.append(command)
        if command == 'show version':
            return 0, (FIXTURES / device / 'version.out').read_text()
        assert command == expected
        return rc, text
    monkeypatch.setattr(engine, '_exec_read', execute)
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    return calls


@pytest.mark.parametrize('device', ['vm', 'x440', 'x435'])
@pytest.mark.parametrize('query,fixture', CASES.items())
def test_real_capture_through_ssh_read(monkeypatch, device, query, fixture):
    path = FIXTURES / device / (fixture + '.out')
    text = path.read_text()
    rc = json.loads((EVIDENCE / 'capture-manifest.json').read_text())[device][fixture]['rc']
    calls = transport(monkeypatch, device, query, text, rc)
    result = engine.ssh_read(auth(query), 'exos', query, params(query), 0, 48000)
    empty = query in EMPTY_ROUTING and (rc, text) == (250, '\n')
    good = empty or rc == 0 and bool(text.strip())
    assert result['ok'] == good, result
    if good:
        assert result['untrusted_device_output'] == text
    else:
        assert result['error_code'] in ('empty', 'device_cli_error', 'exit_status'), result
    if empty:
        assert result['status'] == 'empty' and result['normalized']['records'] == [], result
        assert 'exit_status_250' in result['normalized']['warnings']
    assert calls[-1] == render_read_query('exos', query, params(query), INVENTORY)[1]


@pytest.mark.parametrize('query', EMPTY_ROUTING)
@pytest.mark.parametrize('failure', ['cli error', 'missing stdout'])
def test_exos_routing_status_250_errors_do_not_mean_empty(monkeypatch, query, failure):
    # DERIVED: pair the real X435 refusal with rc 250 to test a same-status CLI failure.
    body = (FIXTURES / 'x435' / (CASES[query] + '.out')).read_text() if failure == 'cli error' else ''
    transport(monkeypatch, 'vm', query, body, 250)
    result = engine.ssh_read(auth(query), 'exos', query, {}, 0, 48000)
    assert not result['ok'] and result['error_code'] == 'device_cli_error', result
    assert 'exit_status_250' not in result['normalized']['warnings']


# Measured on X670G2-48x-4q with ExtremeXOS 31.7.1.4-patch1-56 and OSPF not configured (2026-12-05):
# `show ospf neighbor`, `show ospf lsdb` and `show bfd session vr all` ended with exit status 250 and
# printed one newline (content SHA-256 01ba4719...); `show ospf interfaces` ended with the same status
# and no visible output (the run kept no raw bytes, so its answer here is the same newline).
@pytest.mark.parametrize('query', EMPTY_ROUTING)
def test_x670_blank_status_250_routing_reads_are_empty(monkeypatch, query):
    transport(monkeypatch, 'x440', query, '\n', 250)
    result = engine.ssh_read(auth(query), 'exos', query, {}, 0, 48000)
    assert result['ok'] and result['rc'] == 250, result
    assert result['status'] == 'empty' and result['normalized']['records'] == [], result
    assert 'exit_status_250' in result['normalized']['warnings']


@pytest.mark.parametrize('query', ['arp_table', 'ipv6_neighbors', 'mac_table', 'lldp_neighbors',
                                  'lldp_neighbors_detail'])
@pytest.mark.parametrize('scenario', ['empty', 'failed', 'refused'])
def test_empty_exos_catalog_tables(monkeypatch, query, scenario):
    # DERIVED: apply the measured routing blank or refusal to the table command.
    body = (FIXTURES / ('x435' if scenario == 'refused' else 'vm') / 'ospf.out').read_text()
    calls = transport(monkeypatch, 'vm', query, body, 250 if scenario == 'failed' else 0)
    result = engine.ssh_read(auth(query), 'exos', query, {}, 0, 48000)
    assert calls[-1] == QUERIES[query].command
    if scenario == 'empty':
        assert result['ok'] and result['status'] == 'empty' and result['normalized']['records'] == [], result
    else:
        assert not result['ok'] and result['error_code'] == 'device_cli_error', result


@pytest.mark.parametrize('query', ['ping', 'ping_source', 'traceroute', 'traceroute_source',
                                  'route_table_vr', 'ipv6_route_table_vr', 'arp_table_vr', 'ipv6_neighbors_vr'])
@pytest.mark.parametrize('bad', ['VR-Other', 'VR-Default; reboot', 'VR-Default\nshow version'])
def test_vr_not_enrolled_or_invalid_refuses_before_transport(monkeypatch, query, bad):
    calls = []
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    monkeypatch.setattr(engine, '_exec_read', lambda *a, **k: calls.append(a))
    values = {**params(query), 'vr': bad}
    with pytest.raises(ValueError):
        engine.ssh_read(auth(query), 'exos', query, values, 0, 48000)
    assert calls == []


@pytest.mark.parametrize('query', ['ping_source', 'traceroute_source'])
def test_probe_source_must_be_enrolled(monkeypatch, query):
    calls = []
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    monkeypatch.setattr(engine, '_exec_read', lambda *a, **k: calls.append(a))
    with pytest.raises(ValueError):
        engine.ssh_read(auth(query), 'exos', query, {**params(query), 'source': '203.0.113.99'}, 0, 48000)
    assert calls == []


@pytest.mark.parametrize('command', ['ping continuous {address}', 'ping count 100 vr {vr} {address}',
                                    'traceroute {address}', 'ping {address}; reboot'])
def test_only_reviewed_fixed_probe_templates_allowed(command):
    with pytest.raises(RuntimeError):
        _validate_query_command('exos', command)


@pytest.mark.parametrize('device', ['vm', 'x440', 'x435'])
@pytest.mark.parametrize('ip,query,fixture', [(None, 'route_table_vr', 'routes'),
                                          ('2001:db8::4', 'ipv6_route_table_vr', 'routes6')])
def test_vr_normalized_route_through_engine(monkeypatch, device, ip, query, fixture):
    text = (FIXTURES / device / (fixture + '.out')).read_text()
    calls = transport(monkeypatch, device, query, text, 0)
    result = engine.switch_read(auth(query), 'route', ip=ip, vr='VR-Default')
    assert result['ok'] and result['coverage']['complete'], result
    assert all(row['vrf'] == 'VR-Default' for row in result['records'])
    assert calls[-1] == QUERIES[query].command.format(vr='VR-Default')
    if ip:
        assert result['records'] == [] and result['status'] == 'empty'
    else:
        assert result['records']


def test_ipv6_vendor_populated_and_vr_selection():
    text = (EVIDENCE / 'vendor-ipv6.out').read_text()
    result = tables.parse('exos', 'route', 'ipv6_route_table_vr', text,
                          command='show iproute ipv6 vr VR-Mgmt')
    assert result['ok'] and result['coverage']['complete'], result
    assert result['records'] == [
        {'prefix': '2001:db8::/64', 'next_hop': None, 'interface': 'ixia', 'protocol': 'connected',
         'vrf': 'VR-Mgmt', 'metric': 1, 'best': True},
        {'prefix': '2001:db8:2:78::/64', 'next_hop': 'fe80::10', 'interface': 'ixia', 'protocol': 'ospfv3',
         'vrf': 'VR-Mgmt', 'metric': 50, 'best': True},
    ]


@pytest.mark.parametrize('node', ['routing_a', 'routing_b', 'routing_empty_a'])
def test_recorded_ipv6_routes_with_a_padded_prefix_length_through_engine(monkeypatch, node):
    # EXOS-VM 33.6.1.14 prints `2 routes at length  64`, with the prefix length padded to three characters.
    text = (EVIDENCE.parent / 'exos/triage_33.6.1.14' / node / 'ipv6_route_table.txt').read_text()
    assert '     2 routes at length  64\n' in text
    transport(monkeypatch, 'vm', 'ipv6_route_table', text, 0)
    result = engine.switch_read(auth('ipv6_route_table'), 'route', ip='2001:db8:1::5')
    assert result['ok'] and result['coverage']['complete'], result
    assert [(row['prefix'], row['interface'], row['protocol']) for row in result['records']] == [
        ('2001:db8:1::/64', 'V-KEEP', 'connected')]
    # DERIVED: the same reply with that line cut before its number.
    transport(monkeypatch, 'vm', 'ipv6_route_table', text.replace('at length  64', 'at length'), 0)
    result = engine.switch_read(auth('ipv6_route_table'), 'route', ip='2001:db8:1::5')
    assert not result['coverage']['complete'] and result['status'] == 'unparsed', result


@pytest.mark.parametrize('mutation', ['missing_hop', 'missing_footer', 'wrong_count', 'pager', 'bad_address'])
def test_ipv6_partial_capture_never_complete(mutation):
    text = (EVIDENCE / 'vendor-ipv6.out').read_text()
    if mutation == 'missing_hop': text = text.replace('fe80::10                                      ixia\n', '')
    if mutation == 'missing_footer': text = text.split('Total number of routes')[0]
    if mutation == 'wrong_count': text = text.replace('routes = 2', 'routes = 3')
    if mutation == 'pager': text += '\n--More--'
    if mutation == 'bad_address': text = text.replace('2001:db8::/64', 'not-ipv6/64')
    result = tables.parse('exos', 'route', 'ipv6_route_table', text)
    assert not result['ok'] and not result['coverage']['complete'], result


def test_ipv6_default_binding_and_vr_scope():
    assert tables.request('exos', 'route', ip='2001:db8::4')[:2] == ('ipv6_route_table', {})
    assert tables.request('exos', 'neighbor_l3', ip='2001:db8::4', vr='VR-Mgmt')[:2] == ('ipv6_neighbors_vr', {'vr':'VR-Mgmt'})
    with pytest.raises(ValueError): tables.request('cisco_ios', 'route', ip='192.0.2.1', vr='VR-Default')
    with pytest.raises(ValueError): tables.request('exos', 'vlan', vr='VR-Default')


@pytest.mark.parametrize('query,fixture', [('ping_source','ping'), ('ospf_interfaces','ospf_interfaces'),
                                         ('bgp_summary','bgp'), ('vrrp','vrrp'), ('ipv6_route_table_vr','routes6')])
def test_pager_reports_incomplete_for_every_group(monkeypatch, query, fixture):
    text=(FIXTURES / 'vm' / (fixture+'.out')).read_text()+'\n--More--'
    transport(monkeypatch,'vm',query,text,0)
    answer=engine.ssh_read(auth(query),'exos',query,params(query),0,48000)
    assert answer['status']=='truncated',answer


@pytest.mark.parametrize('enabled,vr', [(True,'VR-Mgmt'), (False,'VR-Mgmt'), (True,'Other')])
def test_proxy_vr_authorization_and_engine_forwarding(tmp_path,monkeypatch,enabled,vr):
    import test_proxy_contracts as contracts
    from netops_helper.auth import TargetAuth
    module=contracts._load_proxy()
    inventory,_,_,_=contracts._configure(module,tmp_path)
    section=contracts._section()
    section.update(ssh_platform='exos',device_types=['switch'],
                   enabled_queries=['ipv6_route_table_vr'] if enabled else ['ipv6_route_table'],
                   read_inventory={'virtual_routers':['VR-Default','VR-Mgmt']})
    section['egress']['tcp_ports'].append(22)
    contracts._write(inventory,contracts._inventory(contracts._device(section,'exos')))
    gateway=module.Proxy(); emitted=[]
    monkeypatch.setattr(gateway,'_emit',emitted.append)
    forwarded=gateway.request(contracts._request(1,'switch_read',{'target':'device-a','table':'route','ip':'2001:db8::4','vr':vr}))
    if not enabled or vr=='Other':
        assert forwarded is None and emitted[-1]['error']['data']['category']=='policy_scope',emitted
        return
    assert forwarded is not None,emitted
    arguments=json.loads(forwarded)['params']['arguments']
    target=TargetAuth.decode(arguments['target'],arguments['auth_context'])
    calls=[]
    def execute(auth,platform,command,**kwargs):
        calls.append(command)
        if command=='show version': return 0,(FIXTURES/'vm/version.out').read_text()
        assert command=='show iproute ipv6 vr VR-Mgmt'
        return 0,(FIXTURES/'vm/routes6.out').read_text()
    monkeypatch.setattr(engine,'_exec_read',execute)
    monkeypatch.setattr(engine,'record',lambda *a,**k:None)
    answer=engine.switch_read(target,arguments['table'],ip=arguments['ip'],vr=arguments['vr'])
    assert answer['ok'] and answer['status']=='empty' and answer['coverage']['complete'],answer
    assert calls[-1]=='show iproute ipv6 vr VR-Mgmt'


@pytest.mark.parametrize('query,filename', [('ospf_neighbors','vendor-ospf.out'),
                                          ('bgp_neighbor','vendor-bgp-detail.out'),
                                          ('bfd_sessions','vendor-bfd.out')])
def test_published_vendor_protocol_output_through_transport(monkeypatch,query,filename):
    text=(EVIDENCE/filename).read_text()
    transport(monkeypatch,'vm',query,text,0)
    result=engine.ssh_read(auth(query),'exos',query,params(query),0,48000)
    assert result['ok'] and result['untrusted_device_output']==text,result


def test_vr_whole_table_still_filters_longest_prefix(monkeypatch):
    query='route_table_vr'
    transport(monkeypatch,'vm',query,(FIXTURES/'vm/routes.out').read_text(),0)
    result=engine.switch_read(auth(query),'route',ip='192.0.2.200',vr='VR-Default')
    assert result['ok'] and result['coverage']['complete'],result
    assert [r['prefix'] for r in result['records']]==['192.0.2.0/24']


ROUTING_TABLES = [
    ('ospf_neighbor', 'ipv4', 'ospf_neighbors', 'ospf'),
    ('ospf_neighbor', 'ipv6', 'ospfv3_neighbors', 'ospfv3'),
    ('bgp_peer', 'ipv4', 'bgp_summary', 'bgp'),
]


@pytest.mark.parametrize('table,family,query,fixture', ROUTING_TABLES)
@pytest.mark.parametrize('node,peer,remote_as', [(1, '192.0.2.2', 64512), (2, '192.0.2.1', 64511)])
def test_exos_populated_routing_tables(monkeypatch, table, family, query, fixture, node, peer, remote_as):
    text = (NEIGHBORS / f'{fixture}-populated-{node}.out').read_text()
    calls = transport(monkeypatch, 'vm', query, text, 0)
    answer = engine.switch_read(auth(query), table, address_family=family)
    assert answer['ok'] and answer['status'] == 'ok', answer
    assert answer['coverage']['complete'] and not answer['unparsed'], answer
    assert calls == ['show version', QUERIES[query].command]
    assert [source['query'] for source in answer['sources']] == [query]
    if table == 'ospf_neighbor':
        assert answer['records'] == [{
            'neighbor_id': peer, 'address': peer if family == 'ipv4' else None,
            'interface': 'host01', 'state': 'full', 'role': 'DROTHER', 'vrf': None,
            'address_family': family,
        }]
    else:
        assert answer['records'] == [{
            'neighbor': peer, 'remote_as': remote_as, 'state': 'Established',
            'prefixes': None, 'vrf': None, 'address_family': 'ipv4',
        }]


@pytest.mark.parametrize('table,family,query,fixture', ROUTING_TABLES)
def test_exos_empty_routing_tables(monkeypatch, table, family, query, fixture):
    text = (NEIGHBORS / f'{fixture}-before-1.out').read_text()
    rc = 250 if fixture == 'ospf' else 0
    calls = transport(monkeypatch, 'vm', query, text, rc)
    answer = engine.switch_read(auth(query), table, address_family=family)
    assert answer['ok'] and answer['status'] == 'empty' and answer['coverage']['complete'], answer
    assert answer['records'] == [] and 'reason' not in answer and 'error_code' not in answer, answer
    assert calls[-1] == QUERIES[query].command


def test_exos_bgp_default_family_preserves_idle_state(monkeypatch):
    query = 'bgp_summary'
    transport(monkeypatch, 'vm', query, (NEIGHBORS / 'bgp-isolated-1.out').read_text(), 0)
    answer = engine.switch_read(auth(query), 'bgp_peer')
    assert answer['ok'] and answer['coverage']['complete'], answer
    peer, = answer['records']
    assert (peer['neighbor'], peer['state'], peer['prefixes']) == ('192.0.2.2', 'Idle', None)


@pytest.mark.parametrize('table,family,query,fixture', ROUTING_TABLES)
@pytest.mark.parametrize('failure', ['wrong_table', 'partial', 'blank', 'cli_error', 'exit_error', 'stderr'])
def test_exos_routing_table_source_limit(monkeypatch, table, family, query, fixture, failure):
    text = (NEIGHBORS / f'{fixture}-populated-1.out').read_text()
    rc = 0
    if failure == 'wrong_table':
        other = {'ospf': 'ospfv3', 'ospfv3': 'ospf', 'bgp': 'ospf'}[fixture]
        text = (NEIGHBORS / f'{other}-populated-1.out').read_text()
    elif failure == 'partial':
        text = text.replace('          None', '          unknown BFD state') if fixture.startswith('ospf') else (
            text.replace('Total Peers       : 1', 'Total Peers       : 2'))
    elif failure == 'blank':
        text = ''
    elif failure == 'cli_error':
        text += '\n%% Invalid input detected.\n'
    elif failure == 'exit_error':
        rc = 254
    transport(monkeypatch, 'vm', query, text, rc)
    if failure == 'stderr':
        original = engine._exec_read

        def read_with_stderr(target, platform, command, **kwargs):
            if command == QUERIES[query].command:
                engine._READ_SCOPE.get()['unexpected_stderr'] = True
            return original(target, platform, command, **kwargs)

        monkeypatch.setattr(engine, '_exec_read', read_with_stderr)
    answer = engine.switch_read(auth(query), table, address_family=family)
    assert not answer['ok'] and not answer['coverage']['complete'], answer
    assert answer['reason'] == 'source_limit' and answer['records'] == [], answer


def test_exos_bgp_does_not_return_ipv6_peers_for_ipv4(monkeypatch):
    query = 'bgp_summary'
    # The command may include IPv6 transport peers. Keep a valid summary and change only the peer address.
    text = (NEIGHBORS / 'bgp-populated-1.out').read_text().replace('192.0.2.2', '2001:db8::2')
    transport(monkeypatch, 'vm', query, text, 0)
    answer = engine.switch_read(auth(query), 'bgp_peer', address_family='ipv4')
    assert answer['ok'] and answer['status'] == 'empty' and answer['records'] == [], answer
    default = engine.switch_read(auth(query), 'bgp_peer')
    assert default['records'] == [] and any('ipv6' in warning for warning in default['warnings']), default


@pytest.mark.parametrize('table,family,query,fixture', ROUTING_TABLES)
@pytest.mark.parametrize('enabled', [True, False])
def test_exos_table_proxy_authorizes_and_reserves_exact_query(
        tmp_path, monkeypatch, table, family, query, fixture, enabled):
    import test_proxy_contracts as contracts
    from netops_helper.auth import PolicyScopeError, TargetAuth

    module = contracts._load_proxy()
    inventory, _, _, _ = contracts._configure(module, tmp_path)
    other_queries = [name for _, _, name, _ in ROUTING_TABLES if name != query]
    section = contracts._section()
    section.update(ssh_platform='exos', device_types=['switch'], enabled_queries=[query] if enabled else other_queries)
    section['egress']['tcp_ports'].append(22)
    contracts._write(inventory, contracts._inventory(contracts._device(section, 'exos')))
    gateway = module.Proxy()
    emitted = []
    monkeypatch.setattr(gateway, '_emit', emitted.append)

    text = (NEIGHBORS / f'{fixture}-populated-1.out').read_text()
    calls = transport(monkeypatch, 'vm', query, text, 0)
    arguments = {'table': table, 'address_family': family}
    forwarded = gateway.request(contracts._request(1, 'switch_read', {'target': 'device-a', **arguments}))
    used = gateway._rate_status('device-a', section['rate_limit'])['used']
    if not enabled:
        assert forwarded is None and emitted[-1]['error']['data']['category'] == 'policy_scope'
        assert used == 0
        with pytest.raises(PolicyScopeError):
            engine.switch_read(auth(other_queries[0]), **arguments)
        assert calls == []
        return
    assert used == 1
    forwarded = json.loads(forwarded)['params']['arguments']
    assert forwarded['address_family'] == family
    target = TargetAuth.decode(forwarded['target'], forwarded['auth_context'])
    answer = engine.switch_read(target, forwarded['table'], address_family=forwarded['address_family'])
    assert answer['ok'] and answer['records']
    assert calls == ['show version', QUERIES[query].command]


def test_exos_ipv6_bgp_is_refused_before_io(monkeypatch):
    query = 'bgp_summary'
    calls = transport(monkeypatch, 'vm', query, '', 0)
    with pytest.raises(ValueError, match='address_family'):
        engine.switch_read(auth(query), 'bgp_peer', address_family='ipv6')
    assert calls == []


@pytest.mark.parametrize("printed,asn", [("65537", 65537), ("1.1", 65537)])
def test_exos_bgp_four_byte_as_numbers(monkeypatch, printed, asn):
    text = (NEIGHBORS / "bgp-populated-1.out").read_text().replace("64512", printed, 1)
    transport(monkeypatch, "vm", "bgp_summary", text, 0)
    result = engine.switch_read(auth("bgp_summary"), "bgp_peer")
    assert result["coverage"]["complete"] and result["records"][0]["remote_as"] == asn


def test_exos_ospfv3_missing_bfd_line_is_incomplete(monkeypatch):
    text = (NEIGHBORS / "ospfv3-populated-1.out").read_text()
    text = text[:text.rindex("None")]
    transport(monkeypatch, "vm", "ospfv3_neighbors", text, 0)
    result = engine.switch_read(auth("ospfv3_neighbors"), "ospf_neighbor", address_family="ipv6")
    assert result["reason"] == "source_limit" and not result["coverage"]["complete"]
