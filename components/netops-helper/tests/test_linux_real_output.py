"""Linux captures through the real engine with only the SSH transport replaced."""
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import _target
from netops_helper import engine, normalization, tables
from netops_helper.auth import PolicyScopeError
from netops_helper.query_catalog import READ_QUERIES
from support.replay_capture import load

SCENARIO = load(Path(__file__).parent / 'fixtures/real/scenarios/linux_ubuntu_24.04.5.json')
CAPTURES = SCENARIO['captures']
IDENTITY = SCENARIO['environment']['version']['stdout']
ROUTE_ATTRIBUTES = Path(__file__).parent / 'fixtures/real/linux-route-attributes'


def target(query, interfaces=('lo', 'eno1', 'docker0')):
    return replace(_target('linux', query), read_inventory={'interfaces': interfaces})


def fake_transport(monkeypatch, capture, identity=IDENTITY, rc=None, suffix=''):
    calls = []

    def read(auth, profile, command):
        assert profile == 'linux'
        calls.append(command)
        if command == 'uname -a':
            return 0, identity
        assert command == capture['command']
        return capture['rc'] if rc is None else rc, capture['stdout'] + suffix

    monkeypatch.setattr(engine, 'read_from_device', read)
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    return calls


def read_capture(capture, auth=None, **filters):
    if capture['query'] == 'interface_link':
        filters['interface'] = capture['command'].split()[-1]
    return engine.switch_read(auth or target(capture['query']), capture['table'], **filters)


@pytest.mark.parametrize('capture', CAPTURES, ids=lambda c: c['command'])
def test_live_linux_capture_through_real_engine(monkeypatch, capture):
    calls = fake_transport(monkeypatch, capture)
    result = read_capture(capture)
    expected = capture['expected']
    assert result['status'] == expected['status'], result
    assert len(result['records']) == expected['record_count']
    assert len(result['unparsed']) == expected['unparsed_count']
    fields = set(tables.FIELDS[capture['table']])
    records = expected['records']
    if capture['query'] == 'routes':
        fields = {'prefix', 'next_hop', 'interface', 'protocol', 'vrf', 'metric', 'linkdown', 'dead'}
        records = [dict(row, metric=metric, linkdown=down, dead=False)
                   for row, (metric, down) in zip(records, [(100, False), (None, True), (100, False), (100, False)],
                                                  strict=True)]
    for row, manual in zip(result['records'], records, strict=True):
        assert {key: row[key] for key in manual} == manual
        assert set(row) == fields
    assert calls == ['uname -a', capture['command']]
    assert result['sources'][0]['query'] == capture['query']
    assert result['coverage']['complete'] == (not result['coverage']['missing_fields'])


@pytest.mark.parametrize('capture', CAPTURES, ids=lambda c: c['command'])
def test_new_linux_lines_are_visible_before_filtering_and_paging(monkeypatch, capture):
    calls = fake_transport(monkeypatch, capture, suffix='NEW UNRECOGNIZED OUTPUT\n')
    result = read_capture(capture, limit=1)
    assert result['status'] == 'unparsed' and not result['coverage']['complete']
    assert result['coverage']['unparsed_lines'] == 1
    assert calls == ['uname -a', capture['command']]
    parsed = tables.parse('linux', capture['table'], capture['query'],
                          capture['stdout'] + 'NEW UNRECOGNIZED OUTPUT\n')
    assert parsed['unparsed'][-1]['text'] == 'NEW UNRECOGNIZED OUTPUT'


@pytest.mark.parametrize('capture', CAPTURES, ids=lambda c: c['command'])
@pytest.mark.parametrize('rc', [1, 2])
def test_linux_nonzero_exit_never_returns_positive_records(monkeypatch, capture, rc):
    fake_transport(monkeypatch, capture, rc=rc)
    result = read_capture(capture)
    assert result['status'] == 'transport_error' and not result['ok']
    assert result['records'] == [] and not result['coverage']['complete']


@pytest.mark.parametrize('identity', ['FreeBSD lab 14.0 GENERIC amd64\n', 'Linux lab\n',
                                      IDENTITY + '% Permission denied\n'])
def test_linux_identity_mismatch_or_refusal_stops_the_data_read(monkeypatch, identity):
    calls = fake_transport(monkeypatch, CAPTURES[0], identity=identity)
    result = read_capture(CAPTURES[0])
    assert calls == ['uname -a']
    assert result['records'] == [] and not result['ok']
    assert any(warning.startswith('identity_') for warning in result['warnings'])


def test_linux_identity_reports_only_kernel_fields_and_keeps_kernel_query(monkeypatch):
    calls = fake_transport(monkeypatch, CAPTURES[0])
    result = engine.ssh_read(target('kernel'), 'linux', 'kernel', {}, 0, 16000)
    assert result['ok']
    assert calls == ['uname -a']
    identity = normalization.parse_identity('linux', IDENTITY)
    assert identity == {'hostname': 'host01', 'os_version': '6.8.0-147-generic',
                         'model': None, 'serial_number': None, 'uptime': None}
    assert READ_QUERIES['linux']['version'].command == READ_QUERIES['linux']['kernel'].command
    assert 'version' not in READ_QUERIES['linux']
    assert READ_QUERIES['linux'].get('version') is None
    from netops_helper.read_policy import render_read_query
    with pytest.raises(ValueError):
        render_read_query('linux', 'version', {}, {})


@pytest.mark.parametrize('query', ['links', 'addresses', 'routes', 'neighbors', 'bridge_fdb', 'interface_link'])
def test_linux_does_not_grant_unenrolled_queries(monkeypatch, query):
    calls = []
    monkeypatch.setattr(engine, 'read_from_device', lambda *a, **k: calls.append(a))
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    capture = next(c for c in CAPTURES if c['query'] == query)
    with pytest.raises(PolicyScopeError):
        read_capture(capture, target('hostname'))
    assert calls == []


def test_linux_detail_requires_an_enrolled_interface_before_connecting(monkeypatch):
    calls = []
    monkeypatch.setattr(engine, 'read_from_device', lambda *a, **k: calls.append(a))
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    with pytest.raises(ValueError, match='not enrolled'):
        read_capture(CAPTURES[-1], target('interface_link', interfaces=('eno1',)))
    assert calls == []
    for interface in ('eno1;reboot', 'eno1\nreboot'):
        with pytest.raises(ValueError):
            tables.request('linux', 'interface', interface=interface)
    with pytest.raises(ValueError):
        tables.request('linux', 'interface', interface='eno1', managed_switch='x')


@pytest.mark.parametrize('capture', CAPTURES, ids=lambda c: c['command'])
def test_linux_reads_survive_proxy_validation_and_inventory_authorization(tmp_path, monkeypatch, capture):
    from netops_helper import proxy as p
    import test_proxy_contracts as c

    for attribute in ('INVENTORY', 'VAULT', 'EGRESS_POLICY', 'RUNNER'):
        monkeypatch.setattr(p, attribute, getattr(p, attribute))
    inventory, _, _, _ = c._configure(p, tmp_path)
    section = c._section()
    section.update(ssh_platform='linux', enabled_queries=[capture['query']])
    section['read_inventory']['interfaces'] = ['eno1', 'lo', 'docker0']
    c._write(inventory, c._inventory(c._device(section, 'linux')))
    proxy = p.Proxy()
    args = {'target': 'device-a', 'table': capture['table']}
    if capture['query'] == 'interface_link':
        args['interface'] = capture['command'].split()[-1]
    args = proxy._validate_tool_arguments('switch_read', args)
    entry, section, _ = proxy._target('device-a')
    proxy._authorize_tool('switch_read', args, entry, section)
    if capture['query'] == 'interface_link':
        with pytest.raises(p.PolicyScopeError):
            proxy._authorize_tool('switch_read', {**args, 'interface': 'eth9'}, entry, section)
    with pytest.raises(p.PolicyScopeError):
        proxy._authorize_tool('switch_read', args, entry, replace(section, enabled_queries=('hostname',)))


def test_generic_interface_selector_only_filters_existing_summary_records(monkeypatch):
    # The unchanged proxy validates table selectors using a generic IOS profile.
    # Other profiles retain their existing read and narrow its records locally.
    query, params, filters = tables.request('cisco_ios', 'interface', interface='Gi1/0/1')
    assert query == 'interfaces' and params == {} and filters == {'name': 'GigabitEthernet1/0/1'}
    result = tables.parse('cisco_ios', 'interface', query,
        'Port      Name               Status       Vlan       Duplex  Speed Type\n'
        'Gi1/0/1   one                connected    10         a-full  a-1000 10/100/1000BaseTX\n'
        'Gi1/0/2   two                connected    20         a-full  a-1000 10/100/1000BaseTX\n',
        filters=filters)
    assert result['status'] == 'ok' and [row['name'] for row in result['records']] == ['GigabitEthernet1/0/1']


def test_linux_route_lookup_and_ipv6_neighbor_filter_use_existing_table_commands(monkeypatch):
    routes = next(c for c in CAPTURES if c['query'] == 'routes')
    fake_transport(monkeypatch, routes)
    result = read_capture(routes, ip='192.0.2.66')
    assert [row['prefix'] for row in result['records']] == ['192.0.2.0/24']
    assert tables.request('linux', 'route', ip='2001:db8::1')[0] is None
    neighbors = next(c for c in CAPTURES if c['query'] == 'neighbors')
    fake_transport(monkeypatch, neighbors)
    address = neighbors['expected']['records'][-1]['ip']
    result = read_capture(neighbors, ip=address)
    assert len(result['records']) == 1 and result['records'][0]['ip'] == address


@pytest.mark.parametrize('extra', ['', ' future-attribute 7 future-flag'])
def test_route_attributes_preserve_records_through_real_engine(monkeypatch, extra):
    default, *remaining = (ROUTE_ATTRIBUTES / 'routes-ipv4.txt').read_text().splitlines()
    capture = {'query': 'routes', 'command': 'ip route show', 'table': 'route', 'rc': 0,
               'stdout': '\n'.join([default + extra, *remaining]) + '\n'}
    calls = fake_transport(monkeypatch, capture)
    result = read_capture(capture)

    assert calls == ['uname -a', 'ip route show']
    assert result['status'] == 'ok'
    assert result['unparsed'] == []
    assert result['coverage']['unparsed_lines'] == 0
    assert [(row['prefix'], row['next_hop'], row['interface'], row['protocol'])
            for row in result['records']] == [
        ('0.0.0.0/0', '192.0.2.1', 'dummy0', 'static'),
        ('192.0.2.0/24', None, 'dummy0', 'kernel'),
        ('198.51.100.0/24', '192.0.2.3', 'dummy0', 'static'),
    ]


def test_route_attributes_in_non_main_table():
    route = (ROUTE_ATTRIBUTES / 'routes-ipv4-all.txt').read_text().splitlines()[0]
    result = tables.parse('linux', 'route', 'routes', route)
    assert result['status'] == 'ok'
    expected = tables.record('route', prefix='203.0.113.0/24', next_hop='192.0.2.1',
                             interface='dummy0', protocol='static')
    assert result['records'] == [dict(expected, metric=None, linkdown=False, dead=False)]


def test_linux_address_filter_retains_missing_field_coverage(monkeypatch):
    capture = next(c for c in CAPTURES if c['query'] == 'addresses')
    fake_transport(monkeypatch, capture)
    result = read_capture(capture, interface='lo')
    assert [row['ip'] for row in result['records']] == ['203.0.113.1', '2001:db8:ffff::1']
    assert result['coverage']['missing_fields'] == []
    assert result['coverage']['complete']


@pytest.mark.parametrize('table,query,body', [
    ('interface', 'links', 'veth0@if2 UP 00:00:5e:00:53:01 <BROADCAST,UP,LOWER_UP>\n'),
    ('ip_interface', 'addresses', 'veth0@if2 DOWN\n'),
    ('neighbor_l3', 'neighbors', '192.0.2.7 dev eth0 FAILED\n2001:db8::1 dev eth0 INCOMPLETE\n'),
])
def test_linux_veth_and_addressless_or_unresolved_rows(table, query, body):
    result = tables.parse('linux', table, query, body)
    assert result['status'] in ('ok', 'empty') and result['unparsed'] == []
    if table == 'neighbor_l3':
        assert [r['type'] for r in result['records']] == ['failed', 'incomplete']
        assert all(row['mac'] is None for row in result['records'])
        assert 'mac' in result['coverage']['missing_fields']
    elif result['records']:
        assert result['records'][0]['name'] == 'veth0'


@pytest.mark.parametrize('table,query,body', [
    ('route', 'routes', 'default via 192.0.2.1 dev eth0 nexthop via 192.0.2.2 dev eth1\n'),
    ('route', 'routes', 'blackhole 192.0.2.0/24\n'),
    ('neighbor_l3', 'neighbors', '192.0.2.1 dev eth0 future-flag\n'),
    ('mac_entry', 'bridge_fdb', '00:00:5e:00:53:01 dev eth0 future-flag\n'),
    ('ip_interface', 'addresses', 'eth0 UP 192.0.2.1/24 future-flag\n'),
])
def test_linux_unsupported_shapes_are_not_successful_empty_tables(table, query, body):
    result = tables.parse('linux', table, query, body)
    assert result['status'] == 'unparsed' and not result['coverage']['complete']
    assert result['unparsed'] == [{'line': 1, 'text': body.rstrip('\n')}]


def test_linux_detailed_metadata_extension_is_visible():
    capture = CAPTURES[-1]
    body = capture['stdout'].replace('bridge forward_delay', 'bridge future-attribute 1 forward_delay')
    result = tables.parse('linux', 'interface', 'interface_link', body)
    assert result['status'] == 'unparsed' and len(result['unparsed']) == 1
    assert result['records'][0]['mtu'] == 1500


@pytest.mark.parametrize('table,query', [('interface', 'links'), ('ip_interface', 'addresses'),
                                         ('neighbor_l3', 'neighbors')])
def test_linux_catalogue_coverage_excludes_unavailable_switch_fields(table, query):
    capture = next(c for c in CAPTURES if c['query'] == query)
    result = tables.parse('linux', table, query, capture['stdout'])
    assert result['coverage']['missing_fields'] == []
    assert result['coverage']['complete']
    assert tables.optional_fields('cisco_ios', table) == tables.OPTIONAL_FIELDS[table]


@pytest.mark.parametrize('body', ['wg0 UNKNOWN <POINTOPOINT,NOARP,UP,LOWER_UP>',
                                  'tun0 UNKNOWN link/none <POINTOPOINT,UP,LOWER_UP>'])
def test_linux_links_without_hardware_address(body):
    result = tables.parse('linux', 'interface', 'links', body)
    assert result['status'] == 'ok' and result['coverage']['complete']
    assert result['records'][0]['mac'] is None


@pytest.mark.parametrize('interface', ['eth0', 'br0', 'eth0.10@eth0', 'bond0', 'veth0@if3'])
def test_linux_ethernet_link_mac_is_preserved(interface):
    result = tables.parse('linux', 'interface', 'links',
                          interface + ' UP 00:00:5e:00:53:8a <BROADCAST,UP,LOWER_UP>')
    assert result['status'] == 'ok'
    assert result['records'][0]['mac'] == '00:00:5e:00:53:8a'


def test_linux_fdb_stale_and_veth_namespace_metadata():
    result = tables.parse('linux', 'mac_entry', 'bridge_fdb',
                          '00:00:5e:00:53:8a dev veth0 master br0 stale')
    assert result['status'] == 'ok' and not result['unparsed']
    # iproute2 prints "stale" for an aged learned entry: dynamic, not an unknown state (audit 1.0.8 D).
    assert result['records'][0]['type'] == 'dynamic'
    result = tables.parse('linux', 'interface', 'interface_link',
        '2: veth0@if3: <BROADCAST,UP,LOWER_UP> mtu 1500 state UP\n'
        '    link/ether 00:00:5e:00:53:8a brd 00:00:5e:00:53:89 link-netnsid 0\n')
    assert result['status'] == 'ok' and not result['unparsed']
    assert result['records'][0]['mac'] == '00:00:5e:00:53:8a'


def test_linux_gateway_join_uses_only_enrolled_catalogue_routes(monkeypatch):
    addresses = next(c for c in CAPTURES if c['query'] == 'addresses')
    routes = next(c for c in CAPTURES if c['query'] == 'routes')
    links = next(c for c in CAPTURES if c['query'] == 'links')
    calls = []

    def read(auth, profile, command):
        calls.append(command)
        return 0, {'uname -a': IDENTITY, addresses['command']: addresses['stdout'],
                   routes['command']: routes['stdout'], links['command']: links['stdout']}[command]

    monkeypatch.setattr(engine, 'read_from_device', read)
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    auth = replace(target('addresses'), enabled_queries=('addresses', 'links', 'routes'))
    result = read_capture(addresses, auth)
    assert result['status'] == 'ok' and result['coverage']['complete']
    for row in result['records']:
        assert row['mac'] is not None
        assert row['gateway'] == ('192.0.2.1' if row['ip'] == '192.0.2.66' else None)
    assert [source['query'] for source in result['sources']] == ['addresses', 'links', 'routes']
    assert calls.count('ip route show') == 1
    assert set(calls) == {'uname -a', 'ip -brief address', 'ip -brief link', 'ip route show'}
    calls.clear()
    result = read_capture(addresses)
    assert all(row['gateway'] is None for row in result['records'])
    assert result['coverage']['complete']
    assert 'routes_join_not_enabled' in result['warnings']
    assert 'ip route show' not in calls


@pytest.mark.parametrize('suffix,rc,status', [('NEW OUTPUT\n', 0, 'ok'), ('', 1, 'transport_error')])
def test_linux_gateway_join_reports_route_failure(monkeypatch, suffix, rc, status):
    addresses = next(c for c in CAPTURES if c['query'] == 'addresses')
    routes = next(c for c in CAPTURES if c['query'] == 'routes')
    def read(auth, profile, command):
        if command == 'uname -a':
            return 0, IDENTITY
        if command == addresses['command']:
            return 0, addresses['stdout']
        return rc, routes['stdout'] + suffix
    monkeypatch.setattr(engine, 'read_from_device', read)
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    result = read_capture(addresses, replace(target('addresses'), enabled_queries=('addresses', 'routes')))
    assert result['status'] == status
    assert result['coverage']['complete'] == (status == 'ok')
    if status == 'ok':
        assert 'routes_partial' not in result['warnings']
    addressed = next(row for row in result['records'] if row['ip'] == '192.0.2.66')
    assert addressed['gateway'] == ('192.0.2.1' if status == 'ok' else None)


@pytest.mark.parametrize('enabled,cost', [
    (('addresses',), 1), (('addresses', 'links'), 2),
    (('addresses', 'routes'), 2), (('addresses', 'links', 'routes'), 3),
])
def test_linux_address_join_proxy_charges_every_enrolled_read(enabled, cost):
    from types import SimpleNamespace
    from netops_helper.proxy import Proxy
    section = SimpleNamespace(catalog_platform=lambda: 'linux', enabled_queries=enabled)
    assert Proxy._rate_cost('switch_read', None, section, {'table': 'ip_interface'}) == cost


def test_linux_address_join_exposes_link_transport_failure(monkeypatch):
    addresses = next(c for c in CAPTURES if c['query'] == 'addresses')
    calls = []

    def read(auth, profile, command):
        calls.append(command)
        if command == 'uname -a':
            return 0, IDENTITY
        if command == 'ip -brief address':
            return 0, addresses['stdout']
        assert command == 'ip -brief link'
        return 1, ''

    monkeypatch.setattr(engine, 'read_from_device', read)
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    result = read_capture(addresses, replace(target('addresses'), enabled_queries=('addresses', 'links')))
    assert result['status'] == 'transport_error' and not result['coverage']['complete']
    assert all(row['mac'] is None for row in result['records'])
    assert [source['query'] for source in result['sources']] == ['addresses', 'links']
    assert 'ip route show' not in calls


@pytest.mark.parametrize('interface', ['eth0', 'eno1', 'bond0', 'br0', 'eth0.10'])
def test_linux_address_interface_filter_keeps_linux_spelling(monkeypatch, interface):
    capture = next(c for c in CAPTURES if c['query'] == 'addresses')
    capture = {**capture, 'stdout': capture['stdout'].replace('eno1', interface)}
    calls = fake_transport(monkeypatch, capture)
    result = read_capture(capture, interface=interface)
    assert result['status'] == 'ok' and result['coverage']['complete']
    assert [row['ip'] for row in result['records']] == ['192.0.2.66', '2001:db8:fffe::10']
    assert all(row['interface'] == interface for row in result['records'])
    assert calls == ['uname -a', 'ip -brief address']


@pytest.mark.parametrize('metadata', [
    'gso_ipv4_max_size 65536 gro_ipv4_max_size 65536',
    'permaddr 00:00:5e:00:53:02',
])
def test_linux_detail_recent_iproute_link_metadata(metadata):
    body = ('2: eth0: <BROADCAST,UP,LOWER_UP> mtu 1500 state UP\n'
            '    link/ether 00:00:5e:00:53:01 brd 00:00:5e:00:53:ff ' + metadata + '\n')
    result = tables.parse('linux', 'interface', 'interface_link', body)
    assert result['status'] == 'ok' and result['coverage']['complete']
    assert result['records'][0]['mac'] == '00:00:5e:00:53:01'


@pytest.mark.parametrize('metadata', [
    'bridge_slave state forwarding priority 32 cost 100 hairpin off guard off root_block off learning on flood on',
    'vlan protocol 802.1Q id 10 <REORDER_HDR>',
    'vlan protocol 802.1Q id 10',
])
def test_linux_detail_bridge_port_and_vlan_metadata(metadata):
    body = ('2: eth0.10@eth0: <BROADCAST,UP,LOWER_UP> mtu 1500 state UP\n'
            '    link/ether 00:00:5e:00:53:01 brd 00:00:5e:00:53:ff\n    ' + metadata + '\n')
    result = tables.parse('linux', 'interface', 'interface_link', body)
    assert result['status'] == 'ok' and result['coverage']['complete']
    assert result['records'][0]['mac'] == '00:00:5e:00:53:01'
    assert result['records'][0]['name'] == 'eth0.10'


def test_linux_brief_secondary_ipv4_and_metric_are_retained():
    # ip -brief address omits secondary address labels, retaining both CIDRs.
    result = tables.parse('linux', 'ip_interface', 'addresses',
                         'eth0 UP 192.0.2.10/24 metric 100 192.0.2.11/24 2001:db8::10/64\n')
    assert result['status'] == 'ok' and result['coverage']['complete']
    assert [(r['ip'], r['prefix_length']) for r in result['records']] == [
        ('192.0.2.10', 24), ('192.0.2.11', 24), ('2001:db8::10', 64)]


@pytest.mark.parametrize('metadata', ['bridge_slave future_flag on', 'vlan protocol 802.1Q id 4095',
                                      'vlan protocol future id 10', 'future_max_size 65536'])
def test_linux_detail_unknown_metadata_is_still_unparsed(metadata):
    body = ('2: eth0: <BROADCAST,UP,LOWER_UP> mtu 1500 state UP\n'
            '    link/ether 00:00:5e:00:53:01 brd 00:00:5e:00:53:ff\n    ' + metadata + '\n')
    result = tables.parse('linux', 'interface', 'interface_link', body)
    assert result['status'] == 'unparsed' and not result['coverage']['complete']
    assert result['records'][0]['mac'] == '00:00:5e:00:53:01'


@pytest.mark.parametrize('unsupported', [
    'blackhole 198.51.100.0/24\n',
    '    nexthop via 192.0.2.2 dev eno1 weight 1\n',  # a next hop without its multipath header
])
def test_linux_partial_routes_keep_gateway_and_unknowns_in_route_table(monkeypatch, unsupported):
    addresses = next(c for c in CAPTURES if c['query'] == 'addresses')
    links = next(c for c in CAPTURES if c['query'] == 'links')
    routes = next(c for c in CAPTURES if c['query'] == 'routes')
    commands = {'uname -a': IDENTITY, addresses['command']: addresses['stdout'],
                links['command']: links['stdout'], routes['command']: routes['stdout'] + unsupported}
    monkeypatch.setattr(engine, 'read_from_device', lambda auth, profile, cmd: (0, commands[cmd]))
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    auth = replace(target('addresses'), enabled_queries=('addresses', 'links', 'routes'))
    result = read_capture(addresses, auth)
    assert result['ok'] and result['status'] == 'ok'
    assert result['coverage']['complete']
    assert 'routes_partial' not in result['warnings']
    assert result['unparsed'] == []
    assert next(r for r in result['records'] if r['ip'] == '192.0.2.66')['gateway'] == '192.0.2.1'
    routes_result = engine.switch_read(auth, 'route')
    assert routes_result['status'] == 'unparsed' and not routes_result['coverage']['complete']
    assert routes_result['unparsed']
    assert any(row['text'].strip() in unsupported for row in routes_result['unparsed'])


LINKS_ROUTES = Path(__file__).parent / 'fixtures/real/linux-links-routes-20261125'


def _route_capture(stdout):
    return {'query': 'routes', 'command': 'ip route show', 'table': 'route', 'rc': 0, 'stdout': stdout}


def test_multipath_routes_are_one_record_per_next_hop(monkeypatch):
    """Live `ip route show` with two multipath routes: every next hop is a record with the shared prefix."""
    capture = _route_capture((LINKS_ROUTES / 'ns-ip-route-show.txt').read_text())
    fake_transport(monkeypatch, capture)
    result = read_capture(capture)
    assert result['status'] == 'ok' and result['unparsed'] == []
    assert result['coverage']['complete']
    assert [(row['prefix'], row['next_hop'], row['interface'], row['protocol']) for row in result['records']] == [
        ('0.0.0.0/0', '192.0.2.1', 'dummy0', 'static'),
        ('0.0.0.0/0', '198.51.100.1', 'dummy1', 'static'),
        ('192.0.2.0/24', None, 'dummy0', 'kernel'),
        ('198.51.100.0/24', None, 'dummy1', 'kernel'),
        ('203.0.113.0/24', '192.0.2.1', 'dummy0', None),
        ('203.0.113.0/24', '198.51.100.1', 'dummy1', None),
    ]


def test_multipath_header_without_next_hops_is_unparsed():
    lines = (LINKS_ROUTES / 'ns-ip-route-show.txt').read_text().splitlines()
    cut = '\n'.join(lines[:-2]) + '\n'  # derived: the capture ends after the last header
    result = tables.parse('linux', 'route', 'routes', cut)
    assert result['status'] == 'unparsed' and not result['coverage']['complete']
    assert result['unparsed'] == [{'line': 6, 'text': '203.0.113.0/24'}]
    assert {row['prefix'] for row in result['records']} == {'0.0.0.0/0', '192.0.2.0/24', '198.51.100.0/24'}


@pytest.mark.parametrize('line', [
    '\tnexthop via 192.0.2.1 dev dummy0 weight x',
    '\tnexthop via 192.0.2.1 weight 1',
    '\tnexthop via 192.0.2.1 dev dummy0 future-attribute 1',
])
def test_unknown_next_hop_shape_is_unparsed(line):
    lines = (LINKS_ROUTES / 'ns-ip-route-show.txt').read_text().splitlines()
    lines[-1] = line  # derived copy of the live answer
    result = tables.parse('linux', 'route', 'routes', '\n'.join(lines) + '\n')
    assert result['status'] == 'unparsed'
    assert result['unparsed'] == [{'line': 6, 'text': lines[5]}, {'line': 8, 'text': line}]


def test_fdb_entries_with_vxlan_destination_are_parsed(monkeypatch):
    """Live `bridge fdb show` with VXLAN flood entries `dst <address>`."""
    body = (LINKS_ROUTES / 'ns-bridge-fdb-show.txt').read_text()
    capture = {'query': 'bridge_fdb', 'command': '/usr/sbin/bridge fdb show', 'table': 'mac_entry', 'rc': 0, 'stdout': body}
    fake_transport(monkeypatch, capture)
    result = read_capture(capture)
    assert result['coverage']['complete'] and result['unparsed'] == []
    remote = [row for row in result['records'] if row['port'] == 'vxlan42' and row['mac'] == '00:00:00:00:00:00']
    assert {row['remote_endpoint'] for row in remote} == {'192.0.2.7', '198.51.100.7'}
    assert len(result['records']) == len(body.splitlines())


def test_fdb_destination_must_be_an_address():
    body = '00:00:00:00:00:00 dev vxlan42 dst vxlan-peer self permanent\n'  # derived negative copy
    result = tables.parse('linux', 'mac_entry', 'bridge_fdb', body)
    assert result['status'] == 'unparsed'


@pytest.mark.parametrize('name', ['host-ip-brief-link.txt', 'ns-ip-brief-link.txt'])
def test_brief_links_with_fallback_sit0_are_complete(name):
    """Live `ip -brief link`: `sit0@NONE DOWN 0.0.0.0 <NOARP>` has an IPv4 link address, not a MAC."""
    body = (LINKS_ROUTES / name).read_text()
    result = tables.parse('linux', 'interface', 'links', body)
    assert result['status'] == 'ok' and result['unparsed'] == []
    sit0, = [row for row in result['records'] if row['name'] == 'sit0']
    assert (sit0['mac'], sit0['admin_status'], sit0['oper_status']) == (None, 'down', 'down')
    assert len(result['records']) == len(body.splitlines())


def test_brief_link_address_that_is_neither_mac_nor_ip_is_unparsed():
    result = tables.parse('linux', 'interface', 'links', 'sit0@NONE DOWN 0.0.0.x <NOARP>\n')
    assert result['status'] == 'unparsed'


@pytest.mark.parametrize(('header', 'via'), [
    ('default nhid 42 proto static metric 100', '192.0.2.1'),
    ('default proto static metric 100', 'inet6 fe80::1'),
])
def test_expanded_linux_multipath_with_nhid_or_ipv6_next_hop(monkeypatch, header, via):
    lines = (LINKS_ROUTES / 'ns-ip-route-show.txt').read_text().splitlines()
    lines[0] = header
    lines[1] = lines[1].replace('192.0.2.1', via)
    capture = _route_capture('\n'.join(lines) + '\n')
    fake_transport(monkeypatch, capture)
    result = read_capture(capture)
    assert result['coverage']['complete']
    defaults = [row for row in result['records'] if row['prefix'] == '0.0.0.0/0']
    assert [(row['metric'], row['linkdown'], row['dead']) for row in defaults] == [(100, False, False)] * 2
    assert [(row['next_hop'], row['interface'], row['weight']) for row in defaults] == [
        (via.split()[-1], 'dummy0', 1), ('198.51.100.1', 'dummy1', 2),
    ]


def test_partial_multipath_default_never_confirms_a_gateway(monkeypatch):
    # Reuse the live address layout; match its interface name to the namespace route capture.
    addresses = next(c for c in CAPTURES if c['query'] == 'addresses')
    body = addresses['stdout'].replace('eno1', 'dummy0')
    links = (LINKS_ROUTES / 'ns-ip-brief-link.txt').read_text()
    lines = (LINKS_ROUTES / 'ns-ip-route-show.txt').read_text().splitlines()
    lines[2] = lines[2].replace('dummy1 weight 2', 'dummy0 weight unknown')
    commands = {'uname -a': IDENTITY, addresses['command']: body,
                'ip -brief link': links, 'ip route show': '\n'.join(lines)}
    monkeypatch.setattr(engine, 'read_from_device', lambda auth, profile, cmd: (0, commands[cmd]))
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    auth = replace(target('addresses'), enabled_queries=('addresses', 'links', 'routes'))
    result = engine.switch_read(auth, 'ip_interface')
    assert not result['coverage']['complete']
    assert 'routes_partial' in result['warnings']
    assert all(row['gateway'] is None for row in result['records'] if row['interface'] == 'dummy0')
    route = engine.switch_read(auth, 'route')
    assert not route['coverage']['complete']
    assert any(row['next_hop'] == '192.0.2.1' for row in route['records'])


@pytest.mark.parametrize(('attributes', 'metric', 'down', 'dead'), [
    ('', None, False, False), ('metric 0 linkdown', 0, True, False),
    ('dead metric 1', 1, False, True), ('metric 2 dead linkdown', 2, True, True),
])
def test_linux_route_state_lookup(monkeypatch, attributes, metric, down, dead):
    capture = _route_capture(f'default dev eth0 metric 99\n192.0.2.0/24 nhid 42 dev eth1 {attributes}\n')
    fake_transport(monkeypatch, capture)
    row, = read_capture(capture, ip='192.0.2.3')['records']
    assert row['prefix'] == '192.0.2.0/24'
    assert row['metric'] == metric and type(row['metric']) is type(metric)
    assert row['linkdown'] is down and row['dead'] is dead


@pytest.mark.parametrize(('header', 'first', 'second', 'flags'), [
    ('', 'dead', 'linkdown', [(False, True), (True, False)]),
    ('linkdown', 'dead', '', [(True, True), (True, False)]),
    ('dead', '', 'linkdown', [(False, True), (True, True)]),
    ('dead linkdown', '', '', [(True, True), (True, True)]),
    ('', 'linkdown dead', '', [(True, True), (False, False)]),
])
def test_linux_route_state_per_hop(monkeypatch, header, first, second, flags):
    capture = _route_capture(f'default nhid 42 proto static metric 0 {header}\n'
                             f'    nexthop via inet6 fe80::1 dev eth0 weight 1 {first}\n'
                             f'    nexthop via 192.0.2.2 dev eth1 weight 2 {second}\n')
    fake_transport(monkeypatch, capture)
    result = read_capture(capture, ip='203.0.113.5')
    assert result['coverage']['complete']
    rows = result['records']
    assert [(r['next_hop'], r['weight'], r['metric']) for r in rows] == [('fe80::1', 1, 0), ('192.0.2.2', 2, 0)]
    for row, (down, dead) in zip(rows, flags, strict=True):
        assert row['linkdown'] is down and row['dead'] is dead


@pytest.mark.parametrize('line', [
    'default dev eth0 metric -1', 'default dev eth0 metric x', 'default dev eth0 metric',
    'default dev eth0 metric 0 metric 1', 'default dev eth0 nhid', 'default via 192.0.2.1 via 192.0.2.2',
    'default metric 2\n    nexthop dev eth0 weight 0', '    nexthop dev eth0 weight 1',
])
def test_linux_route_state_rejects_bad_input(line):
    result = tables.parse('linux', 'route', 'routes', line)
    assert result['unparsed'] and not result['records']
