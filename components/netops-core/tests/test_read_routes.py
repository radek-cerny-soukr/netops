"""Pinned Helper results. DERIVED from Helper tests/fixtures/real/fortios/
fg60f_7.6.8_ipv6_20261114 (02 and 03) and test_ip_interfaces.py
(FortiGate 80F 8.0.2). Extra hops, malformed rows and names are synthetic.
"""
from functools import partial
from types import SimpleNamespace

import pytest

from netops_core.plugins.ft.read import fortios_routes as ft
from netops_core.read import ip_interfaces as ip, normalization as n, tables


def scan(text, handle):
    """Minimal host for the nonblank interface fixture."""
    rows, unknown = [], []
    for number, raw in enumerate(text.splitlines(), 1):
        try:
            result = handle(raw, raw.strip())
        except ValueError:
            result = None
        if result is None:
            unknown.append({'line': number, 'text': raw})
        elif result:
            rows.append(result)
    return rows, unknown


def port(value):
    if value == 'Gi1/2':
        return 'GigabitEthernet1/2'
    raise ValueError('not a port name')


host = SimpleNamespace(scan=scan, port=port, record=partial(tables.record, SimpleNamespace(FIELDS=tables.fields(()))))

lookup = '''FortiGate-60F #\x20
Routing table for VRF=0
Routing entry for ::1/128
  Known via "connected", distance 0, metric 0, best
  Last update 01w2d02h ago
  * directly connected, root

FortiGate-60F #\x20'''
table = '''IPv6 Routing Table
Codes: C - connected, S - static,
Routing table for VRF=0
C       ::1/128 via ::, root, 01w2d02h
Routing table for VRF=2(test)
S* 2001:db8::/32 [10/0] via fe80::1, port1, 00:01
  via fe80::2 (recursive via fe80::3, port2), 00:02
  via invalid
  via fe80::4, port4, 00:03'''
interfaces = '''== [ wan_a ]
name: wan_a  ip: 192.0.2.1 255.255.255.0  status: up
name: port2  ip: 0.0.0.0 0.0.0.0  status: down
name: port3  status: up
name: err!  ip: 192.0.2.2/24  status: down
name: port4  status: unknown'''
identity = dict(hostname='edge', model=None, serial_number=None, os_version='1', uptime=None)


def test_lookup():
    assert ft.blank('FortiGate-60F # ') is True
    assert ft.blank('data') is False
    assert ft.routes('route', lookup, tables=host) == ([
        {'prefix': '::1/128', 'next_hop': None, 'interface': 'root', 'protocol': 'connected', 'vrf': 'default'}
    ], [])
    assert ft.routes('route', '% Network not in table', tables=host) == ([], [])
    assert ft.routes('route', 'Routing entry for ::1/128', tables=host) == (
        [], [{'line': 1, 'text': 'Routing entry for ::1/128'}])
    assert ft.routes('route', lookup.replace('# \n', '#\n'), tables=host) == ([], [
        {'line': 1, 'text': 'FortiGate-60F #'},
        {'line': 2, 'text': 'Routing table for VRF=0'},
        {'line': 3, 'text': 'Routing entry for ::1/128'},
        {'line': 4, 'text': '  Known via "connected", distance 0, metric 0, best'},
        {'line': 5, 'text': '  Last update 01w2d02h ago'},
        {'line': 6, 'text': '  * directly connected, root'},
        {'line': 8, 'text': 'FortiGate-60F # '},
    ])
    with pytest.raises(ValueError, match='^not a canonical IPv6 prefix$'):
        ip.canonical_ipv6_prefix('2001:0db8::/32')
    with pytest.raises(ValueError, match='^not an IPv6 prefix$'):
        ip.canonical_ipv6_prefix('198.51.100.0/24')
    assert ip.canonical_ipv6_prefix('2001:db8::/32') == '2001:db8::/32'


LOOKUP = """Routing table for VRF=0
Routing entry for {prefix}
  Known via "connected", distance 0, metric 0, best
{update}  * directly connected, {interface}
"""
CONNECTED = [{'prefix': '::1/128', 'next_hop': None, 'interface': 'root', 'protocol': 'connected', 'vrf': 'default'}]


def refused(text):
    return [{'line': number, 'text': line} for number, line in enumerate(text.splitlines(), 1)]


def test_lookup_variants():
    """Derived from the Helper route_ipv6.routes on the same texts."""
    plain = LOOKUP.format(prefix='::1/128', update='', interface='root')
    assert ft.routes('route', plain, tables=host) == (CONNECTED, [])
    assert ft.routes('route', plain.replace('Routing table for VRF=0\n', ''), tables=host) == (CONNECTED, [])
    # A second hop is not a single connected route: the whole answer is unparsed.
    two = plain.replace('root\n', 'root\n  * directly connected, port1\n')
    assert ft.routes('route', two, tables=host) == ([], refused(two))
    # The prefix is returned in its canonical (lower case) form; an IPv4 prefix is no IPv6 route.
    upper = LOOKUP.format(prefix='2001:DB8::/32', update='', interface='root')
    assert ft.routes('route', upper, tables=host) == ([dict(CONNECTED[0], prefix='2001:db8::/32')], [])
    ipv4 = LOOKUP.format(prefix='198.51.100.0/24', update='', interface='root')
    assert ft.routes('route', ipv4, tables=host) == ([], refused(ipv4))


def test_interface_name_limits_of_the_lookup_and_the_table_differ():
    """As in the Helper original (route_ipv6.py: the lookup takes 15 characters, the table 16); pinned, not unified."""
    for length, accepted in ((15, True), (16, False)):
        text = LOOKUP.format(prefix='::1/128', update='', interface='a' * length)
        assert ft.routes('route', text, tables=host) == (
            ([dict(CONNECTED[0], interface='a' * length)], []) if accepted else ([], refused(text)))
    head = 'IPv6 Routing Table\nCodes: C - connected, S - static,\nRouting table for VRF=0\n'
    for length, accepted in ((15, True), (16, True), (17, False)):
        text = head + 'C       ::1/128 via ::, ' + 'a' * length + ', 01w2d02h'
        assert ft.fortios_table('route', text, tables=host) == (
            ([dict(CONNECTED[0], interface='a' * length)], []) if accepted
            else ([], [{'line': 4, 'text': text.splitlines()[3]}]))


def test_routing_table():
    assert ft.fortios_table('route', table, tables=host) == ([
        {'prefix': '::1/128', 'next_hop': None, 'interface': 'root', 'protocol': 'connected', 'vrf': 'default'},
        {'prefix': '2001:db8::/32', 'next_hop': 'fe80::1', 'interface': 'port1', 'protocol': 'static', 'vrf': '2'},
        {'prefix': '2001:db8::/32', 'next_hop': 'fe80::2', 'interface': 'port2', 'protocol': 'static', 'vrf': '2'},
    ], [{'line': 8, 'text': '  via invalid'}, {'line': 9, 'text': '  via fe80::4, port4, 00:03'}])


def test_interface_with_a_length_or_a_mask():
    text = 'name: wan_a  ip: 192.0.2.1/24  status: up\nname: wan_b  ip: 192.0.2.5 255.255.255.252  status: down'
    rows, unknown = ft.fortinet('ip_interface', text, tables=host)
    assert unknown == []
    assert [(row['interface'], row['ip'], row['prefix_length'], row['admin_status']) for row in rows] == [
        ('wan_a', '192.0.2.1', 24, 'up'), ('wan_b', '192.0.2.5', 30, 'down')]


def test_interfaces():
    assert ft.name('Gi1/2', tables=host) == 'GigabitEthernet1/2'
    assert ft.fortinet('ip_interface', interfaces, tables=host) == ([
        {'interface': 'wan_a', 'ip': '192.0.2.1', 'prefix_length': 24, 'vlan_id': None,
         'admin_status': 'up', 'oper_status': None, 'vrf': None, 'mac': None, 'gateway': None}
    ], [{'line': 5, 'text': 'name: err!  ip: 192.0.2.2/24  status: down'},
        {'line': 6, 'text': 'name: port4  status: unknown'}])


@pytest.mark.parametrize('name, tag', [('Vlan12', 12), ('123', None)])
def test_address(name, tag):
    row = {'interface': name, 'admin_status': 'up', 'oper_status': None}
    assert ip.address(row, '192.0.2.3/26', 'blue', tables=host) == {
        'interface': name, 'ip': '192.0.2.3', 'prefix_length': 26, 'vlan_id': tag,
        'admin_status': 'up', 'oper_status': None, 'vrf': 'blue', 'mac': None, 'gateway': None}


def test_joins():
    rows = [{'interface': 'a', 'ip': '192.0.2.3', 'prefix_length': None}]
    ip.masks(rows, [{'interface': 'a', 'prefix': '192.0.2.0/24', 'protocol': 'connected'}])
    ip.gateways(rows, [{'interface': 'a', 'prefix': '0.0.0.0/0', 'next_hop': '192.0.2.1'}])
    assert rows == [{'interface': 'a', 'ip': '192.0.2.3', 'prefix_length': 24, 'gateway': '192.0.2.1'}]


def default(next_hop, interface='a', prefix='0.0.0.0/0'):
    return {'interface': interface, 'prefix': prefix, 'next_hop': next_hop}


def connected(prefix, interface='a', protocol='connected'):
    return {'interface': interface, 'prefix': prefix, 'protocol': protocol}


# Derived from the Helper ip_interfaces.gateways on the same inputs (one IPv4 and one IPv6 address on interface a).
@pytest.mark.parametrize('routes, gateway', [
    ([default('192.0.2.1')], '192.0.2.1'),
    ([default('192.0.2.1'), default('192.0.2.1')], '192.0.2.1'),
    ([default('192.0.2.1'), default('192.0.2.2')], None),
    ([default('2001:db8::ff')], None),
    ([default(None)], None),
    ([default('192.0.2.1', interface='b')], None),
    ([default('192.0.2.1', prefix='198.51.100.0/24')], None),
], ids=['one', 'same twice', 'ambiguous', 'ipv6 gateway', 'no next hop', 'other interface', 'not default'])
def test_gateways(routes, gateway):
    rows = [{'interface': 'a', 'ip': '192.0.2.3', 'prefix_length': 24},
            {'interface': 'a', 'ip': '2001:db8::1', 'prefix_length': 64}]
    ip.gateways(rows, routes)
    assert rows == [{'interface': 'a', 'ip': '192.0.2.3', 'prefix_length': 24, **({'gateway': gateway} if gateway else {})},
                    {'interface': 'a', 'ip': '2001:db8::1', 'prefix_length': 64}]


# Derived from the Helper ip_interfaces.masks; interface b already has its length and is never touched.
@pytest.mark.parametrize('routes, length', [
    ([connected('192.0.2.0/24')], 24),
    ([connected('192.0.2.0/24'), connected('192.0.2.0/24')], 24),
    ([connected('192.0.2.0/24', protocol='static')], None),
    ([connected('192.0.2.0/24', interface='b')], None),
    ([connected('192.0.2.0/24'), connected('192.0.2.0/25')], None),
    ([connected('203.0.113.0/24')], None),
    ([connected('2001:db8::/64')], None),
], ids=['one', 'same length twice', 'indirect', 'other interface', 'ambiguous lengths', 'not containing', 'ipv6'])
def test_masks(routes, length):
    rows = [{'interface': 'a', 'ip': '192.0.2.3', 'prefix_length': None},
            {'interface': 'b', 'ip': '198.51.100.1', 'prefix_length': 16}]
    ip.masks(rows, routes)
    assert [row['prefix_length'] for row in rows] == [length, 16]


def test_fields():
    assert n._one('x=a\nx=a', r'^x=(.+)') == 'a'
    with pytest.raises(n.IdentityError) as error:
        n._one('x=a\nx=b', r'^x=(.+)')
    assert error.value.reason == 'identity_ambiguous'
    warnings = []
    assert n._optional('x=a\nx=b', r'^x=(.+)', 'model', warnings) is None
    assert warnings == ['identity_model_ambiguous']


def test_envelope_without_identity_coverage():
    stamp = '2026-12-16T03:32:14.001206+00:00'
    assert n.response_envelope('test', 'ok', [], identity_coverage=False, captured_at=stamp) == {
        'schema_version': 1, 'profile': 'test', 'captured_at': stamp, 'status': 'ok', 'identity': None, 'sources': [],
        'coverage': {'complete': False, 'parsed_fields': [], 'missing_fields': []}, 'warnings': []}


def test_envelope():
    stamp = '2026-12-16T03:32:14.001206+00:00'
    assert n.response_envelope('test', 'ok', [], identity=identity, warnings=['partial'], captured_at=stamp) == {
        'schema_version': 1, 'profile': 'test', 'captured_at': stamp, 'status': 'ok', 'identity': identity,
        'sources': [], 'coverage': {'complete': False, 'parsed_fields': ['hostname', 'os_version'],
                                    'missing_fields': ['model', 'serial_number', 'uptime']}, 'warnings': ['partial']}
    with pytest.raises(ValueError, match='^unknown result status$'):
        n.response_envelope('test', 'bad', [], captured_at=stamp)
    assert n.source_record('version', 'Řádek\n', 'ok') == {
        'query': 'version', 'content_sha256': '62500b4220e0034f23008f9cc055b37492d3e594916ccd864c384928b0dd1904',
        'status': 'ok'}


# The prompts of the role (H/normalization.py): the core pager takes them as arguments.
PAGER = n.TerminalPager(r'--More--|---\(more(?: [0-9]+%)?\)---', r'Press <SPACE> to continue')
# Derived from the Helper _terminal_pager on the same outputs.
PAGED = [('--More--\n', True), ('data--More--\n', False), ('data--More--', True), ('Press <SPACE> to continue', True),
         ('---(more 20%)---', True), ('ok', False), ('', False), ('  --More--  ', True), ('x\n--More--\n\n', True),
         ('x\n--MORE--', True), ('a\r--More--', True), ('Press <SPACE> to continue now', True),
         ('a\rPress <SPACE> to continue', True), ('data Press <SPACE> to continue', True),
         ('--More--\nmore data', False), ('---(more)---', True), ('---(more 100%)---', True),
         ('x ---(more 5%)--- \r', True), ('--More-- \r\n\r\n', True),
         ('line1\n  Press <SPACE> to continue\n', True), ('line1\nPress <SPACE> to continue\r\n', True),
         ('\n\n', False)]


def test_counter_and_paging():
    assert [n.counter_delta(*a) for a in [(1, 3), (3, 3), (4, 3), (False, 3), (None, 2)]] == [
        (2, 'ok'), (0, 'ok'), (None, 'reset_or_wrap'), (None, 'absent'), (None, 'absent')]
    assert [(text, PAGER(text)) for text, _ in PAGED] == PAGED


def test_pager_marks_belong_to_the_caller():
    """The core knows no prompt: the same output is paged only for a caller whose marks name it."""
    assert not n.TerminalPager(r'---\(more\)---', r'Press any key')('--More--')
    assert n.TerminalPager(r'<<more>>', r'Press any key')('x\n<<more>>')
    assert n.TerminalPager(r'<<more>>|-- next --', r'Press any key')('x\n-- next -- ')
    assert n.TerminalPager(r'<<more>>', r'Press any key')('Press any key to go on')
