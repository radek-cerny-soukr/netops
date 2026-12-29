"""Cisco route attributes from captures and explicitly identified documentation examples."""
from pathlib import Path

import pytest

from netops_helper import tables

FIXTURES = Path(__file__).parent / 'fixtures'
REAL = FIXTURES / 'real'
IOS = REAL / 'cisco_ios/iosv_15.9.3M12'
IOS6 = REAL / 'cisco_ios/iosv_15.9.3M12_router_routing/ipv6_route_table.out'
XE = REAL / 'cisco_xe/iolxe_17.18.2'
POPULATED = REAL / 'cisco_xe/iolxe_17.18.2_xe_routing_populated'
NX = REAL / 'cisco_nxos/nexus9300v_9.3.12'
NX_ROUTING = REAL / 'cisco_nxos/nxos_routing_9.3.12'
NX6_EXAMPLE = NX_ROUTING / 'vendor/ipv6_route_table.out'  # Vendor example, not a live capture.
IOS_DOCS = FIXTURES / 'docs/cisco_ios'
IOS_PROFILES = ['cisco_ios', 'cisco_xe']
BASE = {'prefix', 'next_hop', 'interface', 'protocol', 'vrf'}


def parse(profile, query, text, count, status='ok', unknown=()):
    result = tables.parse(profile, 'route', query, text)
    assert result['status'] == status
    assert result['unparsed'] == [dict(line=n, text=text.splitlines()[n - 1]) for n in unknown]
    assert result['coverage'] == dict(complete=status in ('ok', 'empty'), parsed_records=count,
                                      unparsed_lines=len(unknown), missing_fields=[])
    rows = result['records']
    assert len(rows) == count
    for row in rows:
        assert BASE <= row.keys() <= BASE | {'preference', 'metric', 'best'}
        for key in ('preference', 'metric'):
            if key in row:
                assert type(row[key]) is int and row[key] >= 0
        if 'best' in row:
            assert profile == 'cisco_nxos' and type(row['best']) is bool
    return rows


def attributes(row):
    return {key: value for key, value in row.items() if key not in BASE}


@pytest.mark.parametrize('profile,path,count', [('cisco_ios', IOS, 11), ('cisco_xe', XE, 13)])
def test_ios_table(profile, path, count):
    assert tables.request(profile, 'route') == ('route_table', {}, {})
    rows = parse(profile, 'route_table', (path / 'route_table.txt').read_text(), count)
    assert rows[0]['prefix'] == '0.0.0.0/0' and attributes(rows[0]) == dict(preference=1, metric=0)
    assert all(not attributes(row) for row in rows if row['protocol'] in ('connected', 'local'))
    ospf = [(r['prefix'], r['next_hop'], r['preference'], r['metric']) for r in rows if r['protocol'] == 'ospf']
    if path == IOS:
        assert ospf == [('203.0.113.131/32', '192.0.2.3', 110, 11), ('203.0.113.133/32', '192.0.2.5', 110, 2),
                        ('203.0.113.135/32', '192.0.2.7', 110, 2)]
    else:
        assert ospf == [('203.0.113.1/32', '192.0.2.1', 110, 11), ('203.0.113.3/32', '192.0.2.3', 110, 20),
                        ('203.0.113.5/32', '192.0.2.5', 110, 11), ('203.0.113.6/32', '192.0.2.6', 110, 10)]
        assert attributes(rows[-1]) == dict(preference=1, metric=0)


@pytest.mark.parametrize('profile', IOS_PROFILES)
def test_ios_continuation_and_longest_prefix(profile):
    # Add a second, cheaper hop to the first OSPF prefix, before the next prefix.
    text = (IOS / 'route_table.txt').read_text().replace(
        'O        203.0.113.133/32', '           [111/0] via 192.0.2.4, Vlan10\nO        203.0.113.133/32')
    rows = parse(profile, 'route_table', text, 12)
    paths = tables.longest_prefix(rows, '203.0.113.131')
    assert [(r['next_hop'], r['preference'], r['metric']) for r in paths] == [
        ('192.0.2.3', 110, 11), ('192.0.2.4', 111, 0)]


def test_xe_lookup_and_vrf():
    assert tables.request('cisco_xe', 'route', ip='203.0.113.1') == ('route_lookup', {'address': '203.0.113.1'}, {})
    assert parse('cisco_xe', 'route_lookup', (XE / 'route_lookup_ospf.txt').read_text(), 1) == [
        dict(prefix='203.0.113.1/32', next_hop='192.0.2.1', interface='Ethernet0/1.10',
             protocol='ospf', vrf=None, preference=110, metric=11)]
    # The caller supplies the enrolled VRF after parsing the lookup.
    assert parse('cisco_xe', 'vrf_route_lookup', (POPULATED / 'vrf_route_lookup.out').read_text(), 1) == [
        dict(prefix='192.0.2.0/24', next_hop='203.0.113.250', interface=None,
             protocol='static', vrf=None, preference=1, metric=0)]


@pytest.mark.parametrize('profile', IOS_PROFILES)
@pytest.mark.parametrize('query', ['route_lookup', 'vrf_route_lookup'])
def test_ios_descriptor_scope(profile, query):
    # Override only descriptor one, remove descriptor two's metric, then append a connected
    # lookup stripped of both costs. The second hop must fall back to the route's own metric.
    text = (IOS_DOCS / 'route_lookup_ecmp.txt').read_text().replace('metric is 20', 'metric is 31', 1)
    text = text.split('      Route metric is 20')[0]
    connected = (IOS / 'route_lookup_connected.txt').read_text().split('      Route metric')[0]
    text += connected.replace(', distance 0, metric 0', '')
    rows = parse(profile, query, text, 3)
    assert [(r['next_hop'], attributes(r)) for r in rows] == [
        ('198.51.100.2', dict(preference=110, metric=31)),
        ('198.51.100.3', dict(preference=110, metric=20)), (None, {})]


@pytest.mark.parametrize('profile', IOS_PROFILES)
def test_ios_partial_costs(profile):
    # Keep only Route metric in the first block and distance in the second.
    text = (XE / 'route_lookup_ospf.txt').read_text().replace(', distance 110, metric 11', '')
    text += (IOS / 'route_lookup_connected.txt').read_text().split('      Route metric')[0].replace(', metric 0', '')
    rows = parse(profile, 'route_lookup', text, 2)
    assert list(map(attributes, rows)) == [dict(metric=11), dict(preference=0)]


@pytest.mark.parametrize('profile', IOS_PROFILES)
def test_ios_ipv6_lookup(profile):
    assert parse(profile, 'ipv6_route_lookup', (IOS_DOCS / 'ipv6_route_lookup.txt').read_text(), 1) == [
        dict(prefix='2001:db8::/64', next_hop='fe80::1', interface='GigabitEthernet0/1',
             protocol='ospf', vrf=None, preference=110, metric=10)]


# IOS XE local address lookup with a documentation prefix.
IOS6_LOCAL = """Routing entry for 2001:DB8:1::7/128
  Known via "connected", distance 0, metric 0, type receive
  Route count is 1/1, share count 0
  Routing paths:
    receive via Ethernet0/1.10
      Last updated 00:03:07 ago
"""


@pytest.mark.parametrize('profile', IOS_PROFILES)
@pytest.mark.parametrize('interface', ['Ethernet0/1.10', 'Loopback0', 'Null0'])
def test_ios_ipv6_receive(profile, interface):
    text = IOS6_LOCAL.replace('Ethernet0/1.10', interface)
    assert parse(profile, 'ipv6_route_lookup', text, 1) == [
        dict(prefix='2001:db8:1::7/128', next_hop=None, interface=interface,
             protocol='connected', vrf=None, preference=0, metric=0)]


@pytest.mark.parametrize('profile', IOS_PROFILES)
@pytest.mark.parametrize('prefix,protocol,distance,name,interface', [
    # Cisco support document 200157, IPv6 RTBH examples 2 and 3.
    ('2001:db8::3/128', 'static', 1, 'Null0', 'Null0'),
    ('2001:db8::3/128', 'static', 1, 'Null 0', 'Null0'),
    # Cisco IOS XE Segment Routing over IPv6, example 5.
    ('2001:db8:2::/48', 'connected', 0, 'SR0', 'SR0'),
])
def test_ios_ipv6_direct_path(profile, prefix, protocol, distance, name, interface):
    text = f"""Routing entry for {prefix}
  Known via "{protocol}", distance {distance}, metric 0
  Route count is 1/1, share count 0
  Routing paths:
    directly connected via {name}
      Last updated 00:19:23 ago
"""
    assert parse(profile, 'ipv6_route_lookup', text, 1) == [
        dict(prefix=prefix, next_hop=None, interface=interface,
             protocol=protocol, vrf=None, preference=distance, metric=0)]


@pytest.mark.parametrize('profile', IOS_PROFILES)
@pytest.mark.parametrize('line', [
    'receive', 'receive via', 'receive via unknown', 'receive via Ethernet0/1.10 extra',
    'receive via Null0,', 'receive via Null 0', 'receive via 1', 'directly connected via Null 1',
    'directly connected via SR1',
])
def test_ios_ipv6_unknown_path(profile, line):
    text = IOS6_LOCAL.replace('receive via Ethernet0/1.10', line)
    assert parse(profile, 'ipv6_route_lookup', text, 1, 'unparsed', [5])[0]['interface'] is None


@pytest.mark.parametrize('profile', IOS_PROFILES)
def test_ios_ipv6_receive_requires_routing_paths(profile):
    text = IOS6_LOCAL.replace('  Routing paths:\n', '')
    assert parse(profile, 'ipv6_route_lookup', text, 1, 'unparsed', [4])[0]['interface'] is None


def test_ios_ipv6_blank_capture_and_documented_table():
    assert not IOS6.read_text().strip()
    assert parse('cisco_ios', 'ipv6_route_table', IOS6.read_text(), 0, 'empty') == []
    rows = parse('cisco_ios', 'ipv6_route_table', (IOS_DOCS / 'router-routing/ipv6_route_table.out').read_text(), 9)
    assert [(r['preference'], r['metric']) for r in rows] == [(20, 0)] + [(0, 0)] * 5 + [(1, 0), (0, 0), (0, 0)]


def test_xe_ipv6_table():
    rows = parse('cisco_xe', 'ipv6_route_table', (POPULATED / 'ipv6_route_table.out').read_text(), 7)
    assert [(r['protocol'], r['preference'], r['metric']) for r in rows] == [
        ('connected', 0, 0), ('local', 0, 0), ('ospf', 110, 10), ('local', 0, 0),
        ('static', 1, 0), ('bgp', 20, 0), ('local', 0, 0)]


@pytest.mark.parametrize('profile', IOS_PROFILES)
def test_ios_ipv6_table_sr0(profile):
    # Cisco IOS XE Segment Routing over IPv6, example 5, with documentation prefixes.
    text = """IPv6 Routing Table - default - 4 entries
C   2001:DB8:1::/64 [0/0]
     via Ethernet0/1.10, directly connected
C   2001:DB8:2::/48 [0/0]
     via SR0, directly connected
L   2001:DB8:2::1/128 [0/0]
     via SR0, receive
O   2001:DB8:3::/64 [110/10]
     via FE80::13, Ethernet0/1.10
"""
    rows = parse(profile, 'ipv6_route_table', text, 4)
    assert [(r['prefix'], r['protocol'], r['interface'], r['next_hop']) for r in rows] == [
        ('2001:db8:1::/64', 'connected', 'Ethernet0/1.10', None),
        ('2001:db8:2::/48', 'connected', 'SR0', None),
        ('2001:db8:2::1/128', 'local', 'SR0', None),
        ('2001:db8:3::/64', 'ospf', 'Ethernet0/1.10', 'fe80::13')]


@pytest.mark.parametrize('profile', IOS_PROFILES)
@pytest.mark.parametrize('hop', ['SR1, directly connected', 'sr0, receive', 'FE80::13, SR0'])
def test_ios_ipv6_table_sr0_scope(profile, hop):
    text = f"""IPv6 Routing Table - default - 1 entry
C   2001:DB8:2::/48 [0/0]
     via {hop}
"""
    assert parse(profile, 'ipv6_route_table', text, 0, 'unparsed', [1, 2, 3]) == []


@pytest.mark.parametrize('profile', IOS_PROFILES)
def test_ios_ipv6_hops_and_reset(profile):
    # Add an OSPF hop and append an empty VRF followed by an orphan via.
    text = (POPULATED / 'ipv6_route_table.out').read_text().replace(
        'LC  ', '     via fe80::14, Ethernet0/1.20\nLC  ', 1).rstrip()
    text += '\nIPv6 Routing Table - blue - 0 entries\n     via fe80::15, Ethernet0/1.30'
    rows = parse(profile, 'ipv6_route_table', text, 8, 'unparsed', [len(text.splitlines())])
    assert [(r['next_hop'], r['vrf'], r['preference'], r['metric']) for r in rows[2:4]] == [
        ('fe80::13', 'default', 110, 10), ('fe80::14', 'default', 110, 10)]
    assert attributes(rows[4]) == dict(preference=0, metric=0)


def test_nxos_lookup():
    assert parse('cisco_nxos', 'route_lookup', (NX / 'route_lookup_ospf.txt').read_text(), 1) == [
        dict(prefix='203.0.113.1/32', next_hop='192.0.2.1', interface='Vlan10',
             protocol='ospf', vrf='default', preference=110, metric=41, best=True)]
    assert parse('cisco_nxos', 'route_lookup', (NX / 'route_lookup_connected.txt').read_text(), 1) == [
        dict(prefix='192.0.2.0/24', next_hop=None, interface='Vlan10',
             protocol='connected', vrf='default', preference=0, metric=0, best=True)]


def test_nxos_vrf_table():
    assert tables.request('cisco_nxos', 'route', vrf='management') == ('route_table_vrf', {'vrf': 'management'}, {})
    rows = parse('cisco_nxos', 'route_table_vrf', (NX_ROUTING / 'raw/route_table_vrf.out').read_text(), 3)
    assert all(r['vrf'] == 'management' and r['best'] is True and r['metric'] == 0 for r in rows)
    assert [(r['protocol'], r['next_hop'], r['interface'], r['preference']) for r in rows] == [
        ('static', '192.0.2.1', None, 1), ('connected', None, 'mgmt0', 0), ('local', None, 'mgmt0', 0)]


def test_nxos_ipv6_empty_capture():
    assert parse('cisco_nxos', 'ipv6_route_table', (NX_ROUTING / 'raw/ipv6_route_table.out').read_text(),
                 0, 'empty') == []


def test_nxos_ipv6_vendor_example():
    rows = parse('cisco_nxos', 'ipv6_route_table', NX6_EXAMPLE.read_text(), 4)
    assert all(r['best'] is True and r['vrf'] == 'default' for r in rows)
    assert [(r['prefix'], r['protocol'], r['next_hop'], r['preference'], r['metric']) for r in rows] == [
        ('2001:db8:2::/64', 'connected', None, 0, 0), ('2001:db8:3::/128', 'ospf', '2001:db8:4::1', 110, 81),
        ('2001:db8:5::/128', 'local', None, 0, 0), ('2001:db8:5::/128', 'connected', None, 0, 0)]


@pytest.mark.parametrize('ipv6', [False, True])
def test_nxos_unicast_and_interface_only(ipv6):
    # For IPv6 keep only the OSPF prefix and the vendor legend. In both lookups add
    # multicast-only and unmarked interface paths with lower metrics than the unicast path.
    if ipv6:
        lines = NX6_EXAMPLE.read_text().splitlines()
        text = '\n'.join(lines[:5] + lines[7:9])
    else:
        text = (NX / 'route_lookup_ospf.txt').read_text().rstrip()
    text = text.replace('ubest/mbest: 1/0', 'ubest/mbest: 1/1')
    text += '\n    **via Eth1/2, [110/1], 1d04h, ospf-100\n    via Vlan20, [110/0], 1d04h, ospf-100'
    rows = parse('cisco_nxos', 'ipv6_route_lookup' if ipv6 else 'route_lookup', text, 3)
    assert [(r['interface'], r['preference'], r['metric'], r['best']) for r in rows] == [
        ('Ethernet1/1' if ipv6 else 'Vlan10', 110, 81 if ipv6 else 41, True),
        ('Ethernet1/2', 110, 1, False), ('Vlan20', 110, 0, False)]
    assert [r['next_hop'] for r in rows] == ['2001:db8:4::1' if ipv6 else '192.0.2.1', None, None]


@pytest.mark.parametrize('query,path,count', [
    ('route_table', NX / 'route_lookup_ospf.txt', 1), ('ipv6_route_table', NX6_EXAMPLE, 4)])
def test_nxos_repeated_prefix_without_path(query, path, count):
    # Append the same RIB under another VRF, stopping at its first prefix.
    text = path.read_text().rstrip()
    text += '\n' + text.replace('"default"', '"blue"').split('*via', 1)[0].rstrip()
    rows = parse('cisco_nxos', query, text, count, 'unparsed', [len(text.splitlines())])
    assert all(row['vrf'] == 'default' for row in rows)


def test_nxos_vrf_resets_prefix_and_legend():
    # Repeat the header alone, then the orphan hop, then the prefix and hop without a legend.
    text = (NX / 'route_lookup_ospf.txt').read_text().rstrip()
    lines = text.splitlines()
    text += '\n' + '\n'.join([lines[0].replace('default', 'blue'), lines[-1], *lines[-2:]])
    rows = parse('cisco_nxos', 'route_table', text, 2, 'unparsed', [len(lines) + 2])
    assert rows[0]['best'] is True and rows[0]['vrf'] == 'default'
    assert rows[1]['vrf'] == 'blue' and attributes(rows[1]) == dict(preference=110, metric=41)


@pytest.mark.parametrize('profile', [*IOS_PROFILES, 'cisco_nxos'])
def test_unknown_line_and_refusal(profile):
    path = NX if profile == 'cisco_nxos' else XE
    # Append exactly one unknown line to a successful lookup. Separately replay a refusal.
    text = (path / 'route_lookup_ospf.txt').read_text().rstrip() + '\nunknown route attribute'
    assert parse(profile, 'route_lookup', text, 1, 'unparsed', [len(text.splitlines())])[0]['preference'] == 110
    assert parse(profile, 'route_lookup', '% Permission denied for the role\n', 0, 'permission_denied') == []
