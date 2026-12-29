"""Public route records from original captures, explicit mutations and synthetic CLI examples."""
import json
from pathlib import Path

import pytest

from netops_helper import tables

FIXTURES = Path(__file__).parent / 'fixtures'
JUNOS = FIXTURES / 'real/juniper_junos_els/vjunosswitch_26.2R1.7'
FORTIOS = FIXTURES / 'real/fortios'
IPV6 = FORTIOS / 'fg60f_7.6.8_ipv6_20261114'
BGP = FIXTURES / 'fortios_80f_802_routing_route_bgp_connected.txt'
PROFILES = ('juniper_junos', 'juniper_junos_els')


def parse(profile, query, text, count, *, unknown=(), expected='ok', **options):
    result = tables.parse(profile, 'route', query, text, **options)
    assert result['status'] == expected
    assert result['unparsed'] == [dict(line=n, text=text.splitlines()[n - 1]) for n in unknown]
    assert result['coverage'] == dict(complete=expected in ('ok', 'empty'), parsed_records=count,
                                      unparsed_lines=len(unknown), missing_fields=[])
    rows = result['records']
    assert len(rows) == count
    for row in rows:
        for key in ('preference', 'metric'):
            if key in row:
                assert type(row[key]) is int and row[key] >= 0
        for key in ('best', 'selected'):
            if key in row:
                assert type(row[key]) is bool
    return rows


@pytest.mark.parametrize('profile', PROFILES)
def test_junos_lookup(profile):
    text = (JUNOS / 'route_lookup_ospf.txt').read_text()
    assert tables.request(profile, 'route', ip='203.0.113.1') == ('route_lookup', {'address': '203.0.113.1'}, {})
    assert parse(profile, 'route_lookup', text, 1) == [
        dict(prefix='203.0.113.1/32', protocol='ospf', vrf='default', next_hop='192.0.2.1', interface='irb.10',
             preference=10, metric=2, best=True, selected=True)]
    static = json.loads((FIXTURES / 'tables/juniper_junos.json').read_text())['route']
    assert parse(profile, 'route_lookup', static, 1) == [
        dict(prefix='0.0.0.0/0', protocol='static', vrf='default', next_hop='198.51.100.1', interface='ge-0/0/1.0',
             preference=5, best=True, selected=True)]


@pytest.mark.parametrize('profile', PROFILES)
def test_junos_late_metric(profile):
    # DERIVED: remove OSPF's star, insert an unselected hop before the selected one, set Metric to zero,
    # then append an inactive starred entry and a second instance with a hopless route.
    text = (JUNOS / 'route_lookup_ospf.txt').read_text().replace('1 entry', '2 entries').replace('*OSPF', ' OSPF')
    text = text.replace('Next hop: ', 'Next hop: 192.0.2.2 via irb.20\n                Next hop: ').replace('Metric: 2', 'Metric: 0')
    text += '''        *Static Preference: 5
                Next hop: via irb.30, selected
                State: <Inactive>
                Metric: 1
blue.inet.0: 2 destinations, 2 routes (2 active, 0 holddown, 0 hidden)
192.0.2.0/24 (1 entry, 1 announced)
        *Static Preference: 5
                Next hop type: Discard
'''
    common = dict(prefix='203.0.113.1/32', protocol='ospf', vrf='default', preference=10, metric=0, best=True)
    assert parse(profile, 'route_lookup', text, 3) == [
        dict(common, next_hop='192.0.2.2', interface='irb.20', selected=False),
        dict(common, next_hop='192.0.2.1', interface='irb.10', selected=True),
        dict(prefix='192.0.2.0/24', protocol='static', vrf='blue', next_hop=None, interface=None, preference=5, best=True)]


@pytest.mark.parametrize('profile', PROFILES)
def test_junos_table(profile):
    assert tables.request(profile, 'route') == ('route_table', {}, {})
    rows = parse(profile, 'route_table', (JUNOS / 'route_table.txt').read_text(), 15)
    assert all(r['best'] and r['vrf'] == 'default' for r in rows)
    assert [(r['prefix'], r['preference'], r.get('metric'), r.get('selected')) for r in rows] == [
        ('0.0.0.0/0', 5, None, True), ('192.0.2.0/24', 0, None, True), ('192.0.2.6/32', 0, None, False),
        ('198.51.100.0/24', 0, None, True), ('198.51.100.6/32', 0, None, False),
        ('203.0.113.1/32', 10, 2, True), ('203.0.113.3/32', 10, 11, True), ('203.0.113.5/32', 10, 2, True),
        ('203.0.113.6/32', 0, None, True), ('203.0.113.7/32', 10, 2, True),
        ('203.0.113.128/25', 0, None, True), ('203.0.113.184/32', 0, None, False),
        ('224.0.0.5/32', 10, 1, None), ('fe80::11/128', 0, None, False), ('ff02::2/128', 0, None, None)]
    assert tables.longest_prefix(rows, '203.0.113.184') == [rows[11]]


@pytest.mark.parametrize('profile', PROFILES)
def test_junos_table_entries(profile):
    text = '''192.0.2.0/24 -[Static/5] 2d, metric 0
    > via irb.30
    +[OSPF/10] 1d, metric 7
      to 192.0.2.1 via irb.10
    > to 192.0.2.2 via irb.20
     [BGP/170] 1d, metric 1
    > via irb.40
198.51.100.0/24 -[Direct/0] 1d
    > via irb.50
blue.inet.0: 1 destination, 1 route (1 active, 0 holddown, 0 hidden)
203.0.113.0/24 *[Direct/0] 1d
    > via irb.60
    > to'''
    rows = parse(profile, 'route_table', text, 3, expected='unparsed', unknown=[13])
    # No routing table heading precedes the first prefix.
    common = dict(prefix='192.0.2.0/24', protocol='ospf', vrf=None, preference=10, metric=7, best=True)
    assert rows == [
        dict(common, next_hop='192.0.2.1', interface='irb.10', selected=False),
        dict(common, next_hop='192.0.2.2', interface='irb.20', selected=True),
        dict(prefix='203.0.113.0/24', protocol='connected', vrf='blue', next_hop=None, interface='irb.60',
             preference=0, best=True, selected=True)]
    assert tables.longest_prefix(rows, '192.0.2.10') == rows[:2]


def test_fortios_best_connected():
    text = BGP.read_text()
    connected = dict(prefix='198.51.100.0/24', protocol='connected', vrf='default', next_hop=None,
                     interface='wan1', preference=0, metric=0, best=True)
    assert parse('fortinet', 'route_lookup', text, 2) == [connected, connected]
    # DERIVED: move best to the BGP entry without changing any hop's FIB mark.
    bgp = text.replace(', best', '').replace('200, metric 0', '200, metric 0, best')
    assert parse('fortinet', 'route_lookup', bgp, 1) == [
        dict(prefix='198.51.100.0/24', protocol='bgp', vrf='default', next_hop='203.0.113.254',
             interface=None, preference=200, metric=0, best=True)]
    # DERIVED: keep only the connected entry and remove best, retaining both FIB marks.
    single = 'Routing entry for ' + text.rsplit('Routing entry for ', 1)[1].replace(', best', '')
    assert parse('fortinet', 'route_lookup', single, 2) == [dict(connected, best=False)] * 2


def test_fortios_lookup_hops():
    text = '''Routing table for VRF=7
Routing entry for 192.0.2.0/24
  Known via "ospf", distance 110, metric 17, best
    vrf 7 198.51.100.1, via port1
  * vrf 7 198.51.100.2, via port2
'''
    common = dict(prefix='192.0.2.0/24', protocol='ospf', vrf='7', preference=110, metric=17, best=True)
    assert parse('fortinet', 'route_lookup', text, 2) == [
        dict(common, next_hop='198.51.100.1', interface='port1'),
        dict(common, next_hop='198.51.100.2', interface='port2')]


@pytest.mark.parametrize('case', ['neither', 'both', 'incomplete'])
def test_fortios_reject_lookup(case):
    text = BGP.read_text()
    # DERIVED: remove best, add a second best, or cut before the connected hops.
    if case == 'neither':
        text = text.replace(', best', '')
    elif case == 'both':
        text = text.replace('200, metric 0', '200, metric 0, best')
    else:
        text = text.split('  * is directly connected')[0]
    lines = [n for n, line in enumerate(text.splitlines(), 1) if line.strip()]
    assert parse('fortinet', 'route_lookup', text, 0, expected='unparsed', unknown=lines) == []


def test_fortios_ipv4_table():
    text = (FORTIOS / 'fg60f_7.6.8_ipsec_ipsec_status_20261118/03-routing-table.out').read_text()
    # The raw capture includes a prompt on the Codes line and a final bare prompt.
    rows = parse('fortinet', 'routing_table', text, 15, expected='unparsed', unknown=[1, 26])
    assert [r for r in rows if r['protocol'] != 'connected'] == [
        dict(prefix='0.0.0.0/0', protocol='static', vrf='default', next_hop='198.51.100.1', interface='wan1',
             preference=5, metric=0),
        dict(prefix='0.0.0.0/0', protocol='static', vrf='default', next_hop='203.0.113.1', interface='wan2',
             preference=5, metric=0),
        dict(prefix='203.0.113.252/32', protocol='static', vrf='default', next_hop='192.0.2.20', interface='netops-ipsec',
             preference=10, metric=0),
        dict(prefix='203.0.113.0/24', protocol='static', vrf='default', next_hop='198.51.100.1', interface='wan1',
             preference=10, metric=0)]
    assert all(set(r) == {'prefix', 'protocol', 'vrf', 'next_hop', 'interface'} for r in rows if r['protocol'] == 'connected')
    assert tables.longest_prefix(rows, '203.0.113.252') == [rows[4]]
    # DERIVED: strip only the opening and closing prompt, retaining the legend and all data.
    clean = text.removeprefix('FortiGate-60F $ ').removesuffix('FortiGate-60F $ ')
    assert parse('fortinet', 'routing_table', clean, 15) == rows


def test_fortios_ipv4_pairs():
    text = '''B 192.0.2.0/24 [200/8] via 198.51.100.1 (recursive is directly connected, wan1), [1/0]
    [200/11] via 198.51.100.2, wan2, [1/0]
Routing table for VRF=7
S 203.0.113.0/24 [0/1] is a summary, blackhole
    [0/2] via'''
    assert parse('fortinet', 'routing_table', text, 3, expected='unparsed', unknown=[5]) == [
        dict(prefix='192.0.2.0/24', protocol='bgp', vrf='default', next_hop='198.51.100.1', interface='wan1',
             preference=200, metric=8),
        dict(prefix='192.0.2.0/24', protocol='bgp', vrf='default', next_hop='198.51.100.2', interface='wan2',
             preference=200, metric=11),
        dict(prefix='203.0.113.0/24', protocol='static', vrf='7', next_hop=None, interface='blackhole',
             preference=0, metric=1)]


def test_fortios_ipv6_loopback():
    detail = (IPV6 / '03-lookup-loopback.txt').read_text()
    table = (IPV6 / '02-ipv6-routing-table.txt').read_text()
    connected = dict(prefix='::1/128', next_hop=None, interface='root', protocol='connected', vrf='default')
    assert parse('fortinet', 'ipv6_route_lookup', detail, 1) == [dict(connected, preference=0, metric=0, best=True)]
    assert parse('fortinet', 'ipv6_routing_table', table, 1) == [connected]
    # DERIVED: change only the two decimal fields, then remove the mandatory best marker.
    changed = detail.replace('distance 0, metric 0', 'distance 3, metric 9')
    assert parse('fortinet', 'ipv6_route_lookup', changed, 1) == [dict(connected, preference=3, metric=9, best=True)]
    assert parse('fortinet', 'ipv6_route_lookup', detail.replace(', best', ''), 0,
                 expected='unparsed', unknown=range(2, 7)) == []
    assert parse('fortinet', 'ipv6_route_lookup', 'Command fail. Return code -61\n', 0,
                 expected='permission_denied', status='permission_denied', refused=True) == []


def test_fortios_ipv6_pairs():
    text = '''S* ::/0 [5/7] via fe80::1, wan1, 1d, [1/0]
    [5/0] via fe80::2 (recursive via fe80::3, wan2), 1d, [8/9]
    via fe80::4, wan3, 1d, [8/9]
Routing table for VRF=8
    [10/2] via fe80::5, wan4, 1d
C 2001:db8::/64 via ::, port1, 1d
    [0/0] via'''
    common = dict(prefix='::/0', protocol='static', vrf='default')
    assert parse('fortinet', 'ipv6_routing_table', text, 4, expected='unparsed', unknown=[5, 7]) == [
        dict(common, next_hop='fe80::1', interface='wan1', preference=5, metric=7),
        dict(common, next_hop='fe80::2', interface='wan2', preference=5, metric=0),
        dict(common, next_hop='fe80::4', interface='wan3'),
        dict(prefix='2001:db8::/64', protocol='connected', vrf='8', next_hop=None, interface='port1')]


@pytest.mark.parametrize('vrf', ['0', 'default(0)'])
def test_fortios_ipv6_connected_vrf(vrf):
    # FortiGate-VM reply with a documentation prefix. Also replay the numeric heading.
    text = f'''Routing table for VRF={vrf}
Routing entry for 2001:db8:1::/126
  Known via "connected", distance 0, metric 0, best
  Last update 01w2d16h ago
  * directly connected, port1
'''
    connected = dict(prefix='2001:db8:1::/126', next_hop=None, interface='port1', protocol='connected', vrf='default')
    assert parse('fortinet', 'ipv6_route_lookup', text, 1) == [dict(connected, preference=0, metric=0, best=True)]
    assert parse('fortinet', 'ipv6_route_lookup', text + '  unexpected detail\n', 0,
                 expected='unparsed', unknown=range(1, 7)) == []
    table = f'Routing table for VRF={vrf}\nC       2001:db8:1::/126 via ::, port1, 01w2d16h\n'
    assert parse('fortinet', 'ipv6_routing_table', table, 1) == [connected]


@pytest.mark.parametrize('vrf', ['0', 'default(0)'])
def test_fortios_ipv4_static_vrf(vrf):
    text = f'''Routing table for VRF={vrf}
Routing entry for 192.0.2.0/24
  Known via "static", distance 10, metric 0, best
  * vrf {vrf} 198.51.100.1, via port1
'''
    route = dict(prefix='192.0.2.0/24', next_hop='198.51.100.1', interface='port1', protocol='static',
                 vrf='default', preference=10, metric=0)
    assert parse('fortinet', 'route_lookup', text, 1) == [dict(route, best=True)]
    table = f'Routing table for VRF={vrf}\nS       192.0.2.0/24 [10/0] via 198.51.100.1, port1, 01w2d16h, [1/0]\n'
    assert parse('fortinet', 'routing_table', table, 1) == [route]
