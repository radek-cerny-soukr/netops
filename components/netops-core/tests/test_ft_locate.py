"""Derived examples of Helper location reads, pinned against the original correlation."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.plugins.ft.read import locate

PINS = json.loads((Path(__file__).parent / 'fixtures' / 'ft_locate_pins.json').read_text(encoding='utf-8'))['trunks']
MAC = '00:00:5e:00:53:01'
IP = '192.0.2.1'
DEVICE = ("00:00:5e:00:53:01  scan on\n  created 30s  seen 2s  lan\n"
          "  ip 192.0.2.1  src dhcp\n  host 'client'  src dhcp\n")
LEASE = dict(table='dhcp_lease', ip=IP, mac=MAC)
NAME = dict(table='device_name', hostname='client', ip=IP)
STATION = dict(ip=IP, mac=MAC, ap_detail={'local_addr': '192.0.2.2'}, radio=0)
EDGE = dict(edge=True, vantage='sw', port='port2', vlan_id=10, role='edge')


def firewall(**changes):
    values = dict(alias='gw', ssh_platform='fortinet', device_types=['firewall'],
                  enabled_queries=['dhcp_leases', 'user_devices', 'managed_switch_mac'],
                  read_inventory={'interfaces': ['any', 'lan'], 'managed_switches': ['A', 'B']},
                  fortios_rest_token=True, fortios_rest_certificate_sha256=True, tls_ca_certificate=False)
    return SimpleNamespace(**{**values, **changes})


def test_readers():
    alias = firewall(ssh_platform='fortios')
    assert locate.profile_of(alias) == 'fortinet'
    assert locate.profile_of(firewall(ssh_platform=None)) is None
    with pytest.raises(ValueError, match='^unsupported platform: invalid$'):
        locate.profile_of(firewall(ssh_platform='invalid'))
    assert locate.managed_switch_reader(alias)
    assert not locate.managed_switch_reader(firewall(device_types=[]))
    assert locate.managed_scopes(alias, 1) == ([('A', 'gw/A')], True)
    # The cut is reported only when a switch is left over, not when the budget fits exactly.
    assert locate.managed_scopes(alias, 2) == ([('A', 'gw/A'), ('B', 'gw/B')], False)
    assert locate.managed_scopes(alias, 5) == ([('A', 'gw/A'), ('B', 'gw/B')], False)
    assert locate.managed_scopes(firewall(device_types=[]), 5) == ([], False)
    assert list(locate.name_reads(alias)) == [('dhcp_lease', 'dhcp_leases', {'interface': 'lan'}),
                                              ('device_name', 'user_devices', None)]
    assert list(locate.name_reads(firewall(device_types=[]))) == []
    pin = firewall()
    ca = firewall(fortios_rest_certificate_sha256=False, tls_ca_certificate=True)
    # `alias` carries the raw inventory value `fortios`: the role normalizes it when it loads the target, so a real
    # target never has it here (see the docstring of `controllers`); `profile_of` is for the raw values.
    assert locate.controllers([alias, pin, firewall(fortios_rest_token=False), ca,
                               firewall(fortios_rest_certificate_sha256=False)]) == [pin, ca]


def test_names():
    row = dict(hostname='client', ip=IP, ipv6=None, mac=MAC, interface='lan')
    assert locate.parse_name_read(DEVICE) == ([row], 0)
    assert locate.parse_name_read(DEVICE + 'unknown\n') == ([row], 1)
    assert locate.parse_name_read('') == ([], 0)
    assert locate.resolve_name([NAME], [LEASE]) == ([NAME, LEASE], (IP, MAC), None)
    assert locate.resolve_name([NAME], []) == ([NAME], None, 'matching_lease_not_observed')
    other = dict(LEASE, ip='192.0.2.3')
    assert locate.resolve_name([LEASE], [other]) == ([LEASE, other], None, 'conflicting_address_bindings')
    assert locate.verify_lease([dict(table='neighbor_l3', mac=MAC)], MAC) is None
    assert locate.verify_lease([], MAC) == 'matching_arp_not_observed'
    assert locate.verify_lease([dict(table='neighbor_l3', mac='00:00:5e:00:53:02')], MAC) == 'lease_arp_mismatch'


@pytest.mark.parametrize('name,codes,addresses,expected', [
    ('FAP-221E', None, (), 'ap'), ('FortiAP', 'B,W,R,S', [IP], 'switch'),
    ('peer', 'B,W,R,S', (), 'ap'), ('peer', 'B,W,R', (), 'switch'),
    ('peer', 'T', (), 'phone'), ('Fapple', None, (), 'unknown'), ('peer', 'S', (), 'endpoint'),
])
def test_peer(name, codes, addresses, expected):
    # Already canonical capabilities at the host.tables boundary.
    tables = SimpleNamespace(capabilities=lambda value: value)
    assert locate.peer_kind(dict(neighbor=name, capabilities=codes), set(), {IP},
                            addresses=addresses, tables=tables) == expected


def test_peer_that_is_an_enrolled_alias_is_a_switch_whatever_it_advertises():
    tables = SimpleNamespace(capabilities=lambda value: value)
    for codes in (None, 'W', 'T'):
        assert locate.peer_kind(dict(neighbor='peer', capabilities=codes), {'peer'}, set(), addresses=(),
                                tables=tables) == 'switch'
    assert locate.peer_kind(dict(neighbor='peer', capabilities='T'), {'other'}, set(), addresses=(),
                            tables=tables) == 'phone'


def test_managed():
    own = dict(port='internal', type='static')
    trunk = dict(port='agg', type='trunk')
    port = dict(port='port2', type='dynamic')
    assert locate.managed_matches([own, trunk, port], True) == ([own], [trunk, port], [port])
    assert locate.managed_matches([own], False) == ([], [own], [own])
    assert locate.managed_detail('interface', []) == (None, 'managed_switch_port_stats_not_enabled')
    assert locate.managed_detail('interface', ['managed_switch_port_stats']) == ('managed_switch_port_stats', None)
    assert locate.managed_detail('port_vlan', ['managed_switch_port_vlans']) == (None, 'configured_vlan_reads_not_enabled')
    assert locate.managed_detail('port_vlan', ['managed_switch_port_vlans', 'interface_vlan_ids']) == (
        'managed_switch_port_vlans', None)


def fabric(enrolled=('A:agg',), *, switches=('A', 'B'), fdb=None, ports=('port1',), enabled=None, trunk=None,
           lldp=None, detail=None):
    """The arguments of follow_managed_trunks for a small FortiLink fabric (the answers of the managed switches).

    fdb {serial: MAC rows}, trunk(serial, name) -> (rows, complete) of the trunk status, lldp(serial) -> (rows,
    complete) of the neighbour summary, detail(serial, port) -> (rows, proven) of one port. The defaults are the
    base fabric: A learns the MAC on the trunk agg (member port1 up, neighbour B port3), B learns it on port2."""
    queries = ['switch_trunk_status', 'switch_lldp_port', 'managed_switch_lldp'] if enabled is None else enabled
    auth = firewall(enabled_queries=queries, read_inventory=dict(
        managed_switches=list(switches), managed_switch_ports=list(ports), managed_switch_trunks=['agg'],
        managed_switch_trunk_bindings=list(enrolled)))
    row = dict(mac=MAC, vlan_id=10, port='agg', type='trunk')
    fdb = {'A': [row], 'B': [dict(row, port='port2', type='dynamic')]} if fdb is None else fdb
    captures = [(auth, serial, f'gw/{serial}', rows, True, set()) for serial, rows in fdb.items()]
    missing = []
    status = trunk or (lambda serial, name: ([dict(status='up', members=[dict(port='port1', status='up')])], True))
    summary = lldp or (lambda serial: ([dict(local_port='port1', neighbor='B', neighbor_port='port3')], True))
    port = detail or (lambda serial, local: ([dict(local_port='port1', neighbor='B', neighbor_port='port3')], True))

    def capture(target, table, query, parameters, vantage):
        if query == 'switch_trunk_status':
            return status(parameters['managed_switch'], parameters['mclag_trunk'])
        return port(parameters['managed_switch'], parameters['port'])

    def summary_capture(target, table, query, parameters, vantage):
        return summary(parameters['managed_switch'])

    return captures, {MAC}, capture, summary_capture, lambda *entry: missing.append(entry), missing


def chain(length):
    """A fabric of `length` switches S1..: every switch learns the MAC on its trunk and sees the next one."""
    serials = [f'S{number}' for number in range(1, length + 1)]
    following = dict(zip(serials, serials[1:]))
    row = dict(mac=MAC, vlan_id=10, port='agg', type='trunk')

    def neighbour(serial):
        return [dict(local_port='port1', neighbor=following[serial], neighbor_port='port3')] if serial in following else []
    return dict(enrolled=[f'{serial}:agg' for serial in serials], switches=serials, fdb={serial: [row] for serial in serials},
                lldp=lambda serial: (neighbour(serial), True), detail=lambda serial, local: (neighbour(serial), True))


def two_members(**answers):
    members = lambda serial, name: ([dict(status='up', members=[dict(port='port1', status='up'),
                                                               dict(port='port2', status='up')])], True)
    return dict(ports=('port1', 'port2'), trunk=members, **answers)


# name -> keywords of fabric(): the scenarios of the trunk follower besides the base ones (test_trunks)
TRUNKS = {
    'loop': dict(lldp=lambda serial: ([dict(local_port='port1', neighbor='A', neighbor_port='port3')], True),
                 detail=lambda serial, local: ([dict(local_port='port1', neighbor='A', neighbor_port='port3')], True)),
    'multiple_branches': dict(switches=('A', 'B', 'C'), **two_members(
        lldp=lambda serial: ([dict(local_port='port1', neighbor='B', neighbor_port='port3'),
                              dict(local_port='port2', neighbor='C', neighbor_port='port4')], True),
        detail=lambda serial, local: ([dict(local_port=local, neighbor='B' if local == 'port1' else 'C',
                                            neighbor_port='port3' if local == 'port1' else 'port4')], True))),
    'read_limit': chain(6),
    'trunk_down': dict(trunk=lambda serial, name: ([dict(status='down', members=[dict(port='port1', status='up')])], True)),
    'trunk_unread': dict(trunk=lambda serial, name: ([], False)),
    'member_down': dict(trunk=lambda serial, name: ([dict(status='up', members=[dict(port='port1', status='down')])], True)),
    'neighbours_unread': dict(lldp=lambda serial: ([], False)),
    'port_not_enrolled': dict(ports=('port9',)),
    'remote_not_enrolled': dict(switches=('A',)),
    'queries_missing': dict(enabled=['switch_trunk_status']),
}


def follow(enrolled, **changes):
    """((paths, ambiguous), misses) of one run of the follower over the fabric."""
    *arguments, missing = fabric(enrolled, **changes)
    return locate.follow_managed_trunks(*arguments), missing


def test_trunks():
    hop = dict(from_switch='A', trunk='agg', local_port='port1', to_switch='B', remote_port='port3')
    path = dict(vantage='gw/A', mac=MAC, vlan_id=10)
    assert follow(['A:agg']) == (([dict(path, hops=[[hop]], status='fdb_port_observed')], False), [])
    assert follow([]) == (([dict(path, hops=[], branches=[], status='source_limit')], False), [
        ('gw/A', 'lag', 'permission_denied', 'agg'), ('gw/A', 'lag', 'source_limit', 'agg')])


def observed(name):
    """The follower's result and misses as the pins write them (tuples as lists)."""
    changes = dict(TRUNKS[name])
    result, missing = follow(changes.pop('enrolled', ['A:agg']), **changes)
    return json.loads(json.dumps([result, missing]))  # [[paths, ambiguous], misses]


@pytest.mark.parametrize('name', [name for name in TRUNKS if name != 'read_limit'])
def test_trunk_scenarios(name):
    assert observed(name) == PINS[name]


def test_trunk_walk_stops_at_four_hops():
    result, missing = observed('read_limit')
    paths, ambiguous = result
    pin = PINS['read_limit']
    assert paths[0] == pin['first_path'] and len(paths[0]['hops']) == 4
    assert [path['status'] for path in paths] == pin['statuses']
    assert [path['vantage'] for path in paths] == pin['vantages']
    assert ambiguous is pin['ambiguous'] and missing == pin['misses']


def test_wifi():
    answer = dict(records=[STATION, {'ip': '192.0.2.3'}], unparsed_rows=1, identity_missing={'http_status': 403})
    assert locate.station_records(answer, 'ip', IP) == ([STATION], ['device_identity_unavailable'], [
        ('wifi_device_identity', 'rest_unavailable', {'http_status': 403}), ('wifi_station', 'unparsed_rows', {})])
    found = dict(controller='gw', joined=True, radio=0, client={'mac': MAC},
                 ap={'management_ip': '192.0.2.2'}, band=None)
    assert locate.association(found, {}) == (
        dict(status='associated', controller='gw', client={'mac': MAC}, ap={'management_ip': '192.0.2.2'},
             radio=0, band=None, ap_location=None, ap_port=None), '192.0.2.2', [])
    assert locate.association(dict(found, joined=False, radio=None, ap={'management_ip': None}), {})[2] == [
        ('wifi_ap', 'ap_not_joined'), ('wifi_station', 'radio_absent')]
    assert locate.backhaul(dict(verdict='located', findings=[EDGE])) == (
        dict(vantage='sw', port='port2', vlan_id=10, role='edge'), None)
    assert locate.backhaul(dict(verdict='ambiguous')) == (None, 'ap_location_ambiguous')
    # A located AP needs exactly one proven edge: two edges (H/locate_wifi.py: len(edges) == 1) are no backhaul.
    assert locate.backhaul(dict(verdict='located', findings=[EDGE, EDGE])) == (None, 'ap_location_located')
    assert locate.backhaul(dict(verdict='located', findings=[dict(EDGE, edge=False)])) == (None, 'ap_location_located')
    assert locate.association(dict(found, ap={'management_ip': None}), {})[2] == [('wifi_ap', 'ap_management_ip_invalid')]
