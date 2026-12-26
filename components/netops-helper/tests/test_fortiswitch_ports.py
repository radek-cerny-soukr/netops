"""Replay the 2026-11-10 RO FortiGate/FortiSwitch captures, including policy boundaries."""
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import FORTIOS_STATUS, _target
from netops_helper import engine, port_vlan, tables
from netops_core.plugins.ft.read import fortiswitch_ports as ports
from netops_helper import read_policy
from functools import partial
from netops_helper.auth import PolicyScopeError

REAL = Path(__file__).parent / 'fixtures/real/fortinet/fortigate80f_8.0.2_build0251/captures_20261110'
read_vlan = partial(ports.read_vlan, tables=tables, port_vlan=port_vlan, validate_slot=read_policy._validate_slot,
                    PolicyScopeError=PolicyScopeError)
SERIAL = 'S000SSSS00000001'
S324G = Path(__file__).parent / 'fixtures/real/fortinet/fortigate80f_8.0.3_build0253_s324g'
FSW_802 = Path(__file__).parent / 'fixtures/real/fortinet/fortiswitch_224e_8.0.2_build0107/port-stats-port3.out'


def fixture(name):
    return (REAL / (name + '.txt')).read_text()


def test_captured_port_states_speed_and_cumulative_errors():
    state = tables.parse('fortinet', 'interface', ports.STATS, fixture('port_stats_1'))
    assert state['status'] == 'ok' and len(state['records']) == 29
    rows = {r['name']: r for r in state['records']}
    assert (rows['port1']['oper_status'], rows['port3']['oper_status'], rows['port3']['speed']) == ('down', 'up', '1000M')
    errors = tables.parse('fortinet', 'interface_errors', ports.STATS, fixture('port_stats_2_port3'))
    assert errors['status'] == 'ok' and len(errors['records']) == 1
    row = errors['records'][0]
    assert row['rx_errors'] == row['tx_errors'] == 0
    assert row['discards_in'] == 0
    nonzero = tables.parse('fortinet', 'interface_errors', ports.STATS, fixture('port_stats_1'))
    assert nonzero['records'][2]['discards_in'] == 30
    assert nonzero['records'][2]['discards_out'] == 1
    assert all(row[k] is None for k in ('crc', 'last_flap', 'link_flaps', 'carrier_transitions'))
    assert tables.parse('fortinet', 'interface_errors', ports.STATS, 'Port(port3) is HW Admin up, SW Admin up, line protocol is up\n')['status'] == 'unparsed'


@pytest.mark.parametrize('table,query,fixture_name,count', [
    ('interface', ports.STATS, 'switch-port', 11),
    ('mac_entry', 'managed_switch_mac', 'switch-mac', 5),
])
def test_fortiswitch_108e_read_replays_measured_tables(table, query, fixture_name, count):
    path = REAL.parents[1] / 'fortinet_managed_20261127' / f'{fixture_name}.out'
    result = tables.parse('fortinet', table, query, path.read_text())
    assert result['status'] == 'ok' and result['unparsed'] == []
    assert len(result['records']) == count


@pytest.mark.parametrize('table', ['interface', 'interface_errors'])
@pytest.mark.parametrize('serial,linked', [('serial5', 'port2'), ('serial6', 'port1')])
def test_fortiswitch_324g_port_stats_without_a_collision_counter(monkeypatch, table, serial, linked):
    text = (S324G / f'switch__port_stats_{serial}.txt').read_text()
    device = 'S000SSSS0000000' + serial[-1]
    auth = replace(_target('fortinet', ports.STATS), read_inventory={'managed_switches': (device,)})
    monkeypatch.setattr(engine, 'record', lambda *a, **kw: None)
    monkeypatch.setattr(engine, 'read_from_device', lambda auth, profile, command: (
        0, FORTIOS_STATUS if command == 'get system status' else text))
    result = engine.switch_read(auth, table, managed_switch=device)
    assert result['status'] == 'ok' and result['unparsed'] == [], result['unparsed'][:3]
    rows = {row['name' if table == 'interface' else 'port']: row for row in result['records']}
    assert len(rows) == 29
    if table == 'interface':
        assert (rows[linked]['oper_status'], rows[linked]['speed']) == ('up', '1000M')
    else:
        assert rows[linked]['rx_octets'] > 0 and rows[linked]['rx_errors'] == 0


@pytest.mark.parametrize('old,new', [
    ('n/a collisions', '0 collisions'),
    ('(collisions are not counted by this switch ASIC)', '(collisions are not counted)'),
    ('n/a collisions, 0 jabbers', 'n/a collisions, n/a jabbers'),
    ('n/a collisions, 0 jabbers\n', 'n/a collisions, 0 jabbers\n\n'),
])
def test_other_collision_shapes_stay_unparsed(old, new):
    text = (S324G / 'switch__port_stats_serial5.txt').read_text()
    assert old in text
    result = tables.parse('fortinet', 'interface', ports.STATS, text.replace(old, new, 1))
    assert result['unparsed']


def test_real_config_membership_resolves_names_and_marks_source():
    auth = replace(_target('fortinet', ports.CONFIG), enabled_queries=(ports.CONFIG, ports.VLAN_IDS),
                   read_inventory={'managed_switches': (SERIAL,)})
    calls = []
    def read(query, table, parameters):
        calls.append((query, parameters))
        return tables.parse('fortinet', table, query, fixture('managed_ports_config' if query == ports.CONFIG else 'vlan_config'))
    result = read_vlan(auth, {'managed_switch': SERIAL}, read)
    assert result['status'] == 'ok' and result['source'] == 'configuration'
    assert len(result['sources']) == 2 and not result['coverage']['complete']
    row = next(r for r in result['records'] if r['port'] == 'port3')
    assert row['oper_status'] is None
    assert port_vlan.membership(row, 100) == {'carries_vlan': True, 'tagging': 'untagged'}
    assert port_vlan.membership(row, 4093) == {'carries_vlan': True, 'tagging': 'untagged'}
    assert port_vlan.membership(row, 200) == {'carries_vlan': False, 'tagging': None}
    assert calls == [(ports.CONFIG, {'managed_switch': SERIAL}), (ports.VLAN_IDS, None)]
    # Add a real named VLAN to allowed, preserving the two independently untagged VLANs.
    text = fixture('managed_ports_config').replace('set allowed-vlans "quarantine"', 'set allowed-vlans "quarantine" "voice"')
    with_tagged = read_vlan(auth, {'managed_switch': SERIAL}, lambda q,t,p: tables.parse(
        'fortinet',t,q,text if q == ports.CONFIG else fixture('vlan_config')))
    assert port_vlan.membership(with_tagged['records'][2],4091)['tagging'] == 'tagged'


def test_unresolved_or_refused_configuration_never_promises_membership():
    auth = replace(_target('fortinet', ports.CONFIG), enabled_queries=(ports.CONFIG, ports.VLAN_IDS),
                   read_inventory={'managed_switches': (SERIAL,)})
    for value in ('Permission denied\n', fixture('vlan_config').replace('edit "ap-mgmt"', 'edit "other"')):
        result = read_vlan(auth, {'managed_switch': SERIAL}, lambda q,t,p: tables.parse(
            'fortinet',t,q,fixture('managed_ports_config') if q == ports.CONFIG else value,
            status='permission_denied' if q == ports.VLAN_IDS and value == 'Permission denied\n' else None))
        assert result['status'] in ('unsupported','ok')
        row = next(r for r in result['records'] if r['port'] == 'port3')
        assert port_vlan.membership(row,100)['carries_vlan'] is None or result['status'] == 'unsupported'
    calls = []
    result = read_vlan(replace(auth, enabled_queries=()), {'managed_switch':SERIAL}, lambda *a: calls.append(a))
    assert result['status'] == 'unsupported' and result['reason'] and not calls


@pytest.mark.parametrize('table', ['interface', 'interface_errors', 'port_vlan'])
def test_serial_port_enrolment_is_checked_before_any_device_read(monkeypatch, table):
    auth = replace(_target('fortinet', ports.STATS if table != 'port_vlan' else ports.CONFIG),
                   read_inventory={'managed_switches': (SERIAL,), 'managed_switch_ports': ('port3',)})
    monkeypatch.setattr(engine, 'record', lambda *a,**kw: None)
    calls = []
    monkeypatch.setattr(engine, 'read_from_device', lambda *a: calls.append(a))
    for serial in ('S000SSSS00000002', SERIAL + ';show'):
        with pytest.raises((ValueError,PolicyScopeError)):
            engine.switch_read(auth, table, managed_switch=serial)
    if table != 'port_vlan':
        with pytest.raises((ValueError,PolicyScopeError)):
            engine.switch_read(auth, table, managed_switch=SERIAL, interface='port4')
    assert not calls


@pytest.mark.parametrize('table', ['interface', 'interface_errors'])
def test_fortiswitchos_8_0_hardware_port_header_reads_through_switch_read(monkeypatch, table):
    # FortiSwitchOS 8.0.2 build0107 names the hardware port: `Port(port3, hwport 3) is HW Admin up, ...`.
    auth = replace(_target('fortinet', ports.STATS),
                   read_inventory={'managed_switches': (SERIAL,), 'managed_switch_ports': ('port3',)})
    calls = []
    def read(auth, profile, command):
        calls.append(command)
        return 0, FORTIOS_STATUS if command == 'get system status' else FSW_802.read_text()
    monkeypatch.setattr(engine, 'record', lambda *a, **kw: None)
    monkeypatch.setattr(engine, 'read_from_device', read)
    result = engine.switch_read(auth, table, managed_switch=SERIAL, interface='port3')
    assert calls[-1] == 'diagnose switch-controller switch-info port-stats ' + SERIAL + ' port3'
    assert result['status'] == 'ok' and result['unparsed'] == [], result
    assert len(result['records']) == 1
    row = result['records'][0]
    if table == 'interface':
        assert (row['name'], row['admin_status'], row['oper_status'], row['speed']) == ('port3', 'up', 'up', '1000M')
    else:
        assert (row['port'], row['rx_octets'], row['tx_octets'], row['rx_errors'], row['discards_in']) == (
            'port3', 123915792, 58049771, 0, 0)
