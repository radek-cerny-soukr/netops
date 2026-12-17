"""Helper table readers against the results of 1.0.23 on the Fortinet captures.

The fixture contains SHA-256 digests of the normalized results, including the
exception type and message of a refused call. The same cases run through the
role's public signatures before and after the move to the registry.
"""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_helper import fortigate_tables as gate, fortilink_tables as link
from netops_helper import fortiswitch_ports as ports, switch_managed as managed
from netops_helper import auth, read_policy, wifi_rest
from support.k_parity import digest, load, outcome

REAL = Path(__file__).parent / 'fixtures/real/fortinet'
FOS = REAL / 'fortigate80f_8.0.2_build0251'
SERIAL = 'S000SSSS00000001'


def cases():
    for index, args in enumerate([
        ('lag', None, None, None, 'agg1'),
        ('interface_errors', None, None, None, 'port1'),
        ('bgp_peer', None, None, None, None, 'ipv6'),
        ('route', None, None, None, None, 'ipv6'),
        ('mac_entry', '100', '00:00:5e:00:53:01', None, None),
        ('vlan', '100', None, None, None),
    ]):
        yield f'local-{index}', outcome(gate.request, *args)
    yield 'switch-tables', managed.TABLES
    for table in sorted(managed.TABLES):
        params = managed.parameters('fortinet', table, SERIAL)
        yield 'slots-' + table, params
        if table in ('port_vlan', 'interface', 'interface_errors'):
            yield 'ports-' + table, outcome(ports.request, table, params, None, None, None, 'port3')
    yield 'missing-lag', outcome(gate.request, 'lag', None, None, None, None)
    yield 'bad-vlan', outcome(gate.request, 'vlan', '4096', None, None, None)
    yield 'bad-serial', outcome(managed.parameters, 'fortinet', 'interface', 'bad')
    yield 'bad-port', outcome(ports.request, 'interface', {}, None, None, None, 'port0')
    parsers = {}
    gate.register(parsers)
    yield 'registered', sorted(parsers)
    for table, query, file in [
        ('interface', 'physical_interfaces', 'physical'),
        ('lldp_neighbor', 'lldp_summary', 'lldp'),
        ('vlan', 'interface_vlan_ids', 'vlans'),
        ('mac_entry', 'bridge_mac_table', 'bridge_empty'),
    ]:
        text = (FOS / 'local_20261110' / (file + '.txt')).read_text()
        parser = parsers['fortinet', table, query]
        for i, output in enumerate((text, text + '\nNEW OUTPUT\n')):
            yield f'{query}-{i}', outcome(parser, table, output)
    text = (REAL / 'fortigate60f_7.6.8_ipv6_addresses/addresses.txt').read_text()
    parser = parsers['fortinet', 'ip_interface_v6', 'ipv6_interface_addresses']
    for i, output in enumerate((text, text + '\nunknown', '')):
        yield f'ipv6-{i}', outcome(parser, 'ip_interface_v6', output)
    for table, file in [
        ('mac_entry', 'managed_switch_mac_all.txt'),
        ('lldp_neighbor', 'managed_switch_lldp_1.txt'),
        ('interface', 'captures_20261110/port_stats_1.txt'),
        ('interface_errors', 'captures_20261110/port_stats_2_port3.txt'),
    ]:
        text = (FOS / file).read_text()
        for i, output in enumerate((text, text + '\nNEW OUTPUT\n')):
            yield f'managed-{table}-{i}', outcome(managed.parse, table, output)
    for version in ('fos76', 'fos80'):
        capture = json.loads((REAL / 'fortilink_tables' / (version + '.json')).read_text())
        for name in ('stp_port', 'stp_bridge'):
            yield version + name, outcome(link.spanning_tree, name, capture['1_stp'])
        yield version + 'modules', outcome(link.transceivers, 'transceiver', capture['1_modules'])
        yield version + 'config', outcome(ports.port_config, capture['1_config'])
    command = 'diagnose switch-controller switch-info stp ' + SERIAL
    yield 'permission', outcome(link.finalized, link.STP, command, 'Permission denied',
                                dict(status='ok', coverage={}, records=[]))
    yield 'scope', outcome(ports.read_vlan, SimpleNamespace(read_inventory={}), {'managed_switch': SERIAL}, None)
    yield 'hits', outcome(gate.policy_hits, [{}])
    for n, commands in enumerate(sequences()):
        yield f'sequence-{n}', outcome(read_policy.require_fortinet_sequence, commands)


def sequences():
    return [
        ("execute log filter category event", "execute log filter field subtype wireless",
         "execute log filter view-lines 200", "execute log display"),
        ("execute log filter category event", "execute log filter field subtype wireless",
         "execute log filter view-lines 201", "execute log display"),
        ("execute log display",), ["execute log display"], None,
    ]


def test_released_readers():
    expected = load('ft_read_tables')
    seen = set()
    for name, result in cases():
        assert name not in seen
        assert digest(result) == expected[name], name
        seen.add(name)
    assert seen == set(expected)


def test_refusals_use_helper_exception_classes():
    with pytest.raises(auth.PolicyScopeError, match='outside target policy'):
        ports.read_vlan(SimpleNamespace(read_inventory={}), {'managed_switch': SERIAL}, None)
    with pytest.raises(wifi_rest.RestError):
        gate.policy_hits([{}])
