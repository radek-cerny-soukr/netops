"""Helper table readers against the results of 1.0.23 on the Fortinet captures.

The fixture contains SHA-256 digests of the normalized results, including the
exception type and message of a refused call. The same cases run through the
plugin's registered operations before and after the move to the registry.
"""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.plugins.ft.read import fortigate_tables as gate, fortilink_tables as link
from netops_core.plugins.ft.read import fortiswitch_ports as ports, switch_managed as managed
from netops_helper import auth, read_policy, plugin_host, tables, port_vlan, port_errors
from functools import partial
from netops_core.plugins.ft.read import wifi_rest
from support.k_parity import digest, load, outcome

REAL = Path(__file__).parent / 'fixtures/real/fortinet'
FOS = REAL / 'fortigate80f_8.0.2_build0251'
SERIAL = 'S000SSSS00000001'


def cases():
    services = plugin_host.table_services()
    parse = partial(managed.parse, tables=tables, port_vlan=port_vlan)
    for index, args in enumerate([
        ('lag', None, None, None, 'agg1'),
        ('interface_errors', None, None, None, 'port1'),
        ('bgp_peer', None, None, None, None, 'ipv6'),
        ('route', None, None, None, None, 'ipv6'),
        ('mac_entry', '100', '00:00:5e:00:53:01', None, None),
        ('vlan', '100', None, None, None),
    ]):
        yield f'local-{index}', outcome(services.fortigate_tables.request, *args)
    yield 'switch-tables', managed.TABLES
    for table in sorted(managed.TABLES):
        params = services.switch_managed.parameters('fortinet', table, SERIAL)
        yield 'slots-' + table, params
        if table in ('port_vlan', 'interface', 'interface_errors'):
            yield 'ports-' + table, outcome(services.fortiswitch_ports.request, table, params, None, None, None, 'port3')
    yield 'missing-lag', outcome(services.fortigate_tables.request, 'lag', None, None, None, None)
    yield 'bad-vlan', outcome(services.fortigate_tables.request, 'vlan', '4096', None, None, None)
    yield 'bad-serial', outcome(services.switch_managed.parameters, 'fortinet', 'interface', 'bad')
    yield 'bad-port', outcome(services.fortiswitch_ports.request, 'interface', {}, None, None, None, 'port0')
    parsers = {}
    plugin_host.read_catalogue().register(parsers, tables=tables, port_vlan=port_vlan, port_errors=port_errors)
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
            yield f'managed-{table}-{i}', outcome(parse, table, output)
    for version in ('fos76', 'fos80'):
        capture = json.loads((REAL / 'fortilink_tables' / (version + '.json')).read_text())
        for name in ('stp_port', 'stp_bridge'):
            yield version + name, outcome(partial(link.spanning_tree, tables=tables), name, capture['1_stp'])
        yield version + 'modules', outcome(partial(link.transceivers, tables=tables), 'transceiver', capture['1_modules'])
        yield version + 'config', outcome(partial(ports.port_config, port_vlan=port_vlan), capture['1_config'])
    command = 'diagnose switch-controller switch-info stp ' + SERIAL
    yield 'permission', outcome(services.fortilink_tables.finalized, link.STP, command, 'Permission denied',
                                dict(status='ok', coverage={}, records=[]))
    yield 'scope', outcome(plugin_host.plugin_call, "fortiswitch_ports.read_vlan", "fortinet",
                           dict(auth=SimpleNamespace(read_inventory={}), parameters={'managed_switch': SERIAL}, read=None))
    yield 'hits', outcome(partial(gate.policy_hits, RestError=wifi_rest.RestError), [{}])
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
        plugin_host.plugin_call("fortiswitch_ports.read_vlan", "fortinet", dict(
            auth=SimpleNamespace(read_inventory={}), parameters={'managed_switch': SERIAL}, read=None))
    with pytest.raises(wifi_rest.RestError):
        gate.policy_hits([{}], RestError=wifi_rest.RestError)
