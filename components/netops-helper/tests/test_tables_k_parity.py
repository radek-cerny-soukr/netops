"""Compare Core and the integrated Helper with the recorded results of 1.0.23.

Request and parse checks are shared with test_plugin_host_helper, which
runs them through the production wrappers. Refusals include type and text.
"""
from functools import partial
import itertools
from pathlib import Path

import pytest

from netops_core.plugins.ft.read import fortigate_tables as ftk
from netops_core.read import tables as k
from netops_helper import tables as registries      # the registries and the helpers that stay in the role
from support.k_parity import as_recorded, current_profile, digest, load, outcome

REQUEST = load("tables_request")
PARSE = load("tables_parse")
ROOT = Path(__file__).parent / 'fixtures'
REGISTRIES = ('FIELDS', 'QUERY_PARSERS', 'MANAGED_BINDINGS', 'PRIVATE_QUERIES', 'PRIVATE_BINDINGS')


S = registries.services()


# ---- constants and record shape -------------------------------------------------------------

def test_constants_and_field_registry_equal_the_reference():
    base = k.fields(registries.port_vlan.FIELDS)
    core_tables = ('interface', 'vlan', 'mac_entry', 'neighbor_l3', 'dhcp_binding', 'lldp_neighbor',
                   'route', 'ospf_neighbor', 'bgp_peer', 'lag', 'stp_port', 'stp_bridge', 'transceiver',
                   'aggregate', 'port_vlan', 'ip_interface', 'ip_interface_v6', 'nd_neighbor')
    expected = {name: REQUEST['fields'][name] for name in core_tables}
    assert len(expected) == 18 and len(expected['route']) == 5
    expected['route'] = [*expected['route'], 'preference', 'metric', 'best', 'selected']
    assert {table: list(fields) for table, fields in base.items()} == expected
    assert k.MAC == REQUEST['mac']
    assert sorted(ftk.MANAGED_TABLES) == REQUEST['managed_tables']
    for name in ("IOS_FORWARDING_PROFILES", "EXOS_ROUTING_QUERIES", "MANAGED_TABLES", "exos_routing_query"):
        assert not hasattr(k, name), name


@pytest.mark.parametrize('table', sorted(REQUEST['records']))
def test_record_has_the_reference_shape(table):
    fields = REQUEST['fields'][table]
    values = {field: index for index, field in enumerate(fields)}
    full, empty, subtype = REQUEST['records'][table]
    assert k.record(S, table, **values) == full
    assert k.record(S, table) == empty
    assert k.record(S, table, neighbor_port_subtype='x') == subtype


def test_port_vlan_literal_and_longest_prefix_equal_the_reference():
    for number, value in enumerate(REQUEST['port_inputs']):
        assert outcome(k.port, S, value) == REQUEST['port'][number], value
        assert outcome(k.vlan, value) == REQUEST['vlan'][number], value
        assert outcome(k.literal, S, value) == REQUEST['literal'][number], value
    for ip, expected in REQUEST['longest'].items():
        assert outcome(k.longest_prefix, REQUEST['longest_rows'], ip) == expected, ip


# ---- request ----------------------------------------------------------------------------------

def enabled_sets(profile):
    names = frozenset(REQUEST['queries'][profile])
    return (None, frozenset(), names, names - {'arp_lookup', 'mac_table_address'})


def test_request_equals_the_reference_over_profiles_tables_and_filters():
    check_requests(partial(k.request, S))


def check_requests(request):
    outcomes, runs = REQUEST['request_outcomes'], iter(REQUEST['request_runs'])
    device_types = [tuple(item) if item else item for item in REQUEST['device_types']]
    run, left = None, 0
    checked = refused = 0
    for profile, table, filters in itertools.product(REQUEST['profiles'], REQUEST['tables'], REQUEST['filters']):
        for types, enabled in itertools.product(device_types, enabled_sets(profile)):
            if types != device_types[0] and enabled is not None and len(enabled) == 0:
                continue
            if left == 0:
                run, left = next(runs)
            left -= 1
            expected = outcomes[run]
            kwargs = {**filters, 'device_types': types, 'enabled_queries': enabled}
            assert outcome(request, current_profile(profile), table, **kwargs) == expected, (profile, table, kwargs)
            checked += 1
            refused += expected[0] == 'error'
    assert left == 0 and next(runs, None) is None           # every recorded result was compared
    assert checked > 100000 and refused > 1000 and checked - refused > 1000


def test_request_positional_signature_is_kept():
    check_positional(partial(k.request, S))


def check_positional(request):
    args = ('fortinet', 'mac_entry', 5, '00:00:5e:00:53:01', None, ('switch',), None, None, None, None, None)
    assert outcome(request, *args) == REQUEST['request_positional']


# ---- managed and private tables ---------------------------------------------------------------

@pytest.mark.parametrize('table', sorted(REQUEST['managed']))
def test_managed_helpers_equal_the_reference(table):
    check_managed(table, partial(ftk.managed_sources, S), partial(ftk.managed_request, S),
                  partial(ftk.managed_served, S))


def check_managed(table, sources, request, served):
    reference, inventory = REQUEST['managed'][table], REQUEST['managed_inventory']
    for serial in ('S124EPTF00000001', 'S124EPTF00000002'):
        assert outcome(sources, table, serial, inventory) == reference['sources|' + serial]
        assert outcome(request, table, serial) == reference['request|' + serial]
    assert served(table) == reference['served']
    assert outcome(request, table, 'S124EPTF00000001', mac='00:00:5e:00:53:01') == reference['request_filtered']


def test_exos_routing_query_stays_with_the_role():
    for table, family, expected in REQUEST['exos_routing']:
        assert S.exos_routing_query(table, family) == expected
        assert not hasattr(ftk, 'exos_routing_query')


@pytest.fixture
def restore_registries():
    saved = {name: (dict(getattr(registries, name)) if name != 'PRIVATE_BINDINGS'
                    else {key: set(value) for key, value in registries.PRIVATE_BINDINGS.items()}) for name in REGISTRIES}
    yield
    for name, value in saved.items():
        target = getattr(registries, name)
        target.clear()
        target.update(value)


def snapshot():
    return {name: sorted(map(repr, getattr(registries, name).keys())) if name != 'PRIVATE_BINDINGS'
            else sorted(repr((key, sorted(value))) for key, value in registries.PRIVATE_BINDINGS.items())
            for name in REGISTRIES}


@pytest.mark.parametrize('index', range(len(REQUEST['registration'])))
def test_registration_by_the_host_with_the_plugin_qualification_equals_the_reference(restore_registries, index):
    """The host changes the registries; the plugin only qualifies the profile, the shape and the candidate."""
    case = REQUEST['registration'][index]
    parser = (lambda table, text: ([], [])) if case['parser'] else None   # noqa: E731
    kwargs = {'parser': parser, 'evidence': case['evidence']}
    if case['fields'] is not None:
        kwargs['fields'] = tuple(case['fields'])
    before = snapshot()
    got = outcome(registries.register_private_table, case['profile'], case['table'], case['query'], **kwargs)
    assert got == case['out']
    after = snapshot()
    assert {name: [item for item in after[name] if item not in before[name]] for name in REGISTRIES} == case['added']
    for name in REGISTRIES:                       # nothing is removed
        assert set(before[name]) <= set(after[name])


def test_private_query_definition_by_the_host_equals_the_reference():
    assert REQUEST['private_definition_before']
    for key, expected in REQUEST['private_definition_before'].items():
        profile, name = key.split('|')
        assert (registries.private_query_definition(profile, name) is not None) is expected, key


# ---- parse ------------------------------------------------------------------------------------

ROUGH = ('', '\n', '% Invalid input detected at \'^\' marker.', 'Permission denied', 'show vrf\n% VRF X does not exist.',
         'Command fail. Return code 1', 'Total Displayed: 0\n', 'name  state\nfoo   up\n', 'unsupported', '\x00bad')


def texts_by_digest():
    """Every captured output under fixtures/real and fixtures/docs, and the rough texts, found again by their digest."""
    found = {}
    for path in sorted(itertools.chain((ROOT / 'real').rglob('*.txt'), (ROOT / 'docs').rglob('*.txt'))):
        text = path.read_text(errors='replace')
        found.setdefault(digest(text)[:16], text)
    for text in ROUGH:
        found.setdefault(digest(text)[:16], text)
    return found


def variants():
    return [(rc, extra) for rc, extra in PARSE['variants']]


# Since 1.0.29 these whole replies are a complete table without rows. The recording of 1.0.23 stays as it is.
JUNOS_NOT_CONFIGURED = {'lacp_interfaces': 'warning: lacp subsystem not running - not needed by configuration.',
                        'ospf_neighbors': 'OSPF instance is not running', 'ospfv3_neighbors': 'OSPF instance is not running'}
NOT_CONFIGURED = {
    'juniper_junos': JUNOS_NOT_CONFIGURED, 'juniper_junos_els': JUNOS_NOT_CONFIGURED,
    'cisco_ios': {'bgp_summary': '% BGP not active'}, 'cisco_xe': {'bgp_summary': '% BGP not active'},
    'arista_eos': {'bgp_summary': '> show ip bgp summary\n% BGP inactive at line 1',
                   'ipv6_bgp_summary': '> show ipv6 bgp summary\n% BGP inactive at line 1'},
}


def before_1029(item, profile, query, text):
    """The result as 1.0.23 recorded it: the same reply without `ok` and without complete coverage."""
    if (text.strip() != NOT_CONFIGURED.get(profile, {}).get(query) or item[0] != 'value'
            or item[1]['status'] != 'not_applicable'):
        return item
    value = item[1]
    return type(item)((item[0], {**value, 'ok': False, 'coverage': {**value['coverage'], 'complete': False}}))


# Check the added route attributes before comparing every original field with the recording.
IOS_COSTS = {
    '203.0.113.131/32': dict(preference=110, metric=11),
    '192.0.2.0/24': dict(preference=0, metric=0),
    '0.0.0.0/0': dict(preference=1, metric=0),  # Foreign route header in the cross-profile cases.
}
NXOS_COSTS = {
    '0.0.0.0/0': dict(preference=1, metric=0, best=True),
    '192.0.2.3/32': dict(preference=250, metric=0, best=True),
}
JUNOS_PATHS = {
    '0.0.0.0/0': dict(preference=5, best=True, selected=True),
    '192.0.2.0/24': dict(preference=0, best=True, selected=True),
}
ROUTE_ATTRIBUTES = {
    ('cisco_ios', 'route_lookup'): IOS_COSTS,
    ('cisco_xe', 'route_lookup'): IOS_COSTS,
    ('cisco_nxos', 'route_lookup'): NXOS_COSTS,
    ('juniper_junos', 'route_lookup'): JUNOS_PATHS,
    ('juniper_junos_els', 'route_lookup'): JUNOS_PATHS,
    ('fortinet', 'route_lookup'): {'0.0.0.0/0': dict(preference=1, metric=0, best=True)},
    ('exos', 'route_table'): {
        '0.0.0.0/0': dict(metric=1, best=True),
        '192.0.2.0/24': dict(metric=1, best=True),
        '198.51.100.0/24': dict(metric=1, best=True),
    },
}


def check_route_fields(results, attributes):
    for item in results:
        if item[0] == 'value':
            for row in item[1]['records']:
                expected = attributes[row['prefix']]
                for key, value in expected.items():
                    actual = row.pop(key)
                    assert type(actual) is type(value) and actual == value


def check_blank_exos_routes(results, query, text):
    for (rc, extra), (kind, value) in zip(variants(), results, strict=True):
        if rc not in (0, None):
            continue  # Transport errors are compared unchanged.
        assert kind == 'value'
        assert value['status'] == value['sources'][0]['status'] == 'unparsed'
        assert value['ok'] is False and value['coverage']['complete'] is False
        assert value['records'] == []
        if query != 'route_table':
            continue  # IPv6 already recorded unparsed, including the blank lookup warning.
        # An explicit ok sends the reply through the IPv4 parser, which now requires a route count.
        if extra.get('status') == 'ok':
            assert value['unparsed'] == [{'line': len(text.splitlines()),
                                          'text': 'route count missing, duplicated or mismatched'}]
            assert value['warnings'] == ['unrecognized_output_lines']
            assert value['coverage']['unparsed_lines'] == 1
            value['unparsed'] = []
            value['warnings'] = []
            value['coverage']['unparsed_lines'] = 0
        # Restore only the checked differences for comparison with the recorded IPv4 digest.
        value['status'] = value['sources'][0]['status'] = 'empty'
        value['ok'] = value['coverage']['complete'] = True


def test_parse_equals_the_reference_on_captured_and_rough_output():
    check_parse(partial(k.parse, S))


def check_parse(parse):
    texts = texts_by_digest()
    assert len(PARSE['cases']) > 3000
    checked = different = 0
    for number, (profile, table, query, text_digest, reference) in enumerate(PARSE['cases']):
        text = texts[text_digest]
        current = current_profile(profile)
        results = as_recorded([outcome(parse, current, table, query, text, rc=rc, **extra)
                               for rc, extra in variants()], current, profile)
        results = [before_1029(item, profile, query, text) for item in results]
        if current == 'exos' and table == 'route' and text in ('', '\n') and query in (
                'route_table', 'ipv6_route_table', 'ipv6_route_table_vr'):
            check_blank_exos_routes(results, query, text)
        if table == 'route' and (current, query) in ROUTE_ATTRIBUTES:
            check_route_fields(results, ROUTE_ATTRIBUTES[current, query])
        assert digest(results)[:16] == reference, (number, profile, table, query)
        if str(number) in PARSE['samples']:
            assert results == PARSE['samples'][str(number)], (profile, table, query)
        checked += len(results)
        different += any(item[0] == 'value' and item[1].get('records') for item in results)
    assert checked == PARSE['checked'] > 20000 and different == PARSE['with_records'] > 200
    assert len(PARSE['samples']) >= 25
