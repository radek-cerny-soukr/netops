"""Ordered endpoint evidence, including controller failures and incomplete backhaul reads."""

from copy import deepcopy
from types import SimpleNamespace

import pytest

from netops_helper import engine, locate, locate_wifi, plugin_host
from test_fortios_multivdom import ROOT_STATUS
from test_locate_plugin import IP, MAC, OTHER, gateway

AP = '192.0.2.9'
V6 = '2001:db8::1'
PEERS = [
    ('FortiAP', 'B,R', 'ap'), ('fAp-231K', None, 'ap'), ('FAP123', 'T', 'ap'),
    ('FortiApple', 'B,R', 'switch'), ('fapple', None, 'unknown'), ('peer', 'B,W,R,S', 'ap'),
    ('peer', 'B,W,R', 'switch'), ('peer', 'T', 'phone'), ('peer', 'S', 'endpoint'),
]


@pytest.mark.parametrize('name,codes,expected', PEERS)
def test_advertised_ap_never_overrides_an_enrolled_peer(name, codes, expected):
    row = dict(neighbor=name, management_ips=[IP, AP], capabilities=codes)
    assert locate.peer_kind(row, ()) == expected
    assert locate.peer_kind(row, {name}) == 'switch'
    assert locate.peer_kind(row, (), {AP}) == 'switch'


def test_rest_enrolment_uses_only_the_raw_controller_profile():
    pin, ca, neither, uncredentialed, raw = (gateway() for _ in range(5))
    ca.fortios_rest_certificate_sha256 = neither.fortios_rest_certificate_sha256 = False
    ca.tls_ca_certificate, neither.tls_ca_certificate = True, False
    uncredentialed.fortios_rest_token = False
    raw.ssh_platform = 'fortios'
    assert locate_wifi.controllers([raw, ca, neither, pin, uncredentialed]) == [ca, pin]


def binding(conflict):
    auth = gateway()
    calls, progress = [], []
    budget = locate.Budget(now=lambda: 1.0)

    def read(target, table, query, parameters, ip):
        budget.take()
        calls.append((target.alias, table, query, parameters, ip))
        rows = {'dhcp_lease': [dict(ip=IP, mac=MAC), dict(ip=AP, mac=MAC if conflict else OTHER)],
                'device_name': [dict(hostname='Client.example.', mac=MAC)],
                'neighbor_l3': [dict(ip=IP, mac=MAC)]}
        return dict(status='ok', sources=[], captured_at='fixed', coverage={'complete': True}, records=rows[table])

    result = locate.resolve_name([auth], 'client', budget, read, lambda row: progress.append(deepcopy(row)))
    return result, calls, progress


@pytest.mark.parametrize('conflict', [False, True])
def test_lease_expansion_stops_before_an_ambiguous_arp_read(conflict):
    result, calls, progress = binding(conflict)
    assert [row[1] for row in calls] == ['dhcp_lease', 'device_name'] + ([] if conflict else ['neighbor_l3'])
    assert calls[0][3] == {'interface': 'lan'}
    assert progress[-1] == result
    if conflict:
        assert result['missing'] == [dict(vantage=None, table='hostname', reason='conflicting_address_bindings')]
    else:
        assert (result['resolution']['mac'], result['resolution']['ip']) == (MAC, IP)


def scope_trace(monkeypatch, allowed):
    auth = gateway()
    auth.read_inventory['diagnostic_vdoms'] = ('root' if allowed else 'other',)
    events = []
    call = plugin_host.plugin_call

    def trace(name, platform, *args, **kwargs):
        events.append((name, platform))
        return call(name, platform, *args, **kwargs)

    def read(target, profile, vdom, commands, *, extra):
        events.append((target.alias, profile, vdom, commands, extra))
        return 0, 'answer', 7, ('joined',)

    monkeypatch.setattr(plugin_host, 'plugin_call', trace)
    monkeypatch.setattr(engine, '_vdom_context_read', read)
    steps = locate.family(auth.ssh_platform)
    try:
        holder = steps.read_scope(engine, auth, auth.ssh_platform, 'arp_table', 'neighbor_l3', ROOT_STATUS)
    except steps.refusals() as error:
        return error.code, None, events
    answer = steps.context_read(engine, auth, auth.ssh_platform, 'get system arp', holder)
    return answer, holder, events


@pytest.mark.parametrize('allowed', [True, False])
def test_only_the_enrolled_vdom_can_update_the_read_holder(monkeypatch, allowed):
    answer, holder, events = scope_trace(monkeypatch, allowed)
    assert [event[0] for event in events[:2]] == ['vdom_tables.membership_commands', 'planned.locate_scope']
    if allowed:
        assert answer == (0, 'answer')
        assert events[-1] == ('gw', 'fortinet', 'root', ('get system arp',), holder['extra'])
        assert (holder['index'], holder['extras']) == (7, ('joined',))
    else:
        assert answer == 'vdom_scope_required' and holder is None
        assert all(event[0] != 'gw' for event in events)


def wireless(case, endpoint=MAC, enabled=('gw', 'ru', 'cs')):
    def target(alias, profile, *queries):
        return SimpleNamespace(alias=alias, ssh_platform=profile, enabled_queries=queries, device_types=())

    targets = [target('cs', 'cisco_xe', 'c9800_clients'), target('sw', 'exos', 'mac_table'),
               target('ru', 'ruckus_unleashed', 'clients', 'access_points'), gateway()]
    auths = [a for a in targets if a.alias in enabled or a.alias == 'sw']
    budget = locate.Budget(now=lambda: 1.0)
    calls, progress = [], []

    def reader(auth, mac, ip):
        calls.append((auth.alias, mac, ip))
        budget.take()
        source = {'captured_at': 'fixed', 'endpoint': 'station', 'query': 'clients'}
        if case == 'error':
            return dict(ok=False, sources=[source], failed_step='lookup')
        row = dict(mac=MAC, ip=IP, vlan_id=42, radio=0, ap={'mac': OTHER, 'ip': AP},
                   locally_switched=case == 'local', ap_detail={'local_addr': AP})
        if case == 'duplicate':
            row['ap_matches'] = [row['ap_detail'], dict(row['ap_detail'])]
        if case == 'multiple':
            row['ap_matches'] = [row['ap_detail'], {'local_addr': IP}]
        if case == 'missing':
            row.pop('ap')
        owner = {'local': 'cs', 'missing': 'ru', 'duplicate': 'gw', 'multiple': 'gw'}.get(case, case)
        return dict(ok=True, sources=[source], records=[row] if auth.alias == owner else [])

    def wired(address, report, **options):
        calls.append(('wired', address, options))
        edge = dict(edge=True, vantage='sw', port='p1', requested_vlan_membership={'tagging': 'tagged'})
        result = dict(verdict='located' if options else 'not_found_in_checked_data', missing=[], vantage=[],
                      findings=[edge] if options else [], coverage={'unfinished_targets': []})
        report(result)
        return result

    def health(edge):
        calls.append(('health', edge['port']))
        return {'poe': {'complete': False, 'status': 'unsupported'}}

    if case == 'limit':
        budget.reads = locate.MAX_READS - 1
    result = locate_wifi.run(auths, endpoint, budget, wired, reader, lambda row: progress.append(deepcopy(row)),
                             ruckus=reader, c9800=reader, c9800_port=health)
    return result, calls, progress


@pytest.mark.parametrize('enabled', [(), ('gw',), ('ru',), ('cs',), ('gw', 'ru', 'cs')])
def test_ipv6_keeps_only_the_cli_gaps_in_reader_order(enabled):
    result, calls, progress = wireless('empty', V6, enabled)
    assert calls == [('wired', V6, {})]
    assert result['missing'] == [dict(vantage=a, table='wifi_client', reason='address_family_not_supported')
                                 for a in ('ru', 'cs') if a in enabled]
    assert progress == [result]


@pytest.mark.parametrize('endpoint', [MAC, IP])
@pytest.mark.parametrize('case', ['gw', 'ru', 'cs', 'local', 'missing', 'error', 'duplicate', 'multiple', 'limit'])
def test_ordered_controller_evidence_and_ap_port_policy(case, endpoint):
    result, calls, progress = wireless(case, endpoint)
    args = (MAC, None) if endpoint == MAC else (None, IP)
    assert calls[:3] == [(alias, *args) for alias in ('gw', 'ru', 'cs')]
    assert progress
    assert progress[0]['reads'] == (locate.MAX_READS if case == 'limit' else 1)
    if case == 'limit':
        assert [m['reason'] for m in result['missing']] == ['read_limit', 'read_limit']
    elif case == 'error':
        assert [m['reason'] for m in result['missing']] == ['rest_unavailable', 'device_cli_error', 'device_cli_error']
        assert [v['sources'] for v in result['vantage']] == [['station'], ['clients'], ['clients']]
    elif case in ('missing', 'multiple'):
        assert len(calls) == 3
        assert result['missing'][0]['reason'] == ('ap_not_joined' if case == 'missing' else 'multiple_ap_matches')
    elif case in ('gw', 'duplicate'):
        assert calls[3:] == [('wired', AP, {'ap_backhaul': True, 'client_mac': MAC})]
        assert result['verdict'] == 'located'
    else:
        assert calls[3][:2] == ('wired', OTHER)
        assert calls[3][2]['port_vlan_id'] == (None if case == 'cs' else 42)
        assert calls[4:] == ([] if case == 'ru' else [('health', 'p1')])
        assert result['verdict'] == ('located' if case == 'ru' else 'incomplete')
