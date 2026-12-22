"""Derived location scenarios. SHA-256 of the full Helper results and read arguments from 1.0.23."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_helper import locate, locate_wifi

IP, MAC = '192.0.2.1', '00:00:5e:00:53:01'
OTHER = '00:00:5e:00:53:02'
DEVICE = ("00:00:5e:00:53:01  scan on\n  created 30s  seen 2s  lan\n"
          "  ip 192.0.2.1  src dhcp\n  host 'client'  src dhcp\n")


def gateway():
    return SimpleNamespace(alias='gw', host='192.0.2.254', ssh_platform='fortinet', device_types=['firewall'],
                           locate_read_limit=40, fortios_rest_token=True, fortios_rest_certificate_sha256=True,
                           enabled_queries=['dhcp_leases', 'user_devices', 'arp_table', 'managed_switch_mac',
                                            'managed_switch_lldp', 'managed_switch_port_stats',
                                            'managed_switch_port_vlans', 'interface_vlan_ids', 'switch_trunk_status',
                                            'switch_lldp_port'],
                           read_inventory={'interfaces': ['any', 'lan'], 'managed_switches': ['A'],
                                           'managed_switch_ports': ['port1'], 'managed_switch_trunks': ['agg'],
                                           'managed_switch_trunk_bindings': ['A:agg']})


def scenario(case):
    auth = gateway()
    budget = locate.Budget(now=lambda: 0)
    calls = []

    def read(target, table, query, parameters, ip):
        budget.take()
        calls.append((target.alias, table, query, parameters, ip))
        lease = dict(ip=IP, mac=MAC, hostname=None)
        entries = {
            'dhcp_lease': [] if case == 'absent' else [lease],
            'device_name': [dict(ip=IP, hostname='client', mac=OTHER if case == 'conflict' else MAC)],
            'neighbor_l3': [] if case == 'no_arp' else [dict(ip=IP, mac=OTHER if case == 'mismatch' else MAC)],
            'mac_entry': [dict(port='port2', mac=MAC, type='dynamic', vlan_id=10)],
            'lldp_neighbor': [dict(local_port='port2', neighbor='phone', capabilities='Telephone')],
            'lag': [dict(status='up', members=[dict(port='port1', status='up')])],
        }
        if case == 'own':
            entries['mac_entry'] = [dict(port='internal', mac=MAC, type='static', vlan_id=10)]
        if case == 'loop':
            entries['mac_entry'] = [dict(port='agg', mac=MAC, type='trunk', vlan_id=10)]
            entries['lldp_neighbor'] = [dict(local_port='port1', neighbor='A', neighbor_port='port3')]
        status = 'permission_denied' if case == 'refused' and table == 'dhcp_lease' else 'ok'
        return dict(status=status, sources=[], captured_at='fixed', coverage={'complete': status == 'ok'},
                    records=entries.get(table, []))

    if case.startswith('parse_'):
        text = {'parse_ok': DEVICE, 'parse_unknown': DEVICE + 'unknown\n', 'parse_empty': ''}[case]
        result = locate.parse_name_read('fortinet', 'device_name', 'user_devices', text, 'ok', None)
        del result['captured_at']
    elif case.startswith('wifi_'):
        def stations(target, mac, ip):
            calls.append((target.alias, mac, ip))
            row = dict(ip=IP, mac=MAC, radio=0, ap_detail={'local_addr': '192.0.2.2'})
            answer = dict(ok=True, records=[row, dict(mac=OTHER)])
            if case == 'wifi_partial':
                answer.update(identity_missing={'http_status': 403}, unparsed_rows=1)
            if case == 'wifi_unjoined':
                row.clear()
                row['mac'] = MAC
            return answer

        def wired(endpoint, progress, **options):
            calls.append((endpoint, options))
            edge = dict(edge=True, vantage='sw', port='port2', vlan_id=10, role='edge')
            return dict(verdict='ambiguous' if case == 'wifi_ambiguous' else 'located',
                        findings=[edge], coverage={'unfinished_targets': []})

        result = locate_wifi.run([auth], MAC, budget, wired, stations)
    elif case in ('edge', 'disabled', 'own', 'loop'):
        if case == 'disabled':
            auth.enabled_queries = ['managed_switch_mac', 'managed_switch_lldp']
        result = locate.run([auth], MAC, read, budget)
    else:
        result = locate.resolve_name([auth], 'client', budget, read, lambda result: None)
    return result, calls


CASES = ('parse_ok', 'parse_unknown', 'parse_empty', 'resolved', 'absent', 'refused', 'conflict', 'mismatch',
         'no_arp', 'edge', 'disabled', 'own', 'loop', 'wifi_ok', 'wifi_partial', 'wifi_unjoined', 'wifi_ambiguous')


def digest(case):
    return hashlib.sha256(json.dumps(scenario(case), sort_keys=True).encode()).hexdigest()


@pytest.mark.parametrize('case', CASES)
def test_location_matches_release(case):
    pins = Path(__file__).with_name('fixtures') / 'locate_1_0_23.json'
    assert digest(case) == json.loads(pins.read_text(encoding='utf-8'))[case]


def test_location_decisions_run_through_the_helper_registry(monkeypatch):
    from netops_helper import plugin_host

    invoked = set()
    call = plugin_host.plugin_call

    def trace(name, platform, request=None, **context):
        if name.startswith('locate.'):
            invoked.add(name)
        return call(name, platform, request, **context)

    monkeypatch.setattr(plugin_host, 'plugin_call', trace)
    assert locate.managed_switch_reader(gateway())
    for case in ('parse_ok', 'resolved', 'edge', 'loop', 'wifi_ok'):
        scenario(case)
    assert {
        'locate.name_reads', 'locate.parse_name_read',
        'locate.resolve_name', 'locate.verify_lease', 'locate.managed_scopes',
        'locate.managed_matches', 'locate.managed_detail', 'locate.follow_managed_trunks',
        'locate.station_records', 'locate.association', 'locate.backhaul',
    } <= invoked


def test_location_meaning():
    assert scenario("resolved")[0]["resolution"]["mac"] == MAC
    for case, reason in (("conflict", "conflicting_address_bindings"), ("mismatch", "lease_arp_mismatch")):
        result, _ = scenario(case)
        assert result["verdict"] == "ambiguous"
        assert any(item["reason"] == reason for item in result["missing"])
    result, _ = scenario("loop")
    assert not any(row["edge"] for row in result["findings"])
    assert scenario("wifi_ok")[0]["wireless"]["ap_port"]["port"] == "port2"


def test_exos_without_fortinet(monkeypatch):
    from netops_helper import plugin_host
    auth = gateway()
    auth.ssh_platform = "exos"
    auth.device_types = ["switch"]
    auth.enabled_queries = ["mac_table"]
    monkeypatch.setattr(plugin_host, "plugin_call", lambda name, *a, **k: pytest.fail(name))
    assert not locate.managed_switch_reader(auth)
    assert not locate_wifi.controllers([auth])
    assert locate.peer_kind({"capabilities": "Telephone"}, ()) == "phone"
    result = locate.run([auth], MAC, lambda *args: dict(status="empty", sources=[], captured_at="fixed",
                        coverage={"complete": True}, records=[]), locate.Budget(now=lambda: 0))
    from release_pins import check_release
    from support.k_parity import as_recorded
    # The 1.0.23 pin names the profile of its time (extreme_exos); only the ID moved (xt-id).
    check_release("test_exos", as_recorded(result, "exos", "extreme_exos"))


def test_location_keeps_credentials_in_the_role(monkeypatch):
    from netops_helper import plugin_host
    call = plugin_host.plugin_call

    def inspect(value):
        assert not hasattr(value, "fortios_rest_token")
        if isinstance(value, dict):
            for item in value.values():
                inspect(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                inspect(item)

    def trace(name, platform, request=None, **context):
        if name.startswith("locate."):
            inspect(request)
        return call(name, platform, request, **context)

    monkeypatch.setattr(plugin_host, "plugin_call", trace)
    auth = gateway()
    assert locate_wifi.controllers([auth]) == [auth]
    for case in ("resolved", "loop", "wifi_ok"):
        scenario(case)


def test_location_refusal_and_callback():
    with pytest.raises(ValueError, match="^unsupported platform: fortinet$"):
        locate.fortinet("missing")
    auth = gateway()
    error = locate.LimitReached("read limit")

    def rejected(*args):
        raise error

    captures = [(auth, "A", "gw/A", [dict(port="agg", mac=MAC, type="trunk", vlan_id=10)], True, set())]
    with pytest.raises(locate.LimitReached) as exc:
        locate.fortinet("follow_managed_trunks", captures=captures, macs={MAC}, capture=rejected,
                        detail_capture=rejected, miss=lambda *args: None)
    assert exc.value is error


@pytest.mark.parametrize("operation,case,target,table", [
    ("resolve_name", "resolved", None, "hostname"),
    ("association", "wifi_ok", "gw", "wifi_station"),
])
def test_missing_correlation_rule_is_a_gap(monkeypatch, operation, case, target, table):
    from netops_helper import plugin_host
    dispatch = plugin_host.plugin_call

    def unavailable(name, *args, **kwargs):
        if name == "locate." + operation:
            name = "locate.unavailable"
        return dispatch(name, *args, **kwargs)

    monkeypatch.setattr(plugin_host, "plugin_call", unavailable)
    result, calls = scenario(case)
    assert result["verdict"] == "incomplete" and not result["coverage"]["complete"]
    assert result["missing"] == [{"vantage": target, "table": table, "reason": "read_failed"}]
    assert result["vantage"] and not result["findings"]
    if case == "wifi_ok":
        assert result["wireless"]["status"] == "not_verified" and len(calls) == 1
    else:
        assert result["resolution"]["evidence"] and result["resolution"]["ip"] is None


def test_location_has_no_local_copies_or_plugin_imports():
    import ast
    for module in (locate, locate_wifi):
        tree = ast.parse(Path(module.__file__).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("netops_core.plugins")
            if isinstance(node, ast.Import):
                assert all(not alias.name.startswith("netops_core.plugins") for alias in node.names)
        assert {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}.isdisjoint({
            "managed_scopes", "managed_matches", "managed_detail", "follow_managed_trunks",
            "station_records", "association", "backhaul", "verify_lease"})
