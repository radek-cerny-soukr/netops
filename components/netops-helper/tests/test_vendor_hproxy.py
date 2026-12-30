"""Public decisions at the Helper inventory, proxy and read-policy boundaries."""

from base64 import urlsafe_b64decode
from dataclasses import replace
import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from netops_helper import auth, inventory, proxy, read_policy, tables


def device(alias="edge", **fields):
    egress = dict(addresses=["192.0.2.1"], tcp_ports=[22], udp_ports=[], tcp_port_ranges=[],
                  udp_port_ranges=[], allow_icmp=False, allow_dns=False, tls_server_names=[])
    helper = dict(ssh_platform="fortios", account_role="read-only", enabled_queries=["system_status"], egress=egress)
    helper.update(fields)
    return SimpleNamespace(name=alias, credential="primary", port=22, address="192.0.2.1",
                           host_key_fingerprint="SHA256:" + "A" * 43, legacy_ssh=None, helper=helper)


def section(platform, *queries, limit=30, **items):
    return replace(inventory.section(device()), ssh_platform=platform, enabled_queries=queries,
                   device_types=("switch",), read_inventory=items, rate_limit=dict(requests=limit, window_seconds=60))


def credential():
    return SimpleNamespace(login="reader", kind="password", use=lambda: "fixture")


def decode(context):
    return json.loads(urlsafe_b64decode(context + "=" * (-len(context) % 4)))


def call(identifier, name, **args):
    return json.dumps(dict(jsonrpc="2.0", id=identifier, method="tools/call",
                           params=dict(name=name, arguments=args))).encode()


def test_bounded_roles_and_refused_queries_use_their_own_platform_names():
    common = {"fortiadc", "ruckus_unleashed", "ruckus_zoneflex", "exos", "fabric_engine",
              "cisco_ios", "cisco_xe", "cisco_nxos"}
    assert inventory.ADMIN_BOUNDED_PLATFORMS == common | {"fortios"}
    assert auth.ADMIN_BOUNDED_PLATFORMS == common | {"fortinet"}
    assert inventory.CONFIG_ONLY_ADMIN_PROFILES == auth.CONFIG_ONLY_ADMIN_PROFILES == {"exos", "cisco_nxos"}
    expected = tuple(name for name, query in read_policy.READ_QUERIES["fortinet"].items()
                     if query.read_only_account == "refused")
    assert inventory.FORTIOS_READ_ONLY_REFUSED_QUERIES == expected
    target = section("fortios", *reversed(expected))
    assert [warning.split()[3] for warning in inventory.section_warnings("edge", target)] == list(reversed(expected))
    assert inventory.section_warnings("edge", replace(target, account_role="admin-bounded")) == []


@pytest.mark.parametrize("changes,first", [
    (dict(ssh_platform="unknown", fortios_output_standard_verified=0), "ssh_platform"),
    (dict(fortios_output_standard_verified=1, egress={}), "fortios_output_standard_verified"),
    (dict(fortios_rest_port=True, fortios_rest_certificate_sha256="bad"), "fortios_rest_port"),
    (dict(fortios_rest_port=0), "fortios_rest_port"),
    (dict(fortios_rest_port=65536), "fortios_rest_port"),
    (dict(fortios_rest_certificate_sha256="A" * 64, fortios_rest_credential=""), "fortios_rest_certificate_sha256"),
    (dict(fortios_rest_credential="monitor"), "fortios_rest_credential"),
    (dict(fortios_rest_credential="monitor", fortios_rest_certificate_sha256="a" * 64), "fortios_rest_port"),
])
def test_first_inventory_error(changes, first):
    with pytest.raises(inventory.InventoryError) as caught:
        inventory.section(device(**changes))
    assert caught.value.helper_field[0] == "helper." + first


@pytest.mark.parametrize("port", [None, 1, 8443, 65535])
def test_rest_port_default_and_inclusive_egress(port):
    entry = device(fortios_rest_credential="monitor", fortios_rest_certificate_sha256="a" * 64)
    if port is not None:
        entry.helper["fortios_rest_port"] = port
    entry.helper["egress"]["tcp_port_ranges"] = [[1, 10], [443, 8443], [65534, 65535]]
    assert inventory.section(entry).fortios_rest_port == (443 if port is None else port)


@pytest.mark.parametrize("monitor,expected", [(None, ("primary", "poll")), ("monitor", ("primary", "poll", "monitor"))])
def test_only_selected_names_reach_the_vault(monitor, expected):
    gate = proxy.Proxy()
    entry = device(snmp_credential="poll", fortios_rest_credential=monitor, fortios_rest_certificate_sha256="a" * 64)
    entry.helper["egress"]["tcp_ports"].append(443)
    kinds = {"primary": "password", "poll": inventory.SNMP_CREDENTIAL_KIND, "monitor": "api-token"}
    vault = SimpleNamespace(names=lambda: expected, credential=lambda name: SimpleNamespace(kind=kinds[name]))
    gate._load_inventory = lambda: (entry,)
    gate._load_egress_policy = lambda: {}
    gate._vault = Mock(return_value=vault)
    assert gate._target(entry.name)[1].fortios_rest_credential == monitor
    gate._vault.assert_called_once_with(expected)


PIN_FIELDS = ["fortios_rest_certificate_sha256", "fortios_rest_port"]
MONITOR_FIELDS = ["fortios_rest_token", "fortios_rest_port", "fortios_rest_certificate_sha256", "fortios_rest_rate_limit"]


@pytest.mark.parametrize("tool,platform,query,pinned,monitor,keys", [
    ("tls_probe", "fortios", "system_status", True, False, PIN_FIELDS),
    ("tls_probe", "fortios", "system_status", False, False, []),
    ("ssh_read", "fortiadc", "certificate_inventory", True, False, PIN_FIELDS),
    ("ssh_read", "fortiadc", "certificate_inventory", False, False, []),
    ("ssh_read", "fortiadc", "version", True, False, []),
    ("ssh_read", "fortios", "system_status", True, False, []),
    ("wifi_clients", "fortios", "system_status", False, True, MONITOR_FIELDS),
    ("tls_probe", "fortios", "system_status", True, True, PIN_FIELDS + [MONITOR_FIELDS[0], MONITOR_FIELDS[-1]]),
])
def test_rest_fields_and_wire_order(tool, platform, query, pinned, monitor, keys):
    target = replace(section(platform, query), fortios_rest_port=8443,
                     fortios_rest_certificate_sha256="a" * 64 if pinned else None)
    value = proxy.Proxy()._auth_context(device(), target, credential(), None, tool, "fixture-value" if monitor else None)
    envelope = decode(value)
    assert [key for key in envelope if key.startswith("fortios_rest_")] == keys
    if keys:
        assert envelope["fortios_rest_port"] == 8443
        assert envelope["fortios_rest_certificate_sha256"] == target.fortios_rest_certificate_sha256
    if monitor:
        assert envelope["fortios_rest_rate_limit"] == target.rate_limit


@pytest.mark.parametrize("kind,accepted,refused", [
    ("ruckus_wlan_name", "a" * 32, "a" * 33),
    ("ruckus_wlan_name", "All-1", "ALL"),
    ("extreme_physical_port", "999:999:999", "1:1:1:1"),
    ("extreme_physical_port", "1/999", "1/01"),
    ("fabric_engine_vlan", "4059", "4060"),
    ("fabric_engine_port", "0/1/1", "0/0"),
    ("fabric_engine_vrf", "a" * 16, "a" * 17),
    ("fabric_engine_mlt", "512", "513"),
    ("fabric_engine_account", "a" * 20, "a" * 21),
    ("fabric_engine_syslog_host", "10", "11"),
    ("exos_log_source", "nvram", "all"),
    ("exos_log_severity", "debug-data", "debug"),
    ("fortios_sdwan_member", "512", "513"),
    ("fortios_sdwan_rule", "4000", "4001"),
    ("fortiadc_vdom", "a" * 35, "a" * 36),
    ("fortiadc_interface", "port1", "_port1"),
    ("fortios_interface", "_port1", "speed-test"),
])
def test_slot_boundaries_at_both_checks(kind, accepted, refused):
    assert proxy._valid_typed_inventory_value(accepted, kind)
    assert read_policy._validate_slot(accepted, kind) == accepted
    assert not proxy._valid_typed_inventory_value(refused, kind)
    with pytest.raises(ValueError):
        read_policy._validate_slot(refused, kind)


@pytest.mark.parametrize("platform,query,values,items,command", [
    ("exos", "netlogin_port", {"interface": "1:2"}, {"interfaces": ("1:2",)}, "show netlogin port 1:2"),
    ("fabric_engine", "vlan_summary", {"vlan_id": "4059"}, {}, "show vlan basic 4059"),
    ("ruckus_unleashed", "wlan", {"wlan": "Guest"}, {"wlan_names": ("Guest",)}, "show wlan name Guest"),
    ("fortinet", "extender_modem_status", {"serial": "FX123456789012", "modem": "2"}, {},
     "get extender modem-status FX123456789012 2"),
    ("fortiadc", "tls_handshake_stats", {"virtual_server": "app"}, {"adc_virtual_servers": ("app",)},
     "execute ssl-handshake-n-record-statistics show virtual-server app"),
])
def test_authorized_command(platform, query, values, items, command):
    target = section(platform, query, **items)
    args = dict(platform=platform, query=query, parameters=values)
    proxy.Proxy._authorize_tool("ssh_read", args, device(), target)
    assert read_policy.render_read_query(platform, query, values, items) == (platform, command)


def test_listed_wlan_requires_engine_confirmation_and_invalid_literals_keep_order():
    args = dict(platform="ruckus_unleashed", query="wlan", parameters={"wlan": "Guest"})
    proxy.Proxy._authorize_tool("ssh_read", args, device(), section("ruckus_unleashed", "wlan"))
    with pytest.raises(ValueError, match="wlan is not enrolled"):
        read_policy.render_read_query("ruckus_unleashed", "wlan", args["parameters"], {})
    args = dict(platform="fortinet", query="extender_modem_status", parameters={"modem": "3", "serial": "bad"})
    with pytest.raises(proxy.PolicyScopeError) as caught:
        proxy.Proxy._authorize_tool("ssh_read", args, device(), section("fortios", args["query"]))
    assert caught.value.data == dict(field="literal", parameter="modem", parameters=["modem", "serial"])


@pytest.mark.parametrize("message,field", [("invalid vr selector", "vr"), ("vrf must name one enrolled routing instance", "vrf")])
def test_virtual_router_error_names_the_right_argument(message, field):
    with patch.object(tables, "request", side_effect=ValueError(message)), pytest.raises(proxy.ToolArgumentsError) as caught:
        proxy.Proxy._authorize_tool("switch_read", {"table": "route"}, device(), section("exos"))
    assert caught.value.data == {"field": field, "hint": message}


def test_diagnostics_use_live_slot_rules():
    args = dict(target="edge", recipe="ping", interface="port1", address="192.0.2.9")
    validate = proxy.Proxy._validate_tool_arguments
    assert validate("fortios_diagnostics", args)["interface"] == "port1"
    with pytest.raises(proxy.ToolArgumentsError) as caught:
        validate("fortios_diagnostics", dict(args, interface="speed-test"))
    assert caught.value.data["field"] == "interface"
    assert read_policy._canonical_fortios_interface is proxy._family.slots.canonical_fortios_interface
    assert proxy._SLOT_RULES.patterns["fortiadc_vdom"] is proxy._family.slots.SAFE_FORTIADC_OBJECT_VALUE


@pytest.mark.parametrize("platform,queries,locate,vlan", [
    ("exos", ("vlan_detail", "ports"), 10, 2),
    ("exos", ("vlan_detail",), 10, 1),
    ("cisco_ios", ("interfaces_trunk", "interfaces", "interface_switchport"), 9, 3),
    ("arista_eos", ("interfaces_trunk", "interfaces"), 9, 2),
    ("fortios", (), 7, 2),
])
def test_location_and_vlan_prices(platform, queries, locate, vlan):
    target = section(platform, *queries)
    cost = proxy.Proxy._rate_cost
    assert cost("locate_endpoint", None, target) == locate
    assert cost("locate_endpoint", "fixture-value", target) == locate + 3
    assert cost("switch_read", None, target, dict(table="port_vlan", interface="1")) == vlan


def test_location_context_and_charging_are_atomic_across_targets():
    gate = proxy.Proxy()
    errors = []
    gate._emit = errors.append
    targets = {"a": section("cisco_ios", "mac_table", limit=20), "b": section("cisco_xe", "mac_table", limit=7)}
    vault = SimpleNamespace(credential=lambda _: credential())
    gate._target = lambda alias: (device(alias), targets[alias], vault)
    with patch.object(proxy.time, "monotonic", return_value=100.0):
        raw = gate.request(call(11, "locate_endpoint", targets=["a", "b"], endpoint="192.0.2.9"))
        assert raw is not None
        contexts = json.loads(json.loads(raw)["params"]["arguments"]["auth_context"])
        assert list(contexts) == ["a", "b"]
        for alias, value in contexts.items():
            assert decode(value)["locate_read_limit"] == len(gate.rate_history[alias]) == 7
        assert gate.request(call(12, "locate_endpoint", targets=["a", "b"], endpoint="192.0.2.9")) is None
    assert [len(gate.rate_history[name]) for name in targets] == [7, 7]
    assert errors[0]["error"]["code"] == -32007
    assert errors[0]["error"]["data"] == {"category": "rate_limit", "retry_after_seconds": 60}


def test_location_caps_and_missing_context():
    cost = proxy.Proxy._rate_cost
    assert cost("locate_endpoint", None) == 1
    assert cost("locate_endpoint", "fixture-value", section("fortios", limit=8)) == 8
    target = section("fortios", limit=60, managed_switches=tuple(map(str, range(20))))
    assert cost("locate_endpoint", None, target) == 40
    with pytest.raises(auth.AuthenticationContextError):
        auth.TargetAuth.decode("edge", "")
    with pytest.raises(proxy.PolicyScopeError) as caught:
        proxy.Proxy._authorize_tool("ssh_read", dict(platform="exos", query="version"), device(), section(None))
    assert caught.value.data == {"field": "platform"}


def test_triage_rejection_debits_neither_window():
    gate = proxy.Proxy()
    errors = []
    gate._emit = errors.append
    units = proxy.Proxy._rate_cost("triage_health", None, section("fortios", "system_status"), {})
    target = section("fortios", "system_status", limit=units)
    gate._target = lambda alias: (device(alias), target, SimpleNamespace(credential=lambda _: credential()))
    with patch.object(proxy.time, "monotonic", return_value=100.0):
        assert gate.request(call(21, "triage_health", target="edge")) is not None
        assert gate.request(call(22, "triage_health", target="edge")) is None
    assert errors[0]["error"]["code"] == -32007
    assert list(gate.rate_history["edge"]) == list(gate.triage_history["edge"]) == [100.0] * units


def test_snapshot_alias_depends_on_the_platform_and_argument():
    validate = proxy.Proxy._validate_tool_arguments
    args = dict(target="edge", platform="cisco_ios", base_snapshot="baseline", other_snapshot="cfg_" + "a" * 32)
    assert validate("config_diff", args)["base_snapshot"] == "baseline"
    with pytest.raises(proxy.ToolArgumentsError) as caught:
        validate("config_diff", dict(args, platform="ruckus_unleashed"))
    assert caught.value.data["field"] == "base_snapshot"
    with pytest.raises(proxy.ToolArgumentsError) as caught:
        validate("config_diff", dict(args, other_snapshot="baseline"))
    assert caught.value.data["field"] == "other_snapshot"


@pytest.mark.parametrize("table,filters,first", [
    ("optics_port", {"interface": "1"}, "exos"),
    ("mac_entry", {"interface": "Ethernet1"}, "arista_eos"),
    ("neighbor_l3", {"vrf": "blue"}, "cisco_nxos"),
    ("vlan", {}, "cisco_ios"),
])
def test_preselection_order_before_target_authorization(table, filters, first):
    with patch.object(tables, "request") as request:
        proxy.Proxy._validate_role_arguments("switch_read", dict(table=table, **filters), None)
    assert [record.args[0] for record in request.call_args_list] == [first]


def test_unknown_platform_and_invalid_vlan_stop_before_vault_access():
    gate = proxy.Proxy()
    errors = []
    gate._emit = errors.append
    gate._switch_read_profile = lambda alias: None
    gate._target = Mock(side_effect=AssertionError("unexpected target access"))
    assert gate.request(call(31, "ssh_read", target="edge", platform="unknown", query="version")) is None
    assert gate.request(call(32, "switch_read", target="edge", table="vlan", vlan_id="4095", ip="bad")) is None
    assert [(row["id"], row["error"]["code"], row["error"]["data"]["field"]) for row in errors] == [
        (31, -32602, "platform"), (32, -32602, "vlan_id")]
    assert not gate.pending and not gate.rate_history and not gate.triage_history
