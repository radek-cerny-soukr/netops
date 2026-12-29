"""Cisco normalized reads through native layers."""

from contextlib import nullcontext
import inspect
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import registry
from netops_core.api import Family


def isolated(source, *args):
    subprocess.run([sys.executable, "-B", "-c", source, *args], check=True, timeout=120)


def test_isolated_layers_and_table_services():
    isolated(r'''
import sys
from importlib.util import find_spec
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, call

from netops_core import plugins, registry
from netops_core.api import Family

hfam = registry.layer(Family.CISCO, "read.hfam")
routes = registry.layer(Family.CISCO, "read.route_ipv6")
fallback = registry.layer(Family.CISCO, "read.route_fallback")
assert registry._package(Family.CISCO) is sys.modules["netops_core.plugins.cs"]
assert "PACKAGES" not in vars(plugins)
assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
assert all(name.startswith("netops_core.plugins.cs") for name in sys.modules if name.startswith("netops_core.plugins."))

host = SimpleNamespace(IOS_FORWARDING_PROFILES=frozenset({"cisco_ios", "cisco_xe"}),
                       port=Mock(return_value="Gi1"), record=Mock(return_value={"port": "Gi1"}))
hfam.bind_tables(host)
assert hfam.tables_families__IOS is host.IOS_FORWARDING_PROFILES
steps = object()
engine = Mock()
hfam.bind_engine(steps, family=engine.family, family_step=engine.family_step, table_step=engine.table_step,
                 normalized_query=engine.normalized_query, join_early=engine.join_early, join_late=engine.join_late,
                 narrow=engine.narrow)
assert hfam.engine_tables___role_steps() is steps
request, result, read = object(), object(), object()
hfam.engine_tables___family("cisco_ios")
hfam.engine_tables___family_step("cisco_ios", "raw_text")
hfam.engine_tables___table_step("join_late", host, request, result, read)
hfam.engine_tables__normalized_query(request, "cisco_ios", "route_table", "route", {})
hfam.engine_tables___table_join_early(host, request, result, read)
hfam.engine_tables___table_join_late(host, request, result, read)
hfam.engine_tables___table_narrow(host, request, result)
assert engine.mock_calls == [
    call.family("cisco_ios"), call.family_step("cisco_ios", "raw_text"),
    call.table_step("join_late", host, request, result, read),
    call.normalized_query(request, "cisco_ios", "route_table", "route", {}),
    call.join_early(host, request, result, read), call.join_late(host, request, result, read),
    call.narrow(host, request, result)]

expected = """
engine_tables___family
engine_tables___family_step
engine_tables___role_steps
engine_tables___table_join_early
engine_tables___table_join_late
engine_tables___table_narrow
engine_tables___table_step
engine_tables__normalized_query
normalization__IDENTITY_PROFILES
normalization__IOS_REFUSAL_HINT
normalization___CISCO_RO_REFUSAL
normalization___IOS_BGP_SUMMARY
normalization___IOS_INVALID_INPUT
normalization___IOS_REFUSED_OR_ABSENT
normalization___IOS_RO_REFUSAL
normalization___IOS_TACACS_DENIED
normalization___NXOS_FEATURE_READS
normalization___cisco_not_configured
normalization___nxos_sku
normalization__confirmed_not_configured
normalization__output_status
normalization__parse_identity
normalization__permission_refused
normalization__refusal_hint
normalization__states_not_configured
normalization__template_refused
registry__CONFIGURATION_PLATFORMS
tables_families__DHCP_REFUSAL
tables_families__IOS
tables_families__OtherFamilies__address_family_served
tables_families__OtherFamilies__early_answer
tables_families__OtherFamilies__enabled_request
tables_families__OtherFamilies__forwarding
tables_families__OtherFamilies__forwarding_filter
tables_families__OtherFamilies__forwarding_request
tables_families__OtherFamilies__incomplete
tables_families__OtherFamilies__local_request
tables_families__OtherFamilies__missing
tables_families__OtherFamilies__optional
tables_families__OtherFamilies__parse_state
tables_families__OtherFamilies__partial_rows
tables_families__OtherFamilies__port_tables
tables_families__OtherFamilies__result_mid
tables_families__OtherFamilies__routing_query
tables_families__OtherFamilies__rows_fixup
tables_families__OtherFamilies__scope_checks
tables_families__OtherFamilies__table_request
tables_families__OtherFamilies__vrf_applies
tables_families__VRF_REFUSAL
""".split()
assert len(set(expected)) == 49
for name in expected:
    assert getattr(hfam, name) is not None, name

routes.bind(lambda: host)
text = "IPv6 Routing Table - blue - 1 entry\nC 2001:db8::/64 [0/0]\n via Gi1, directly connected"
assert routes.route_ipv6__ios_table("route", text) == ([{"port": "Gi1"}], [])
host.port.assert_called_once_with("Gi1")
host.record.assert_called_once_with("route", prefix="2001:db8::/64", protocol="connected", vrf="blue",
                                    preference=0, metric=0, next_hop=None, interface="Gi1")
assert routes.route_ipv6___ios_port("Se0/1") == "Se0/1"
assert routes.route_ipv6___ios_port("GigabitEthernet1") == "Gi1"
host.port.assert_called_with("GigabitEthernet1")

# In a checkout without the companion modules only their services are supplied.
def dependency(name):
    if find_spec(name) is None:
        sys.modules[name] = ModuleType(name)
        return sys.modules[name]
    return __import__(name, fromlist=["*"])

# The shared NX-OS parser checks for missing paths. Both inputs contain only
# recognized headers and prefixes, so the scanner should emit no path rows.
def scan(text, handle, *, record_lines):
    for line in text.splitlines():
        assert handle(line, line.strip()) == []
    return [], []

tables = registry.layer(Family.CISCO, "read.tables")
tables.register_parsers(SimpleNamespace(BINDINGS={}, PARSERS={}, scan=scan))
tables.tables__route_nxos = Mock(wraps=tables.tables__route_nxos)
heading = 'IPv6 Routing Table for VRF "blue"'
assert routes.route_ipv6__nxos("route", heading) == ([], [])
tables.tables__route_nxos.assert_called_once_with(heading)
prefix = "2001:db8::/64, ubest/mbest: 1/0"
incomplete = heading + "\n" + prefix
assert routes.route_ipv6__nxos("route", incomplete) == ([], [{"line": 2, "text": prefix}])
assert tables.tables__route_nxos.call_args_list == [call(heading), call(incomplete)]

identity = dependency("netops_core.plugins.cs.identity.cisco_identity")
identity.is_ios_xe = Mock(return_value=True)
output = "Cisco IOS XE Software, Version 17"
assert hfam.normalization__parse_identity("cisco_xe", output)["os_version"] == "17"
identity.is_ios_xe.assert_called_once_with(output)
initial = {"status": "ok"}
assert fallback.lookup(initial, "192.0.2.1", lambda: 1 / 0) is initial
assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
assert all(name.startswith("netops_core.plugins.cs") for name in sys.modules if name.startswith("netops_core.plugins."))
''')


@pytest.mark.parametrize("first", [pytest.param("direct", id="old"), pytest.param("registry", id="new")])
def test_fallback_is_the_same_module_in_both_orders(first):
    isolated("""
from importlib import import_module
import sys
from unittest.mock import patch
from netops_core import registry
from netops_core.api import Family

def direct():
    return import_module("netops_core.plugins.cs.read.route_fallback")

def registered():
    return registry.layer(Family.CISCO, "read.route_fallback")

a, b = (direct, registered) if sys.argv[1] == "direct" else (registered, direct)
first = a()
lookup = first.lookup
with patch.object(first, "lookup", object()):
    assert first is b()
    assert first.lookup is b().lookup
assert b().lookup is lookup
with patch.object(b(), "lookup", object()):
    assert a().lookup is b().lookup
assert registry._package(Family.CISCO) is sys.modules["netops_core.plugins.cs"]
""", first)


def watch(monkeypatch, log, module, name, label):
    original = getattr(module, name)

    def invoke(*args, **kwargs):
        log.append(label)
        return original(*args, **kwargs)

    monkeypatch.setattr(module, name, invoke)


def test_request_and_parse_order(monkeypatch):
    from netops_helper import tables, tables_families as role

    cs = registry.layer(Family.CISCO, "read.hfam")
    hooks = role.OtherFamilies()
    s = tables.services()
    assert cs.tables_families__IOS is tables.IOS_FORWARDING_PROFILES
    events = []
    for module, name, label in (
        (role._ju, "address_family_served", "ju"), (role._ar, "address_family_served", "ar"),
        (cs, "tables_families__OtherFamilies__address_family_served", "ios"),
        (role._extreme, "address_family_served", "xt"), (cs, "nxos_address_family_served", "nx"),
        (cs, "tables_families__OtherFamilies__parse_state", "operational"), (role._extreme, "parse_state", "xt"),
        (cs, "ios_parse_state", "ios"), (cs, "scoped_parse_state", "scope"),
        (role._ar, "parse_state", "ar"), (cs, "optics_state", "optics"),
        (cs, "tables_families__OtherFamilies__scope_checks", "vrf"),
        (role._extreme, "scope_checks", "xt"), (cs, "interface_scope", "interface"),
    ):
        watch(monkeypatch, events, module, name, label)
    ask = SimpleNamespace(profile="cisco_ios", table="neighbor_l3", address_family="ipv6")
    assert hooks.address_family_served(ask)
    assert events == ["ju", "ar", "ios"]
    events.clear()
    ask.profile = "cisco_nxos"
    assert hooks.address_family_served(ask)
    assert events == ["ju", "ar", "ios", "xt", "nx"]
    events.clear()
    ctx = SimpleNamespace(profile=ask.profile, table="route", query="ipv6_route_lookup", text="", rc=0,
                          facts={}, entry=SimpleNamespace(empty_allowed=True), state="empty",
                          command=None, rows=[], filters=None, unknown=[])
    hooks.parse_state(s, ctx)
    assert events == ["operational", "xt", "ios", "scope", "ar", "optics"]
    assert ctx.state == "unparsed" and not ctx.facts["blank_lookup"]
    events.clear()
    ctx.table, ctx.query = "neighbor_l3", "arp_lookup_vrf"
    ctx.state, ctx.command = "ok", "show ip arp 192.0.2.1 vrf blue"
    ctx.rows = [{"vrf": "green", "ip": "192.0.2.1"}]
    hooks.scope_checks(s, ctx)
    assert events == ["vrf", "xt", "interface"]
    assert ctx.state == "unparsed"
    assert ctx.unknown == [{"line": 1, "text": "NX-OS response identifies a different VRF"}]


def test_selectors_and_forwarding():
    from netops_helper.tables_families import OtherFamilies

    hooks = OtherFamilies()
    ask = SimpleNamespace(profile="cisco_nxos", table="neighbor_l3", ip="2001:db8::1", vrf="blue",
                          address_family="ipv6", interface=None, enabled_queries={"ipv6_neighbor_lookup_vrf"})
    filters = {"ip": ask.ip}
    service = Mock()
    assert hooks.enabled_request(service, ask, None, filters, True) == (
        "ipv6_neighbor_lookup_vrf", {"vrf": "blue", "address": ask.ip}, filters)
    ask.enabled_queries.clear()
    assert hooks.enabled_request(service, ask, None, filters, True) is None
    ask.profile = "cisco_xe"
    hooks.forwarding_request(service, ask, filters, True)
    service.ios_forwarding_request.assert_called_once_with(
        ask.table, filters, None, "blue", "ipv6", True, ask.enabled_queries)


def test_status_precedence_and_shared_refusals(monkeypatch):
    from netops_helper import normalization as role

    cs = registry.layer(Family.CISCO, "read.hfam")
    ar = registry.layer(Family.ARISTA, "read.hport")
    ju = registry.layer(Family.JUNIPER, "read.hport")
    assert role._CISCO_RO_REFUSAL is cs.normalization___CISCO_RO_REFUSAL
    log = []
    for module, name, label in (
        (ar, "output_status", "ar"), (cs, "invalid_input", "ios"), (cs, "snmp_disabled", "snmp"),
        (ju, "output_status", "ju"), (cs, "normalization__output_status", "nx"),
    ):
        watch(monkeypatch, log, module, name, label)
    assert role.output_status("% Invalid input", profile="cisco_xe") == "permission_denied"
    assert log == ["ar", "ios"]
    log.clear()
    assert role.output_status("%SNMP agent not enabled", profile="cisco_ios", command="show snmp") == "not_applicable"
    assert log == ["ar", "ios", "snmp"]
    log.clear()
    assert role.output_status("ERROR: No neighbour information Cmd exec error.", rc=244,
                              profile="cisco_nxos", command="show lldp neighbors interface Eth1") == "empty"
    assert log == ["ar", "ios", "snmp", "ju", "nx"]
    refused = Mock(return_value=True)
    monkeypatch.setattr(ar, "permission_refused", refused)
    assert not role.permission_refused("cisco_nxos", "ok")
    refused.assert_not_called()
    assert role.permission_refused("arista_eos", "error")
    refused.assert_called_once_with("arista_eos", "error", _CISCO_RO_REFUSAL=role._CISCO_RO_REFUSAL)


def test_engine_steps_keep_arguments_and_order(monkeypatch):
    from netops_helper import engine, engine_tables as role, tables

    cs = registry.layer(Family.CISCO, "read.hfam")
    family = role._family("cisco_nxos")
    assert cs.engine_tables__normalized_query is engine.normalized_query
    assert cs.engine_tables___role_steps() is family
    assert cs.engine_tables___family_step("cisco_ios", "join_early") is None
    auth, services, result, read = object(), object(), object(), object()
    ask = SimpleNamespace(profile="cisco_nxos")
    steps = Mock()
    for name in ("join_early", "join_late", "narrow", "mark_scope", "raw_text", "row_filters", "firmware"):
        monkeypatch.setattr(family, name, getattr(steps, name))
        getattr(steps, name).return_value = None
    role._table_join_early(services, ask, result, read)
    role._table_join_late(services, ask, result, read)
    role._table_narrow(services, ask, result)
    assert steps.mock_calls == [call.join_early(engine, services, ask, result, read),
                                call.join_late(engine, services, ask, result, read),
                                call.narrow(engine, services, ask, result)]
    steps.reset_mock()
    monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: (ask.profile, "show ip route", None))
    monkeypatch.setattr(engine, "_scope_capture", lambda commands: nullcontext({}))
    monkeypatch.setattr(engine, "_membership_commands", lambda *args: ())
    monkeypatch.setattr(engine, "_verified_read", lambda *args: (0, "data"))
    monkeypatch.setattr(engine, "_redact_output", lambda output, auth: output)
    monkeypatch.setattr(engine, "_fortiswitch_configuration_output", lambda *args, **kwargs: args[3])
    monkeypatch.setattr(engine, "_cli_refused", lambda *args: False)
    monkeypatch.setattr(engine, "_vdom_scoped_table", lambda auth, answer, *args: answer)
    monkeypatch.setattr(tables, "parse", steps.parse)
    steps.parse.return_value = {"status": "ok"}
    assert inspect.unwrap(role.normalized_query)(auth, ask.profile, "route_table", "route") == {"status": "ok"}
    p = steps.mark_scope.call_args.args[1]
    assert p.auth is auth and p.tables is tables
    assert steps.mock_calls == [
        call.mark_scope(engine, p), call.raw_text(engine, p), call.row_filters(engine, p),
        call.parse(ask.profile, "route", "route_table", "data", rc=0, status="ok", command="show ip route",
                   refused=False, filters=None, identity=None),
        call.firmware(engine, p)]
