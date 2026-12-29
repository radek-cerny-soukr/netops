"""Exercise the role bindings through Core, using the existing Helper policy corpus."""

from contextlib import nullcontext
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sys
from types import MappingProxyType, SimpleNamespace

import pytest

from netops_core import registry
from netops_core.api import CapabilityKind, Family, MissingOperation, PluginResources
from netops_core.domain import Operation, Role
from netops_core.read.query import slot_contract
from netops_core.plugins import ru
from netops_core.plugins.ru.identity.ruckus_zoneflex import Identity
from netops_core.plugins.ru.read import wifi_parse_ruckus as wifi_parse, zoneflex_reads
from netops_core.plugins.ru.read.bindings import ParseUnleashed, ParseZoneFlex
from netops_core.plugins.ru.read.query_catalog import catalog_ruckus_zoneflex as ruckus_zoneflex
from netops_helper import engine, plugin_host, read_policy, read_visibility, tables
from netops_helper.overview import model
from netops_helper.proxy import Proxy
from netops_helper.query_catalog import READ_QUERIES
from conftest import _target
from test_policy_parity import REPRESENTATIVE_SLOT_VALUES, unchecked_section


CISCO = ("cisco_ios", "cisco_xe", "cisco_nxos")
LINUX_VERSION = Operation(Role.HELPER, "linux", "kernel")
# The systems already native before Cisco, with their query catalogue.
MIGRATED = ("arista_eos", "juniper_junos", "juniper_junos_els")
NATIVE = {name: name for name in ("exos", "fabric_engine", "linux", "ruckus_unleashed", "ruckus_zoneflex", *MIGRATED)}


@pytest.fixture(scope="module")
def view():
    return plugin_host.registry()


def invoke(view, op, request, **resources):
    with view.pin(op, nullcontext(PluginResources("target", **resources))) as call:
        return call(request)


def observed(run, function, *names):
    """Observe one real call of the function inside run() without replacing the implementation."""
    calls = []

    def observe(frame, event, value):
        if event == "return" and frame.f_code is function.__code__:
            # A copy too: a caller may add its own fields to the result it got.
            calls.append((tuple(frame.f_locals[name] for name in names), value, deepcopy(value)))

    previous = sys.getprofile()
    sys.setprofile(observe)
    try:
        actual = run()
    finally:
        sys.setprofile(previous)
    (arguments, returned, unchanged), = calls
    return actual, returned, unchanged, arguments


def invoke_observed(view, op, request, function, *names, **resources):
    """One real call of the function behind a binding, which returns its result unchanged."""
    actual, returned, unchanged, arguments = observed(lambda: invoke(view, op, request, **resources), function, *names)
    assert actual is returned and actual == unchanged
    return actual, arguments


def test_exact_helper_bindings_and_order(view):
    expected = [(Operation(Role.HELPER, os, name), "default")
                for os in CISCO for name in ("disclosure", *READ_QUERIES[os])]
    systems = {key.os for key, _ in expected}
    actual = [(op, cap.variant.name) for op, caps in view.operations.items()
              if op.os in systems for cap in caps if callable(cap.handler)]
    assert actual == expected
    native = [op for op in view.operations if op.os in NATIVE]
    cisco = next(plugin for plugin in view.plugins if plugin.id is Family.CISCO)
    assert expected == [(Operation(Role.HELPER, system.name, cap.operation), cap.variant.name)
                        for system in cisco.systems for cap in system.capabilities if cap.role is Role.HELPER]
    assert len(native) == 226 + 19 + 36 + 333
    assert len(actual) == 506 and len(actual) + len(native) == 1108 + 12
    for os, profile in NATIVE.items():
        assert [op.name for op in native if op.os == os] == ["disclosure", *READ_QUERIES[profile]]
        for name, entry in READ_QUERIES[profile].items():
            op = Operation(Role.HELPER, os, name)
            assert view.select(op).slots == tuple(entry.slots)
            assert invoke(view, op, None) is entry
            assert invoke(view, op, plugin_host.Slots()) == slot_contract(entry)
    # Native: the handler renders nothing, the role renders the same query from the same catalogue.
    assert invoke(view, LINUX_VERSION, None).command == "uname -a"
    assert read_policy.render_read_query("linux", LINUX_VERSION.name, None, {}) == ("linux", "uname -a")
    with pytest.raises(TypeError):
        invoke(view, LINUX_VERSION, plugin_host.Render(None, {}))
    with pytest.raises(MissingOperation):
        view.select(Operation(Role.HELPER, "linux", "version"))


def result(function, *args):
    try:
        return function(*args)
    except ValueError as error:
        return type(error), error.args


def query_service(op, request):
    return plugin_host.plugin_call(op.name, op.os, request)


def test_every_query_matches_slots_rendering_errors_and_costs(view):
    for op, (cap,) in view.operations.items():
        profile = view.systems[op.os].role_keys.helper
        if cap.kind != CapabilityKind.QUERY or op.os not in (*CISCO, *MIGRATED):
            continue
        query = READ_QUERIES[profile][op.name]
        assert cap.slots == tuple(query.slots)
        assert invoke(view, op, plugin_host.Slots()) == slot_contract(query)
        parameters, inventory = {}, {}
        for name, slot in query.slots.items():
            value = REPRESENTATIVE_SLOT_VALUES[slot.kind]
            if op.name == "log_history" and name == "end":
                value = "2026-11-18T01:00:00"
            if op.name == "log_history" and name == "end_time":
                value = "13:00:00"
            parameters[name] = value
            if slot.inventory not in (None, "literal"):
                inventory.setdefault(slot.inventory, []).append(value)
        enrolled = {key: tuple(values) for key, values in inventory.items()}
        expected = read_policy.render_read_query(profile, op.name, parameters, enrolled)
        assert query_service(op, plugin_host.Render(parameters, enrolled)) == expected
        for args, items in (({"extra": "x"}, enrolled), ({}, enrolled), (parameters, {})):
            assert result(query_service, op, plugin_host.Render(args, items)) == result(
                read_policy.render_read_query, profile, op.name, args, items), op
        assert result(query_service, op, plugin_host.OverviewCost(parameters, enrolled)) == result(
            read_policy.overview_read_cost, profile, op.name, parameters, enrolled), op
        for offset in (0, 100):
            args = {"target": "target", "platform": profile, "query": op.name,
                    "parameters": parameters, "offset": offset}
            assert query_service(op, plugin_host.RateCost(args, None)) == Proxy._rate_cost("ssh_read", None, None, args)


@pytest.mark.parametrize("system", ["exos", "cisco_ios"])
def test_rate_cost_forwards_original_arguments(view, system):
    if system == "exos":
        scope = model.Scope("exos", ("interface_transceiver",), {"interfaces": ("13",)})
        spec = next(item for item in plugin_host.xt_layer("read.overview.overview_exos").plan(scope)
                    if item.query == "interface_transceiver")
        query, parameters = spec.query, dict(spec.parameters)
        section = unchecked_section(scope.platform, query, scope.read_inventory)
    else:
        query, parameters = "route_lookup", {"address": "192.0.2.20"}
        section = unchecked_section(system, query, {"addresses": ("192.0.2.20",)})
    assert parameters
    op = Operation(Role.HELPER, system, query)
    arguments = {"target": "target", "platform": section.catalog_platform(), "query": query,
                 "parameters": parameters, "max_bytes": 4096}
    rest_token = "placeholder"
    expected = Proxy._rate_cost("ssh_read", rest_token, section, arguments)
    request = plugin_host.RateCost(arguments=arguments, rest_token=rest_token, section=section)
    if system == "exos":
        assert invoke(view, op, None) is READ_QUERIES[section.catalog_platform()][query]
        assert invoke(view, op, plugin_host.Slots()) == slot_contract(READ_QUERIES[section.catalog_platform()][query])
        # Native: the handler takes no rate cost request; the proxy prices the read itself with the original
        # arguments (the same 1 the adapter returned before the family became native).
        with pytest.raises(TypeError):
            invoke(view, op, request)
        assert expected == 1
        return
    actual, returned, unchanged, (tool, token, bound_section, args) = observed(
        lambda: query_service(op, request), Proxy._rate_cost, "tool", "rest_token", "section", "args")
    assert actual is returned and actual == unchanged
    assert actual == expected
    # Current ssh_read prices can coincide even when arguments were dropped.
    assert tool == "ssh_read" and token is rest_token and bound_section is section and args is arguments


@pytest.mark.parametrize("field, value", [("platform", "cisco_xe"), ("query", "interface_details")])
def test_rate_cost_rejects_mismatched_binding(field, value):
    op = Operation(Role.HELPER, "cisco_ios", "route_lookup")
    arguments = {"platform": "cisco_ios", "query": op.name, field: value}
    with pytest.raises(ValueError):
        query_service(op, plugin_host.RateCost(arguments, None))


@pytest.mark.parametrize("os, table, filename", [
    ("cisco_ios", "bgp_peer", "docs/cisco_ios/bgp_summary.txt"),
    ("arista_eos", "lag", "docs/arista_eos/lag_summary.txt"),
    ("juniper_junos_els", "mac_entry", "docs/juniper_junos_els/mac_table.txt"),
])
def test_one_table_call_preserves_the_whole_envelope(os, table, filename):
    text = (Path(__file__).parent / "fixtures" / filename).read_text()
    query = tables.BINDINGS[os][table]
    op = Operation(Role.HELPER, os, query)
    for output, options in ((text, {}), (text + "\nNEW UNRECOGNIZED OUTPUT\n", {}),
                            (text, {"status": "truncated"}), ("", {"rc": 1, "refused": True})):
        expected = tables.parse(os, table, query, output, **options)
        request = plugin_host.ParseTable(table, output, **options)
        actual, returned, unchanged, _ = observed(lambda: query_service(op, request), tables.parse)
        assert actual is returned and actual == unchanged
        assert actual == {**expected, "captured_at": actual["captured_at"]}
        if options or output != text:
            assert not actual["coverage"]["complete"]
        elif os == "juniper_junos_els":
            # The MAC table has names only. Numeric tags require a separate VLAN read.
            assert "vlan_id" in actual["coverage"]["missing_fields"]
            assert not actual["coverage"]["complete"]
        else:
            assert actual["coverage"]["complete"]


IDENTITY = "Linux host01 6.8.0-1-generic #1 SMP x86_64 GNU/Linux\n"
# The whole results of three native parsers, kept apart from the code that produces them.
EXPECTED = json.loads((Path(__file__).parent / "fixtures" / "native_parsers.json").read_text())


@pytest.mark.parametrize("change", ["", "\nNEW UNRECOGNIZED OUTPUT\n", None])
def test_linux_table_through_the_engine_keeps_the_whole_envelope(view, monkeypatch, change):
    text = (Path(__file__).parent / "fixtures/real/linux-links-routes-20261125/ns-ip-brief-link.txt").read_text()
    query = tables.BINDINGS["linux"]["interface"]
    # The handler takes no table request, the role parses the output it read itself.
    with pytest.raises(TypeError):
        invoke(view, Operation(Role.HELPER, "linux", query), plugin_host.ParseTable("interface", text))
    answer = (1, "") if change is None else (0, text + change)
    monkeypatch.setattr(engine, "read_from_device",
                        lambda auth, profile, command: (0, IDENTITY) if command == "uname -a" else answer)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    result, _, parsed, call = observed(lambda: engine.switch_read(_target("linux", query), "interface"), tables.parse,
                                    "profile", "table", "query", "text", "rc")
    assert call == ("linux", "interface", query, answer[1], answer[0])
    expected = EXPECTED["linux"][str(change)]
    assert "captured_at" in parsed
    assert {key: value for key, value in parsed.items() if key != "captured_at"} == expected
    assert result["records"] == expected["records"] and result["status"] == expected["status"]
    assert result["unparsed"] == expected["unparsed"]


# The engine never asks for these two with such an output, so the table parser is called itself.
@pytest.mark.parametrize("case, options", [("truncated", {"status": "truncated"}), ("refused", {"rc": 1, "refused": True})])
def test_linux_table_of_an_incomplete_read_keeps_the_whole_envelope(case, options):
    path = Path(__file__).parent / "fixtures/real/linux-links-routes-20261125/ns-ip-brief-link.txt"
    text = path.read_text() if case == "truncated" else ""
    parsed = tables.parse("linux", "interface", tables.BINDINGS["linux"]["interface"], text, **options)
    assert "captured_at" in parsed
    assert {key: value for key, value in parsed.items() if key != "captured_at"} == EXPECTED["linux"][case]
    assert not parsed["coverage"]["complete"]


def test_unleashed_public_parser_and_identity(view):
    fixtures = Path(__file__).parent / "fixtures" / "ruckus_wireless_inventory"
    op = Operation(Role.HELPER, "ruckus_unleashed", "access_points")
    text = (fixtures / "show_ap_all.out").read_text().split("\n", 1)[1]
    expected = wifi_parse.summarize_ruckus(op.name, text)
    assert expected["records"] and not expected["incomplete"]
    actual, _ = invoke_observed(view, op, ParseUnleashed(text), wifi_parse.summarize_ruckus)
    assert actual == expected == EXPECTED["ruckus_unleashed"]
    op = Operation(Role.HELPER, "ruckus_unleashed", "system_info")
    text = (fixtures / "show_sysinfo.out").read_text().split("\n", 1)[1]
    assert invoke(view, op, ParseUnleashed(text)) == wifi_parse.ruckus_identity(text)


def test_zoneflex_parser_through_its_binding(view):
    core = Path(__file__).parents[2] / "netops-core/tests/fixtures/ruckus-zoneflex/pty.json"
    frames = json.loads(core.read_text())["commands"]
    issues, calls = [], []

    def read(command):
        calls.append(command)
        # The answer without the echoed command and the closing prompt.
        return frames[command].partition("\n")[2].partition("\nOK\n")[0]

    op = Operation(Role.HELPER, "ruckus_zoneflex", "ethernet_info")
    services = SimpleNamespace(host=plugin_host.host())
    rows, _ = invoke_observed(view, op, ParseZoneFlex(issues, read), zoneflex_reads._ethernet, services=services)
    assert {"rows": rows, "issues": issues, "calls": calls} == EXPECTED["ruckus_zoneflex"]


def test_special_parsers(view):
    op = Operation(Role.HELPER, "fabric_engine", "version")
    assert invoke(view, op, None) is READ_QUERIES["fabric_engine"]["version"]
    with pytest.raises(TypeError):
        invoke(view, op, plugin_host.ParseTable("version", ""))
    op = Operation(Role.HELPER, "ruckus_unleashed", "access_points")
    assert READ_QUERIES[op.os][op.name].empty_allowed
    empty = invoke(view, op, ParseUnleashed(""))
    assert empty == wifi_parse.summarize_ruckus(op.name, "")
    assert not empty["records"] and not empty["incomplete"]
    op = Operation(Role.HELPER, "ruckus_zoneflex", "system_info")
    identity = Identity("AP", "1.0", None)
    calls, issues = [], []
    actual = invoke(view, op, ParseZoneFlex(issues, calls.append), device=identity)
    assert calls == [ruckus_zoneflex.UPTIME, ruckus_zoneflex.DEVICE_NAME]
    assert issues == calls and actual["model"] == identity.model
    op = Operation(Role.HELPER, "ruckus_zoneflex", "syslog")
    calls.clear()
    services = SimpleNamespace(host=plugin_host.host())
    rows = invoke(view, op, ParseZoneFlex([], calls.append), services=services)
    assert calls == [READ_QUERIES[op.os][op.name].command] and rows == []


@pytest.mark.parametrize("parsers, key", [
    (zoneflex_reads.PARSERS, "syslog"),
    (wifi_parse.RUCKUS_PARSERS, "clients"),
    (tables.PARSERS, "exos"),
])
def test_missing_parser_stops_startup(monkeypatch, parsers, key):
    monkeypatch.delitem(parsers, key)
    if key == "exos":
        op = Operation(Role.HELPER, "exos", "mac_table")
        view = plugin_host.registry.__wrapped__()
        assert invoke(view, op, None) is READ_QUERIES[key][op.name]
        with pytest.raises(TypeError):
            invoke(view, op, plugin_host.ParseTable("mac_entry", ""))
        return
    # The declarations are built once per process, so a missing Ruckus parser stops a fresh one.
    with pytest.raises(ValueError, match=key):
        ru.declaration(Role.HELPER)


def test_table_entry_is_bound_at_startup(view):
    op = Operation(Role.HELPER, "exos", "mac_table")
    assert invoke(view, op, None) is READ_QUERIES["exos"][op.name]
    with pytest.raises(TypeError):
        invoke(view, op, plugin_host.ParseTable("mac_entry", "", status="truncated"))
    op = Operation(Role.HELPER, "cisco_ios", "mac_table")
    request = plugin_host.ParseTable("mac_entry", "", status="truncated")
    # The native handler binds only the catalogue entry. The host supplies the parser.
    with pytest.raises(TypeError):
        invoke(view, op, request)
    result = query_service(op, request)
    assert result["profile"] == "cisco_ios" and result["status"] == "truncated"
    with pytest.raises(TypeError):
        invoke(view, op, ParseUnleashed(""))


def test_missing_projection_stops_startup(monkeypatch):
    monkeypatch.setattr(read_visibility, "project", None)
    with pytest.raises(ValueError, match="disclosure"):
        plugin_host.registry.__wrapped__()


def test_disclosure_requires_a_binding_at_start_and_at_use(view):
    for op, (cap,) in view.operations.items():
        profile = view.systems[op.os].role_keys.helper
        if cap.kind == CapabilityKind.DISCLOSURE and (op.os in CISCO or op.os in NATIVE):
            request = plugin_host.Disclosure("unknown", "unclassified text")
            projection = invoke(view, op, request)
            assert projection == read_visibility.project(profile, request.query, request.text)
            assert request.text not in projection.text
    cisco = next(plugin for plugin in view.plugins if plugin.id is Family.CISCO)
    system = next(system for system in cisco.systems if system.name == "cisco_ios")
    caps = tuple(replace(cap, handler=None) if cap.operation == "disclosure" else cap for cap in system.capabilities)
    with pytest.raises(ValueError, match="native capabilities require a handler"):
        replace(cisco, systems=(replace(system, capabilities=caps),))
    extra = Operation(Role.HELPER, "exos", "extra")
    handler = view.select(Operation(Role.HELPER, system.name, "disclosure")).handler
    with pytest.raises(ValueError, match="unexpected"):
        registry.Registry(Role.HELPER, {(extra, "default"): handler})
    op = Operation(Role.HELPER, "exos", "disclosure")
    broken = plugin_host.registry.__wrapped__()
    operations = {**broken.operations, op: (replace(broken.select(op), handler=None),)}
    object.__setattr__(broken, "operations", MappingProxyType(operations))
    with pytest.raises(MissingOperation) as error:
        invoke(broken, op, plugin_host.Disclosure("unknown", "withheld"))
    assert "withheld" not in str(error.value)
