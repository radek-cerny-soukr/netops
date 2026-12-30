"""Helper services shared by the native catalogue and the configuration readers."""

import json
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from unittest.mock import Mock

import pytest

from netops_core import api
from netops_core.disclosure_strict.projection import Projection
from netops_core.domain import Operation, Role
from netops_core.host import operation_context
from netops_core.registry import Registry
from netops_helper import auth, engine, plugin_host, proxy_sanitize, read_policy, read_visibility, tables
from netops_helper.proxy import Proxy
from netops_helper.query_catalog import READ_QUERIES, slot_contract


@pytest.mark.parametrize("profile", ["arista_eos", "juniper_junos", "juniper_junos_els"])
def test_engine_masks_credentials_across_chunks(profile):
    fixtures = Path(__file__).parent / "fixtures" / "real"
    if profile == "arista_eos":
        text = (fixtures / "arista_eos/eos_config_ceos_4.36.1F/running.out").read_text()
        assert text.endswith("end\n")
        text = text.removesuffix("end\n") + "username probe privilege 15 secret sha512 $6$salt$CANARY\nend\n"
        marker, visible = "CANARY", "! Command: show running-config"
    else:
        text = (fixtures / "juniper_junos_els/junos_config_vjunosswitch_26.2R1.7/config_display_set_admin.out").read_text()
        marker, visible = "SECRET-HASH-SENTINEL", "set version"
    capture = engine._ios_family_redactor(profile)((), "all")
    try:
        split = text.index(marker) + 2
        capture.feed(text[:split].encode())
        capture.feed(text[split:].encode())
        content, _, _ = capture.finish()
        output = content.page(0, content.total)[0]
        assert visible in output and marker not in output and capture.MARKER in output
    finally:
        capture.close()


def test_proxy_recognizes_junos_block():
    text = "snmp {\n    community CANARY { authorization read-only; }\n}"
    assert proxy_sanitize._contains_snmp(text)
    assert "CANARY" not in proxy_sanitize.sanitize_text(text)


def test_log_summary_uses_helper_severities_and_skips_helper_notes():
    rules = plugin_host.family_layer("arista_eos", "read.hdiag")
    text = "Jan 01 10:11:12 leaf Proc: %LINK-4-DOWN: test\n[netops-helper: note]\n"
    result = rules.eos_health_payload("log_messages_last", text, "ok", 0, len(text))["log_summary"]
    assert result["by_severity"]["warnings"] == 1
    assert result["unreadable_lines"] == 0


def test_routing_uses_bound_parsers():
    from netops_helper import triage_routing

    ar = triage_routing._ar_tables()
    assert ar.route_eos("Displaying 0 of 0 IPv6 routing table entries", missing_hops=[]) == ([], [])
    ju = triage_routing._ju_tables()
    assert ju.route_junos("") == ([], [])
    assert ju.junos_bgp_peers("") == ([], [])


PROFILES = {"arista_eos": 139, "juniper_junos": 94, "juniper_junos_els": 100}


def test_all_helper_families_are_native():
    view = plugin_host.registry()
    approved = json.loads((Path(__file__).parents[2] / "netops-core/tests/fixtures/approved_queries.json").read_text())
    additions = {Operation(Role.HELPER, query["os"], query["name"]) for query in approved}
    assert len(additions) == len(approved) and additions <= view.operations.keys()
    assert len(view.operations.keys() - additions) == 1990
    assert all(op.role is Role.HELPER for op in view.operations)
    assert {plugin.id for plugin in view.plugins} == set(api.Family)
    cisco = next(plugin for plugin in view.plugins if plugin.id is api.Family.CISCO)
    assert [system.name for system in cisco.systems] == ["cisco_ios", "cisco_xe", "cisco_nxos"]
    assert all(len(caps) == 1 and callable(caps[0].handler) for caps in view.operations.values())


@pytest.mark.parametrize("profile", PROFILES)
def test_native_catalogue_and_projection(profile):
    view = plugin_host.registry()
    entries = READ_QUERIES[profile]
    ops = [op for op in view.operations if op.os == profile]
    assert len(ops) == PROFILES[profile]
    assert [op.name for op in ops] == ["disclosure", *entries]
    for op in ops[1:]:
        entry = entries[op.name]
        assert view.select(op).slots == tuple(entry.slots)
        assert not view.select(op).requires_host
        with view.pin(op, nullcontext(api.PluginResources("target"))) as invoke:
            assert invoke(None) is entry
        assert plugin_host.plugin_call(op.name, profile, plugin_host.Slots()) == slot_contract(entry)
    with pytest.raises(TypeError, match="invalid Helper query request"):
        plugin_host.plugin_call("version", profile, type("Slots", (), {})())
    for request in (api.ReadDisclosure("unknown", "withheld"), plugin_host.Disclosure("unknown", "withheld")):
        result = plugin_host.plugin_call("disclosure", profile, request)
        assert isinstance(result, Projection) and "withheld" not in result.text
        assert result == read_visibility.project(profile, request.query, request.text)


@pytest.mark.parametrize("profile", PROFILES)
def test_query_services(profile, monkeypatch):
    call = plugin_host.plugin_call
    query = "version"
    assert call(query, profile, plugin_host.Render(None, {})) == read_policy.render_read_query(profile, query, None, {})
    assert call(query, profile, plugin_host.OverviewCost({}, {})) == read_policy.overview_read_cost(profile, query, {}, {})
    price = Mock(return_value=7)
    monkeypatch.setattr(Proxy, "_rate_cost", price)
    args = {"platform": profile, "query": query}
    for key in args:
        with pytest.raises(ValueError, match="rate cost arguments do not match the bound query"):
            call(query, profile, plugin_host.RateCost({**args, key: "wrong"}, None))
    price.assert_not_called()
    assert call(query, profile, plugin_host.RateCost(args, None)) == 7
    price.assert_called_once_with("ssh_read", None, None, args)
    assert price.call_args.args[-1] is args
    table = "interface"
    query = tables.BINDINGS[profile][table]
    parse = Mock()
    monkeypatch.setattr(tables, "parse", parse)
    options = dict(rc=1, status="truncated", filters={}, command="show", refused=True, identity={})
    assert call(query, profile, plugin_host.ParseTable(table, "data", **options)) is parse.return_value
    parse.assert_called_once_with(profile, table, query, "data", **options)


@pytest.mark.parametrize("profile, table, filename", [
    ("arista_eos", "lag", "docs/arista_eos/lag_summary.txt"),
    ("juniper_junos_els", "mac_entry", "docs/juniper_junos_els/mac_table.txt"),
])
def test_native_table_preserves_the_parsed_envelope(profile, table, filename):
    text = (Path(__file__).parent / "fixtures" / filename).read_text()
    query = tables.BINDINGS[profile][table]
    for output, options in ((text, {}), (text, {"status": "truncated"}), ("", {"rc": 1, "refused": True})):
        expected = tables.parse(profile, table, query, output, **options)
        actual = plugin_host.plugin_call(query, profile, plugin_host.ParseTable(table, output, **options))
        assert actual == {**expected, "captured_at": actual["captured_at"]}


def test_failed_selection_and_errors_close_one_host_scope(monkeypatch):
    op = Operation(Role.HELPER, "arista_eos", "version")
    view = plugin_host.registry.__wrapped__()
    handler = Mock(side_effect=api.PolicyScopeError("outside policy"))
    cap = replace(view.select(op), handler=handler, requires_host=True)
    object.__setattr__(view, "operations", MappingProxyType({op: (cap,)}))
    monkeypatch.setattr(plugin_host, "registry", lambda: view)
    events = []

    @contextmanager
    def scope(resources):
        events.append("enter")
        try:
            yield resources
        finally:
            events.append("exit")

    monkeypatch.setattr(plugin_host, "nullcontext", scope)
    for services in (object(), operation_context(replace(op, name="other"), plugin_host.host()),
                     api.OperationContext(replace(op, role=Role.ADMIN), object())):
        with pytest.raises(ValueError, match="unsupported platform"):
            plugin_host.plugin_call(op.name, op.os, services=services)
    with pytest.raises(ValueError, match="unsupported platform"):
        plugin_host.plugin_call("unknown", op.os)
    handler.assert_not_called()
    with pytest.raises(auth.PolicyScopeError, match="outside policy"):
        plugin_host.plugin_call(op.name, op.os)
    handler.assert_called_once()
    resources, request = handler.call_args.args
    assert request is None and resources.services.operation == op and resources.services.host is plugin_host.host()
    handler.side_effect = api.Rejected(["refused"], reason_codes=[api.VALUE_INVALID], reason_details=[{"id": 1}])
    with pytest.raises(api.Rejected) as refusal:
        plugin_host.plugin_call(op.name, op.os)
    assert refusal.value.reason_codes[0] is api.VALUE_INVALID
    assert refusal.value.reason_details == [{"id": 1}]
    assert handler.call_count == 2 and events == ["enter", "exit"] * 6
    with pytest.raises(ValueError, match="handler override"):
        Registry(Role.HELPER, {(op, cap.variant.name): handler})


def test_overview_loads_adapters_on_first_use():
    import subprocess
    import sys

    subprocess.run([sys.executable, "-B", "-c", """
import sys
from netops_helper import overview
assert not any(name.startswith('netops_core.plugins') for name in sys.modules)
assert overview.ADAPTERS['arista_eos'] == 'eos'
assert overview.ADAPTERS['juniper_junos'] == overview.ADAPTERS['juniper_junos_els'] == 'junos'
assert overview.ADAPTERS is overview.ADAPTERS
assert overview._LOADERS is overview._LOADERS
"""], check=True)


def test_concurrent_first_access_publishes_one_complete_declaration():
    import subprocess
    import sys

    subprocess.run([sys.executable, "-B", "-c", """
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import sys
from netops_helper import configuration, engine, engine_page, overview, plugin_host

assert not any(name.startswith('netops_core.plugins') for name in sys.modules)
start = Barrier(6)

def read(index):
    start.wait()
    if index % 2:
        plugin_host.ju_page()
    else:
        plugin_host.ar_page()
    return (engine._SSH_TRANSPORTS, engine._CLI_REFUSALS, engine_page._FAMILIES,
            engine._junos_triage, engine._triage_port_eos, configuration._VERSION_MODULES,
            overview.ADAPTERS, plugin_host.ar_diagnostics(), plugin_host.ju_diagnostics())

with ThreadPoolExecutor(max_workers=6) as pool:
    results = list(pool.map(read, range(6)))
for group in zip(*results):
    assert all(value is group[0] for value in group)
transports, refusals, families, ju, ar, versions, adapters, eos, junos = results[0]
assert ju is plugin_host.ju_page().family_junos_engine._junos_triage
assert ar is plugin_host.ar_page().family_eos_engine._triage_port_eos
assert all(callable(rules._routing_tables) and callable(rules._raw_text) for rules in (eos, junos))
for profile in ('arista_eos', 'juniper_junos', 'juniper_junos_els'):
    assert all(profile in mapping for mapping in (transports, refusals, versions, adapters))
    assert sum(profile in family.PLATFORMS for family in families) == 1
"""], check=True, timeout=60)


def test_log_grammar_load_failure_withholds_output_and_allows_retry():
    import subprocess
    import sys

    subprocess.run([sys.executable, "-B", "-c", """
from unittest.mock import patch
from netops_helper import sanitize
lines = ("UI_CMDLINE_READ_LINE: command 'set snmp community CANARY'",
         "CLI command=set snmp community CANARY")
with patch.object(sanitize, 'layer', side_effect=ImportError('missing rules')):
    for line in lines:
        try:
            sanitize.redact_device_log(line, platform='juniper_junos')
        except ImportError as error:
            assert 'CANARY' not in str(error)
        else:
            raise AssertionError('returned output with incomplete log grammar')
for line in lines:
    assert 'CANARY' not in sanitize.redact_device_log(line, platform='juniper_junos')
"""], check=True)
