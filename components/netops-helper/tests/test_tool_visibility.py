"""Strict views of fortios_diagnostics (recipe classes), schema_read (opaque) and switch_read (source query classes).

Real read-only captures go through the real engine, recipes, rendering, paging and parsers; only the SSH transport is
faked: the lab FortiGate-60F 7.6.8 recordings of the diagnostic recipes, the fortiadc-kvm log bodies and the
FortiGate-60F/80F routing captures. The strict view is checked against the standard view with the Core subset
check (provenance of every output line).
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path

import pytest

from support.shells import patch_shell
from conftest import _target
from netops_core import disclosure_strict, security_modes
from netops_core.disclosure_strict import markers
from netops_core.plugins.ft.read import adc_monitoring
from netops_helper import disclosure, engine, read_visibility, server
from netops_core.plugins.ft.read import fortiadc_diagnostics
from netops_core.plugins.ft.read import fortios_diagnostics as recipes
from netops_core.plugins.ft.read import schema_read as reader
from netops_helper import tool_visibility
from netops_helper.plugin_host import read_catalogue
from netops_helper.query_catalog.model import VISIBILITY_CLASSES
from test_error_branches_helper_engine import _OpenSession, audit_log  # noqa: F401
import test_adc_objects_adc as adc_objects
import test_fortiadc_adc_logs_logs as adc_logs
import test_firewall_routing_fortigate_routing as routing
import test_fortios_60f_firewall_health as health
import test_fortios_60f_firewall_resources as resources
import test_schema_read as schema

STRICT = disclosure.Input({"schema": security_modes.SCHEMA})  # no disclosure key: the default (strict)
STANDARD = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})
EXCEPTION = disclosure.Input({"schema": security_modes.SCHEMA, "devices": {
    "wire-test": {"disclosure": "standard", "reason": "lab"}, "device-a": {"disclosure": "standard", "reason": "lab"}}})
STRICT_FIELDS = {"strict_layer", "strict_coverage"}


def _modes(call):
    """The result of the call in the standard mode, as a standard device exception and in the strict mode."""
    results = []
    for mode in (STANDARD, EXCEPTION, STRICT):
        with disclosure.use(mode):
            results.append(call())
    return results


def _hidden_view(standard: dict, strict: dict, *, coverage: str = "opaque", platform: str = "fortios"):
    """The strict text is the opaque projection of the standard text, a subset of it with its own hash."""
    text, hidden = standard["untrusted_device_output"], strict["untrusted_device_output"]
    assert text.strip()
    view = read_visibility._hidden(platform, text, coverage, coverage)
    assert hidden == view.text and set(hidden.splitlines()) == {markers.OPAQUE_LINE}
    assert len(hidden.splitlines()) == len(text.splitlines())
    disclosure_strict.assert_subset(text, hidden, view, platform=platform)
    assert (strict["strict_layer"], strict["strict_coverage"]) == (disclosure_strict.strict_layer(), coverage)
    assert strict["content_sha256"] == hashlib.sha256(hidden.encode()).hexdigest() != standard["content_sha256"]
    assert strict["returned_bytes"] == len(hidden.encode())
    return view


# ---------------------------------------------------------------- fortios_diagnostics: recipe classes

def test_every_recipe_has_a_class():
    fortiadc = (set(fortiadc_diagnostics.RECIPES) | set(fortiadc_diagnostics.STATE_RECIPES)
                | {fortiadc_diagnostics.PACKET_CAPTURE} | adc_monitoring.RECIPES | set(recipes.ADC_RECIPES))
    assert set(tool_visibility.RECIPE_VISIBILITY) == {"fortinet", "fortiadc"}
    assert set(tool_visibility.RECIPE_VISIBILITY["fortinet"]) == recipes.RECIPES
    assert set(tool_visibility.RECIPE_VISIBILITY["fortiadc"]) == fortiadc
    assert all(value in VISIBILITY_CLASSES for table in tool_visibility.RECIPE_VISIBILITY.values()
               for value in table.values())
    assert tool_visibility.recipe_visibility("fortinet", "logs") == "log"
    # FortiADC has no log header grammar: its log recipes are opaque.
    assert {tool_visibility.recipe_visibility("fortiadc", name) for name in fortiadc_diagnostics.RECIPES} == {"opaque"}
    assert tool_visibility.recipe_visibility("fortinet", "nslookup") is None
    assert tool_visibility.recipe_visibility(None, "ping") is None


def _diagnostic(monkeypatch, replay, target, *args, session=_OpenSession, **options):
    """The server tool over the real engine and diagnostic shell; every call replays a new recorded session."""
    shell = engine._FortiosDiagnosticShell
    monkeypatch.setattr(engine.core_session, "fortinet_session", session)
    patch_shell(monkeypatch, engine, lambda opened: shell(replay()))
    monkeypatch.setattr(server, "_paged_auth", lambda *_: target)
    return _modes(lambda: server.fortios_diagnostics(target.alias, *args, **options))


def test_a_facts_recipe_keeps_the_standard_result(wire, audit_log, monkeypatch):
    target = health._engine_target(diagnostic_names=(health.NAME,))
    standard, exception, strict = _diagnostic(monkeypatch, lambda: health._Replay("probe"), target,
                                              "ping", health.NAME, health.INTERFACE, count=2, timeout=10)
    assert standard["ok"] is True and standard["untrusted_device_output"].startswith("PING " + health.NAME)
    assert exception == standard and not STRICT_FIELDS & set(standard)
    assert strict == {**standard, "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "facts"}


def test_the_fortios_logs_recipe_is_projected_by_the_log_grammar(wire, audit_log, monkeypatch):
    target = resources._engine_target(diagnostic_recipes=("logs",))
    standard, exception, strict = _diagnostic(
        monkeypatch, lambda: resources._Replay("logs_system"), target, "logs", "", resources.INTERFACE, count=3,
        timeout=10, log_category="event", log_subtype="system", session=resources._ClosableSession)
    assert standard["ok"] is True and standard["returned"] == 3 and standard["filter_applied"]["category"] == "event"
    assert exception == standard and not STRICT_FIELDS & set(standard)
    text, hidden = standard["untrusted_device_output"], strict["untrusted_device_output"]
    view = disclosure_strict.assert_projection("fortios", "log", text)
    assert hidden == view.text and len(hidden.splitlines()) == len(text.splitlines())
    assert (strict["strict_layer"], strict["strict_coverage"]) == (disclosure_strict.strict_layer(), "log")
    assert strict["content_sha256"] == hashlib.sha256(hidden.encode()).hexdigest() != standard["content_sha256"]
    assert strict["returned_bytes"] == len(hidden.encode())
    # The headers of the admin login records stay; their bodies (account, address) are hidden.
    records = [line for line in hidden.splitlines() if "logid=" in line]
    assert len(records) == 3 and all(" date=" in line and line.endswith(markers.LOG_BODY) for line in records)
    assert "fixture-reader" in text and "fixture-reader" not in hidden and "198.51.100.36" not in hidden
    assert set(strict) - set(standard) == STRICT_FIELDS
    assert set(strict) <= tool_visibility.DIAGNOSTIC_METADATA | STRICT_FIELDS | {"content_sha256", "returned_bytes",
                                                                                 "untrusted_device_output"}
    for name in ("identity", "filter_applied", "time_range", "total_bytes"):
        assert name not in strict
    for name in ("ok", "recipe", "log_state", "found", "loaded", "returned", "cleanup", "firmware_support"):
        assert strict[name] == standard[name]


def test_the_sniffer_recipe_is_opaque(wire, audit_log, monkeypatch):
    target = resources._engine_target(diagnostic_recipes=("sniffer",), interfaces=(resources.INTERFACE, "any"))
    standard, exception, strict = _diagnostic(monkeypatch, lambda: resources._Replay("sniffer_any_arp"), target,
                                              "sniffer", "", "any", count=3, timeout=10, sniffer_filter="arp")
    assert "PVE-MGMT in arp who-has" in standard["untrusted_device_output"] and exception == standard
    _hidden_view(standard, strict)
    assert "PVE-MGMT" not in json.dumps(strict)


@pytest.mark.parametrize("name, interface, address, source, count", [
    ("capture-arp-pair.out", "port1", adc_objects.MANAGEMENT, adc_objects.GATEWAY, 2),
    ("capture-backend-pair.out", "port3", adc_objects.BACKEND, adc_objects.APPLIANCE, 4),
])
def test_the_fortiadc_capture_hides_arp_like_ipv4(wire, audit_log, monkeypatch, name, interface, address, source, count):
    command = adc_objects.command_of(name)
    transport = adc_objects.CaptureTransport({command: adc_objects.body(name)})
    monkeypatch.setattr(engine.core_session, "fortinet_session", lambda *a, **kw: transport)
    target = replace(_target("fortiadc", "system_status"), read_inventory={
        "diagnostic_recipes": ("packet_capture",), "interfaces": (interface,), "addresses": (address, source)})
    monkeypatch.setattr(server, "_paged_auth", lambda *_: target)
    port = 80 if " and port 80" in command else None
    standard, exception, strict = _modes(lambda: server.fortios_diagnostics(
        target.alias, "packet_capture", address, interface, count=count, timeout=10, source_address=source,
        destination_port=port))
    assert standard["ok"] is True and len(standard["records"]) == count and exception == standard
    _hidden_view(standard, strict, platform="fortiadc")
    assert "records" not in strict and "filter" not in strict and strict["packets_returned"] == count
    shown = json.dumps({key: value for key, value in strict.items() if key != "source_address"})
    assert address not in shown and source not in shown and "is-at" not in shown


def test_a_recipe_without_class_is_hidden_whole(wire, audit_log, monkeypatch):
    target = health._engine_target(diagnostic_names=(health.NAME,))
    for value in (None, "public"):
        monkeypatch.setitem(tool_visibility.RECIPE_VISIBILITY["fortinet"], "ping", value)
        standard, _, strict = _diagnostic(monkeypatch, lambda: health._Replay("probe"), target,
                                          "ping", health.NAME, health.INTERFACE, count=2, timeout=10)
        _hidden_view(standard, strict, coverage="unclassified")


def test_a_fortiadc_log_recipe_through_the_server_is_opaque(monkeypatch):
    displays = {"execute log display 0": adc_logs.body("admin")}
    with disclosure.use(STANDARD):
        standard = adc_logs.run(monkeypatch, "admin_event_logs", "event", "admin", displays, through_mcp=True)
    with disclosure.use(STRICT):
        strict = adc_logs.run(monkeypatch, "admin_event_logs", "event", "admin", displays, through_mcp=True)
    assert standard["records"][0]["user"] == "user01" and "strict_layer" not in standard
    _hidden_view(standard, strict, platform="fortiadc")
    assert "user01" not in json.dumps(strict) and "records" not in strict
    for name in ("state", "next_start_line", "returned_records", "loaded_records", "cleanup"):
        assert strict[name] == standard[name]


# ---------------------------------------------------------------- schema_read: opaque

@pytest.fixture
def schema_device(tmp_path, monkeypatch):
    """A FortiOS schema target whose device answers the status and a large configuration (real engine paths)."""
    path, _ = schema.registry(tmp_path)
    monkeypatch.setenv("NETOPS_SCHEMA_REGISTRY", str(path))
    status = "Version: FortiGate-VM64-KVM v8.0.0,build0167,release\nCurrent virtual domain: root\n"
    body = ("config firewall address\n" + "".join(
        ' edit "obj%d"\n  set comment "%s"\n  set fortitoken "FTK%d"\n next\n' % (i, "x" * 150, i)
        for i in range(300)) + "end\n")
    calls = []

    def read(target, platform, command, **kwargs):
        calls.append(command)
        return 0, status if command == "get system status" else body

    monkeypatch.setattr(engine, "read_from_device", read)
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    yield calls
    engine._SSH_PAGE_CACHE.clear()
    read_visibility._VIEWS.clear()


def _schema(offset=0, max_bytes=1000, digest=None):
    return tool_visibility.schema_read(schema.auth(), "device-a", "firewall address", "get", None, None, offset,
                                       max_bytes, digest, read=engine.schema_read)


def _schema_pages(mode, max_bytes=1000):
    with disclosure.use(mode):
        pages = [_schema(max_bytes=max_bytes)]
        while pages[-1]["next_offset"] is not None:
            pages.append(_schema(pages[-1]["next_offset"], max_bytes, pages[0]["content_sha256"]))
    return pages


def test_schema_read_is_opaque_over_the_whole_document(schema_device):
    standard = _schema_pages(STANDARD)
    exception = _schema_pages(EXCEPTION)
    strict = _schema_pages(STRICT)
    assert len(standard) > 1 and exception == standard and not STRICT_FIELDS & set(standard[0])
    document = "".join(page["untrusted_device_output"] for page in standard)
    assert json.loads(document)["objects"]
    # The report is one JSON line: its strict view is one marker line on one page.
    assert len(strict) == 1 and strict[0]["untrusted_device_output"] == markers.OPAQUE_LINE
    view = read_visibility._hidden("fortios", document, "opaque", "opaque")
    disclosure_strict.assert_subset(document, strict[0]["untrusted_device_output"], view, platform="fortios")
    assert strict[0]["complete"] is True and strict[0]["next_offset"] is None
    assert strict[0]["content_sha256"] != standard[0]["content_sha256"]
    assert (strict[0]["strict_coverage"], strict[0]["strict_layer"]) == ("opaque", disclosure_strict.strict_layer())
    assert set(strict[0]) <= (tool_visibility.SCHEMA_METADATA | set(read_visibility.PAGE_FIELDS) | STRICT_FIELDS)
    for name in ("ok", "target", "platform", "query", "schema_sha256", "pagination_source"):
        assert strict[0][name] == standard[0][name]


def test_strict_schema_pages_have_their_own_view(schema_device, monkeypatch):
    # A report spread over lines (not the shape the engine writes) pages its strict view separately.
    redact = engine._redact_schema_report
    monkeypatch.setattr(engine, "_redact_schema_report",
                        lambda report, auth: json.dumps(json.loads(redact(report, auth)), indent=1))
    standard = _schema_pages(STANDARD)
    strict = _schema_pages(STRICT)
    document = "".join(page["untrusted_device_output"] for page in standard)
    hidden = "".join(page["untrusted_device_output"] for page in strict)
    assert len(strict) > 1 and len(hidden.splitlines()) == len(document.splitlines())
    view = read_visibility._hidden("fortios", document, "opaque", "opaque")
    assert hidden == view.text
    disclosure_strict.assert_subset(document, hidden, view, platform="fortios")
    assert {page["content_sha256"] for page in strict} == {hashlib.sha256(hidden.encode()).hexdigest()}
    assert [page["pagination_source"] for page in strict] == ["fresh"] + ["cached"] * (len(strict) - 1)
    # A page token belongs to its mode, and the strict view continues without a device read.
    first = strict[0]
    with disclosure.use(STRICT):
        with pytest.raises(engine.PaginationRefused):
            _schema(first["next_offset"], 1000, standard[0]["content_sha256"])
        with pytest.raises(engine.PaginationRefused):
            _schema(first["next_offset"], 1000, None)
        schema_device.clear()
        assert _schema(first["next_offset"], 1000, first["content_sha256"]) == strict[1] and schema_device == []
        read_visibility._VIEWS.clear()
        with pytest.raises(engine.PaginationRefused):
            _schema(first["next_offset"], 1000, first["content_sha256"])
    with disclosure.use(STANDARD), pytest.raises(engine.PaginationRefused):
        _schema(first["next_offset"], 1000, first["content_sha256"])


def test_schema_read_without_registry_keeps_its_refusal(monkeypatch):
    monkeypatch.delenv("NETOPS_SCHEMA_REGISTRY", raising=False)
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    with disclosure.use(STRICT):
        strict = _schema()
    assert strict == {"ok": False, "target": "device-a", "error_code": "unsupported",
                      "reason": "schema_registry_missing", "error": strict["error"],
                      "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "opaque"}


def test_server_schema_read_applies_the_mode(schema_device, monkeypatch):
    monkeypatch.setattr(server, "_paged_auth", lambda *_: schema.auth())
    standard, exception, strict = _modes(lambda: server.schema_read("device-a", "firewall address", "get",
                                                                    max_bytes=48_000))
    assert standard["ok"] and exception == standard and "strict_layer" not in standard
    assert strict["untrusted_device_output"] == markers.OPAQUE_LINE and strict["strict_coverage"] == "opaque"
    assert os.environ["NETOPS_SCHEMA_REGISTRY"]


# ---------------------------------------------------------------- switch_read: classes of the source queries

def _stable(result):
    return {**result, "captured_at": None} if "captured_at" in result else result


def _switch(monkeypatch, query="ipv6_routing_table"):
    routing._fake(monkeypatch, routing.CAPTURES["80f"][query])
    auth = replace(_target("fortinet", query), enabled_queries=(query,), read_inventory={})
    monkeypatch.setattr(server, "_auth", lambda *_: auth)
    return [_stable(result) for result in _modes(lambda: server.switch_read("wire-test", "route",
                                                                           address_family="ipv6"))]


def _classify(monkeypatch, query, value):
    queries = read_catalogue().fortinet
    monkeypatch.setitem(queries, query, replace(queries[query], visibility=value))


def test_switch_read_of_an_opaque_query_keeps_only_the_read_metadata(monkeypatch):
    # The IPv6 routing table is a facts read in the catalogue; this test needs a source of the opaque class.
    _classify(monkeypatch, "ipv6_routing_table", "opaque")
    standard, exception, strict = _switch(monkeypatch)
    assert standard["records"] and standard["status"] == "ok" and exception == standard
    assert not STRICT_FIELDS & set(standard)
    assert (strict["strict_coverage"], strict["strict_layer"]) == ("opaque", disclosure_strict.strict_layer())
    assert "records" not in strict and "unparsed" not in strict and "identity" not in strict
    assert strict["sources"] == [{"query": "ipv6_routing_table", "status": "ok"}]
    assert strict["coverage"] == {key: standard["coverage"][key] for key in tool_visibility.SWITCH_COVERAGE
                                  if key in standard["coverage"]}
    assert set(strict) <= tool_visibility.SWITCH_METADATA | {"sources", "coverage"} | STRICT_FIELDS
    for name in ("ok", "target", "table", "status", "page", "has_more"):
        assert strict[name] == standard[name]
    published = json.dumps(strict)
    for row in standard["records"]:
        assert row["prefix"] not in published and (row["next_hop"] or "fe80::10") not in published


def test_switch_read_of_facts_queries_is_the_standard_result(monkeypatch):
    _classify(monkeypatch, "ipv6_routing_table", "facts")
    standard, _, strict = _switch(monkeypatch)
    assert strict == {**standard, "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "facts"}


@pytest.mark.parametrize("value", [None, "public"])
def test_switch_read_of_a_query_without_class_is_unclassified(monkeypatch, value):
    _classify(monkeypatch, "ipv6_routing_table", value)
    standard, _, strict = _switch(monkeypatch)
    assert standard["records"] and strict["strict_coverage"] == "unclassified" and "records" not in strict


def test_switch_classes_need_every_source_to_be_facts(monkeypatch):
    _classify(monkeypatch, "ipv6_routing_table", "facts")
    _classify(monkeypatch, "arp_table", "opaque")
    facts = {"query": "ipv6_routing_table", "status": "ok"}
    assert tool_visibility.switch_classes("fortinet", {"sources": [facts]}) == ["facts"]
    assert tool_visibility.switch_classes("fortinet", {"sources": [facts, {"query": "arp_table"}]}) == [
        "facts", "opaque"]
    assert tool_visibility.switch_classes("fortinet", {"sources": [facts, {"transport": "rest"}]}) == [
        "facts", None]
    assert tool_visibility.switch_classes(None, {"sources": [facts]}) == [None]
    with disclosure.use(STRICT):
        mixed = tool_visibility.switch_read("t", "fortinet", {"ok": True, "records": [{"a": 1}],
                                                             "sources": [facts, {"query": "arp_table"}]})
        empty = tool_visibility.switch_read("t", "fortinet", {"ok": True, "records": [{"a": 1}]})
    assert mixed["strict_coverage"] == "opaque" and "records" not in mixed
    assert empty["strict_coverage"] == "opaque" and "records" not in empty
