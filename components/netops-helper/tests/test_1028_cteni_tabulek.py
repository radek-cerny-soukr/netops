"""The normalized and planned reads ask the file of a family for the steps that only this family has; the common course
stays in engine_tables.py and engine_overview.py."""

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import _target
from netops_helper import engine, engine_overview, engine_tables, plugin_host

SOURCE = Path(engine.__file__).parent
PLUGINS = Path(importlib.import_module("netops_core.plugins").__file__).parent
COMMON = ("engine_tables.py", "engine_overview.py")
FILES = {
    "cisco": PLUGINS / "cs/read/family_cisco_tables.py",
    "eos": PLUGINS / "ar/read/family_eos_tables.py",
    "fortinet": PLUGINS / "ft/read/tables_fortinet.py",
    "planned": PLUGINS / "ft/read/planned.py",
    "junos": PLUGINS / "ju/read/family_junos_tables.py",
    "ruckus": PLUGINS / "ru/read/table_read_ruckus.py",
    "extreme": PLUGINS / "xt/read/table_read_extreme.py",
}
# What each family did inside the common functions before the move.
MOVED = {
    "cisco": ("ios_empty_allowed", "ios_security_read", "redact_boot_urls", "_NXOS_LINK_READS", "_ios_security_firmware",
              "_nxos_firmware", "_ios_xe_port_firmware", "add_reset_history", "def read_route_table", "route_fallback",
              "route_table_vrf", "'ip_interface_v6'"),
    "eos": ("mac_queries",),
    "fortinet": ("s.diagnose_advice()", "vdom_membership_unverified", '"local_stp_state"',
                 "LOCAL_SWITCH_INTERFACE_COMMAND", "s.refusal_type()", "diagnose_not_permitted"),
    "planned": ('triage("record_planned_scope"', 'planned("planned_scope"', '"disabled_vdom_result"',
                '"membership_record"', 'triage("overview_ssh"'),
    "junos": ("is_private_table_query", "PRIVATE_BINDINGS", "junos_non_els_source",
              "junos_non_els_identity_unqualified", "vlan_tag_join_not_enabled"),
    "ruckus": ("_read_ruckus_identity",),
    "extreme": ("_fabric_engine_table", "_fabric_engine_capture", "EXOS_ROUTING_QUERIES", "'lag_summary'",
                "exos_exit_250", "join_interfaces", "read_leases(ask", "_PLANNED_EXOS_EXEC"),
}


def _text(path):
    return path.read_text(encoding="utf-8") if path.is_file() else ""


@pytest.mark.parametrize("name,part", [(name, part) for name, parts in MOVED.items() for part in parts])
def test_the_step_of_a_family_left_the_common_course(name, part):
    assert part in _text(FILES[name])
    assert [file for file in COMMON if part in _text(SOURCE / file)] == []


def test_the_common_course_compares_no_platform():
    platforms = {"fortinet", "fortios", "fortiadc", "exos", "fabric_engine", "ruckus_unleashed", "cisco_ios", "cisco_xe",
                 "cisco_nxos", "arista_eos", "juniper_junos", "juniper_junos_els"}
    found = [(file, node.lineno) for file in COMMON for node in ast.walk(ast.parse(_text(SOURCE / file)))
             if isinstance(node, ast.Compare)
             and any(isinstance(item, ast.Constant) and item.value in platforms for item in ast.walk(node))]
    assert found == []


def test_family_steps_are_loaded_through_the_registry():
    names = {FILES[name].stem for name in ("cisco", "eos", "fortinet", "junos")}
    users = {path.name for path in SOURCE.rglob("*.py") for node in ast.walk(ast.parse(_text(path)))
             if isinstance(node, (ast.Import, ast.ImportFrom)) and any(name in ast.unparse(node) for name in names)}
    assert not users
    assert not (SOURCE / "family_fortinet_tables.py").exists()
    for module, name in ((engine_tables, "fortinet"), (engine_overview, "planned")):
        layer = plugin_host.family_layer("fortinet", "read." + FILES[name].stem)
        assert module._family("fortinet") is (layer if name == "fortinet" else layer.OverviewSteps)


@pytest.mark.parametrize("module", ("engine_tables", "engine_overview"))
@pytest.mark.parametrize("platform", ("fortinet", "fortiadc", "exos", "fabric_engine", "ruckus_unleashed", "cisco_ios",
                                      "cisco_xe", "cisco_nxos", "arista_eos", "juniper_junos", "juniper_junos_els"))
def test_every_declared_step_exists(module, platform):
    family = {"engine_tables": engine_tables, "engine_overview": engine_overview}[module]._family(platform)
    for name, platforms in (family.STEPS if family is not None else {}).items():
        assert callable(getattr(family, name)) and platforms


@pytest.fixture(autouse=True)
def no_audit(monkeypatch):
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)


def _read(monkeypatch, platform, query, table, rc, text, parameters=None):
    monkeypatch.setattr(engine, "_verified_read", lambda *args, **kwargs: (rc, text))
    return engine.normalized_query(_target(platform, query), platform, query, table, parameters)


def test_exit_250_is_an_answer_of_switch_engine_only(monkeypatch):
    text = "no table here\n"
    assert "exit_status_250" in _read(
        monkeypatch, "exos", "mac_vlan", "mac_entry", 250, text, {"vlan_id": "5"})["warnings"]
    refused = _read(monkeypatch, "cisco_ios", "vlans", "vlan", 250, text)
    assert refused["status"] == "transport_error" and "exit_status_250" not in refused["warnings"]


def test_an_empty_exos_sharing_table_without_its_footer_is_unparsed(monkeypatch):
    assert _read(monkeypatch, "exos", "lag_summary", "lag_member", 0, "")["status"] == "unparsed"


def test_a_private_junos_query_is_reserved_for_its_table(monkeypatch):
    from netops_helper import read_policy, tables
    monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: ("juniper_junos", "show version", None))
    monkeypatch.setattr(engine, "_verified_read", lambda *args: pytest.fail("device contacted"))
    (_, table), queries = next(iter(tables.PRIVATE_BINDINGS.items()))
    query = next(name for name in sorted(queries) if read_policy.is_private_table_query("juniper_junos", name))
    with pytest.raises(engine.PolicyScopeError, match="reserved for its qualified normalized table"):
        engine.normalized_query(_target("juniper_junos", "version"), "juniper_junos", query, "not_" + table)


def test_the_eos_mac_read_names_the_queries_it_needs():
    ask = SimpleNamespace(profile="arista_eos", table="mac_entry", query="mac_table", vlan_id=None, mac=None,
                          interface=None, auth=SimpleNamespace(enabled_queries=()))
    with pytest.raises(engine.PolicyScopeError, match="the MAC read needs one of: "):
        engine._table_preflight(None, ask)
    ask.profile = "cisco_ios"
    assert engine._table_preflight(None, ask) is None


def test_the_junos_mac_table_says_that_the_vlan_join_is_off():
    ask = SimpleNamespace(profile="juniper_junos_els", table="mac_entry", auth=SimpleNamespace(enabled_queries=()))
    result = {"records": [{"mac": "x"}], "warnings": []}
    assert engine._table_join_late(None, ask, result, None)["warnings"] == ["vlan_tag_join_not_enabled"]
    ask.profile = "juniper_junos"
    assert engine._table_join_late(None, ask, result, None) is None


def test_the_nxos_ipv6_interfaces_are_narrowed_to_the_vlan():
    ask = SimpleNamespace(profile="cisco_nxos", table="ip_interface_v6", filters={"vlan_id": 10})
    services = SimpleNamespace(tables=SimpleNamespace(vlan={"Vlan10": 10, "Vlan20": 20}.get))
    result = {"records": [{"interface": "Vlan10"}, {"interface": "Vlan20"}]}
    assert engine._table_narrow(services, ask, result)["records"] == [{"interface": "Vlan10"}]
    assert ask.filters == {}


@pytest.mark.parametrize("platform", ("exos", "cisco_ios"))
def test_a_planned_step_binds_the_login_of_switch_engine_only(monkeypatch, platform):
    seen = []
    monkeypatch.setattr(engine_overview, "_execute_planned_read",
                        lambda *args: seen.append(engine._PLANNED_EXOS_EXEC.get()))
    token = engine._OVERVIEW_BUDGET.set(object())
    try:
        engine.read_planned_step(_target(platform, "version"), {}, None, None)
    finally:
        engine._OVERVIEW_BUDGET.reset(token)
    assert [found is not None for found in seen] == [platform == "exos"]
    assert engine._PLANNED_EXOS_EXEC.get() is None


def test_an_unverified_ruckus_identity_is_refused(monkeypatch):
    monkeypatch.setattr(plugin_host.ru_layer("read.ssh_ruckus"), "_read_ruckus_identity",
                        lambda auth, *, read, services: ("R610", None))
    with pytest.raises(engine._ProductIdentityError):
        engine._overview_identity(_target("ruckus_unleashed", "system_info"), None)


@pytest.mark.parametrize("platform", ("fortinet", "fortiadc", "cisco_ios"))
def test_only_fortios_records_a_planned_scope(monkeypatch, platform):
    calls = []
    monkeypatch.setattr(engine, "_triage_plan", lambda name, **request: calls.append((name, request["profile"])))
    engine._record_planned_scope(platform, "version", {}, {})
    assert calls == []
    token = engine._PLANNED_SOURCES.set(([], []))
    try:
        engine._record_planned_scope(platform, "version", {}, {})
    finally:
        engine._PLANNED_SOURCES.reset(token)
    assert calls == ([("record_planned_scope", "fortinet")] if platform == "fortinet" else [])


@pytest.mark.parametrize("platform,planned", (("fortinet", True), ("fortios", True), ("fortiadc", True),
                                              ("cisco_ios", False), ("exos", False)))
def test_the_overview_read_of_fortinet_goes_through_its_plan(monkeypatch, platform, planned):
    monkeypatch.setattr(engine, "_triage_plan", lambda name, **request: name)
    monkeypatch.setattr(engine_overview.transport_read, "overview_ssh", lambda *args, **request: "common")
    assert engine._overview_ssh(SimpleNamespace(ssh_platform=platform), None, {}) == (
        "overview_ssh" if planned else "common")
