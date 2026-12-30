"""The diagnostics ask the file of a family for the steps that only this family has; the common course stays in engine_triage.py."""

import ast
import importlib
from pathlib import Path

import pytest

from conftest import _target
from netops_helper import engine, engine_triage, plugin_host

SOURCE = Path(engine.__file__).parent
PLUGINS = Path(importlib.import_module("netops_core.plugins").__file__).parent
FILES = {
    "engine_triage": SOURCE / "engine_triage.py",
    "cisco": PLUGINS / "cs/read/family_cisco_triage.py",
    "eos": PLUGINS / "ar/read/family_eos_triage.py",
    "fortinet": PLUGINS / "ft/read/triage_steps.py",
    "junos": PLUGINS / "ju/read/family_junos_triage.py",
    "ruckus": PLUGINS / "ru/read/triage_run_ruckus.py",
    "exos": PLUGINS / "xt/read/triage_run_exos.py",
}
# What each family did inside the common functions before the move.
MOVED = {
    "cisco": ('removeprefix("cisco_")', "triage.run_nxos", "check_c9800_ha", "_cisco_runbook", "sla_id must be a positive",
              "interface is required for Cisco", "triage.run_c9800"),
    "eos": ("_triage_port_eos",),
    "fortinet": ("if admin_refused(", "scoped = context_read(", "return redact_ipsec(", "return diagnose_refusal(",
                 'sequence_filter.get("mac_literal")', 'p.query == "wifi_ap_status"', 'item["serial"]',
                 "return vdom_result_fields(", "if diagnose_refused()", 'p.auth.account_role == "read-only"',
                 "adc_interface_exec_refusal() is not None"),
    "junos": ("Junos routing-engine resources", "engine._junos_triage", "junos_physical_interface"),
    "ruckus": ("_redact_ruckus_read", "RUCKUS_NOT_FOUND", ".run_ruckus(", "_triage_wifi_ruckus"),
    "exos": ("triage.run_exos", "exos_exit_250"),
}
SERVED = {
    "triage_health": {"fortinet", "cisco_ios", "cisco_xe", "cisco_nxos", "exos", "fabric_engine", "juniper_junos",
                      "juniper_junos_els", "ruckus_unleashed"},
    "triage_routing": {"fortinet", "cisco_ios", "cisco_xe", "juniper_junos", "juniper_junos_els", "exos", "fabric_engine"},
    "triage_flow": {"fortinet", "cisco_ios", "cisco_xe"},
    "wifi_triage": {"fortinet", "cisco_xe", "ruckus_unleashed"},
    "triage_port": {"exos", "fabric_engine", "arista_eos", "juniper_junos_els", "cisco_ios", "cisco_xe"},
}
CALLS = {
    "triage_health": lambda auth: engine.triage_health(auth),
    "triage_routing": lambda auth: engine.triage_routing(auth, "192.0.2.1"),
    "triage_flow": lambda auth: engine.triage_flow(auth, "192.0.2.1", "192.0.2.2", 443, "tcp"),
    "wifi_triage": lambda auth: engine.triage_wifi(auth),
    "triage_port": lambda auth: engine.triage_port(auth, "1"),
}
REFUSALS = {
    "triage_health": "unsupported_platform: triage_health supports FortiOS, IOS, IOS XE, NX-OS, Extreme Switch Engine "
                     "(EXOS) and Fabric Engine, Junos and Ruckus Unleashed targets",
    "triage_routing": "unsupported_platform: triage_routing supports FortiOS, IOS/IOS XE, Junos, Extreme Switch "
                      "Engine (EXOS) and Fabric Engine targets",
    "triage_flow": "unsupported_platform: triage_flow supports FortiOS and IOS/IOS XE targets",
    "wifi_triage": "unsupported_platform: wifi_triage supports FortiOS, Ruckus Unleashed and Catalyst 9800 targets",
    "triage_port": "unsupported_platform: triage_port supports Extreme Switch Engine (EXOS) and Fabric Engine, EOS, Junos ELS "
                   "and IOS/IOS XE",
}
PLATFORMS = sorted(set().union(*SERVED.values()) | {"fortiadc", "linux", "fabric_engine", "ruckus_zoneflex"})


@pytest.fixture(autouse=True)
def no_audit(monkeypatch):
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)


def _text(name):
    # EOS binds the port triage callback in hpage before passing it to the family step.
    path = PLUGINS / "ar/read/hpage.py" if name == "eos" else FILES[name]
    return path.read_text(encoding="utf-8") if path.is_file() else ""


@pytest.mark.parametrize("name,part", [(name, part) for name, parts in MOVED.items() for part in parts])
def test_the_step_of_a_family_left_the_common_course(name, part):
    assert part in _text(name)
    assert part not in _text("engine_triage")


def test_the_role_loads_family_steps_only_through_the_registry():
    names = {FILES[name].stem for name in ("cisco", "eos", "fortinet", "junos")}
    users = {path.name for path in SOURCE.rglob("*.py") for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
             if isinstance(node, (ast.Import, ast.ImportFrom)) and any(name in ast.unparse(node) for name in names)}
    assert not users
    assert not (SOURCE / "family_fortinet_triage.py").exists()
    steps = plugin_host.family_layer("fortinet", "read.triage_steps")
    assert engine_triage._family("fortinet") is steps
    assert engine_triage._family("fortiadc") is steps.FORTIADC
    assert 'plugin_host.capability("fortios_vdom.VdomRefused", "fortinet"' in _text("engine_triage")


@pytest.mark.parametrize("tool", SERVED)
def test_a_diagnostic_serves_the_same_platforms(tool):
    assert {platform for platform in PLATFORMS if engine_triage._serving(platform, tool) is not None} == SERVED[tool]


@pytest.mark.parametrize("tool,platform", [(tool, platform) for tool in SERVED for platform in PLATFORMS
                                           if platform not in SERVED[tool]])
def test_a_platform_without_the_diagnostic_gets_the_same_refusal(monkeypatch, tool, platform):
    monkeypatch.setattr(engine, "read_from_device", lambda *args, **kwargs: pytest.fail("device contacted"))
    with pytest.raises(ValueError) as refused:
        CALLS[tool](_target(platform, "version"))
    assert str(refused.value) == REFUSALS[tool]


def test_a_plugin_registers_a_new_diagnostic_in_its_own_module(monkeypatch):
    steps = plugin_host.xt_layer("read.triage_run_exos")
    monkeypatch.setitem(steps.DIAGNOSTICS, "triage_routing", steps.PLATFORMS)
    monkeypatch.setattr(steps, "triage_routing", lambda engine, auth, triage, clock, address: {
        "ok": True, "target": auth.alias, "address": address}, raising=False)
    auth = _target("exos", "version")
    auth.read_inventory["addresses"] = ("192.0.2.1",)
    assert CALLS["triage_routing"](auth) == {"ok": True, "target": "wire-test", "address": "192.0.2.1"}


@pytest.mark.parametrize("platform,tool,name", [
    ("cisco_nxos", "triage_health", "triage_health_nxos"), ("cisco_xe", "wifi_triage", "wifi_triage"),
    ("exos", "triage_health", "triage_health_exos"),
    ("fabric_engine", "triage_health", "triage_health_fabric_engine"), ("ruckus_unleashed", "wifi_triage", "wifi_triage_ruckus"),
    ("ruckus_unleashed", "triage_health", "triage_health_ruckus"), ("fortiadc", "triage_slb", "triage_slb"),
])
def test_the_vantage_point_keeps_its_text(platform, tool, name):
    kind, sees, does_not_see = engine._TRIAGE_VANTAGE[name]
    assert engine._triage_vantage(_target(platform, "version"), tool) == {
        "kind": kind, "device": "wire-test", "packets_sent": False, "sees": sees, "does_not_see": does_not_see}


def test_the_junos_vantage_point_names_what_junos_reports():
    found = engine._triage_vantage(_target("juniper_junos", "version"), "triage_routing")
    assert found["sees"].startswith("Junos active routes") and found["does_not_see"] == "packets on the path"


def _read(monkeypatch, platform, query, rc, text):
    monkeypatch.setattr(engine, "read_from_device", lambda *args, **kwargs: (rc, text))
    return engine._triage_read(_target(platform, query), platform, query)


def test_exit_250_is_an_answer_of_switch_engine_only(monkeypatch):
    assert _read(monkeypatch, "exos", "version", 250, "Switch : 800000-00-00\n")["ok"] is True
    refused = _read(monkeypatch, "cisco_ios", "version", 250, "Cisco IOS Software\n")
    assert refused["ok"] is False and refused["rc"] == 250


def test_an_absent_ruckus_object_is_an_answer(monkeypatch):
    text = "The entry 'x' could not be found. Please check the spelling, and then try again.\n"
    steps = plugin_host.ru_layer("read.wifi_parse_ruckus")
    assert steps.RUCKUS_NOT_FOUND.search(text)
    found = _read(monkeypatch, "ruckus_unleashed", "system_info", 0, text)
    assert found["ok"] is True and found["absent"] is True and found["text"] == text


def test_an_empty_masked_ruckus_output_replaces_the_raw_one(monkeypatch):
    monkeypatch.setattr(engine, "_redact_ruckus_read", lambda auth, query, output: "")
    assert "raw" not in repr(_read(monkeypatch, "ruckus_unleashed", "system_info", 0, "raw line\n"))
