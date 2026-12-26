"""The FortiOS and Switch Engine health rules, port counters and port triage come from the plugins; the Helper keeps
the common steps, its public names and its own exceptions."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import api
from netops_helper import plugin_host, port_errors, triage_health, triage_port

SOURCE = Path(triage_health.__file__).resolve().parent
FORTIOS = ("vdom_scope in_vdom vdom_fields multi_vdom ports_of_vdom identity firmware_support conserve performance "
           "session_stats ha_status ha_checksum ntp_status _expiry autoupdate_versions physical_interfaces _metric "
           "sdwan_health hardware_sensors crash_log").split()
# The rules that the role still calls: the host of the plugins and the reads of the role take them from it.
CALLED = ("vdom_scope identity firmware_support performance ha_status autoupdate_versions "
          "physical_interfaces sdwan_health hardware_sensors crash_log").split()
EXOS = "_exos_match _exos_memory _exos_cpu _exos_temperatures _exos_hardware _exos_stacking".split()


def layers():
    return {"fortios": plugin_host.family_layer("fortinet", "read.health_parsers"),
            "health": plugin_host.xt_layer("read.triage_health_exos"),
            "errors": plugin_host.xt_layer("read.port_errors_exos"),
            "port": plugin_host.xt_layer("read.triage_port_exos")}


def functions(module):
    tree = ast.parse((SOURCE / module).read_text(encoding="utf-8"))
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


def test_the_plugins_hold_the_rules():
    found = layers()
    for name in (*FORTIOS, "PARSERS", "findings_for", "run", "SENSORS_QUERY"):
        assert hasattr(found["fortios"], name), name
    for name in (*EXOS, "EXOS_HEALTH_QUERIES", "EXOS_HEALTH_TESTED", "EXOS_LOG_TESTED", "exos_firmware", "run_exos"):
        assert hasattr(found["health"], name), name
    assert callable(found["errors"].exos) and callable(found["port"].run)


def test_the_plugin_modules_import_no_role():
    for module in layers().values():
        for node in ast.walk(ast.parse(Path(module.__file__).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                assert not any(item.name.startswith("netops_helper") for item in node.names), module.__name__
            elif isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("netops_helper"), module.__name__


def test_the_role_keeps_no_body_of_a_moved_rule():
    own = functions("triage_health.py")
    assert not own.keys() & {*EXOS, "findings_for", *FORTIOS} - {*CALLED}
    assert not hasattr(triage_health, "EXOS_HEALTH_TESTED")
    for name in CALLED:
        assert [ast.unparse(node.func) for node in ast.walk(own[name]) if isinstance(node, ast.Call)] == [
            "_parse", "_fortios"], name
    assert len(own["run"].body) == len(own["run_exos"].body) == 2
    assert "exos" not in functions("port_errors.py")


@pytest.mark.parametrize("name", ["request", "parse", "read", "read_cost"])
def test_the_common_port_counter_steps_do_not_name_switch_engine(name):
    named = {node.value for node in ast.walk(functions("port_errors.py")[name]) if isinstance(node, ast.Constant)}
    assert not named & {"exos", "ports_rx_errors", "ports_tx_errors", "read.exos_ports"}


def test_the_refusals_of_the_moved_rules_are_those_of_the_role():
    with pytest.raises(api.Unparsed):
        layers()["fortios"].conserve("")
    for name in ("performance", "ha_status", "autoupdate_versions", "physical_interfaces"):
        with pytest.raises(triage_health.Unparsed):
            getattr(triage_health, name)("")
    with pytest.raises(triage_health.UnsupportedPlatform, match="one exact FortiOS identity is required"):
        triage_health.identity("not a status")
    assert triage_health.vdom_scope("") == {"vdom_mode": "unverified", "vdom": None}


def test_the_switch_engine_port_selector_and_the_cost():
    assert port_errors.request("exos", None) == ("ports_rx_errors", {}, {})
    assert port_errors.request("exos", "1:2") == ("ports_rx_errors", {}, {"port": "1:2"})
    for value in ("0", "1-2", "ge.1.1", 1):
        with pytest.raises(ValueError, match="^invalid Switch Engine port$"):
            port_errors.request("exos", value)
    assert port_errors.request("arista_eos", None)[0] == "interfaces_counters_errors"
    assert [port_errors.read_cost(name, None, ()) for name in ("exos", "cisco_xe", "arista_eos", "cisco_nxos")] == [
        2, 2, 1, 1]


def test_the_counter_tables_keep_unknown_lines():
    rows, unknown = port_errors.parse("exos", "Port Rx Error Monitor\n1 A 7 0 0 0 0 0 0\nbroken line\n"
                                              "Port Tx Error Monitor\n1 A 0 0 0 4 0 0\n")
    assert [(row["port"], row["crc"], row["tx_errors"]) for row in rows] == [("1", 7, None), ("1", None, 4)]
    assert unknown == [{"line": 3, "text": "broken line"}]


def test_a_replaced_rule_of_the_plugin_reaches_the_role(monkeypatch):
    monkeypatch.setattr(layers()["fortios"], "physical_interfaces", lambda text, *, identity=None: [text, identity])
    assert triage_health.physical_interfaces("a", identity="b") == ["a", "b"]
    monkeypatch.setattr(layers()["port"], "run", lambda *args: args)
    assert triage_port.run("1", "s0", None, None) == ("1", "s0", None, None)


def test_the_builds_of_the_plugin_reach_the_switch_engine_rules(monkeypatch):
    seen = []
    monkeypatch.setattr(layers()["health"], "tested", SimpleNamespace(
        support=lambda *args, **keywords: seen.append((args, keywords)) or "support"))
    identity = {"os_version": "33.6.1.14", "model": "X435"}
    assert triage_health.exos_firmware(identity, "", "triage_health") == {"firmware_support": "support"}
    triage_health.exos_firmware(identity, "", "log_history", triage_health.EXOS_LOG_TESTED)
    assert [args[2] for args, _ in seen] == [layers()["health"].EXOS_HEALTH_TESTED, layers()["health"].EXOS_LOG_TESTED]
