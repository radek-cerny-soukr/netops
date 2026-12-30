"""The Extreme plugin holds the Fabric Engine read, the EXOS configuration read and the EXOS page steps; the role only
binds the required services."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import _target
from netops_helper import engine, engine_page, plugin_host

SOURCE = Path(engine.__file__).parent
CONSTANTS = ("_EXOS_BLANK_STATUS_250_QUERIES", "_EXOS_LOG_QUERIES", "_EXOS_TRACEROUTE_QUERIES")
FUNCTIONS = {
    "read.page_exos": ("_exos_warning_model", "_exos_log_evidence"),
    "read.page_fabric_engine": ("_fabric_engine_capture", "_fabric_engine_ssh_read", "_fabric_engine_table"),
    "read.config_read_exos": ("_exos_config_read", "_exos_identity", "_exos_dirty", "_exos_live_diff",
                              "_exos_capture"),
}
STEPS = ("prepare", "firmware", "read_failed", "vendor_text", "masked_text", "capture_state", "answered", "response")
MOVED = [(layer, name) for layer, names in FUNCTIONS.items() for name in names]


def _functions(name):
    tree = ast.parse((SOURCE / name).read_text(encoding="utf-8"))
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


@pytest.mark.parametrize("name", CONSTANTS)
def test_a_constant_of_the_engine_is_the_one_of_the_plugin(name):
    assert getattr(engine, name) is getattr(plugin_host.xt_layer("read.page_exos"), name)


@pytest.mark.parametrize("layer,name", MOVED + [("read.page_exos", step) for step in STEPS])
def test_the_plugin_defines_the_function(layer, name):
    module = plugin_host.xt_layer(layer)
    assert getattr(module, name).__module__ == module.__name__


@pytest.mark.parametrize("file,name", [("family_extreme_engine.py", name) for _, name in MOVED]
                         + [("family_extreme_page.py", step) for step in STEPS])
def test_the_role_only_calls_the_plugin(file, name, monkeypatch):
    if file == "family_extreme_page.py":
        assert not (SOURCE / file).exists()
        page = plugin_host.xt_layer("read.page_exos")
        assert page in engine_page._FAMILIES
        marker = object()
        monkeypatch.setattr(page, name, lambda *args, **kwargs: marker)
        step = engine_page._family_step("exos", name)
        p = SimpleNamespace(auth=_target("exos", "ports"))
        args = {"read_failed": (p, "timeout", {}), "answered": ({}, "ok", ""), "response": (p, {})}
        assert step(*args.get(name, (p,))) is marker
        return
    assert not (SOURCE / file).exists()
    steps = plugin_host.xt_layer("read.session_steps")
    *imports, last = _functions(Path(steps.__file__))[name].body
    assert all(isinstance(node, ast.ImportFrom) for node in imports)
    assert isinstance(last, ast.Return) and isinstance(last.value, ast.Call)
    assert last.value.func.attr == name


def test_a_replaced_engine_name_reaches_the_log_evidence(monkeypatch):
    asked = []

    def read(auth, platform, command):
        asked.append((platform, command))
        return 0, "Current Time: now\n"

    monkeypatch.setattr(engine, "read_from_device", read)
    auth = _target("exos", "switch")
    assert engine._exos_log_evidence(auth, "show switch", str.strip) == "Current Time: now"
    assert asked == [("exos", "show switch")]
    monkeypatch.setattr(engine, "_SSH_CAPTURE_MAX_BYTES", 3)
    assert engine._exos_log_evidence(auth, "show switch", str.strip) is None


def test_a_planned_read_adds_no_model_read():
    token = engine._PLANNED_COMMANDS.set(object())
    try:
        engine._exos_warning_model(_target("exos", "switch"), lambda *args: pytest.fail("a read was added"))
    finally:
        engine._PLANNED_COMMANDS.reset(token)


def test_the_configuration_read_answers_a_failed_transport_with_the_failure_of_the_engine(monkeypatch):
    def read(*args, **keywords):
        raise TimeoutError("timed out")

    monkeypatch.setattr(engine, "read_from_device", read)
    auth = _target("exos", "switch")
    reply = engine._exos_live_diff(auth, "primary.cfg", 0, 0)
    assert reply == {"ok": False, "target": auth.alias, "platform": "exos",
                     **engine._transport_failure("timeout", auth)}


def test_a_fabric_engine_table_without_a_query_is_unsupported_without_a_session(monkeypatch):
    monkeypatch.setattr(engine, "_paced_connection", lambda *args: pytest.fail("a session was opened"))
    reply = engine._fabric_engine_table(SimpleNamespace(alias="device"), "vlan", None, None, {})
    assert (reply["ok"], reply["status"], reply["records"]) == (False, "unsupported", [])
