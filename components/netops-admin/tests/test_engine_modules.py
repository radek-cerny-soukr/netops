"""The parts of the planning engine: each definition has one place and the entry module exports all of them."""

import ast
import importlib
from pathlib import Path

import pytest

import netops_admin
from netops_admin import engine, plugin_host

SOURCE = Path(netops_admin.__file__).parent
PARTS = ("values", "state", "digest", "build", "operations", "read", "verify")
ENTRY = {
    "_Planner", "fortios", "_adapters", "adapter_for", "_port_tables", "_impact_platforms", "_batch_platforms",
    "_batch_rollback", "_plan_ops", "__getattr__",
}
# Tests and callers replace these on the entry module, so the parts must look them up there on every call.
REPLACED = ("find_profile", "firmware_support", "canonical_changes", "plan_digest", "build_clear_plan",
            "build_plan_with_operation", "verify", "adapter_for")


def _tree(name):
    return ast.parse((SOURCE / (name + ".py")).read_text(encoding="utf-8"))


def _definitions(name):
    names = []
    for node in _tree(name).body:
        if name == "engine_values" and isinstance(node, ast.FunctionDef) and node.name == "__getattr__":
            # Count the lazy export, since the hook itself belongs only to this module.
            names.append("BATCH_UNSUPPORTED")
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.append(node.name)
        elif isinstance(node, ast.Assign):
            names.extend(target.id for target in node.targets)
    if name == "engine_values":
        # These two bindings belong to the part only. Neither is an engine entry point.
        for binding in ("FORTINET", "_EXTREME_STATE"):
            names.remove(binding)
            assert not hasattr(engine, binding)
    return names


def test_the_entry_module_defines_only_the_adapters():
    assert sorted(_definitions("engine")) == sorted(ENTRY)
    for name in ("junos", "junos_g140"):
        assert name not in vars(engine)
        layer = plugin_host.family_layer("junos", "plan." + name)
        assert layer is not None and getattr(engine, name) is layer
    with pytest.raises(AttributeError):
        getattr(engine, "unknown_planner")


def test_every_definition_has_one_place():
    names = [name for module in ("engine", *("engine_" + part for part in PARTS)) for name in _definitions(module)]
    assert len(names) == 74  # The entry module no longer reexports FORTINET.
    assert len(set(names)) == len(names)


@pytest.mark.parametrize("part", PARTS)
def test_the_entry_module_exports_the_objects_of_the_part(part, monkeypatch):
    module = importlib.import_module("netops_admin.engine_" + part)
    names = _definitions("engine_" + part)
    assert names
    for name in names:
        if part == "values" and name == "BATCH_UNSUPPORTED":
            assert name not in vars(module) and name not in vars(engine)
            assert engine.BATCH_UNSUPPORTED == module.BATCH_UNSUPPORTED == (
                "profile batches are available on NX-OS, EOS, Junos, FortiOS, IOS and IOS XE")
            # Each access formats a new string. Use a marker to check forwarding by identity.
            marker = object()
            monkeypatch.setitem(vars(module), name, marker)
            assert engine.BATCH_UNSUPPORTED is marker
        else:
            assert vars(engine)[name] is vars(module)[name], name


@pytest.mark.parametrize("part", PARTS)
def test_a_part_takes_only_constants_from_another_part(part):
    for node in ast.walk(_tree("engine_" + part)):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("netops_admin.engine"):
            assert node.module == "netops_admin.engine_values"
        if isinstance(node, ast.ImportFrom) and node.module == "netops_admin":
            assert not [alias.name for alias in node.names if alias.name.startswith("engine")]


@pytest.mark.parametrize("part", PARTS)
def test_a_part_reads_replaceable_functions_from_the_entry_module(part):
    direct = [(node.id, node.lineno) for node in ast.walk(_tree("engine_" + part))
              if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in REPLACED]
    assert direct == []


def test_a_replaced_function_is_used_by_the_part_that_defines_it(monkeypatch):
    calls = []
    monkeypatch.setattr(engine, "build_plan_with_operation", lambda *args, **options: (calls.append(args), "operation"))
    assert engine.build_plan("eos", b"snapshot", "request") is None
    assert calls == [("eos", b"snapshot", "request")]
