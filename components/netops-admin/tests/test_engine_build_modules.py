"""The four steps of one plan: their order, the state they share and the unchanged entry point."""

import ast
import importlib
import inspect
from pathlib import Path

import pytest

import netops_admin
from netops_admin import engine
from test_junos import BASELINE, FIRMWARE, request as junos_request

STEPS = {"input": "read_input", "state": "plan_state", "commands": "render_commands", "document": "write_document"}
PARAMETERS = {
    "platform": inspect.Parameter.empty, "snapshot_raw": inspect.Parameter.empty, "request": inspect.Parameter.empty,
    "firmware": None, "protected": None, "enrollment_probe": False, "ports": None, "undo": False, "device": None,
    "undo_plan": None, "batch_step": False, "manual_policy_uuid": False, "batch_volatile": (), "trusthost_key": None,
    "live_fortiadc_snmp": False, "vdom": None, "snmp_notify": None, "exos_sysname": None, "exos_model": None,
    "defer_fortios_tagged_check": False,
}
# Tests and callers replace these on the entry module, so the steps must look them up there on every call.
REPLACED = ("find_profile", "firmware_support", "canonical_changes", "plan_digest", "build_plan_with_operation",
            "adapter_for")


def _step(name):
    return importlib.import_module("netops_admin.engine_build_" + name)


@pytest.fixture
def calls(monkeypatch):
    """Record each step with its state instead of running it."""
    seen = []
    for name, function in STEPS.items():
        def record(p, name=name):
            seen.append((name, p))
            return ("plan", "operation") if name == "document" else None
        monkeypatch.setattr(_step(name), function, record)
    return seen


def test_the_signature_is_unchanged():
    parameters = inspect.signature(engine.build_plan_with_operation).parameters
    assert {name: parameter.default for name, parameter in parameters.items()} == PARAMETERS
    assert list(parameters) == list(PARAMETERS)
    assert {parameter.kind for parameter in parameters.values()} == {inspect.Parameter.POSITIONAL_OR_KEYWORD}


def test_the_steps_run_in_order_over_one_state_with_every_argument(calls):
    values = {name: object() for name in PARAMETERS}
    assert engine.build_plan_with_operation(**values) == ("plan", "operation")
    assert [name for name, _ in calls] == list(STEPS)
    state = calls[0][1]
    assert all(p is state for _, p in calls)
    assert vars(state) == values


def test_each_call_has_its_own_state(calls):
    engine.build_plan_with_operation("eos", b"first", "request")
    engine.build_plan_with_operation("eos", b"second", "request")
    assert calls[0][1] is not calls[4][1]
    assert [calls[0][1].snapshot_raw, calls[4][1].snapshot_raw] == [b"first", b"second"]


def test_a_batch_plan_of_the_first_step_ends_the_call(calls, monkeypatch):
    monkeypatch.setattr(_step("input"), "read_input", lambda p: ("batch", None))
    assert engine.build_plan_with_operation("eos", b"snapshot", "request") == ("batch", None)
    assert calls == []


@pytest.mark.parametrize("name", STEPS)
def test_a_step_reads_replaceable_functions_from_the_entry_module(name):
    source = Path(netops_admin.__file__).with_name("engine_build_" + name + ".py").read_text(encoding="utf-8")
    direct = [(node.id, node.lineno) for node in ast.walk(ast.parse(source))
              if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in REPLACED]
    assert direct == []


def test_functions_replaced_on_the_entry_module_are_used_by_a_real_plan(monkeypatch):
    seen = []
    for name in ("canonical_changes", "plan_digest"):
        def record(*args, name=name, original=getattr(engine, name), **options):
            seen.append(name)
            return original(*args, **options)
        monkeypatch.setattr(engine, name, record)
    plan = engine.build_plan("junos", BASELINE.encode(), junos_request(), firmware=FIRMWARE)
    assert plan["plan_sha256"]
    assert seen[0] == "canonical_changes" and seen[-1] == "plan_digest"
