"""Apply decisions in isolation, independent of the Admin profile and approval fixtures."""

import ast
from importlib import import_module
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest


@pytest.fixture
def profiles_loaded_once():
    """The isolated adapter tests use no Admin profile loader."""


@pytest.fixture
def approval_off_unless_set():
    """These tests have no approval store or Admin configuration."""


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_apply_layer_in_isolation(family):
    result = subprocess.run([sys.executable, "-B", __file__, family], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def _eos(layer, adapter, other):
    apply = layer.family_eos_apply
    device = SimpleNamespace(platform="eos", name="switch")
    request = SimpleNamespace(table="startup-config")
    with patch.object(apply, "individual_action", return_value=True) as individual, \
            patch.object(apply, "saves_startup", return_value=False) as save:
        assert layer.execute_apply__action(device, request, None)
        save.assert_not_called()
        assert not layer.execute_apply__action(device, request, None, save_kinds={})
        individual.assert_called_once_with("eos", request, None)
        save.assert_called_once_with({}, "eos", request)
    document = Mock(return_value=object())
    migrated = Mock(return_value=True)
    for platform, expected in (("nxos", False), ("eos", True)):
        device.platform = platform
        assert layer.execute_apply__apply("keeps_baseline", device, baseline_document=document,
                                         eos_1_0_15_baseline=migrated) is expected
    document.assert_called_once_with(device.name)
    migrated.assert_called_once_with(device, document.return_value)
    with patch.object(apply.family_eos_dispatch, "_eos_individual_kinds", return_value={"boot": "boot-kind"}):
        kind = layer.execute_apply__apply("individual_kind", device, {"table": "boot"})
        assert kind == "boot-kind"
        with patch.object(apply, "runs", return_value=True) as runs:
            assert layer.execute_apply__apply("runs", kind)
            runs.assert_called_once_with(kind)

    plan = {"table": "ntp"}
    with patch.object(layer.family_eos_change, "polls_readback", return_value=True) as polls:
        assert layer.execute_change__check_account_read(adapter, plan)
        polls.assert_called_once_with(adapter, plan)
    execute = layer.execute_change__execute
    assert not execute("changes_in_session", other, plan)
    assert execute("changes_in_session", adapter, plan)
    adapter.changes_in_session.assert_called_once_with(plan)
    access = SimpleNamespace(snapshot=lambda: "before")
    check = Mock(return_value=True)
    for staged in (False, True):
        assert execute("session_returned", staged, adapter, access, {}, plan, None,
                       check_returned=check) is (True if staged else None)
    check.assert_called_once_with(plan, b"before")


def _junos(layer, adapter, other):
    apply = layer.family_junos_apply
    device = SimpleNamespace(platform="junos")
    request = SimpleNamespace(table="authentication-order")
    with patch.object(apply, "undo_needs_opt_in", return_value=True) as opt_in, \
            patch.object(apply, "restart_action", return_value=False) as restart, \
            patch.object(apply, "action_kind", return_value="cluster") as action_kind:
        assert layer.execute_apply__opt_in(device, request)
        opt_in.assert_called_once_with("junos", request.table)
        assert not layer.execute_apply__action(device, request)
        restart.assert_called_once_with(device, request)
        adapter_package = import_module(layer.__package__)
        kinds = SimpleNamespace(execute_values__JUNOS_FAILOVER_KIND="cluster")
        with patch.object(adapter_package, "aback", kinds, create=True):
            assert layer.execute_apply__apply({}) == "cluster"
        action_kind.assert_called_once_with({}, failover_kind="cluster")

    execute = layer.execute_change__execute
    plan = {"batch_steps": [{}, {}]}
    assert not execute("commits_batch", other, plan)
    assert not execute("commits_batch", adapter, {})
    assert execute("commits_batch", adapter, plan)
    assert execute("refuses_foreign_commit", adapter)
    assert not execute("refuses_foreign_commit", other)
    assert execute("install_steps", False) == ()
    events = list(execute("install_steps", True))
    access, clock = SimpleNamespace(), Mock(return_value=17)
    record = {"safeguard": {}, "batch_results": [{"index": 1}, {"index": 2}]}

    def batch(session, current, approved, spec, begin_step, now):
        assert (session, current, approved, now) == (access, record, plan, clock)
        events.append("apply_batch")
        begin_step(1)
        session.line_sent(1)
        return ["failed"], now(), 2

    adapter.apply_batch = batch
    result = layer.family_junos_change.install_batch(
        SimpleNamespace(monotonic=clock), adapter, access, record, plan, None, 10, events.append, events.append,
        started_batch_steps=lambda rec: {"1"})
    assert result == (["failed"], 17, 2)
    assert events == ["change_start", "apply_batch", 1, 1]
    assert access.line_sent is None
    record["safeguard"]["install"] = "candidate-discarded"
    assert execute("candidate_discarded", True, record, started_batch_steps=lambda rec: {"1"})
    assert record["batch_results"] == [{"index": 1, "rollback": "candidate-discarded"}, {"index": 2, "result": "failed"}]
    assert execute("restarted_timer", True, adapter, access, record) is None
    adapter.safeguard_rearmed.assert_not_called()
    completed = {"batch_results": [{}, {}]}
    assert not execute("verifies_step", False, completed, 1)
    assert execute("verifies_step", True, completed, 2)
    assert completed["batch_results"] == [{}, {"result": "verified"}]


def _isolated(family):
    from netops_core import plugins
    from netops_core.domain import Role
    from netops_core.host import converting_errors

    root = "netops_core.plugins." + family
    layer = import_module(root + ".adapter.aapply")
    adapter = SimpleNamespace(changes_in_session=Mock(return_value=True), discard_routing_session=Mock(return_value=True),
                              safeguard_rearmed=Mock())
    other = object()
    adapters = {"eos": adapter, "junos": adapter}
    host = SimpleNamespace(execute=SimpleNamespace(adapters=lambda: adapters))
    with converting_errors(lambda error: error, host=lambda: host, role=Role.ADMIN):
        {"ar": _eos, "ju": _junos}[family](layer, adapter, other)
    assert "PACKAGES" not in vars(plugins) and not plugins._ROLES
    assert not {"netops_admin", "netops_auditor", "netops_helper"}.intersection(sys.modules)
    assert not any(name.startswith("netops.") for name in sys.modules)
    assert all(name == root or name.startswith(root + ".") for name in sys.modules
               if name.startswith("netops_core.plugins."))


def _function(module, name):
    path = Path(__file__).parents[1] / "src" / "netops_admin" / (module + ".py")
    return next(node for node in ast.parse(path.read_bytes()).body if isinstance(node, ast.FunctionDef) and node.name == name)


def test_admission_ends_before_audit_and_device_access():
    apply = _function("execute_apply", "_apply")
    locks = next(node for node in apply.body if isinstance(node, ast.With))
    assert [ast.unparse(item.context_expr.func) for item in locks.items] == [
        "runtime.store.lock", "netops_admin.execute._target_lock", "ExitStack"]
    admission = next(node for node in locks.body if isinstance(node, ast.With)
                     and ast.unparse(node.items[0].context_expr) == "runtime.store.admission()")
    calls = sorted((node.lineno, node.func.attr) for node in ast.walk(locks)
                   if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute))
    assert [name for line, name in calls if admission.lineno < line <= admission.end_lineno and
            name in {"_known", "_budgets", "save", "save_baseline", "remember_request"}] == [
                "_known", "_budgets", "save", "save_baseline", "remember_request"]
    assert [name for line, name in calls if line > admission.end_lineno and
            name in {"_audit_start", "foreign_sessions", "_execute"}] == ["_audit_start", "foreign_sessions", "_execute"]


def test_atomic_batch_starts_before_install_and_skips_individual_writes():
    change = _function("execute_change", "_execute")
    start = next(node for node in change.body if isinstance(node, ast.For) and isinstance(node.iter, ast.Call)
                 and ast.unparse(node.iter.func) == "junos.execute_change__execute")
    assert ast.unparse(start.iter.args[0]) == "'install_steps'"
    assert ast.unparse(start.body[0]) == "netops_admin.execute._step(runtime, record, step)"
    calls = {node.func.attr: node for node in ast.walk(change)
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)}
    assert start.end_lineno < calls["install_batch"].lineno
    writes = [node for node in ast.walk(change) if isinstance(node, ast.Call) and ast.unparse(node.func) == "_batch_write"]
    assert len(writes) == 1
    guard = next(node for node in ast.walk(change) if isinstance(node, ast.If) and writes[0] in ast.walk(node.body[0]))
    assert ast.dump(guard.test) == ast.dump(ast.parse("'batch_steps' in plan and not atomic_batch", mode="eval").body)
    assert ast.unparse(guard.orelse[0].test) == "not (staged or atomic_batch)"


if __name__ == "__main__":
    _isolated(sys.argv[1])
