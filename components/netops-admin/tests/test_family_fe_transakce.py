"""The Fabric Engine transaction is in the Extreme plugin; the role parts only bind to it."""

import ast
import json
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_fabric_engine_mcp_workflows import (  # noqa: F401 (admin is a fixture)
    admin, configure_vlan, fixture, replace_service, save_body, vlan_body,
)

from netops_admin import enrollment, execute, plugin_host
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from netops_admin.request import parse_request
from netops_core import api
from netops_core.domain import Role
from netops_core.host import HostUnavailable, current_host
from netops_core.session import SessionError

PARTS = {
    "execute_fabric_engine": ("adapter.transaction_fabric_engine", (
        "_fabric_engine_session", "_fabric_engine_status", "_fabric_engine_audit_after", "_fabric_engine_audit",
        "_fabric_engine_prepared", "_fabric_engine_start", "_fabric_engine_pair_start", "_fabric_engine_executor",
        "_fabric_engine_outcome", "_fabric_engine_run", "_require_fabric_engine_approval", "_fabric_engine_apply",
        "_fabric_engine_write_preflight", "_fabric_engine_undo_request", "_fabric_engine_undo_attempt",
        "_fabric_engine_recovery_pending", "_recover_fabric_engine")),
    "execute_fabric_engine_ops": ("adapter.transaction_ops_fabric_engine", (
        "_fabric_engine_account_baseline", "_fabric_engine_account_absent", "_recover_fabric_engine_account",
        "_fabric_engine_account_run", "_fabric_engine_check", "_fabric_engine_console", "_fabric_engine_restart",
        "_recover_fabric_engine_restart", "fabric_engine_restore", "require_empty_fabric_engine_vlan")),
}
# The names with a caller in the role, in its host for the plugins or in the operator command.
KEPT = {
    "execute_fabric_engine": {
        "_fabric_engine_session", "_fabric_engine_status", "_fabric_engine_audit_after", "_fabric_engine_audit",
        "_fabric_engine_prepared", "_fabric_engine_pair_start", "_require_fabric_engine_approval", "_fabric_engine_apply",
        "_fabric_engine_write_preflight", "_fabric_engine_undo_request", "_fabric_engine_undo_attempt",
        "_fabric_engine_recovery_pending", "_recover_fabric_engine"},
    "execute_fabric_engine_ops": {"_recover_fabric_engine_restart", "fabric_engine_restore"},
}
DEVICE = SimpleNamespace(name="example", platform="fabric_engine")


@pytest.mark.parametrize("part", PARTS)
def test_the_plugin_holds_the_transaction_and_the_role_only_calls_it(part):
    layer, names = PARTS[part]
    module = plugin_host.xt_layer(layer)
    assert [name for name in names if not callable(getattr(module, name, None))] == []
    tree = ast.parse(Path(execute.__file__).with_name(part + ".py").read_text(encoding="utf-8"))
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    assert set(functions) == KEPT[part]
    assert [name for name in set(names) - KEPT[part] if hasattr(execute, name)] == []
    for name, node in functions.items():
        called = {each.attr for each in ast.walk(node) if isinstance(each, ast.Attribute)}
        assert name in called
        if name != "_fabric_engine_session":
            assert isinstance(node.body[-1], ast.Return) and len(node.body) <= 3, name
            assert not any(isinstance(each, (ast.If, ast.Try, ast.With, ast.Raise)) for each in ast.walk(node)), name


def sessions(opened, *, writer=None, checker=None):
    """A runtime whose access opens the two sessions, or raises the given error in place of one."""
    class Access:
        @contextmanager
        def fabric_engine_shell(self, *, check=False):
            failure = checker if check else writer
            if failure is not None:
                raise failure
            opened.append(check)
            try:
                yield "checker" if check else "writer"
            finally:
                opened.remove(check)

    return SimpleNamespace(access_factory=lambda _device: Access())


@pytest.mark.parametrize("place", ["writer", "checker"])
@pytest.mark.parametrize("error, code", [
    (AccessError("synthetic"), "fabric_engine_read_unavailable"),
    (SessionError("synthetic", code="timeout"), "fabric_engine_read_timeout"),
    (SessionError("synthetic", code="disconnected"), "fabric_engine_read_unavailable"),
])
def test_a_session_that_does_not_open_is_the_refusal_of_the_role(place, error, code):
    opened = []
    with pytest.raises(Rejected) as refused:
        with execute._fabric_engine_session(sessions(opened, **{place: error}), DEVICE):
            pytest.fail("the block must not run")
    assert refused.value.reason_codes == [code] and opened == []


def test_unavailable_credentials_are_the_same_refusal():
    def unavailable(_device):
        raise AccessError("the credentials cannot be loaded")

    with pytest.raises(Rejected) as refused:
        with execute._fabric_engine_session(SimpleNamespace(access_factory=unavailable), DEVICE):
            pytest.fail("the block must not run")
    assert refused.value.reason_codes == ["fabric_engine_read_unavailable"]


@pytest.mark.parametrize("error, code", [
    (AccessError("synthetic"), "fabric_engine_read_unavailable"),
    (SessionError("synthetic", code="idle_timeout"), "fabric_engine_read_timeout"),
])
def test_a_session_lost_in_the_block_is_refused_and_closed(error, code):
    opened = []
    with pytest.raises(Rejected) as refused:
        with execute._fabric_engine_session(sessions(opened), DEVICE) as shells:
            assert shells == ("writer", "checker") and opened == [False, True]
            raise error
    assert refused.value.reason_codes == [code] and opened == []


@pytest.mark.parametrize("error", [Rejected(["other"], reason_codes=["other"]), OSError("other"), KeyboardInterrupt()])
def test_another_error_of_the_block_leaves_unchanged(error):
    opened = []
    with pytest.raises(type(error)) as caught:
        with execute._fabric_engine_session(sessions(opened), DEVICE):
            raise error
    assert caught.value is error and opened == []


def test_the_block_of_the_session_is_not_a_plugin_call():
    with execute._fabric_engine_session(sessions([]), DEVICE):
        with pytest.raises(HostUnavailable):
            current_host(Role.ADMIN)


def test_the_plugin_gets_the_session_refusal_as_its_own_error():
    with plugin_host.converting(), pytest.raises(api.Rejected) as refused:
        with current_host(Role.ADMIN).execute.fabric_engine_session(sessions([]), DEVICE):
            raise AccessError("synthetic")
    assert refused.value.reason_codes == ["fabric_engine_read_unavailable"]


def enrolled(runtime):
    enrollment.run(runtime, "example", None, fabric_engine=True)


def test_the_steps_of_the_journal_go_through_the_role(admin, monkeypatch):
    runtime, wire, _ = admin
    wire.running = fixture("running-derived")
    wire.configure_profile = lambda command: configure_vlan(wire, command)
    enrolled(runtime)
    seen, step = [], execute._step
    replace_service(monkeypatch, "_step",
                    lambda runtime, record, name, detail=None: seen.append(name) or step(runtime, record, name, detail))
    request = parse_request(json.dumps(vlan_body()).encode())
    preview = execute.preview(runtime, "example", request)
    record = execute.apply(runtime, "example", request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed"
    assert seen == ["fabric_engine_arming", "fabric_engine_armed", "fabric_engine_applying", "fabric_engine_verified",
                    "fabric_engine_audit_verified", "fabric_engine_canceling", "fabric_engine_confirmed"]
    assert [each["step"] for each in record["steps"]][:len(seen)] == seen


def test_a_protected_device_is_refused_before_any_read(admin):
    from dataclasses import replace

    runtime, wire, _ = admin
    device = replace(runtime.config.devices["example"], protected_device=True)
    request = parse_request(json.dumps(save_body()).encode())
    with wire.fabric_engine_shell() as writer, wire.fabric_engine_shell(check=True) as checker:
        with pytest.raises(Rejected) as refused:
            execute._fabric_engine_prepared(runtime, device, request, writer, checker, preview_only=True)
    assert refused.value.reason_codes == ["protected_device"] and wire.commands == []


def test_the_command_limit_of_the_role_applies(admin):
    runtime, wire, _ = admin
    wire.running = fixture("running-derived")
    enrolled(runtime)
    runtime.config.limits["plan_commands"] = 0
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, "example", parse_request(json.dumps(vlan_body()).encode()))
    assert refused.value.reason_codes == ["plan_commands"]


def test_recovery_without_a_write_is_rejected(admin):
    runtime, wire, _ = admin
    enrolled(runtime)
    request = parse_request(json.dumps(save_body()).encode())
    preview = execute.preview(runtime, "example", request)
    device = runtime.config.devices["example"]
    record, created = plugin_host.xt_layer("adapter.transaction_fabric_engine")._fabric_engine_start(runtime, device, request, preview["plan"])
    assert created and plugin_host.xt_layer("adapter.transaction_fabric_engine")._fabric_engine_start(runtime, device, request, preview["plan"])[1] is False
    settled, = execute.recover(runtime, "example")
    assert (settled["change_id"], settled["result"], settled["reason_codes"]) == (
        record["change_id"], "rejected", ["fabric_engine_interrupted_before_write"])


def test_recovery_of_another_target_stays_open(admin):
    runtime, wire, _ = admin
    enrolled(runtime)
    request = parse_request(json.dumps(save_body()).encode())
    preview = execute.preview(runtime, "example", request)
    record, _ = plugin_host.xt_layer("adapter.transaction_fabric_engine")._fabric_engine_start(runtime, runtime.config.devices["example"], request, preview["plan"])
    record["fabric_engine_transaction"] = {"binding": "0" * 64, "plan_sha256": preview["plan_sha256"],
                                           "phase": "save_unknown"}
    runtime.store.save(record)
    settled, = execute.recover(runtime, "example")
    assert (settled["status"], settled["result"], settled["reason_codes"]) == ("running", "unknown", ["plan_changed"])


def test_an_undo_needs_the_approval_of_the_affected_object(admin):
    runtime, _, _ = admin
    original = {"status": "finished", "result": "confirmed", "fabric_engine_inverse": {}, "device": "example",
                "change_id": "c" * 32, "plan": {"table": "ntp-server", "op": "create", "key": "192.0.2.9"}}
    with pytest.raises(Rejected) as refused:
        execute._fabric_engine_undo_request(runtime, original, "Undo", None)
    assert refused.value.reason_codes == ["endpoint_impact_required"]
    with pytest.raises(Rejected) as refused:
        execute._fabric_engine_undo_request(runtime, {**original, "device": "missing"}, "Undo", None)
    assert refused.value.reason_codes == ["plan_changed"]
