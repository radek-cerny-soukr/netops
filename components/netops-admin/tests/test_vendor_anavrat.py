"""Public Admin behavior on old files and simulated responses, also runnable against the previous release."""

from contextlib import nullcontext
import json
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_admin import cli, execute, export_state, plugin_host, profiles, state
from netops_admin.errors import StateUnreadable
from test_admin_approval import CODE, enforced, operator, pair_enforced  # noqa: F401
from test_family_recover import interrupted
from test_mcp_server import call as tool

CHANGE = "a" * 32
DIGEST = "b" * 64


@pytest.mark.parametrize("result,code", [
    ("ready", 0), ("confirmed", 0), ("rejected", 3), ("refused", 3),
    ("unknown", 7), ("revert-failed", 7), ("incomplete", 4),
])
def test_junos_exit_and_output(monkeypatch, capsys, result, code):
    layer = plugin_host.family_layer("junos", "adapter.acli")
    answer = {"result": result}
    monkeypatch.setattr(layer, "cli__main", lambda *_args, **_kwargs: answer)
    target = ["--host", "example", "--login", "user", "--ssh-sha256", "pin"]
    for args, expected in ((["restore-junos", *target, "--input", "source"], code),
                           (["backup-junos", *target, "--directory", "backups"], 0),
                           (["backup-junos-unseal", "--input", "source", "--output", "file"], 0)):
        assert cli._main(args) == expected
        assert capsys.readouterr().out == json.dumps(dict(answer, strict_layer=None), indent=2) + "\n"


@pytest.mark.parametrize("op", ["save", "update"])
def test_preview_preserves_digest_and_evidence_order(monkeypatch, op):
    device = SimpleNamespace(name="left", platform="fabric_engine")
    events = Mock()
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"left": device}), store=events)
    item = SimpleNamespace(op=op, fingerprint=lambda: DIGEST)
    plan = dict(table="startup-config" if op == "save" else "vlan", firmware="example", plan_sha256=DIGEST)
    events.lock.return_value = events.target_lock.return_value = nullcontext()
    events.session.return_value = nullcontext(("writer", "reader"))
    events.prepared.return_value = None, None, plan, None
    events.find.return_value = SimpleNamespace(rollback_evidence="evidence")
    for name in ("target", "target_lock", "budgets", "fabric_engine_session", "fabric_engine_prepared"):
        monkeypatch.setattr(execute, "_" + name, getattr(events, name.removeprefix("fabric_engine_")))
    monkeypatch.setattr(profiles, "find_profile", events.find)
    reply = execute.preview(runtime, "left", item)
    expected = dict(result="ready", plan=plan, plan_sha256=DIGEST)
    trace = [call.target(runtime, "left", item), call.lock("left"), call.target_lock(device),
             call.budgets(runtime, device), call.session(runtime, device),
             call.prepared(runtime, device, item, "writer", "reader", preview_only=True)]
    if op != "save":
        expected["rollback_evidence"] = "evidence"
        trace.append(call.find("fabric_engine", "vlan", "example"))
    assert events.mock_calls == trace
    assert list(reply.items()) == list(expected.items())


@pytest.mark.parametrize("platform,mode,fail,step", [
    ("exos", None, False, "configuration_saved"),
    ("exos", "running-configuration-only", False, "running_configuration_only"),
    ("exos", "startup-config", True, "persist_failed"),
    ("eos", "running-configuration-only", False, "configuration_saved"),
])
def test_persist_journal(monkeypatch, platform, mode, fail, step):
    plan = {"platform": platform, "table": "vlan"}
    if mode:
        plan["exos_save_mode"] = mode
    record = {"plan": plan}
    events = Mock()
    if fail:
        events.persist.side_effect = OSError("offline")
    else:
        events.persist.return_value = True
    events.spec.return_value = "spec"
    monkeypatch.setattr(execute, "_spec", events.spec)
    monkeypatch.setattr(execute, "_step", events.step)
    monkeypatch.setattr(execute._return_extreme(), "record_save", events.record_save)
    assert execute._persist("runtime", events, "access", record) is (not fail)
    trace = [] if step == "running_configuration_only" else [call.spec(record), call.persist("access", "spec")]
    trace.append(call.step("runtime", record, step, *(("OSError",) if fail else ())))
    if step == "configuration_saved":
        trace.append(call.record_save("runtime", "access", record, plan))
    assert events.mock_calls == trace


@pytest.mark.parametrize("kind,handler", [
    ("fabric-engine-guarded", "_recover_fabric_engine"),
    ("fabric-engine-restart-restore", "_recover_fabric_engine_restart"),
    ("fabric-engine-pair", "recover_pair"),
])
def test_recover_old_journal(tmp_path, monkeypatch, kind, handler):
    runtime = interrupted(tmp_path, kind, pair_devices=["lab", "right"])
    runtime.config.devices["lab"] = SimpleNamespace(name="lab", platform="fabric_engine",
                                                   host_key_fingerprint="SHA256:" + "A" * 43)
    record = runtime.store.records()[0]
    target = plugin_host.xt_layer("adapter.recover_extreme") if handler == "recover_pair" else execute
    recover = Mock(return_value={"result": "confirmed"})
    monkeypatch.setattr(target, handler, recover)
    assert execute.recover(runtime, "lab") == [recover.return_value]
    if handler == "recover_pair":
        recover.assert_called_once_with(runtime, record)
    else:
        recover.assert_called_once_with(runtime, runtime.config.devices["lab"], record)


def legacy_file(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)


def blocked_export(root, **fields):
    path = root / "changes" / "operations" / (CHANGE + ".json")
    record = dict(device="left", change_id=CHANGE, request_id="request-id", status="running", **fields)
    legacy_file(path, record)
    before = path.read_bytes()
    read = Mock(side_effect=AssertionError("export accessed private material"))
    document, issues, confirmed = export_state.collect(root, read, read, read, enabled=True)
    assert document is None and not confirmed and path.read_bytes() == before
    assert all(p.operation == CHANGE for p in issues)
    return [(p.kind, p.device) for p in issues]


FABRIC = "arming armed applying verified canceling unknown recovery_pending".split()
LINUX = "staging armed writing reloaded login_verified confirming reverting awaiting_expiry restored".split()


@pytest.mark.parametrize("field,armed,inactive", [
    ("fabric_engine_transaction", FABRIC, "prepared confirmed recovered refused saved saving save_unknown"),
    ("linux_transaction", LINUX, "prepared confirmed reverted refused revert-failed unknown"),
])
def test_legacy_export_phases(tmp_path, field, armed, inactive):
    for phase in armed + inactive.split():
        result = blocked_export(tmp_path, **{field: {"phase": phase}})
        assert result == [("unfinished", "left")] + ([("armed", "left")] if phase in armed else []), phase


@pytest.mark.parametrize("left,right", [("armed", "unknown"), ("verified", "confirmed"),
                                        ("confirmed", "arming"), ("recovery_pending", "account")])
def test_legacy_pair_export(tmp_path, left, right):
    transactions, expected = [], []
    for name, phase in (("left", left), ("right", right)):
        transactions.append({"phase": phase} if phase != "account" else {"mode": "account", "phase": "armed"})
        expected.append(("unfinished", name))
        if phase in FABRIC:
            expected.append(("armed", name))
    result = blocked_export(tmp_path, kind="fabric-engine-pair", pair_devices=["left", "right"],
                            pair_transactions=transactions, fabric_engine_transaction={"phase": "armed"})
    assert result == expected


def test_timer_precedence(tmp_path):
    guard = {"fire_at": "later"}
    one = [("unfinished", "left")]
    assert blocked_export(tmp_path, fabric_engine_transaction={"phase": "confirmed"}, safeguard=guard) == one
    account = {"mode": "account", "phase": "armed"}
    assert blocked_export(tmp_path, fabric_engine_transaction=account) == one
    assert blocked_export(tmp_path, fabric_engine_transaction=account, safeguard=guard) == one + [("armed", "left")]
    assert blocked_export(tmp_path, safeguard=guard, steps=[{"step": "safeguard_removed"}]) == one


@pytest.mark.parametrize("action", ["status", "verify"])
def test_maintenance_reads_do_not_issue_tickets(monkeypatch, action):
    from netops_admin import mcp_server

    runtime = object()
    events = Mock()
    events.run.return_value = {"result": "ready"}
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    monkeypatch.setattr(mcp_server, "_approval_issued", events.issue)
    monkeypatch.setattr(mcp_server, "_approved", events.redeem)
    monkeypatch.setattr(execute, "run_maintenance", events.run)
    expected = DIGEST if action == "verify" else None
    change = CHANGE if action == "verify" else None
    result = tool("admin_fortios_maintenance", dict(device="gate", action=action, expected_plan_sha256=expected,
                                                     change_id=change))
    assert result["result"] == "ready"
    assert events.mock_calls == [call.run(runtime, "gate", action, None, expected_plan_sha256=expected,
                                          change_id=change)]


def test_swapped_pair_cannot_use_approval(pair_enforced, capsys):
    lab, runtime, body, names = pair_enforced
    preview = tool("admin_fabric_engine_pair_preview", body)
    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    swapped = dict(body, peers=body["peers"][::-1], expected_plan_sha256=preview["plan_sha256"])
    assert swapped["peers"][0]["device"] == names[1]
    result = tool("admin_fabric_engine_pair_apply", swapped)
    assert result["reason_codes"] == [CODE]
    assert not lab.events and runtime.store.operation_for_request(body["request_id"]) is None


def point(n):
    return dict(sha256=f"{n:064x}", file=f"save{n}.cfg", system_mac="example", system_type="switch", build="base")


def test_restore_points_legacy_read_and_strict_write(tmp_path):
    store = state.Store(tmp_path)
    path = tmp_path / "restore-points/left.exos.json"
    assert store.exos_restore_points("left") == []
    old = dict(point(0), extra=True)
    legacy_file(path, {"device": "left", "points": [old]})
    assert store.exos_restore_points("left") == [old]
    for invalid in (old, dict(point(0), build=5), {"sha256": DIGEST}):
        with pytest.raises(ValueError, match="invalid restore point"):
            store.record_exos_restore_point("left", invalid)
    assert store.exos_restore_points("left") == [old]
    for n in range(1, 66):
        store.record_exos_restore_point("left", point(n))
    assert store.exos_restore_points("left") == [point(i) for i in range(2, 66)]
    updated = dict(point(2), file="new.cfg")
    store.record_exos_restore_point("left", updated)
    assert state.Store(tmp_path).exos_restore_points("left") == [point(i) for i in range(3, 66)] + [updated]
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("device,points", [
    ("right", []), ("left", None), ("left", {}), ("left", [None]), ("left", [{}]), ("left", [dict(point(1), file=3)]),
])
def test_restore_points_corruption(tmp_path, device, points):
    store = state.Store(tmp_path)
    path = tmp_path / "restore-points/left.exos.json"
    legacy_file(path, {"device": device, "points": points})
    before = path.read_bytes()
    with pytest.raises(StateUnreadable):
        store.exos_restore_points("left")
    with pytest.raises(StateUnreadable):
        store.record_exos_restore_point("left", point(2))
    assert path.read_bytes() == before
