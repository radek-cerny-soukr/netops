"""Fabric Engine (VOSS) transactions through Admin and recorded ACLI/SFTP transports."""

from contextlib import contextmanager
from dataclasses import replace
from importlib import import_module
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace

import pytest

TESTS = Path(__file__).resolve().parents[1]
ADMIN = TESTS.parents[1] / "netops-admin/tests"


@pytest.mark.parametrize("name", ["backup_fabric_engine", "exec_fabric_engine", "fabric_engine_execution",
                                  "fabric_engine_restore", "fabric_engine_save"])
def test_adapter(name):
    from netops_admin import plugin_host
    from netops_core import api, registry

    with pytest.raises(ModuleNotFoundError) as missing:
        import_module("netops_admin." + name)
    assert missing.value.name == "netops_admin." + name
    layer = "adapter." + name
    view = plugin_host.xt_layer(layer)
    assert view is plugin_host.xt_layer(layer)
    assert view.__name__ == registry.layer(api.Family.EXTREME, layer).__name__ == "netops_core.plugins.xt." + layer


def start_replay(tmp_path, monkeypatch):
    """The Admin workflow module, its runtime, the recorded wire and the source (also used by sibling tests)."""
    from netops.bootstrap import provide_admin_configuration
    from netops_admin import approval, gate

    provide_admin_configuration()
    monkeypatch.setitem(gate._FALLBACK, "input", gate.Input(document={
        "schema": "netops-security-modes-1", "admin_gate": "warn"}))
    monkeypatch.setattr(approval, "DEFAULT", approval.OFF)
    workflow = SimpleNamespace(**runpy.run_path(str(ADMIN / "test_fabric_engine_mcp_workflows.py")))
    runtime, wire, source = workflow.admin.__wrapped__(tmp_path, monkeypatch)
    return workflow, runtime, wire, source


@pytest.fixture
def replay(tmp_path, monkeypatch):
    return start_replay(tmp_path, monkeypatch)


def test_vlan_save_and_undo(replay):
    from netops_admin import execute

    workflow, runtime, wire, _ = replay
    _, plan, result = workflow.applied_vlan(runtime, wire)
    create = 'vlan create 3999 name "Guarded" type port-mstprstp 0'
    assert plan["plan"]["commands"] == [create]
    assert result["result"] == "confirmed"
    assert wire.writes == ["reset -in 1", create, "reset -cancel"]
    request = workflow.parse_request(json.dumps(workflow.save_body()).encode())
    preview = execute.preview(runtime, "example", request)
    saved = execute.apply(runtime, "example", request, expected_plan_sha256=preview["plan_sha256"])
    assert saved["result"] == "confirmed" and wire.running == wire.startup
    inverse = execute.preview_undo(runtime, result["change_id"], "Restore baseline", issue=True)
    undone = execute.undo(runtime, result["change_id"], "Restore baseline", inverse["plan_sha256"])
    assert undone["result"] == "confirmed"
    assert wire.writes == ["reset -in 1", create, "reset -cancel", "save config",
                           "reset -in 1", "vlan delete 3999", "reset -cancel"]
    assert wire.running == workflow.fixture("running-derived") != wire.startup
    events = [json.loads(row) for row in Path(runtime.config.audit_file).read_text().splitlines()]
    for change in (result, saved, undone):
        history = [event for event in events if event.get("change_id") == change["change_id"]]
        assert history[0]["event"] == "start" and history[-1]["event"] == "result"
        steps = [event["step"] for event in history if event["event"] == "step"]
        if change is saved:
            assert steps == ["fabric_engine_saving", "fabric_engine_saved"]
        else:
            assert "fabric_engine_audit_verified" in steps


def test_backup_and_unseal(replay, monkeypatch, tmp_path, capsys):
    from netops_admin import cli

    _, runtime, access, source = replay
    sample = SimpleNamespace(**runpy.run_path(str(ADMIN / "test_fabric_engine_backup.py")))
    wire = sample.wire.__wrapped__(tmp_path, monkeypatch)
    device = runtime.config.devices["example"]
    runtime.config.devices["example"] = replace(device, address=wire.device.address, port=wire.device.port)
    monkeypatch.setattr("netops_admin.config.load_config", lambda _: runtime.config)
    access.credential = wire.credential
    marker = ("fixture-" + "secret-" + str(27)).encode()
    wire.state["payload"] = sample.STARTUP.replace(
        b"ssh\n", b"ssh\nsnmp-server community " + marker + b" index first secname readgrp\n")

    def command(*args):
        assert cli.main(list(args), require_export=False) == 0
        output = capsys.readouterr()
        assert marker.decode() not in output.out + output.err
        return json.loads(output.out)

    saved = command("backup-fabric-engine", "--config", str(source), "--device", "example",
                    "--directory", str(wire.directory))
    assert saved["result"] == "confirmed" and wire.calls == ["list", "get"]
    archive = wire.directory / saved["artifact"]
    assert marker not in archive.read_bytes()
    inspected = command("backup-fabric-engine-inspect", "--input", str(archive))
    assert "snmp-server community <REDACTED> index first secname readgrp" in inspected["configuration"]["startup"]
    target = tmp_path / "candidate.cfg"
    restored = command("backup-fabric-engine-unseal", "--input", str(archive), "--output", str(target))
    assert restored["result"] == "confirmed" and target.read_bytes() == wire.state["payload"]


def test_guarded_restore(replay, monkeypatch):
    workflow, runtime, wire, source = replay
    workflow.test_guarded_restore_verifies_running_and_leaves_save_separate(
        (runtime, wire, source), monkeypatch, None, "confirmed", None)
    assert wire.running == workflow.fixture("running-derived")
    assert [cmd for _, cmd in wire.commands if cmd.startswith(("reset ", "vlan ", "save "))] == [
        "reset -in 1", "vlan delete 3999", "reset -cancel"]


def incomplete_identity(workflow, wire):
    original = wire.fabric_engine_shell

    @contextmanager
    def shell(*, check=False):
        with original(check=check) as channel:
            run = channel.run
            seen = 0

            def read(command):
                nonlocal seen
                if not check and command == workflow.fe.SYS_INFO:
                    seen += 1
                    if seen == 2:
                        return replace(run(command), stdout=b"incomplete\n")
                return run(command)

            channel.run = read
            yield channel

    wire.fabric_engine_shell = shell


def test_recovery_keeps_identity_refusal(replay):
    from netops_admin import execute

    workflow, runtime, wire, _ = replay
    wire.ambiguous_cancel = True
    _, _, result = workflow.applied_vlan(runtime, wire)
    assert result["result"] == "unknown"
    writes = list(wire.writes)
    record = runtime.store.operation(result["change_id"])
    # The same persisted transaction, after its reset deadline.
    for field in ("arming_started", "deadline_earliest", "deadline_latest"):
        record["fabric_engine_transaction"][field] -= 120
    runtime.store.save(record)
    incomplete_identity(workflow, wire)
    recovered, = execute.recover(runtime, "example")
    transaction = recovered["fabric_engine_transaction"]
    assert transaction["phase"] == "recovery_pending"
    assert transaction["reason"] == "fabric_engine_identity_unverified"
    assert wire.writes == writes


def test_pair_invalid_plan_reaches_admin_handler(replay, monkeypatch):
    from netops_admin import errors, plugin_host
    from netops_core import api

    monkeypatch.syspath_prepend(str(ADMIN))
    sample = runpy.run_path(str(ADMIN / "test_fabric_engine_pair.py"))
    peers, runtime, lab = sample["peers_and_runtime"](monkeypatch, "create")
    peers[0].change = replace(peers[0].change, binding="stale")
    fabric_engine_pair = plugin_host.xt_layer("plan.fabric_engine_pair")
    record = {"pair_transactions": [None, None]}
    # Characterization only: the test supplies converting() around arm. Inside the pair
    # handler the refusal stays in the plugin until the rollback is complete.
    executor = fabric_engine_pair._executor(runtime, peers[0], record, 0)
    with pytest.raises(errors.Rejected) as rejected:
        with plugin_host.converting():
            executor.arm(peers[0].change, expected_plan_sha256=peers[0].change.plan_sha256)
    finish = plugin_host.host().execute.finish
    observed = []

    def record_result(*args, **kwargs):
        observed.append((sys.exception(), kwargs["reason_code"]))
        return finish(*args, **kwargs)

    monkeypatch.setattr(plugin_host.host().execute, "finish", record_result)
    result = fabric_engine_pair._run(runtime, record, peers)
    (handled, code), = observed
    error = rejected.value
    assert isinstance(handled, api.Rejected) and handled.reason_codes == error.reason_codes
    assert code == "plan_changed"
    assert type(error) is errors.Rejected and error.reason_codes == ["plan_changed"]
    assert isinstance(error.__cause__, api.Rejected)
    assert result["result"] == "reverted" and not any(lab.armed)


def test_pair_preserves_executor_class(replay, monkeypatch):
    from netops_admin import plugin_host
    from netops_core import api, registry

    pair = plugin_host.xt_layer("plan.fabric_engine_pair")
    monkeypatch.syspath_prepend(str(ADMIN))
    sample = runpy.run_path(str(ADMIN / "test_fabric_engine_pair.py"))
    peers, runtime, _ = sample["peers_and_runtime"](monkeypatch, "create")
    cls = registry.layer(api.Family.EXTREME, "adapter.exec_fabric_engine").Executor
    executor = pair._executor(runtime, peers[0], {"pair_transactions": [None, None]}, 0)
    assert type(executor) is cls


def test_arm_refuses_revoked_build_before_reset(replay, monkeypatch):
    from netops_core.plugins.xt.plan import fabric_engine_enrollment

    workflow, runtime, wire, _ = replay
    save = runtime.store.save

    def persist(record):
        save(record)
        if record.get("fabric_engine_transaction", {}).get("phase") == "arming":
            monkeypatch.setattr(fabric_engine_enrollment, "_GUARD_BUILDS", frozenset())

    monkeypatch.setattr(runtime.store, "save", persist)
    _, _, result = workflow.applied_vlan(runtime, wire)
    assert result["result"] == "rejected" and wire.writes == []
    transaction = runtime.store.operation(result["change_id"])["fabric_engine_transaction"]
    assert transaction["phase"] == "refused"
    assert transaction["reason"] == "fabric_engine_guard_unverified"


def test_recovery_catches_admin_callback_refusal(replay, monkeypatch):
    from netops_admin import execute, plugin_host
    from netops_core.plugins.xt.plan import fabric_engine_admin

    fabric_engine_enrollment = plugin_host.xt_layer("plan.fabric_engine_enrollment")

    workflow, runtime, wire, _ = replay
    wire.ambiguous_cancel = True
    _, _, result = workflow.applied_vlan(runtime, wire)
    writes = list(wire.writes)
    record = runtime.store.operation(result["change_id"])
    # A legacy account transaction with a restart safeguard needs a role readback.
    record["plan"]["table"] = "local-account"
    for field in ("arming_started", "deadline_earliest", "deadline_latest"):
        record["fabric_engine_transaction"][field] -= 120
    runtime.store.save(record)
    wire.running = workflow.fixture("running-derived")
    wire.uptime = b"SysUpTime    : 0 day(s), 00:00:02\n"

    def verify(checker, table, inverse, reverse):
        identity = fabric_engine_enrollment.identity(checker)
        fabric_engine_enrollment.require_write_firmware(replace(identity, build="unverified"))

    monkeypatch.setattr(fabric_engine_admin, "verify_account_recovery", verify)
    recovered, = execute.recover(runtime, "example")
    transaction = recovered["fabric_engine_transaction"]
    assert transaction["phase"] == "recovery_pending"
    assert transaction["reason"] == "fabric_engine_guard_unverified"
    assert wire.writes == writes


def test_restart_metadata_through_admin(replay, monkeypatch, capsys):
    workflow, runtime, wire, source = replay
    workflow.test_restart_restore_requires_approval_and_recovers_without_replaying_boot(
        (runtime, wire, source), monkeypatch, capsys)


def test_backup_preview_metadata(replay, tmp_path, monkeypatch, capsys):
    from netops_admin import cli

    _, runtime, access, source = replay
    sample = runpy.run_path(str(ADMIN / "test_fabric_engine_backup.py"))
    wire = sample["wire"].__wrapped__(tmp_path, monkeypatch)
    device = runtime.config.devices["example"]
    runtime.config.devices["example"] = replace(device, address=wire.device.address, port=wire.device.port)
    monkeypatch.setattr("netops_admin.config.load_config", lambda _: runtime.config)
    access.credential = wire.credential
    assert cli.main(["backup-fabric-engine", "--config", str(source), "--device", "example", "--preview"],
                    require_export=False) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["result"] == "ready" and preview["configurations_complete"]
    assert preview["components"]["running"]["sha256"] and preview["components"]["startup"]["sha256"]


def test_shell_startup_refusal_inside_plugin():
    from netops_admin import access, plugin_host
    from netops_core import api

    shell = access.FabricEngineAdminShell(SimpleNamespace(login="reader", _run=lambda _: SimpleNamespace(rc=1)))
    with plugin_host.converting():
        with pytest.raises(api.Rejected) as refused:
            shell.read_startup("/intflash/config.cfg")
    assert refused.value.reason_codes == ["fabric_engine_read_unverified"]


def test_restore_callbacks_do_not_affect_equality():
    from netops_admin import plugin_host

    restore = plugin_host.xt_layer("adapter.fabric_engine_restore")
    for kind, args in ((restore.GuardedVlanRestore, ("device", 1, 20)), (restore.RestartRestore, ("device",))):
        assert kind(*args, lambda: 1, lambda: 2) == kind(*args, lambda: 3, lambda: 4)
