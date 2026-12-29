"""Recover never reports `confirmed` for a cycle whose live run journaled `confirm_unverified`.

The live run of a PoE cycle or port bounce journals `confirm_unverified` when the end of its own safeguard is not
proven at the confirmation (the removal is not verified, the EOS commit of the timer session raised). The live run
then never confirms; recover after an interruption at that point must not either, whatever special branch of the
cycle it takes:

- EXOS with the safeguard still installed (exos_poe.recover_installed would prove the cycle and confirm): the
  safeguard returns the port as for any interrupted change (the safe return is kept), the result is not confirmed.
- EXOS, EOS and IOS XE with the safeguard gone and the port back on its configuration before (the generic cycle
  branch, eos_cycle.recover_disarmed and ios_cycle.recover_return would confirm): the result is unknown, the device
  stays blocked and recover writes nothing (no save).

Real path: the cycle apply of each platform over its fake switch (measured output layouts), the failure injected at
the safeguard removal of the adapter, the interruption raised right after the live run journaled confirm_unverified,
then execute.recover."""
import re

import pytest
from legacy_cycle import legacy_cycle

from fake_eos import FakeEos
from fake_exos import FakeExos
from netops_admin import execute, plugin_host
from netops_core.plugins.cs.adapter import exec_ios

eos_cycle = plugin_host.family_layer("eos", "adapter.eos_cycle")
exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")

import test_eos_eos_port_maintenance as eos_maintenance
import test_exos_port_admin_poe as exos_admin
import test_ios_xe_port_maintenance as xe_maintenance
from approved_apply import approved_cycle

exos_poe = plugin_host.xt_layer("plan.exos_poe")

exec_exos = plugin_host.xt_layer("adapter.exec_exos")

UNVERIFIED = "interrupted after an unverified confirmation; the port is back on its configuration before, " \
             "the cycle is not confirmed"


class Interrupted(BaseException):
    pass


def steps(record):
    return [step["step"] for step in record["steps"]]


def _interrupt_after_unverified(monkeypatch):
    """The live run stops right after it journaled confirm_unverified, before it settles the change."""
    settle, finish = execute._settle_after_expiry, execute._finish

    def settle_interrupted(runtime, access, record, plan, reason, due, **kwargs):
        if "confirm_unverified" in steps(record):
            raise Interrupted()
        return settle(runtime, access, record, plan, reason, due, **kwargs)

    def finish_interrupted(runtime, record, result, *args, **kwargs):
        if "confirm_unverified" in steps(record) and "recovery_start" not in steps(record):
            raise Interrupted()
        return finish(runtime, record, result, *args, **kwargs)

    monkeypatch.setattr(execute, "_settle_after_expiry", settle_interrupted)
    monkeypatch.setattr(execute, "_finish", finish_interrupted)
    return lambda: (monkeypatch.setattr(execute, "_settle_after_expiry", settle),
                    monkeypatch.setattr(execute, "_finish", finish))


def _unverified_removal(monkeypatch, module, removed):
    """The safeguard removal of the confirmation is not verified; `removed` says whether the removal happened."""
    remove = module.remove_safeguard
    calls = []

    def unverified(access, record, spec):
        calls.append(record["change_id"])
        if len(calls) == 1 and "confirm_start" in steps(record):
            if removed:
                remove(access, record, spec)
            return False
        return remove(access, record, spec)

    monkeypatch.setattr(module, "remove_safeguard", unverified)
    return lambda: monkeypatch.setattr(module, "remove_safeguard", remove)


# ---- EXOS PoE cycle -------------------------------------------------------------------------------------------------


def _exos_unverified(tmp_path, monkeypatch, removed):
    device = FakeExos()
    runtime = exos_admin.poe_runtime(tmp_path, device)
    restore_removal = _unverified_removal(monkeypatch, exec_exos, removed)
    restore_run = _interrupt_after_unverified(monkeypatch)
    # The plugin uses the host's already bound execution services.
    with monkeypatch.context() as bindings, pytest.raises(Interrupted):
        services = plugin_host.host().execute
        bindings.setattr(services, "settle_after_expiry", plugin_host._service(execute._settle_after_expiry))
        bindings.setattr(services, "finish", plugin_host._service(execute._finish))
        approved_cycle(exos_poe, runtime, "sw", exos_admin.cycle_request(port="8"))
    restore_removal()
    restore_run()
    record, = runtime.store.running("sw")
    assert steps(record)[-2:] == ["confirm_start", "confirm_unverified"]
    assert exos_admin.clean(device) == removed
    # measured on X435 port 8 after the cycle (verification, A6): Configured Admin State enabled, searching; the same
    # fresh proof made recover confirm the cycle before
    device.poe_detail_measured["8"] = exos_admin.fixture("x435__A6-ip-detail-post.out")
    return device, runtime


def test_exos_recover_with_the_safeguard_installed_lets_it_return_and_never_confirms(legacy_cycle, tmp_path, monkeypatch):
    device, runtime = _exos_unverified(tmp_path, monkeypatch, removed=False)
    settled, = execute.recover(runtime, "sw")
    names = steps(settled)
    assert settled["result"] != "confirmed", (settled["result"], settled["reason"], names)
    assert (settled["result"], settled["reason"]) == ("reverted", "interrupted")
    assert "cycle_proven" not in names
    # the safe return of an interrupted cycle is kept: the safeguard ran and is removed, power is on
    assert device.history, "power is restored by the safeguard"
    assert exos_admin.clean(device) and not device.poe_disabled and not device.poe_off


def test_exos_recover_with_the_safeguard_gone_never_confirms(legacy_cycle, tmp_path, monkeypatch):
    device, runtime = _exos_unverified(tmp_path, monkeypatch, removed=True)
    blocks = len(device.applied_blocks)
    settled, = execute.recover(runtime, "sw")
    names = steps(settled)
    assert (settled["result"], settled["reason"]) == ("unknown", UNVERIFIED), names
    assert names[names.index("recovery_start"):] == ["recovery_start"]
    assert len(device.applied_blocks) == blocks, "recover writes nothing (no save)"
    assert runtime.store.blocked("sw")["change_id"] == settled["change_id"]


# ---- EOS port bounce and PoE cycle ----------------------------------------------------------------------------------


@pytest.mark.parametrize("action", [eos_cycle.BOUNCE, eos_cycle.POE])
def test_eos_recover_after_a_raised_timer_commit_never_confirms(legacy_cycle, tmp_path, monkeypatch, action):
    device = FakeEos()
    device.poe_ports[eos_maintenance.PORT] = "powered"
    runtime = eos_maintenance.runtime_for(tmp_path, device, safeguard_seconds=240)
    change = (eos_maintenance.bounce if action == eos_cycle.BOUNCE else eos_maintenance.poe_cycle)()
    plan = eos_cycle.preview(runtime, "lab-ceos", action, change)
    write = eos_cycle._target._guarded_write

    def committed_then_raised(access, lines, spec, left):
        answer = write(access, lines, spec, left)
        if any(re.fullmatch(r"configure session netops-[0-9a-f]+ commit", line) for line in lines):
            raise RuntimeError("the session to the switch dropped after the commit")
        return answer

    monkeypatch.setattr(eos_cycle._target, "_guarded_write", committed_then_raised)
    restore_run = _interrupt_after_unverified(monkeypatch)
    with monkeypatch.context() as bindings, pytest.raises(Interrupted):
        services = plugin_host.host().execute
        bindings.setattr(services, "settle_after_expiry", plugin_host._service(execute._settle_after_expiry))
        bindings.setattr(services, "finish", plugin_host._service(execute._finish))
        eos_cycle.apply(runtime, "lab-ceos", action, change, expected_plan_sha256=plan["plan_sha256"])
    restore_run()
    monkeypatch.setattr(eos_cycle._target, "_guarded_write", write)
    record, = runtime.store.running("lab-ceos")
    assert "confirm_unverified" in steps(record)
    blocks = len(device.applied_blocks)
    settled, = execute.recover(runtime, "lab-ceos")
    names = steps(settled)
    assert (settled["result"], settled["reason"]) == ("unknown", UNVERIFIED), names
    # recover only removes the disarmed, already committed own session (its safeguard); no write memory
    assert [block for block in device.applied_blocks[blocks:]] == [
        ["no configure session %s" % exec_eos.safeguard_label(settled["change_id"])]]
    assert runtime.store.blocked("lab-ceos")["change_id"] == settled["change_id"]


# ---- IOS XE port bounce ---------------------------------------------------------------------------------------------


def test_iosxe_recover_with_the_safeguard_gone_never_confirms(legacy_cycle, tmp_path, monkeypatch):
    device = xe_maintenance.Switch()
    runtime = xe_maintenance.make_runtime(tmp_path, device, seconds=300)
    wanted = xe_maintenance.bounce(xe_maintenance.PORT)
    plan = xe_maintenance.preview(runtime, wanted)
    restore_removal = _unverified_removal(monkeypatch, exec_ios, removed=True)
    restore_run = _interrupt_after_unverified(monkeypatch)
    with monkeypatch.context() as bindings, pytest.raises(Interrupted):
        services = plugin_host.host().execute
        bindings.setattr(services, "settle_after_expiry", plugin_host._service(execute._settle_after_expiry))
        bindings.setattr(services, "finish", plugin_host._service(execute._finish))
        xe_maintenance.apply(runtime, wanted, plan)
    restore_removal()
    restore_run()
    record, = runtime.store.running(xe_maintenance.TARGET)
    assert steps(record)[-2:] == ["confirm_start", "confirm_unverified"]
    assert device.timer is None
    saves = device.saves
    settled, = execute.recover(runtime, xe_maintenance.TARGET)
    names = steps(settled)
    assert (settled["result"], settled["reason"]) == ("unknown", UNVERIFIED), names
    assert device.saves == saves
    assert runtime.store.blocked(xe_maintenance.TARGET)["change_id"] == settled["change_id"]
