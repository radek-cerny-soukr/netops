"""Offline inspection of the same durable journal used by admin recover."""
import inspect
import re
from types import SimpleNamespace

import pytest

from netops_admin import execute
from netops_admin.export_state import ready
from netops_admin.state import Store
from netops_core.plugins.lx.adapter import linux_admin, transaction
from test_changeset import lab, document
from test_execute import FakeFortiOS, approved_apply, make_runtime, request
from test_fabric_engine_pair import _interrupted_pair
from test_linux_admin import _killed_apply, enrolled, fake, runtime
import test_zoneflex_admin as zf
from test_zoneflex_admin import zoneflex


def issues(config):
    return [(p.kind, p.device) for p in ready(config)]


@pytest.mark.parametrize("block", [1, 2])
def test_stop_after_real_safeguard_or_write(tmp_path, block):
    device = FakeFortiOS()
    run = make_runtime(tmp_path, device)
    calls = []

    def stop_after_write(fake, lines):
        calls.append(lines)
        if len(calls) == block:
            fake._run(lines)
            raise KeyboardInterrupt

    device.on_apply = stop_after_write
    with pytest.raises(KeyboardInterrupt):
        approved_apply(run, "lab", request())
    assert device.stitches and ("new-host" in device.addresses) == (block == 2)
    assert issues(run.config) == [("unfinished", "lab"), ("armed", "lab")]
    device.on_apply = None
    execute.recover(run, "lab")
    assert not ready(run.config)


def test_confirmed_change_with_guard_history_is_safe(tmp_path):
    run = make_runtime(tmp_path, FakeFortiOS())
    assert approved_apply(run, "lab", request())["result"] == "confirmed"
    assert not ready(run.config)


def test_linux_timer(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    assert fake.guard_units()
    assert issues(restarted.config) == [("unfinished", running["device"]), ("armed", running["device"])]


def test_linux_change_stopped_in_each_phase(tmp_path, runtime, fake):
    # the phases come from the executor itself, so a new open phase has to be added to the export as well
    journaled = set(re.findall(r'\b_set\(tx, "([a-z_-]+)"', inspect.getsource(transaction.Executor)))
    final = set(linux_admin.FINAL)
    assert final < journaled and {"staging", "login_verified", "restored"} < journaled
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    armed = set()
    for phase in journaled | {transaction.Transaction.phase}:
        running["linux_transaction"]["phase"] = phase
        restarted.store.save(running)
        found = issues(restarted.config)
        assert found[0] == ("unfinished", running["device"]), phase
        if ("armed", running["device"]) in found:
            armed.add(phase)
    assert armed == journaled - final


def test_zoneflex_interruption_needs_compensation_without_a_timer(zoneflex):
    run, ap, _ = zf.enrolled(zoneflex)
    preview = zf.approved(run, ap)
    zf.crash_at(run, "sent")
    with pytest.raises(zf.Crash):
        execute.apply(run, "ap", zf.request(), expected_plan_sha256=preview["plan_sha256"])
    assert ap.name == zf.AFTER
    assert issues(run.config) == [("unfinished", "ap")]


def test_fabric_pair_each_peer_has_its_own_timer(tmp_path, monkeypatch):
    _, lab, interrupted = _interrupted_pair(monkeypatch, "between-cancels")
    assert lab.armed == [False, True]
    store = Store(tmp_path)
    store.save(dict(interrupted, device="left", pair_devices=["left", "right"],
                    change_id="a" * 32, request_id="example-pair"))
    assert issues(SimpleNamespace(state_dir=tmp_path)) == [
        ("unfinished", "left"), ("unfinished", "right"), ("armed", "right")]


def test_old_device_and_any_block_reason_even_without_configured_devices(tmp_path):
    store = Store(tmp_path)
    store.block("previous", None, "administrator table")
    store.save(dict(device="old", request_id="example-request", change_id="b" * 32, status="running"))
    assert issues(SimpleNamespace(state_dir=tmp_path)) == [("unfinished", "old"), ("blocked", "previous")]


def test_unverified_guard_still_needs_recovery_after_finish(tmp_path):
    device = FakeFortiOS()
    device.unreachable_after_apply = lambda _lines: True
    run = make_runtime(tmp_path, device)
    record = approved_apply(run, "lab", request())
    assert record["status"] == "finished" and device.stitches
    assert issues(run.config) == [("armed", "lab"), ("blocked", "lab")]


def test_interrupted_changeset_before_first_device_operation(lab, document):
    from netops_admin.changeset import run

    instance, *_ = lab
    preview = run.preview(instance, document, issue=False)

    def interrupted(device):
        raise KeyboardInterrupt

    instance.access_factory = interrupted
    with pytest.raises(KeyboardInterrupt):
        run.apply(instance, document, preview["changeset_sha256"], ticket=False)
    assert run.status(instance, document["changeset_id"], steps=False)["status"] == "running"
    assert not instance.store.running("lab")
    assert issues(instance.config) == [("unfinished", "lab"), ("unfinished", "sw")]
