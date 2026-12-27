"""Junos enrollment: the empty safeguard keeps its 10 minutes and only the commit of the probe carries 2 minutes."""
import datetime

import pytest

from approved_apply import approved_apply
from fake_junos import FakeJunos
from test_junos import NAME, make_runtime, request, steps

from netops_admin import audit, enrollment, execute, plugin_host
from netops_admin.errors import Rejected

exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
junos = plugin_host.family_layer("junos", "plan.junos")

BASE = datetime.datetime(2026, 12, 1, 12, 0, 0)
PORT = "ge-0/0/2"
PROBE_COMMIT = 'commit confirmed 2 comment "netops-change"'
CHANGE_COMMIT = 'commit confirmed 10 comment "netops-change"'


class Killed(BaseException):
    pass


def lab(tmp_path, monkeypatch):
    device = FakeJunos()
    runtime = make_runtime(tmp_path, device)
    runtime.notifier = lambda record: "sent"
    monkeypatch.setattr(audit, "now_utc", lambda: (
        BASE + datetime.timedelta(seconds=int(device.uptime))).strftime("%Y-%m-%dT%H:%M:%SZ"))
    runtime.store.clear_enrollment(NAME)
    return device, runtime, list(device.lines)


def commits(device):
    """The commit lines that Admin sent, in order."""
    return [line for block in device.applied_blocks for line in block if line.startswith("commit")]


def returned_by_the_device(device, before):
    assert device.lines == before and not device.pending()
    assert (device.history[0]["user"], device.history[0]["via"]) == ("root", "other")
    # nothing of Admin ended the timer: no confirmation and no inverse
    assert len(commits(device)) == 2 and all(line.startswith("commit confirmed") for line in commits(device))


def test_only_the_commit_of_the_probe_carries_two_minutes(tmp_path, monkeypatch):
    device, runtime, before = lab(tmp_path, monkeypatch)
    record = enrollment.run(runtime, NAME, PORT)
    assert record["reason"] == "enrollment self-test" and record.get("enrollment") == "valid", steps(record)
    returned_by_the_device(device, before)
    label = record["safeguard"]["name"]
    assert commits(device) == ['commit confirmed 10 comment "%s"' % label, PROBE_COMMIT]
    assert (record["safeguard"]["minutes"], record["safeguard"]["seconds"]) == (10, 120)
    # two commits, 2 minutes with the delay of the expiry, the rollback commit and one more poll
    spent = device.empty_commit_seconds + device.commit_seconds + 120 + device.expiry_delay + device.rollback_seconds
    assert spent <= device.uptime < spent + 60
    # a change after the enrollment is protected by 10 minutes
    device.applied_blocks.clear()
    record = approved_apply(runtime, NAME, request())
    assert record["result"] == "confirmed" and record["safeguard"]["seconds"] == 600
    assert CHANGE_COMMIT in commits(device) and PROBE_COMMIT not in commits(device)
    assert record["plan"]["inverse"][-2] == CHANGE_COMMIT


def test_a_readback_past_the_two_minutes_is_no_enrollment(tmp_path, monkeypatch):
    device, runtime, before = lab(tmp_path, monkeypatch)
    device.after_line = lambda fake, line: setattr(fake, "read_delay", 130) if line == PROBE_COMMIT else None
    try:
        record = enrollment.run(runtime, NAME, PORT)
    except Rejected:
        record = None
    assert record is None or record.get("enrollment") != "valid", steps(record)
    device.read_delay = 0
    device.advance(1200)
    returned_by_the_device(device, before)


def test_the_probe_is_written_only_with_the_time_of_the_empty_safeguard(tmp_path, monkeypatch):
    device, runtime, before = lab(tmp_path, monkeypatch)
    plan = {"commands": junos.enrollment_commands([junos.SCREEN, junos.ENTER, junos.COMPARE_EMPTY, "set x",
                                                   junos.COMPARE, CHANGE_COMMIT, junos.LEAVE])}
    assert plan["commands"][-2] == PROBE_COMMIT and plan["commands"][:5] == [
        junos.SCREEN, junos.ENTER, junos.COMPARE_EMPTY, "set x", junos.COMPARE]
    spare = 480 * 0.98  # the 8 minutes that the empty safeguard runs longer, less the drift
    left = {"value": 180 - spare}
    guard = exec_junos.line_guard_for(plan["commands"], lambda: left["value"])
    assert all(guard() for _ in range(5))
    left["value"] -= 1
    assert not guard()
    # the same lines of a change have no more than the time left
    guard = exec_junos.line_guard_for([*plan["commands"][:-2], CHANGE_COMMIT, junos.LEAVE], lambda: 179)
    assert not guard()


def test_a_slow_safeguard_leaves_no_time_for_the_probe(tmp_path, monkeypatch):
    device, runtime, before = lab(tmp_path, monkeypatch)
    device.empty_commit_seconds = 300
    record = enrollment.run(runtime, NAME, PORT)
    assert "change_not_written" in steps(record) and record.get("enrollment") != "valid"
    assert PROBE_COMMIT not in commits(device) and device.lines == before


@pytest.mark.parametrize("minutes", [10, 3])
def test_a_timer_other_than_the_planned_one_is_not_the_own_probe(tmp_path, monkeypatch, minutes):
    device, runtime, before = lab(tmp_path, monkeypatch)

    def other(fake, line):
        if line == PROBE_COMMIT:
            fake.history[0]["minutes"] = minutes

    device.after_line = other
    record = enrollment.run(runtime, NAME, PORT)
    assert "safeguard_rearm_unverified" in steps(record) and record.get("enrollment") != "valid"
    assert device.lines == before


@pytest.mark.parametrize("after_commit", [False, True])
def test_recover_waits_for_the_device_after_an_interrupted_enrollment(tmp_path, monkeypatch, after_commit):
    device, runtime, before = lab(tmp_path, monkeypatch)

    def kill(fake, line):
        if line == (PROBE_COMMIT if after_commit else "set interfaces ge-0/0/2 description"):
            raise Killed()

    if after_commit:
        device.after_line = kill
    else:
        device.before_line = lambda fake, line: (_ for _ in ()).throw(Killed()) if line.startswith("set interfaces") else None
    with pytest.raises(Killed):
        enrollment.run(runtime, NAME, PORT)
    device.after_line = device.before_line = None
    [record] = execute.recover(runtime, NAME)
    assert record["result"] == "reverted" and record.get("enrollment") != "valid", steps(record)
    assert device.lines == before and not device.pending()
    assert (device.history[0]["user"], device.history[0]["via"]) == ("root", "other")
