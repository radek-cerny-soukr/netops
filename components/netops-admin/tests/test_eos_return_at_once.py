"""EOS returns an unconfirmed change by aborting its own timed session; the enrollment uses a 60 second timer."""
import datetime

import pytest

from approved_apply import approved_apply
from fake_eos import FakeEos
from test_eos import make_runtime, request, steps

from netops_admin import audit, enrollment, execute, plugin_host
from netops_admin.access import AccessError

exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")

BASE = datetime.datetime(2026, 12, 1, 12, 0, 0)
NAME = "lab-ceos"


class Killed(BaseException):
    pass


def changes_port(block):
    return block[0] == "configure terminal"


def aborts(block):
    return block[0].endswith(" abort")


def lab(tmp_path, monkeypatch, device=None):
    device = device or FakeEos()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(audit, "now_utc", lambda: (
        BASE + datetime.timedelta(seconds=int(device.uptime))).strftime("%Y-%m-%dT%H:%M:%SZ"))
    return device, runtime


def interrupted(tmp_path, monkeypatch):
    """A change killed right after its lines were sent, 2 seconds after its timer started."""
    device, runtime = lab(tmp_path, monkeypatch)

    def kill(fake, block):
        if changes_port(block):
            fake.on_apply = None
            fake.apply(block, exec_eos.prompt_spec(fake.hostname))
            fake.advance(2)
            raise Killed()

    device.on_apply = kill
    with pytest.raises(Killed):
        approved_apply(runtime, NAME, request())
    assert device.interface("Ethernet10") != [] and device.timer is not None
    return device, runtime


def returned(device, record):
    """The state before the change is running and saved, and nothing of the operation is left on the switch."""
    assert record["result"] == "reverted", record["steps"]
    assert device.interface("Ethernet10") == [] and device.lines == device.saved
    assert device.timer is None and device.sessions == {} and device.saved_while_pending == 0


def timed_out(device):
    return any("COMMIT_TIMER_TIMEDOUT" in line for line in device.log)


def test_recover_returns_an_interrupted_change_at_once(tmp_path, monkeypatch):
    device, runtime = interrupted(tmp_path, monkeypatch)
    started = device.uptime
    [record] = execute.recover(runtime, NAME)
    returned(device, record)
    assert record["reason"] == "interrupted" and "revert_now_done" in steps(record)
    assert device.uptime == started and not timed_out(device)
    assert sum(map(aborts, device.applied_blocks)) == 1


@pytest.mark.parametrize("obstacle", ["foreign session", "little time"])
def test_recover_waits_for_the_timer(tmp_path, monkeypatch, obstacle):
    device, runtime = interrupted(tmp_path, monkeypatch)
    if obstacle == "foreign session":
        device.foreign_users.append("operator")
    else:
        device.advance(180 - 2 - exec_eos.REVERT_NOW_SECONDS + 1)
    [record] = execute.recover(runtime, NAME)
    returned(device, record)
    assert "revert_now_start" not in steps(record) and timed_out(device)
    assert not any(map(aborts, device.applied_blocks))


def failing(tmp_path, monkeypatch, on_abort=None, device=None):
    """A change that the check account does not see; on_abort replaces what the switch does with the abort."""
    device, runtime = lab(tmp_path, monkeypatch, device)

    def react(fake, block):
        if changes_port(block):
            fake.check_override = {"show interfaces Ethernet10 description": "Interface Status Protocol Description\n"}
        if aborts(block) and on_abort is not None:
            fake.on_apply = None
            on_abort(fake, block)

    device.check_override = {}
    device.on_apply = react
    return device, approved_apply(runtime, NAME, request())


def test_a_failed_change_is_returned_at_once(tmp_path, monkeypatch):
    device, record = failing(tmp_path, monkeypatch)
    returned(device, record)
    assert "revert_now_done" in steps(record) and not timed_out(device) and device.uptime < 30


def test_a_lost_answer_of_the_abort_is_judged_by_the_switch(tmp_path, monkeypatch):
    def lost(fake, block):
        fake.apply(block, exec_eos.prompt_spec(fake.hostname))
        raise AccessError("interactive session failed after 0 lines")

    device, record = failing(tmp_path, monkeypatch, lost)
    returned(device, record)
    assert "revert_now_done" in steps(record) and not timed_out(device)


def test_an_abort_that_was_not_executed_is_not_repeated_and_the_timer_returns_the_change(tmp_path, monkeypatch):
    def refused(_fake, _block):
        raise AccessError("interactive session failed after 0 lines")

    device, record = failing(tmp_path, monkeypatch, refused)
    returned(device, record)
    assert "revert_now_unverified" in steps(record) and timed_out(device)
    assert sum(map(aborts, device.applied_blocks)) == 1


def test_a_proof_read_only_after_the_abort_ends_the_wait_with_the_revert(tmp_path, monkeypatch):
    """The abort ran but the log could not be read: the wait then accepts the logged revert without a timeout."""
    device = FakeEos()
    query, unreadable = device.query, []

    def blind(command):
        if command.startswith("show logging") and not unreadable:
            unreadable.append(command)
            raise AccessError("query failed")
        return query(command)

    device.query = blind
    device, record = failing(tmp_path, monkeypatch, device=device)
    returned(device, record)
    assert unreadable and "revert_now_unverified" in steps(record) and not timed_out(device)


def test_a_confirmed_session_is_never_aborted():
    device = FakeEos()
    spec = exec_eos.prompt_spec(device.hostname)
    record = {"change_id": "0123456789abcdef", "steps": []}
    label = exec_eos.safeguard_label(record["change_id"])
    device.apply(["configure session " + label, "commit timer 00:03:00"], spec)
    device.apply(["configure session %s commit" % label], spec)
    assert not exec_eos.revert_now(device, record, spec)
    assert not any(map(aborts, device.applied_blocks))


def test_the_enrollment_waits_for_a_timer_of_60_seconds(tmp_path, monkeypatch):
    device, runtime = lab(tmp_path, monkeypatch)
    runtime.notifier = lambda record: "sent"
    runtime.store.clear_enrollment(NAME)
    record = enrollment.run(runtime, NAME, "Ethernet10")
    returned(device, record)
    assert record["enrollment"] == "valid" and record["reason"] == "enrollment self-test"
    assert record["safeguard"]["seconds"] == 60 and 60 <= device.uptime < 75
    assert timed_out(device) and not any(map(aborts, device.applied_blocks))
    # a change keeps the seconds of the device
    assert approved_apply(runtime, NAME, request())["safeguard"]["seconds"] == 180


def test_an_abort_is_no_proof_that_the_timer_returns_the_change():
    """The enrollment proves the timed return: a session that somebody aborted does not count as expired."""
    device = FakeEos()
    spec = exec_eos.prompt_spec(device.hostname)
    record = {"change_id": "0123456789abcdef", "steps": []}
    label = exec_eos.safeguard_label(record["change_id"])
    device.apply(["configure session " + label, "commit timer 00:01:00"], spec)
    device.apply(["configure session %s abort" % label], spec)
    assert exec_eos.safeguard_absent(device, record) and not exec_eos.safeguard_fired(device, record)
