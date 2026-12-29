"""admin recover returns an interrupted change at once while its own safeguard is still pending, else it waits."""
import datetime
from dataclasses import replace

import pytest

from approved_apply import approved_apply
from fake_exos import FakeExos
from fake_ios import FakeIos
from fake_nxos import FakeNxos
from test_execute_exos import make_runtime as exos_runtime, request as exos_request
from test_ios import make_runtime as ios_runtime, request as ios_request
from test_nxos import make_runtime as nxos_runtime, request as nxos_request

from netops_admin import audit, enrollment, execute, plugin_host
from netops_core.plugins.cs.adapter import exec_ios, exec_nxos

exec_exos = plugin_host.xt_layer("adapter.exec_exos")
SECONDS = 180
BASE = datetime.datetime(2026, 12, 1, 12, 0, 0)


class Killed(BaseException):
    pass


class Lab:
    """A change killed right after its lines were sent; the clock of the journal follows the simulated device."""

    def __init__(self, tmp_path, monkeypatch, platform):
        self.offset = 0
        if platform == "nxos":
            self.device, self.name, self.adapter = FakeNxos(), "lab-nxos", exec_nxos
            monkeypatch.setattr(exec_nxos, "PAUSE", self.device.advance)
            self.runtime, item = nxos_runtime(tmp_path, self.device), nxos_request()
        elif platform == "exos":
            self.device, self.name, self.adapter = FakeExos(), "sw", exec_exos
            self.runtime, item = exos_runtime(tmp_path, self.device), exos_request()
        else:
            self.device, self.name, self.adapter = FakeIos("iolxe"), "lab-ios", exec_ios
            self.runtime, item = ios_runtime(tmp_path, self.device), ios_request(self.device)
        monkeypatch.setattr(audit, "now_utc", lambda: (
            BASE + datetime.timedelta(seconds=int(self.device.uptime) + self.offset)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.before = self.configuration()

        def kill(fake, block):
            if (block[0] == "configure terminal" or platform == "exos" and block[0][:6] == "create") and any(
                    "description" in str(line) for line in block):
                fake.on_apply = None
                with plugin_host.converting():
                    fake.apply(block, self.adapter.prompt_spec(fake.hostname))
                raise Killed()

        self.device.on_apply = kill
        with pytest.raises(Killed):
            approved_apply(self.runtime, self.name, item)
        assert self.configuration() != self.before

    def configuration(self):
        if isinstance(self.device, FakeExos):
            return self.device.snapshot().splitlines()
        return list(self.device.lines if isinstance(self.device, FakeIos) else self.device.body)

    def recover(self):
        started = self.device.uptime
        [record] = execute.recover(self.runtime, self.name)
        return record, [step["step"] for step in record["steps"]], self.device.uptime - started


def foreign_session(lab, monkeypatch):
    monkeypatch.setattr(lab.adapter, "foreign_sessions", lambda _access, _device: 1)


def unreadable_sessions(lab, monkeypatch):
    def unreadable(_access, _device):
        raise RuntimeError("unreadable")

    monkeypatch.setattr(lab.adapter, "foreign_sessions", unreadable)


def little_time(lab, _monkeypatch):
    lab.device.advance(SECONDS - 60)


def clock_set_back(lab, _monkeypatch):
    lab.offset = -3600


def no_time_in_the_journal(lab, _monkeypatch):
    [record] = lab.runtime.store.running(lab.name)
    del record["safeguard"]["seconds"]
    lab.runtime.store.save(record)


def unverified_safeguard(lab, _monkeypatch):
    [record] = lab.runtime.store.running(lab.name)
    record["steps"] = [step for step in record["steps"] if step["step"] != "safeguard_verified"]
    lab.runtime.store.save(record)


@pytest.mark.parametrize("platform", ["iosxe", "nxos", "exos"])
def test_an_interrupted_change_is_returned_at_once(tmp_path, monkeypatch, platform):
    lab = Lab(tmp_path, monkeypatch, platform)
    record, steps, waited = lab.recover()
    assert (record["result"], record["reason"]) == ("reverted", "interrupted"), record["steps"]
    assert "revert_now_done" in steps and waited < 60
    assert lab.configuration() == lab.before


@pytest.mark.parametrize("platform", ["iosxe", "nxos", "exos"])
@pytest.mark.parametrize("obstacle", [foreign_session, unreadable_sessions, little_time, clock_set_back,
                                      no_time_in_the_journal, unverified_safeguard])
def test_recover_waits_for_the_timer_when_a_condition_is_not_met(tmp_path, monkeypatch, platform, obstacle):
    lab = Lab(tmp_path, monkeypatch, platform)
    if obstacle is little_time and platform in ("iosxe", "exos"):
        monkeypatch.setattr(lab.adapter, "REVERT_NOW_SECONDS", 90, raising=False)
    obstacle(lab, monkeypatch)
    record, steps, _waited = lab.recover()
    assert (record["result"], record["reason"]) == ("reverted", "interrupted"), record["steps"]
    assert "revert_now_start" not in steps and lab.device.uptime >= SECONDS - 60
    assert lab.configuration() == lab.before


@pytest.mark.parametrize("read_seconds,at_once", [(0, True), (30, False)])
def test_the_reads_before_the_return_count_into_the_time_left(tmp_path, monkeypatch, read_seconds, at_once):
    lab, seen = Lab(tmp_path, monkeypatch, "nxos"), []
    recovery_left = execute._recovery_left

    def measured(*arguments):
        # enough for the return when it is measured, too little after a slow read of the sessions
        lab.device.advance(recovery_left(*arguments) - exec_nxos.REVERT_NOW_SECONDS - 20)
        seen.append(recovery_left(*arguments))
        return seen[-1]

    def sessions(_access, _device):
        lab.device.advance(read_seconds)
        return 0

    monkeypatch.setattr(execute, "_recovery_left", measured)
    monkeypatch.setattr(exec_nxos, "foreign_sessions", sessions)
    record, steps, _waited = lab.recover()
    assert exec_nxos.REVERT_NOW_SECONDS <= seen[0] < exec_nxos.REVERT_NOW_SECONDS + 30
    assert ("revert_now_start" in steps) is at_once and ("revert_now_skipped" in steps) is not at_once, steps
    assert (record["result"], record["reason"]) == ("reverted", "interrupted"), record["steps"]
    assert lab.configuration() == lab.before


def test_a_snapshot_that_differs_keeps_the_safeguard_and_waits(tmp_path, monkeypatch):
    lab = Lab(tmp_path, monkeypatch, "nxos")
    running, shown = lab.device.snapshot, []

    def foreign_line():
        text = running()
        if lab.device.returns and lab.device.schedules:
            changed = text.replace("interface mgmt0\n", "interface mgmt0\n  description someone else\n", 1)
            assert changed != text
            shown.append(changed)
            return changed
        return text

    lab.device.snapshot = foreign_line
    record, steps, _waited = lab.recover()
    assert shown and "revert_now_done" in steps and "revert_unverified" in steps, steps
    assert lab.device.uptime >= SECONDS - 60 and len(lab.device.logfile) == 1, "the job must still run"
    assert record["result"] == "reverted"


def test_the_enrollment_uses_the_shortest_countdown_that_the_adapter_names(tmp_path, monkeypatch):
    def enrolled(folder, seconds):
        device = FakeExos()
        runtime = exos_runtime(tmp_path / folder, device)
        runtime.notifier = lambda record: "sent"
        runtime.require_export = False
        runtime.store.clear_enrollment("sw")
        with monkeypatch.context() as patch:
            patch.setattr(exec_exos, "ENROLLMENT_SECONDS", seconds)
            record = enrollment.run(runtime, "sw", 3999)
        assert record["result"] == "reverted" and record["enrollment"] == "valid", record["steps"]
        assert device.history, "the device itself returned the change"
        return record["safeguard"]["seconds"], device.uptime, runtime, device

    assert enrolled("a", None)[0] == 180 and enrolled("b", 600)[0] == 180
    seconds, uptime, runtime, device = enrolled("c", exec_exos.ENROLLMENT_SECONDS)
    assert seconds == 60 and 60 <= uptime < 75
    # a change keeps the seconds of the device
    assert approved_apply(runtime, "sw", exos_request())["safeguard"]["seconds"] == 180
    assert replace(runtime.config.devices["sw"]).safeguard_seconds == 180


def test_exos_recover_keeps_a_foreign_vlan_without_waiting(tmp_path, monkeypatch):
    lab = Lab(tmp_path, monkeypatch, "exos")
    lab.device.vlans["DATA"]["description"] = "other"
    record, steps, waited = lab.recover()
    assert (record["result"], record["reason"]) == ("reverted", "foreign change"), record["steps"]
    assert record["differences"] and lab.runtime.store.blocked(lab.name) is not None
    assert "guest" not in lab.device.vlans and lab.device.vlans["DATA"]["description"] == "other"
    assert "revert_now_done" in steps and waited < 30 and not lab.device.timers
