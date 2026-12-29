"""Logins and reads of IOS and IOS XE operations, and the timer of the enrollment self-test: one minute, or that of
safeguard_seconds on a device too slow for it. Counted on the simulated devices and their clock."""
from collections import Counter

import pytest

from conftest import watch_export_status  # noqa: F401 (fixture)
from fake_ios import FIXTURES, FakeIos
from netops_admin import enrollment, execute, plugin_host
from netops_admin.config import SAFEGUARD_MAX_SECONDS
from netops_core.plugins.cs.adapter import exec_ios as exec_ios_module
from test_ios import make_runtime, request, steps
from test_junos_ssh_connections import wire

exec_ios = plugin_host.cisco_layer("adapter.exec_ios")

WRITER, CHECKER = "netops-admin", "netops-ro"


@pytest.mark.parametrize("node", ("iosv", "iosvl2", "iolxe", "iolxe-l2"))
def test_logins_and_reads_of_every_operation(tmp_path, monkeypatch, node):
    device = FakeIos(node)
    if device.switch:  # the VLAN database is a part of the whole configuration of a switch
        device.query_override["show vlan brief"] = (FIXTURES.parent / "ios_ios_switchports/vlan-brief-before.txt").read_text(encoding="utf-8")
    runtime, name, item, transport = wire(tmp_path, monkeypatch, device.platform, device)
    seen = []

    def counted(operation):
        result = operation()
        reads = Counter(command for login, command in transport.commands if login == WRITER)
        transport.commands.clear()
        logins, _channels, probes = transport.count()
        seen.append((logins, probes, reads[exec_ios.QUERY_VERSION], reads["show running-config"],
                     reads[exec_ios.QUERY_TIMER]))
        return result

    preview = counted(lambda: execute.preview(runtime, name, item))
    assert preview["result"] == "ready", preview
    applied = counted(lambda: execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"]))
    back = counted(lambda: execute.preview_undo(runtime, applied["change_id"], "back", issue=True))
    undone = counted(lambda: execute.undo(runtime, applied["change_id"], "back", back["plan_sha256"]))

    assert applied["result"] == undone["result"] == "confirmed"
    # the timer is read in the same session right before its confirmation
    assert transport.written_commands.count([exec_ios.QUERY_TIMER, "configure confirm"]) == 2
    # logins, host key probes, show version, whole configurations (a change: before the plan, after the write, right
    # before the confirmation, after it and after the save) and exec reads of the timer. The timer reads of a
    # change: before the plan, after the installation, before the write, before and after the confirmation and before
    # the save; the one right before "configure confirm" is sent in the session of that command and not counted here.
    assert seen == [(2, 0, 1, 1, 1), (4, 0, 1, 5, 6)] * 2


def test_a_change_without_the_revert_timer_reads_the_timer_right_before_its_plan(tmp_path):
    """Only the installation of the own timer proves that no other one started since the check of leftovers."""
    device = FakeIos("iolxe")
    make_runtime(tmp_path, device)
    target = type("D", (), {"firmware": device.firmware, "platform": device.platform})()
    options = ({"saving": True}, {"allow_unsaved": True}, {"port_action": True}, {"untimed": True})
    for option in options:
        assert exec_ios.leftovers(device) == []
        reads = device.queries.count(exec_ios.QUERY_TIMER)
        exec_ios.prechecks(device, target, "", None, **option)
        assert device.queries.count(exec_ios.QUERY_TIMER) == reads + 1, option
    assert exec_ios.leftovers(device) == []
    reads = device.queries.count(exec_ios.QUERY_TIMER)
    for expected in (0, 1):  # the reading of leftovers serves one check only
        exec_ios.prechecks(device, target, "", None)
        assert device.queries.count(exec_ios.QUERY_TIMER) == reads + expected


def _enroll(tmp_path, monkeypatch, node, seconds=180, prepare=lambda device: None):
    device = FakeIos(node)
    monkeypatch.setattr(exec_ios_module, "monotonic", lambda: device.uptime, raising=False)  # the clock of the runtime below
    runtime = make_runtime(tmp_path, device, seconds=seconds)
    runtime.notifier = lambda record: "sent"
    runtime.store.clear_enrollment("lab-ios")
    prepare(device)
    before, started = device.snapshot(), device.uptime
    record = enrollment.run(runtime, "lab-ios", device.port)
    return device, runtime, record, before, device.uptime - started


@pytest.mark.parametrize("seconds", (60, 180, SAFEGUARD_MAX_SECONDS))
@pytest.mark.parametrize("node", ("iosv", "iosvl2", "iolxe", "iolxe-l2"))
def test_the_enrollment_waits_for_a_one_minute_timer_of_the_device(tmp_path, monkeypatch, node, seconds):
    device, runtime, record, before, elapsed = _enroll(tmp_path, monkeypatch, node, seconds)

    assert record["result"] == "reverted" and record["enrollment"] == "valid", steps(record)
    assert ["configure terminal revert timer 1", "end"] in device.applied_blocks
    assert record["safeguard"]["minutes"] == 1 and record["safeguard"]["seconds"] == 60 and 60 <= elapsed <= 75
    assert "first_timer" not in record["safeguard"]
    # the device returned the probe itself
    assert not {"configure confirm", exec_ios.REVERT_NOW} & {line for block in device.applied_blocks for line in block}
    assert device.timer is None and device.snapshot() == before and not device.saved_while_pending


def test_a_change_keeps_the_timer_of_two_minutes(tmp_path):
    from approved_apply import approved_apply

    device = FakeIos("iolxe")
    record = approved_apply(make_runtime(tmp_path, device, seconds=60), "lab-ios", request(device))
    assert record["result"] == "confirmed" and record["safeguard"]["minutes"] == exec_ios.MIN_MINUTES == 2
    assert ["configure terminal revert timer 2", "end"] in device.applied_blocks
    assert "lead_seconds" not in record["safeguard"]


def _requested(device):
    """The timers requested from the device, in minutes."""
    prefix = "configure terminal revert timer "
    return [int(line[len(prefix):]) for line in device.sent_lines if line.startswith(prefix)]


def _probes(device):
    return [number for number, line in enumerate(device.sent_lines) if line.startswith("description ")]


@pytest.mark.parametrize("spent,timers", ((17, [1]), (18, [1, 3]), (19, [1, 3])))
def test_the_enrollment_writes_only_with_time_for_the_write_and_the_readback(tmp_path, monkeypatch, spent, timers):
    """58.8 s of the timer count; the write and the readback need 40 s, and one second is left for the journal. The
    self-test is never confirmed, so the margin of the confirmation is not part of it."""
    def slow(device):
        def once(fake, command):
            if command == exec_ios.QUERY_ARCHIVE and fake.archives:
                fake.on_query = None
                fake.advance(spent)

        device.on_query = once

    device, runtime, record, before, _elapsed = _enroll(tmp_path, monkeypatch, "iolxe", prepare=slow)
    assert record.get("enrollment") == "valid", steps(record)
    assert _requested(device) == timers and record["safeguard"]["minutes"] == timers[-1] and len(_probes(device)) == 1
    assert device.timer is None and device.snapshot() == before


def _every_answer_takes(seconds, requests=None):
    """A device that needs this long for every command, in the kept session and in the interactive one."""
    def prepare(device):
        device.line_seconds = seconds
        device.on_query = lambda fake, _command: fake.advance(seconds)
        if requests is not None:
            device.on_apply = lambda fake, lines: requests.append(fake.uptime) if "revert timer" in lines[0] else None

    return prepare


@pytest.mark.parametrize("node,seconds,answer,minutes", (
    ("iosv", 180, 5, 3), ("iosv", 180, 8, 3), ("iosvl2", 180, 5, 3), ("iolxe", 180, 5, 3), ("iolxe-l2", 180, 5, 3),
    ("iosv", 60, 5, 2), ("iosv", 120, 5, 2), ("iosv", SAFEGUARD_MAX_SECONDS, 8, 15),
))
def test_a_slow_device_enrolls_with_the_timer_of_safeguard_seconds(tmp_path, monkeypatch, node, seconds, answer, minutes):
    """The first minute is over before the probe could be written: the same command ends that timer and starts the one
    used before 1.0.28. The probe is written once, only under the second timer."""
    requests = []
    device, runtime, record, before, _elapsed = _enroll(tmp_path, monkeypatch, node, seconds,
                                                        _every_answer_takes(answer, requests))

    assert record["result"] == "reverted" and record["enrollment"] == "valid", steps(record)
    assert _requested(device) == [1, minutes]
    sent = device.sent_lines
    [probe] = _probes(device)
    second = sent.index("configure terminal revert timer %d" % minutes)
    # the unused timer was ended by its confirmation before the second one; the probe came after both
    assert sent.count("configure confirm") == 1 and sent.index("configure confirm") < second < probe
    assert exec_ios.REVERT_NOW not in sent and steps(record).count("change_start") == 1
    assert device.timer is None and device.snapshot() == before and not device.saved_while_pending
    # the record says which timer counted, and Admin waited for the whole of it
    safeguard = record["safeguard"]
    assert (safeguard["minutes"], safeguard["seconds"], safeguard["verified"]) == (minutes, seconds, True)
    assert "lead_seconds" not in safeguard and safeguard["archive"] == device.archives[1]
    assert safeguard["first_timer"] == {"minutes": 1, "ended": "no time left to write",
                                        "seconds": requests[1] - requests[0] + answer}
    assert device.uptime - requests[1] >= minutes * 60


@pytest.mark.parametrize("node", ("iosv", "iosvl2", "iolxe"))
@pytest.mark.parametrize("spent", (60, 68, 75, 90))
def test_a_device_that_needs_the_whole_first_minute_for_the_safeguard_enrolls(tmp_path, monkeypatch, node, spent):
    """The first timer ends while Admin verifies it. Nothing was written and none is pending, so the second one counts,
    from its own request."""
    requests = []

    def prepare(device):
        def slow(fake, command):
            if command == exec_ios.QUERY_TIMER and fake.timer is not None:
                fake.on_query = None if len(requests) == 2 else slow
                fake.advance(spent)

        device.on_query = slow
        device.on_apply = lambda fake, lines: requests.append(fake.uptime) if "revert timer" in lines[0] else None

    device, runtime, record, before, _elapsed = _enroll(tmp_path, monkeypatch, node, prepare=prepare)
    assert record["result"] == "reverted" and record["enrollment"] == "valid", steps(record)
    assert _requested(device) == [1, 3] and len(_probes(device)) == 1 and steps(record).count("change_start") == 1
    assert record["safeguard"]["minutes"] == 3 and record["safeguard"]["first_timer"]["seconds"] >= spent
    assert not runtime.store.blocked("lab-ios")
    assert device.uptime - requests[1] >= 180 and device.timer is None and device.snapshot() == before
    assert not device.saved_while_pending


def test_a_first_timer_that_vanished_before_its_end_is_not_repeated(tmp_path, monkeypatch):
    """Somebody else ended it: that is no lack of time."""
    def prepare(device):
        def vanish(fake, command):
            if command == exec_ios.QUERY_TIMER and fake.timer is not None:
                fake.on_query, fake.timer = None, None

        device.on_query = vanish

    device, runtime, record, before, _elapsed = _enroll(tmp_path, monkeypatch, "iosv", prepare=prepare)
    assert (record["result"], record["reason"]) == ("unknown", "safeguard not verified"), steps(record)
    assert _requested(device) == [1] and _probes(device) == [] and device.snapshot() == before


def test_the_enrollment_waits_for_the_whole_second_timer_even_if_it_ends_early(tmp_path, monkeypatch):
    requests = []

    def prepare(device):
        _every_answer_takes(5, requests)(device)
        device.timer_shift = -40

    device, runtime, record, before, _elapsed = _enroll(tmp_path, monkeypatch, "iosv", prepare=prepare)
    assert record["enrollment"] == "valid" and _requested(device) == [1, 3], steps(record)
    assert device.uptime - requests[1] >= 180


def test_the_enrollment_is_repeated_only_once(tmp_path, monkeypatch):
    device, runtime, record, before, _elapsed = _enroll(tmp_path, monkeypatch, "iosv", 120, _every_answer_takes(20))
    assert record["reason"] == "no time left to write" and record.get("enrollment") != "valid"
    assert _requested(device) == [1, 2] and _probes(device) == [] and "change_start" not in steps(record)
    assert device.timer is None and device.snapshot() == before


def _foreign_timer(device):
    def started(fake, lines):
        if "revert timer" in lines[0]:
            fake.on_apply, fake.foreign_timer = None, {
                "configured": fake.now, "minutes": 5, "user": "someone", "fire": None}

    device.on_apply = started


def _refused_probe(device):
    original = device._line

    def line(text, mode):
        return "% Invalid input detected at '^' marker." if text.startswith("description ") else original(text, mode)

    device._line = line


@pytest.mark.parametrize("prepare,result", (
    (_foreign_timer, "rejected"), (_refused_probe, "reverted"),
))
def test_another_failure_of_the_enrollment_is_not_repeated(tmp_path, monkeypatch, prepare, result):
    device, runtime, record, before, _elapsed = _enroll(tmp_path, monkeypatch, "iosv", prepare=prepare)
    assert record["result"] == result and record.get("enrollment") != "valid", steps(record)
    assert _requested(device) == [1] and "first_timer" not in record["safeguard"]
    assert device.snapshot() == before


def test_the_enrollment_is_not_repeated_while_the_first_timer_is_not_proven_gone(tmp_path, monkeypatch):
    def prepare(device):
        _every_answer_takes(5)(device)
        original = device._exec

        def execute_line(words, mode):
            return "" if words == ["configure", "confirm"] else original(words, mode)

        device._exec = execute_line

    device, runtime, record, before, _elapsed = _enroll(tmp_path, monkeypatch, "iosv", prepare=prepare)
    assert record["reason"] == "no time left to write" and record["result"] == "reverted", steps(record)
    assert _requested(device) == [1] and _probes(device) == [] and record["safeguard"]["minutes"] == 1
    assert device.timer is None and device.snapshot() == before


def test_recover_counts_one_minute_for_an_interrupted_enrollment():
    record = {"kind": "enrollment", "safeguard": {}}
    device = FakeIos("iolxe")
    target = type("D", (), {"safeguard_seconds": 60})()
    assert exec_ios.install_safeguard(device, record, {}, target, exec_ios.prompt_spec(device.hostname)) == []
    assert execute._timer_end(exec_ios, target, record, 0) == pytest.approx(58.8)


def test_the_time_left_of_the_second_timer_is_counted_from_its_own_request(monkeypatch):
    record = {"kind": "enrollment", "safeguard": {}}
    device = FakeIos("iosv")
    monkeypatch.setattr(exec_ios_module, "monotonic", lambda: device.uptime)
    _every_answer_takes(10)(device)
    target = type("D", (), {"safeguard_seconds": 180})()
    assert exec_ios.install_safeguard(device, record, {}, target, exec_ios.prompt_spec(device.hostname)) == []
    first = record["safeguard"]["first_timer"]["seconds"]
    assert first > 50 and execute._timer_end(exec_ios, target, record, 0) == pytest.approx(first + 180 * 0.98)
