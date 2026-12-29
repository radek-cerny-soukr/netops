"""IOS enrollment on a device whose clock runs slow: the revert timer of an IOSvL2 node on
a loaded GNS3 VM ended 7.5-9 % later than nominal, after Admin had stopped waiting at the nominal end plus one minute
(result unknown, revert_unverified AccessError). Admin now follows the state of the timer the device reports up to
one more full timer, and the return and its verification get the reserve from the moment the device reports the
timer gone. A timer that never ends stays a failure. The device is FakeIos; only its clock is made slow."""
from __future__ import annotations

import pytest
from fake_ios import FakeIos

from netops_admin.access import AccessError
from netops_core.plugins.cs.adapter import exec_ios, family_cisco_dispatch
from test_ios import CONFIRM, REVERT_NOW, make_runtime, steps

# The device clock runs 10 % slow: an N-minute timer ends 10 % of N minutes after its nominal end.
SLOW = 0.10
# An exec read of the loaded node with a new SSH connection: login with the IOSv banner 2.9 s plus the read 1.1 s, the
# measured maxima (docs/admin-configuration.md, minimum timer). Admin now reads in a kept session, so this is slower.
READ_SECONDS = 4
START_SECONDS = 13


def _slow_node(monkeypatch, device, seconds, observations):
    """From the start of the own timer every exec read takes READ_SECONDS, and show running-config takes `seconds`
    once the device has reported the timer gone; a read limit shorter than that ends the read with an AccessError
    (the transport deadline Admin set for the read)."""
    original = device.snapshot

    def cost(wanted, what):
        limit = device.read_seconds
        device.advance(wanted if limit is None else min(wanted, limit))
        if limit is not None and wanted > limit:
            raise AccessError("%s read hit its deadline" % what)

    def snapshot():
        if "gone" in observations:
            start = device.uptime
            try:
                cost(seconds, "show running-config")
            finally:
                observations.setdefault("snapshots", []).append(device.uptime - start)
        return original()

    def timer_read(fake, command):
        if fake.timer is not None and fake.timer.get("fire") is not None:
            observations["running"] = True
        if not observations.get("running") or command == "show running-config":
            return
        cost(READ_SECONDS, command)
        # the answer is read after the read time: the device reports what holds at its end
        if command == exec_ios.QUERY_TIMER and fake.timer is None:
            observations.setdefault("gone", fake.uptime)

    device.on_query = timer_read
    monkeypatch.setattr(device, "snapshot", snapshot)
    return original


def _enroll(tmp_path, monkeypatch, node, seconds, snapshot_seconds):
    from netops_admin import enrollment

    device = FakeIos(node)
    nominal = exec_ios.ENROLLMENT_TIMER_SECONDS  # the timer of the self-test, whatever safeguard_seconds is
    # measured on the loaded IOSvL2 node: the timer started about 13 s after it was requested
    device.timer_shift = round(nominal * SLOW) + START_SECONDS
    device.read_seconds = None
    runtime = make_runtime(tmp_path, device, seconds=seconds)
    runtime.notifier = lambda record: "sent"
    runtime.store.clear_enrollment("lab-ios")
    observations = {}
    original = _slow_node(monkeypatch, device, snapshot_seconds, observations)
    before = original()
    record = enrollment.run(runtime, "lab-ios", device.port)
    return device, runtime, record, observations, original, before, nominal


@pytest.mark.parametrize("node,seconds,snapshot_seconds", [
    # the configured safeguard_seconds; since 1.0.28 the self-test runs with a one-minute timer for every one of them
    ("iosvl2", 120, 6), ("iosvl2", 180, 6), ("iosvl2", 240, 6), ("iosvl2", 300, 6), ("iosvl2", 900, 6),
    ("iosv", 900, 6), ("iolxe-l2", 900, 2),
])
def test_a_timer_ending_late_on_a_slow_device_clock_gives_a_valid_enrollment(
        tmp_path, monkeypatch, node, seconds, snapshot_seconds):
    device, runtime, record, observations, original, before, nominal = _enroll(
        tmp_path, monkeypatch, node, seconds, snapshot_seconds)

    assert record["result"] == "reverted" and record["reason"] == "enrollment self-test", steps(record)
    assert record["enrollment"] == "valid" and runtime.store.enrollment("lab-ios") is not None
    assert not record.get("device_blocked") and not runtime.store.blocked("lab-ios")
    assert "revert_unverified" not in steps(record)
    # the device returned the probe itself: no confirmation and no forced return
    assert CONFIRM not in device.applied_blocks and REVERT_NOW not in device.applied_blocks
    assert device.timer is None and original() == before and device.lines == device.saved
    # the timer ended later than nominal and Admin waited for the device to report it gone
    assert observations["gone"] >= nominal + round(nominal * SLOW) + START_SECONDS
    assert observations["snapshots"] and set(observations["snapshots"]) == {snapshot_seconds}


@pytest.mark.parametrize("node", ("iosvl2", "iolxe-l2"))
def test_the_reserve_after_a_late_timer_still_bounds_the_verification(tmp_path, monkeypatch, node):
    # a verification read slower than the whole reserve fails as before, and the journal names the error
    device, runtime, record, observations, original, before, nominal = _enroll(tmp_path, monkeypatch, node, 120, 300)

    assert record["result"] == "unknown", steps(record)
    assert runtime.store.enrollment("lab-ios") is None and runtime.store.blocked("lab-ios")
    detail = next(step["detail"] for step in record["steps"] if step["step"] == "revert_unverified")
    assert detail == "AccessError: show running-config read hit its deadline"
    reserve = family_cisco_dispatch.IOS_ENROLLMENT_RESERVE_BY_FIRMWARE.get(device.firmware,
                                                             family_cisco_dispatch.IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS)
    assert observations["snapshots"][0] < 300 and observations["snapshots"][0] <= reserve
    assert device.timer is None and original() == before and device.saves == 0


def test_a_timer_that_never_ends_is_awaited_only_up_to_the_safety_cap(tmp_path, monkeypatch):
    from netops_admin import enrollment

    device = FakeIos("iosvl2")
    device.timer_shift = 3600
    device.revert_now_ignored = True
    runtime = make_runtime(tmp_path, device, seconds=120)
    runtime.notifier = lambda record: "sent"
    runtime.store.clear_enrollment("lab-ios")
    reads = []

    def timer_reads(fake, command):
        if command == exec_ios.QUERY_TIMER and fake.timer is not None:
            reads.append(fake.uptime)

    device.on_query = timer_reads
    record = enrollment.run(runtime, "lab-ios", device.port)

    assert record["result"] == "unknown" and record["reason_codes"] == ["revert_timer_still_active"], steps(record)
    assert runtime.store.enrollment("lab-ios") is None and runtime.store.blocked("lab-ios")
    # two full timers plus the one-minute reserve from the request, the last read with five seconds left
    cap = 2 * exec_ios.ENROLLMENT_TIMER_SECONDS + family_cisco_dispatch.IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS
    assert reads[-1] == cap - family_cisco_dispatch.IOS_ENROLLMENT_FINAL_READ_SECONDS
    assert device.timer is not None and device.saves == 0 and CONFIRM not in device.applied_blocks
