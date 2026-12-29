"""Loss of the IOS port or its readback during a timed bounce and rollback."""

import pytest

from legacy_cycle import legacy_cycle
from netops_admin.access import AccessError
from test_ios import CONFIRM, REVERT_NOW, steps
from test_ios_ios_port_maintenance import BOUNCE, PORT, device_with, run_cycle, runtime_for

TIMER = ["configure terminal revert timer 4", "end"]
DOWN = ["configure terminal", "interface " + PORT, "shutdown", "end"]
UP = ["configure terminal", "interface " + PORT, "no shutdown", "end"]
STATUS = f"show interfaces {PORT} status"


@pytest.fixture
def bounce(legacy_cycle, tmp_path):
    device = device_with("switchport mode access")
    runtime = runtime_for(tmp_path, device)

    def apply():
        return run_cycle(runtime, BOUNCE, "ios-timed-bounce-failure-0001", impact=PORT)[1]

    return device, runtime, apply, list(device.lines)


def assert_rolled_back(device, original, record, sent, failure, reason):
    assert (record["result"], record["reason"]) == ("reverted", reason)
    assert failure in steps(record) and "revert_now_done" in steps(record)
    assert device.sent_lines == TIMER + sent + REVERT_NOW + ["write memory"]
    assert device.lines == device.saved == original
    assert device.timer is None and device.saved_while_pending == 0


@pytest.mark.parametrize("sent, failure", [
    ([], "port_state_unreadable"),
    (DOWN, "check_identity_failed"),
    (DOWN + UP, "check_identity_failed"),
], ids=["before", "disabled", "restored"])
def test_link_read_lost_during_cycle(bounce, sent, failure):
    device, _, apply, original = bounce

    def disconnect(target, command):
        if command == STATUS and target.sent_lines == TIMER + sent:
            raise AccessError("connection lost")

    device.on_check_query = disconnect
    assert_rolled_back(device, original, apply(), sent, failure, "check identity unavailable")


@pytest.mark.parametrize("block, sent, failure", [
    (DOWN, [], "change_failed"),
    (UP, DOWN, "port_enable_failed"),
], ids=["disable", "enable"])
def test_cycle_write_refused(bounce, block, sent, failure):
    device, _, apply, original = bounce

    def refuse(target, commands):
        if commands == block:
            raise AccessError("write session refused")

    device.on_apply = refuse
    assert_rolled_back(device, original, apply(), sent, failure, "change failed")


def lose_snapshot(device, sent):
    snapshot = device.snapshot

    def read():
        if device.sent_lines == sent:
            raise AccessError("snapshot unavailable")
        return snapshot()

    device.snapshot = read


def test_lost_readback_after_enabling_rolls_back(bounce):
    device, _, apply, original = bounce
    lose_snapshot(device, TIMER + DOWN + UP)
    assert_rolled_back(device, original, apply(), DOWN + UP, "port_enable_check_failed", "postcheck unavailable")


@pytest.mark.parametrize("slow", [False, True], ids=["completed", "insufficient-margin"])
def test_missing_final_snapshot_after_timer_removal_blocks_device(bounce, slow):
    device, runtime, apply, original = bounce
    if slow:
        def delay(target, command):
            if command == STATUS and target.sent_lines == TIMER:
                target.advance(90)

        device.on_check_query = delay
    expected = TIMER + ([] if slow else DOWN + UP) + CONFIRM
    lose_snapshot(device, expected)
    record = apply()
    assert (record["result"], record["reason"]) == ("unknown", "final check unavailable")
    assert ("cycle_refused" if slow else "removal_check_failed") in steps(record)
    assert runtime.store.blocked("lab-ios")["change_id"] == record["change_id"]
    assert device.sent_lines == expected
    assert device.timer is None and device.lines == device.saved == original
