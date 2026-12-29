"""Timer ownership must be proven again before a change, confirmation or immediate rollback."""

import pytest

from netops_admin.access import AccessError
from test_ios import CONFIRM, REVERT_NOW, approved_apply, exec_ios, installed, make_runtime, request, steps
from fake_ios import FakeIos


def test_lost_timer_before_write_returns_without_changing_interface(tmp_path):
    device = FakeIos("iosvl2")
    original = list(device.lines)

    def fail_next_timer_read(target, command):
        if command == exec_ios.QUERY_ARCHIVE and target.timer:
            target.on_query = disconnect

    def disconnect(target, command):
        if command == exec_ios.QUERY_TIMER:
            target.on_query = None
            raise AccessError("timer read timed out")

    device.on_query = fail_next_timer_read
    record = approved_apply(make_runtime(tmp_path, device), "lab-ios", request(device))
    assert record["result"] == "reverted" and record["reason"] == "no time left to write"
    assert "change_not_written" in steps(record) and "change_start" not in steps(record)
    refusal = next(item for item in record["steps"] if item["step"] == "change_not_written")
    assert "the revert timer is not readable" in refusal["detail"]
    assert device.sent_lines == ["configure terminal revert timer 3", "end", *REVERT_NOW, "write memory"]
    assert device.timer is None and device.lines == device.saved == original


@pytest.mark.parametrize("operation, reads", [
    (exec_ios.remove_safeguard, 2),
    (exec_ios.revert_now, 1),
], ids=["confirm", "rollback"])
def test_failed_timer_reads_leave_safeguard_active(operation, reads):
    device, record, spec = installed("iosvl2")
    original = device.timer.copy()
    device.queries.clear()
    device.sent_lines.clear()

    def disconnect(target, command):
        raise AccessError("timer unavailable")

    device.on_query = disconnect
    assert operation(device, record, spec) is False
    assert device.queries == [exec_ios.QUERY_TIMER] * reads
    assert not device.sent_lines and device.timer == original


@pytest.mark.parametrize("block, operation", [
    (CONFIRM, exec_ios.remove_safeguard),
    (REVERT_NOW, exec_ios.revert_now),
], ids=["confirm", "rollback"])
def test_truncated_interactive_timer_blocks_command(block, operation):
    device, record, spec = installed("iosvl2")
    original = device.timer.copy()
    device.sent_lines.clear()
    timer_text = device._timer_text

    def truncate(target, commands):
        if commands == block:
            target._timer_text = truncated_reply

    def truncated_reply():
        device._timer_text = timer_text
        return timer_text().split("User:")[0]

    device.on_apply = truncate
    assert operation(device, record, spec) is False
    assert device.sent_lines == [exec_ios.QUERY_TIMER] and device.unsent_lines == 1
    assert device.timer == original and device.line_guard is None


def test_lost_archive_log_cannot_prove_timer_outcome():
    device, record, _ = installed("iosvl2")
    device.advance(150)
    assert device.timer is None
    device.queries.clear()
    device.sent_lines.clear()

    def disconnect(target, command):
        if command == exec_ios.QUERY_LOG:
            raise AccessError("log unavailable")

    device.on_query = disconnect
    assert exec_ios.safeguard_state(device, record) == "absent"
    assert device.queries == [exec_ios.QUERY_TIMER, exec_ios.QUERY_LOG]
    assert not device.sent_lines and device.lines == device.saved
