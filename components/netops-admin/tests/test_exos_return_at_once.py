"""Switch Engine: a change that fails is returned at once by its own inverse, with the UPM safeguard still armed."""
import datetime
from types import SimpleNamespace

import pytest

from approved_apply import approved_apply
from fake_exos import TIME_FORMAT, DeviceRefused, FakeExos
from netops_admin import plugin_host
from netops_admin.access import AccessError
from test_execute_exos import clean, make_runtime, request, steps
from test_junos_ssh_connections import series, wire

exec_exos = plugin_host.xt_layer("adapter.exec_exos")
DELETE = ["delete vlan guest"]


def on_change(device, action):
    """Run the action right before the lines of the change (the second block of an apply)."""
    def acting(fake, _steps):
        if len(fake.applied_blocks) == 2:
            action(fake)

    device.on_apply = acting


def refuse_line(number):
    def refusing(device):
        applying = device.apply

        def as_the_transport(lines, spec):
            try:
                return applying(lines, spec)
            except DeviceRefused as exc:
                raise AccessError("line %d was refused by the device" % (exc.accepted_lines + 1),
                                  exc.accepted_lines) from None

        device.apply = as_the_transport

        def acting(fake, _steps):
            fake.fail_at_line = number if len(fake.applied_blocks) == 2 else None

        device.on_apply = acting
    return refusing


def lose_description(device):
    device.drop_description = True


@pytest.mark.parametrize("fault, reason", [
    (lose_description, "prediction mismatch"),
    (refuse_line(2), "change failed"),
    # the create itself was refused: the switch refuses the delete too and is already in its state before
    (refuse_line(1), "change failed"),
], ids=["mismatch", "second-line-refused", "first-line-refused"])
def test_a_failed_change_is_returned_at_once(tmp_path, fault, reason):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)
    before = device.snapshot()
    fault(device)
    record = approved_apply(runtime, "sw", request())
    assert (record["result"], record["reason"]) == ("reverted", reason), record["steps"]
    names = steps(record)
    assert names.index("revert_now_done") < names.index("safeguard_removed") < names.index("configuration_saved")
    assert device.uptime < 30 and not device.history, "the timer of the switch must not be awaited"
    # install, change, the inverse once, removal of the safeguard, save
    assert device.applied_blocks[2:-2] == [DELETE]
    assert device.snapshot() == before and clean(device) and device.saves == 1


def test_a_snapshot_that_differs_leaves_the_return_to_the_timer(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)
    before, snapshot, shown = device.snapshot(), device.snapshot, []
    lose_description(device)

    def one_wrong_reading():
        text = snapshot()
        if not shown and DELETE in device.applied_blocks:
            shown.append(True)
            return text.replace("configure vlan spare tag 3990\n", "configure vlan spare tag 3990\ncreate vlan guest\n"
                                "configure vlan guest tag 3999\n")
        return text

    device.snapshot = one_wrong_reading
    record = approved_apply(runtime, "sw", request())
    names = steps(record)
    assert shown and names.index("revert_now_done") < names.index("revert_unverified"), names
    # the timer still ran; its profile repeats the inverse on the returned configuration and changes nothing
    assert len(device.history) == 1 and device.uptime >= 180
    assert record["result"] == "reverted" and snapshot() == before and clean(device)


def test_too_little_time_leaves_the_return_to_the_timer(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)
    before = device.snapshot()
    lose_description(device)
    on_change(device, lambda fake: fake.advance(155))
    record = approved_apply(runtime, "sw", request())
    assert "revert_now_skipped" in steps(record) and "revert_now_start" not in steps(record)
    assert DELETE not in device.applied_blocks and len(device.history) == 1
    assert record["result"] == "reverted" and device.snapshot() == before


class Switch:
    """The reads and the writes of revert_now alone."""

    def __init__(self, left=100, *, flags="eo", profile="netops123456p", failures=()):
        self.now, self.failures, self.sent = datetime.datetime(2026, 12, 1, 12, 0, 0), list(failures), []
        self.next, self.flags, self.profile = self.now + datetime.timedelta(seconds=left), flags, profile

    def query(self, command):
        if command == "show switch":
            return "SysName:          sw\nCurrent Time:     %s\n" % self.now.strftime("%a %b %e %H:%M:%S %Y")
        assert command == "show upm timers"
        return ("----\nUPM               Profile       Flags              Next Execution\n----\n"
                "netops123456t     %s %s            %s\n----\n\nNumber of UPM Timers: 1\n"
                % (self.profile, self.flags, self.next.strftime(TIME_FORMAT) if "o" in self.flags else ""))

    def apply(self, lines, _spec):
        self.sent.append(list(lines))
        if self.failures:
            accepted, seconds = self.failures.pop(0)
            self.now += datetime.timedelta(seconds=seconds)
            raise AccessError("line %d was refused by the device" % (accepted + 1), accepted)
        return len(lines)


def record_of(*inverse, **plan):
    return {"change_id": "123456789abc", "steps": [], "plan": {"inverse": list(inverse), **plan}}


def returned(switch, record):
    return exec_exos.revert_now(switch, record, SimpleNamespace())


def test_every_inverse_line_is_sent_at_most_once_and_a_refused_one_is_passed():
    switch = Switch(failures=[(1, 0), (0, 0)])
    assert returned(switch, record_of("a", "b", "c", "d")) is True
    assert switch.sent == [["a", "b", "c", "d"], ["c", "d"], ["d"]]


def test_no_further_line_is_sent_when_the_time_ran_out_meanwhile():
    switch = Switch(left=60, failures=[(0, 40)])
    assert returned(switch, record_of("a", "b")) is False
    assert switch.sent == [["a", "b"]]


@pytest.mark.parametrize("switch", [
    Switch(left=29), Switch(flags="e"), Switch(profile="someone"),
], ids=["little-time", "already-ran", "another-profile"])
def test_nothing_is_sent_without_the_own_pending_timer(switch):
    assert returned(switch, record_of("a")) is False
    assert switch.sent == []


def test_an_inverse_with_a_secret_stays_with_the_safeguard():
    """The plan holds only a placeholder of the value, the profile on the switch holds the value."""
    switch = Switch()
    line = 'configure account x encrypted "<device-secret:password>"'
    assert returned(switch, record_of("enable x", line, exos_secret={"refs": {}})) is False
    assert switch.sent == []
    assert returned(switch, record_of("unconfigure radius 1 server", exos_secret={"refs": {}})) is True


def test_a_cycle_that_recover_could_not_prove_waits_for_the_safeguard():
    switch, record = Switch(), record_of("enable ports 8")
    record["steps"] = [{"step": "cycle_unproven"}]
    assert returned(switch, record) is False
    assert switch.sent == []


def test_reads_and_logins_per_operation(tmp_path, monkeypatch):
    """A preview reads the configuration once. A change reads it five times: before the safeguard, after the write,
    before confirmation, after removing the safeguard and after saving. The clock is read before the safeguard and
    before confirmation. The first dump includes the version and model. The other replies from show switch supply
    the clock and the saved file."""
    runtime, name, item, transport = wire(tmp_path, monkeypatch, "exos")
    clocks, clock = [], exec_exos.clock
    monkeypatch.setattr(exec_exos, "clock", lambda access: clocks.append(1) or clock(access))

    def counted():
        shown = [command for _login, command in transport.commands]
        transport.commands.clear()
        found = {command: shown.count(command) for command in ("show configuration", "show version", "show switch")}
        logins, taken = transport.count()[0], len(clocks)
        clocks.clear()
        return logins, taken, *found.values()

    counts = series(runtime, name, item, counted)
    assert counts == {"preview": (2, 0, 1, 1, 1), "apply": (4, 2, 5, 1, 4),
                      "undo_preview": (2, 0, 1, 1, 1), "undo": (4, 2, 5, 1, 4)}
