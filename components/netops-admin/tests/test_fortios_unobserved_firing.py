"""FortiOS never observes the firing of its one-shot safeguard (FIRING_OBSERVED false): the adapter has no
safeguard_fired, the wait after the planned fire time asks the device only for its clock (the real `get system
status` answer of the lab FortiGate-60F), and nothing in the wait claims that the safeguard fired. The confirmation
that finds the state before the change again (before or after the removal of the safeguard) reports that state, not
a firing."""
from __future__ import annotations

import datetime
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from approved_apply import preview_hash
from fake_fortios import FakeFortiOS
from test_execute import make_runtime, request, steps

from netops_admin import execute
from netops_core.plugins.ft.plan import fortios
from netops_admin.fortinet_execution import exec_fortios, exec_schema_fortios
from netops_admin.errors import Rejected

STATUS = (Path(__file__).parent / "fixtures" / "fortios_unobserved_firing" / "system-status.txt").read_text()
BASE = datetime.datetime(2026, 11, 18, 21, 37, 4)
FIRE_IN = 180


class Device:
    """the FortiGate answers its status with the time of the simulated clock; every query is recorded."""

    def __init__(self, offset_seconds=0.0):
        # no read_seconds attribute: execute._Deadline.read would set it as the read limit of the access
        self.now, self.offset, self.queries = 0.0, offset_seconds, []

    def sleep(self, seconds):
        self.now += seconds

    def monotonic(self):
        return self.now

    def query(self, command):
        self.queries.append(command)
        self.now += 1.0
        shown = BASE + datetime.timedelta(seconds=self.now + self.offset)
        return STATUS.replace("System time: Wed Nov 18 21:37:04 2026",
                              "System time: " + shown.strftime(fortios.CLOCK_FORMAT))


def wait(device):
    runtime = SimpleNamespace(sleep=device.sleep, monotonic=device.monotonic)
    fire_at = BASE + datetime.timedelta(seconds=FIRE_IN)
    record = {"change_id": "c" * 32, "safeguard": {"fire_at": fire_at.strftime(execute.FIRE_AT_FORMAT)}}
    execute._wait_for_expiry(runtime, exec_fortios, device, record, due=float(FIRE_IN))


def test_the_captured_status_names_the_device_clock():
    assert exec_fortios.clock(Device()) == BASE + datetime.timedelta(seconds=1)  # one second per read


@pytest.mark.parametrize("adapter", [exec_fortios, exec_schema_fortios], ids=["cli", "schema"])
def test_the_fortios_adapters_claim_no_firing_they_cannot_observe(adapter):
    assert adapter.FIRING_OBSERVED is False
    assert not hasattr(adapter, "safeguard_fired")


def test_the_wait_ends_after_the_planned_fire_time_reading_only_the_clock():
    device = Device()
    wait(device)
    assert FIRE_IN + execute.UNOBSERVED_GRACE_SECONDS <= device.now <= FIRE_IN + 2 * execute.UNOBSERVED_GRACE_SECONDS
    assert set(device.queries) == {fortios.QUERY_CLOCK}
    assert fortios.QUERY_STITCHES not in device.queries


def test_a_device_clock_that_never_reaches_the_fire_time_still_ends_by_the_wait_limit():
    device = Device(offset_seconds=-3600)
    with pytest.raises(Rejected, match="did not expire"):
        wait(device)
    assert set(device.queries) == {fortios.QUERY_CLOCK}


# ------------------------------------------------------------------------------------------- confirmation result

def _snapshot_event(device, number, event):
    """event(device) runs right before the snapshot number `number` (1 = the first one of the operation)."""
    snapshot, taken = device.snapshot, []

    def taking():
        taken.append(None)
        if len(taken) == number:
            event(device)
        return snapshot()

    device.snapshot = taking


def _forget_the_change(device):
    # someone else returns the state before the change; the own safeguard did not run (its trigger is still ahead)
    device.addresses.pop("new-host", None)


def _no_firing_claim(record):
    assert "safeguard fired during confirmation" not in json.dumps(record), record["reason"]
    assert not any("fired" in (step.get("detail") or "") for step in record["steps"])


@pytest.mark.parametrize("cause", ["safeguard", "someone else"])
def test_the_final_check_that_finds_the_state_before_does_not_name_the_safeguard(tmp_path, cause):
    """Branch 1 of the confirmation: the final check before the removal of the safeguard finds the state before the
    change. FortiOS cannot tell its stitch from another return, so the result is reverted with the reason that names
    only the state; the journal holds no firing claim, whatever returned it."""
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    approved = preview_hash(runtime, "lab", request())
    event = (lambda fake: fake.advance(200)) if cause == "safeguard" else _forget_the_change
    _snapshot_event(device, 3, event)
    record = execute.apply(runtime, "lab", request(), expected_plan_sha256=approved)
    assert "final_check_failed" in steps(record) and "confirm_start" not in steps(record), steps(record)
    _no_firing_claim(record)
    assert (record["result"], record["reason"]) == ("reverted", execute.RETURNED_DURING_CONFIRMATION)
    journaled = runtime.store.operation(record["change_id"])
    assert (journaled["result"], journaled["reason"]) == ("reverted", execute.RETURNED_DURING_CONFIRMATION)
    _no_firing_claim(journaled)
    assert "new-host" not in device.addresses
    assert not device.stitches and not device.triggers and not device.actions


def test_the_removal_check_that_finds_the_state_before_does_not_name_the_safeguard(tmp_path, monkeypatch):
    """Branch 2: the safeguard is already removed when the check after its removal finds the state before (someone
    else returned it). The old reason claimed a firing of a safeguard that no longer existed."""
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    approved = preview_hash(runtime, "lab", request())
    removal = exec_fortios.remove_safeguard

    def removed_then_returned(access, record, spec):
        done = removal(access, record, spec)
        _forget_the_change(device)
        return done

    monkeypatch.setattr(exec_fortios, "remove_safeguard", removed_then_returned)
    record = execute.apply(runtime, "lab", request(), expected_plan_sha256=approved)
    assert "confirm_start" in steps(record) and "removal_check_failed" in steps(record), steps(record)
    _no_firing_claim(record)
    assert (record["result"], record["reason"]) == ("reverted", execute.RETURNED_DURING_CONFIRMATION)
    journaled = runtime.store.operation(record["change_id"])
    assert journaled["reason"] == execute.RETURNED_DURING_CONFIRMATION
    _no_firing_claim(journaled)
    assert not device.stitches and not device.triggers and not device.actions


def test_an_adapter_that_observes_its_timer_keeps_the_firing_reason():
    from netops_admin import plugin_host
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")
    assert exec_exos.FIRING_OBSERVED is True
    assert execute._returned_reason(exec_exos) == execute.FIRED_DURING_CONFIRMATION
    assert execute._returned_reason(exec_fortios) == execute.RETURNED_DURING_CONFIRMATION
    assert execute._returned_reason(exec_schema_fortios) == execute.RETURNED_DURING_CONFIRMATION
