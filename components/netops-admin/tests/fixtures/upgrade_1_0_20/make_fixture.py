"""Writes the state files of tests/test_upgrade_1_0_20.py with the Admin of 1.0.20.

Run with the Admin, Auditor, Helper, Core and `src` sources of the released 1.0.20 tree (commit 17a40f62), in the
engine image of the tree, with this file and tests/upgrade_1_0_20_support.py copied into the tests directory and
NETOPS_FIXTURE_OUT and TMPDIR pointing to a writable directory (see PROVENANCE.md). Enrollment, execution, notification and
changesets are those of that release; nothing in the written state is edited by hand.
"""
import json

import pytest
from approved_apply import approved_apply
from conftest import request_bytes
from upgrade_1_0_20_support import (CHANGESET, NOTIFY, changeset_lab, fortios_runtime, fortios_state, save_state,
                                    scoped_switch)

from netops_admin import __version__, enrollment, execute
from netops_admin.changeset import run
from netops_admin.request import parse_request

PROBE = "192.0.2.254/32"


class Killed(BaseException):
    """The Admin process ends during a notification (as a stopped container would)."""


def sent(_record):
    return "sent"


def write(runtime, key, subnet, request_id):
    request = parse_request(request_bytes(key=key, changes={"subnet": subnet}, request_id=request_id))
    return approved_apply(runtime, "lab", request)


def enrolled(tmp_path, *, notify=NOTIFY):
    assert __version__ == "1.0.20"
    device, runtime = fortios_runtime(tmp_path, notify=notify, notifier=sent)
    runtime.store.clear_enrollment("lab")
    record = enrollment.run(runtime, "lab", PROBE)
    assert record["enrollment"] == "valid" and record["notification"] == "sent", record
    return device, runtime


def test_ntfy_clean(tmp_path):
    """ntfy-clean: enrolled with a configured notification and one confirmed change whose notification was sent."""
    device, runtime = enrolled(tmp_path)
    record = write(runtime, "g7-before", "192.0.2.40/32", "req-g7-before-1")
    assert (record["result"], record["notification"]) == ("confirmed", "sent")
    save_state(runtime, "ntfy-clean", device=fortios_state(device))


def test_ntfy_failed(tmp_path):
    """ntfy-failed: the notification of the last confirmed change failed."""
    device, runtime = enrolled(tmp_path)
    runtime.notifier = lambda _record: "failed"
    record = write(runtime, "g7-before", "192.0.2.40/32", "req-g7-before-1")
    assert (record["result"], record["notification"]) == ("confirmed", "failed")
    save_state(runtime, "ntfy-failed", device=fortios_state(device), change_id=record["change_id"])


def test_ntfy_sending(tmp_path):
    """ntfy-sending: the process ended while the notification of the last confirmed change was being sent."""
    device, runtime = enrolled(tmp_path)

    def killed(_record):
        raise Killed

    runtime.notifier = killed
    with pytest.raises(Killed):
        write(runtime, "g7-before", "192.0.2.40/32", "req-g7-before-1")
    record, = [item for item in runtime.store.records() if item["request_id"] == "req-g7-before-1"]
    assert (record["result"], record["notification"]) == ("confirmed", "sending")
    save_state(runtime, "ntfy-sending", device=fortios_state(device), change_id=record["change_id"])


def test_ntfy_pending(tmp_path, monkeypatch):
    """ntfy-pending: the process ended after the result was written and before its notification started."""
    device, runtime = enrolled(tmp_path)
    original = execute._note_notification

    def note(runtime_, record, value):
        if value == "sending":
            raise Killed
        return original(runtime_, record, value)

    monkeypatch.setattr(execute, "_note_notification", note)
    with pytest.raises(Killed):
        write(runtime, "g7-before", "192.0.2.40/32", "req-g7-before-1")
    record, = [item for item in runtime.store.records() if item["request_id"] == "req-g7-before-1"]
    assert (record["result"], record["notification"]) == ("confirmed", "pending")
    save_state(runtime, "ntfy-pending", device=fortios_state(device), change_id=record["change_id"])


def test_notify_null(tmp_path):
    """notify-null: enrolled without notify metadata (null in the binding) by a runtime with a notifier, then one
    confirmed change without a notifier (notification not-configured)."""
    device, runtime = enrolled(tmp_path, notify=None)
    runtime.notifier = None
    record = write(runtime, "g7-before", "192.0.2.40/32", "req-g7-before-1")
    assert (record["result"], record["notification"]) == ("confirmed", "not-configured")
    save_state(runtime, "notify-null", device=fortios_state(device), change_id=record["change_id"])


def test_scoped(tmp_path):
    """scoped: the FortiSwitch one-shot enrollment of a controller reached through its management IP."""
    assert __version__ == "1.0.20"
    _switch, runtime = scoped_switch(tmp_path, notifier=sent)
    result = enrollment.run(runtime, "lab", None, oneshot=True)
    assert result["enrollment"] == "valid" and result["notification"] == "sent", result
    save_state(runtime, "scoped")


def test_changeset_not_configured(tmp_path):
    """changeset-not-configured: a changeset of two confirmed steps whose records say not-configured. Admin 1.0.20
    previews a changeset only with notify configured (its local doctor requires it), so the runtime has the notify
    metadata but no notifier, as the tests of 1.0.20 run it."""
    assert __version__ == "1.0.20"
    fakes, runtime = changeset_lab(tmp_path, NOTIFY, None)
    approved = run.preview(runtime, CHANGESET, issue=False)
    assert approved["result"] == "ready", json.dumps(approved["steps"])
    applied = run.apply(runtime, CHANGESET, approved["changeset_sha256"], ticket=False)
    assert applied["result"] == "confirmed", applied
    assert {step["notification"] for step in applied["steps"]} == {"not-configured"}
    save_state(runtime, "changeset-not-configured", devices={name: fortios_state(fake) for name, fake in fakes.items()})


def test_changeset_failed(tmp_path):
    """changeset-failed: the notification of the first step failed; the changeset stopped before the second step."""
    assert __version__ == "1.0.20"
    fakes, runtime = changeset_lab(tmp_path, NOTIFY, lambda _record: "failed")
    approved = run.preview(runtime, CHANGESET, issue=False)
    assert approved["result"] == "ready", json.dumps(approved["steps"])
    applied = run.apply(runtime, CHANGESET, approved["changeset_sha256"], ticket=False)
    assert applied["stop_reason"] == "notification_pending", applied
    assert applied["steps"][0]["notification"] == "failed" and applied["steps"][1]["state"] == "not-run"
    save_state(runtime, "changeset-failed", devices={name: fortios_state(fake) for name, fake in fakes.items()},
               change_id=applied["steps"][0]["change_id"])
