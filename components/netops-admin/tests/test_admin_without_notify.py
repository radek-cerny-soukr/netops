"""A clean installation without notify: enrollment, readiness, changes and their undo need no notification channel.

The operator CLI (cli.main) runs the Admin of this tree against the simulated FortiOS device and the simulated
FortiGate-managed FortiSwitch of test_fortios_oneshot. Without notify nothing is sent and every operation record
carries notification not-required; a configured channel keeps delivering before the enrollment probe.
"""
from __future__ import annotations

import json

import pytest

from upgrade_1_0_20_support import bounce, fortios_runtime, preview_and_apply, run_cli, scoped_switch, undo

from netops_admin import readiness

PROBE = "192.0.2.254/32"


def read_audit(path):
    """Every line of the audit file as JSON, whatever the spacing of the writer; a damaged line fails here."""
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def check_notification_results(events, expected):
    """Match the events to the operations by change ID: expected is [(change_id, op, result)], one each.

    Operations can overlap. Each expected ID must have exactly one start followed by exactly one result
    with notification not-required. No other ID may start or finish in this batch.
    """
    assert expected and len({change for change, _, _ in expected}) == len(expected)
    pairs = {change: [] for change, _, _ in expected}
    for event in events:
        if event["event"] in ("start", "result"):
            assert event["change_id"] in pairs, event
            pairs[event["change_id"]].append(event)
    for change, op, result in expected:
        pair = pairs[change]
        assert [event["event"] for event in pair] == ["start", "result"], (change, pair)
        start, final = pair
        assert start["op"] == op, start
        assert (final["result"], final["status"], final["notification"]) == (result, "finished", "not-required"), final


def test_a_clean_installation_without_notify_enrolls_writes_and_undoes(tmp_path, monkeypatch, capsys):
    device, runtime = fortios_runtime(tmp_path, notify=None, notifier=None)
    runtime.store.clear_enrollment("lab")
    code, local = run_cli(monkeypatch, capsys, runtime, "doctor", "--device", "lab", "--local")
    checks = {check["check"]: check for check in local["checks"]}
    assert code == 0 and local["local_ready"] is True, local
    assert checks["notification"]["status"] == readiness.OK and "not-required" in checks["notification"]["detail"]
    before = device.snapshot()
    code, enrolled = run_cli(monkeypatch, capsys, runtime, "enroll", "--device", "lab", "--probe", PROBE)
    assert code == 0 and enrolled["enrollment"] == "valid" and enrolled["result"] == "reverted", enrolled
    assert enrolled["notification"] == "not-required"
    steps = [step["step"] for step in enrolled["steps"]]
    assert "enrollment_notification_not_required" in steps and "enrollment_notification_verified" not in steps
    assert device.snapshot() == before
    code, report = run_cli(monkeypatch, capsys, runtime, "doctor", "--device", "lab")
    assert code == 0 and report["ready"] is True, report
    code, preview, applied = preview_and_apply(monkeypatch, capsys, runtime, tmp_path)
    assert code == 0 and applied["result"] == "confirmed" and applied["notification"] == "not-required", applied
    code, returned = undo(monkeypatch, capsys, runtime, applied["change_id"])
    assert code == 0 and returned["result"] == "confirmed" and returned["notification"] == "not-required"
    assert device.snapshot() == before
    # Enrollment (create of the enrollment object, reverted), the change (create) and its undo (delete): one record each.
    check_notification_results(read_audit(runtime.config.audit_file), [
        (enrolled["change_id"], "create", "reverted"),
        (applied["change_id"], "create", "confirmed"),
        (returned["change_id"], "delete", "confirmed"),
    ])


def test_a_clean_scoped_enrollment_without_notify_serves_a_port_bounce(tmp_path, monkeypatch, capsys):
    switch, runtime = scoped_switch(tmp_path, notify=None, notifier=None)
    code, enrolled = run_cli(monkeypatch, capsys, runtime, "enroll", "--device", "lab", "--oneshot")
    assert code == 0 and enrolled["enrollment"] == "valid" and enrolled["notification"] == "not-required", enrolled
    assert not switch.applied_blocks
    code, report = run_cli(monkeypatch, capsys, runtime, "doctor", "--device", "lab", "--oneshot")
    assert code == 0 and report["ready"] is True, report
    applied = bounce(monkeypatch, capsys, runtime, switch, "req-g7-clean-bounce")
    assert applied["result"] == "confirmed" and applied["notification"] == "not-required", applied


def test_a_configured_channel_still_delivers_before_the_probe(tmp_path, monkeypatch, capsys):
    sent = []
    device, runtime = fortios_runtime(tmp_path, notifier=lambda record: sent.append(record["result"]) or "failed")
    runtime.store.clear_enrollment("lab")
    code, refused = run_cli(monkeypatch, capsys, runtime, "enroll", "--device", "lab", "--probe", PROBE)
    assert code != 0 and refused["result"] == "rejected" and refused["reason_codes"] == ["notification_unavailable"]
    assert sent == ["enrollment-preflight", "rejected"] and device.applied_blocks == []
    assert runtime.store.enrollment("lab") is None


EXPECTED = [("c1", "create", "reverted"), ("c2", "create", "confirmed"), ("c3", "delete", "confirmed")]


def audit_events():
    events = []
    for change, op, result in EXPECTED:
        events.append({"event": "start", "change_id": change, "op": op})
        events.append({"event": "step", "change_id": change, "step": "change_start"})
        events.append({"event": "result", "change_id": change, "result": result, "status": "finished",
                       "notification": "not-required"})
    return events


def test_the_notification_check_reads_json_and_matches_each_operation(tmp_path):
    events = audit_events()
    check_notification_results(events, EXPECTED)
    for separators in ((",", ":"), (", ", ": "), (",  ", " :  ")):
        path = tmp_path / ("audit%d.jsonl" % len(separators[0]))
        path.write_text("\n".join(json.dumps(event, separators=separators) for event in events) + "\n")
        check_notification_results(read_audit(path), EXPECTED)


def test_the_notification_check_accepts_interleaved_operations():
    events = audit_events()
    # Finish the second operation while the first is still in progress.
    first_result = events.pop(2)
    events.insert(5, first_result)
    check_notification_results(events, EXPECTED)


@pytest.mark.parametrize("change", ["c9", "c1"], ids=["foreign", "duplicate"])
def test_the_notification_check_rejects_an_extra_start(change):
    events = audit_events()
    events.append(dict(events[0], change_id=change))
    with pytest.raises(AssertionError):
        check_notification_results(events, EXPECTED)


def test_the_notification_check_rejects_a_result_before_its_start():
    events = audit_events()
    events[0], events[2] = events[2], events[0]
    with pytest.raises(AssertionError):
        check_notification_results(events, EXPECTED)


def test_the_notification_check_fails_for_a_missing_duplicate_or_wrong_record():
    def without(kind, change):
        return [event for event in audit_events() if (event["event"], event["change_id"]) != (kind, change)]

    def changed(kind, change, **fields):
        return [dict(event, **fields) if (event["event"], event["change_id"]) == (kind, change) else event
                for event in audit_events()]

    first = next(event for event in audit_events() if event["event"] == "result")
    damaged = {
        "only one valid record left": [
            event for event in audit_events() if event["event"] != "result" or event["change_id"] == "c1"],
        "no record at all": [event for event in audit_events() if event["event"] != "result"],
        "one record missing": without("result", "c3"),
        "duplicated record": audit_events() + [dict(first)],
        "record of another change": audit_events() + [dict(first, change_id="c9")],
        "missing start": without("start", "c2"),
        "wrong operation": changed("start", "c3", op="create"),
        "wrong status": changed("result", "c2", status="pending"),
        "wrong notification": changed("result", "c2", notification="sent"),
        "wrong result": changed("result", "c3", result="failed"),
    }
    for name, events in damaged.items():
        with pytest.raises(AssertionError):
            check_notification_results(events, EXPECTED)
