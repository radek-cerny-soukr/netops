"""A clean installation without notify: enrollment, readiness, changes and their undo need no notification channel.

The operator CLI (cli.main) runs the Admin of this tree against the simulated FortiOS device and the simulated
FortiGate-managed FortiSwitch of test_fortios_oneshot. Without notify nothing is sent and every operation record
carries notification not-required; a configured channel keeps delivering before the enrollment probe.
"""
from __future__ import annotations

import json

from upgrade_1_0_20_support import bounce, fortios_runtime, preview_and_apply, run_cli, scoped_switch, undo

from netops_admin import readiness

PROBE = "192.0.2.254/32"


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
    results = [json.loads(line) for line in open(runtime.config.audit_file) if '"event":"result"' in line]
    assert {event["notification"] for event in results} == {"not-required"}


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
