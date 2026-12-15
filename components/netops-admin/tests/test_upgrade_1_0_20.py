"""A previous full or scoped certificate cannot authorize a write before a new self-test."""
from netops_admin import enrollment
from upgrade_1_0_20_support import (bounce, fortios_runtime, load_state, preview_and_apply, restore_fortios,
                                   restore_state, run_cli, scoped_switch, undo, write_request)


def sent(_record):
    return "sent"


def test_full_enrollment_requires_a_new_self_test(tmp_path, monkeypatch, capsys):
    document = load_state("ntfy-clean")
    device, runtime = fortios_runtime(tmp_path, notifier=sent)
    restore_state(runtime, document)
    restore_fortios(device, document["device"])
    before = runtime.store.enrollment("lab")
    code, preview, applied = preview_and_apply(monkeypatch, capsys, runtime, tmp_path)
    assert code != 0 and applied is None and "enrollment_required" in preview["reason_codes"]
    path = write_request(tmp_path, "g7-after", "192.0.2.41/32", "req-g7-after-1")
    code, refused = run_cli(monkeypatch, capsys, runtime, "apply", "--device", "lab", "--request", str(path),
                            "--expect-plan-sha256", "f" * 64)
    assert code != 0 and "enrollment_required" in refused["reason_codes"]
    assert not device.applied_blocks and runtime.store.enrollment("lab") == before
    result = enrollment.run(runtime, "lab", "192.0.2.254/32")
    assert result["enrollment"] == "valid" and result["result"] == "reverted"
    assert runtime.store.enrollment("lab")["change_id"] != before["change_id"]
    code, preview, applied = preview_and_apply(monkeypatch, capsys, runtime, tmp_path, request_id="req-renewed-1")
    assert code == 0 and applied["result"] == "confirmed" and applied["notification"] == "sent"
    code, returned = undo(monkeypatch, capsys, runtime, applied["change_id"])
    assert code == 0 and returned["result"] == "confirmed" and "g7-after" not in device.addresses


def test_scoped_enrollment_requires_a_new_self_test(tmp_path, monkeypatch, capsys):
    switch, runtime = scoped_switch(tmp_path, notifier=sent)
    restore_state(runtime, load_state("scoped"))
    before = runtime.store.enrollment("lab", oneshot=True)
    refused = bounce(monkeypatch, capsys, runtime, switch, "req-g7-bounce-1")
    assert refused["result"] == "rejected" and "enrollment_required" in refused["reason_codes"]
    assert not switch.applied_blocks and runtime.store.enrollment("lab", oneshot=True) == before
    assert enrollment.run(runtime, "lab", None, oneshot=True)["enrollment"] == "valid"
    assert runtime.store.enrollment("lab", oneshot=True)["binding"] != before["binding"]
    assert runtime.store.enrollment("lab") is None
    assert bounce(monkeypatch, capsys, runtime, switch, "req-g7-bounce-2")["result"] == "confirmed"
