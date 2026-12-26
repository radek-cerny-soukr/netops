from __future__ import annotations

import json

import pytest
from conftest import request_bytes
from fake_exos import FIRMWARE, FakeExos

from netops_admin import execute
from netops_admin.config import DEFAULT_LIMITS, Config, Device
from netops_admin.errors import Rejected
from netops_admin.request import parse_request
from approved_apply import approved_apply, preview_hash


def make_runtime(tmp_path, device, accounts=("admin", "netops-rw"), firmware=FIRMWARE,
                 *, simulate_unmeasured_profiles=False):
    config = Config(
        state_dir=str(tmp_path / "state"), audit_file=str(tmp_path / "audit" / "audit.jsonl"),
        export_status_file=None, notify=None, limits=dict(DEFAULT_LIMITS),
        devices={"sw": Device(
            name="sw", platform="exos", address="192.0.2.2", port=22,
            host_key_fingerprint="SHA256:" + "A" * 43, vault="/nonexistent/vault.json", credential="rw", check_credential="ro",
            firmware=firmware, safeguard_seconds=180, confirm_margin_seconds=45, protected={},
            legacy_ssh="rsa-sha1", accounts=tuple(accounts),
        )},
    )
    from enrollment_helpers import certify
    runtime = execute.Runtime(config, lambda _device: device, sleep=device.advance,
                              simulate_unmeasured_profiles=simulate_unmeasured_profiles)
    runtime.monotonic = lambda: device.uptime
    return certify(runtime, device, "sw")


def request(**fields):
    fields.setdefault("table", "vlan")
    fields.setdefault("key", "guest")
    fields.setdefault("changes", {"tag": 3999, "description": "guest wifi"})
    return parse_request(request_bytes(**fields))


def steps(record):
    return [step["step"] for step in record["steps"]]


def clean(device):
    return not device.profiles and not device.timers


def test_create_is_confirmed_saved_and_the_safeguard_is_gone(tmp_path):
    device = FakeExos()
    record = approved_apply(make_runtime(tmp_path, device), "sw", request())
    assert record["result"] == "confirmed"
    assert device.vlans["guest"] == {"tag": "3999", "description": "guest wifi"}
    assert clean(device) and not device.unsaved and device.saves == 1
    assert steps(record)[:4] == ["foreign_sessions", "safeguard_install", "safeguard_verified", "change_start"]
    assert steps(record)[-1] == "configuration_saved"
    first = device.applied_blocks[0]
    assert first[0] == ("ask", "create upm profile %s" % record["safeguard"]["name"][:-1] + "p", b"Start typing")
    assert first[1] == ("raw", "configure cli mode persistent")
    assert first[2] == ("raw", "configure cli mode scripting ignore-error")
    assert first[3] == ("raw", "delete vlan guest")
    assert all(len(name) <= 13 for name in (record["safeguard"]["name"], first[0][1].split()[3]))
    start = json.loads((tmp_path / "audit" / "audit.jsonl").read_text().splitlines()[0])
    assert start["safeguard"] == record["safeguard"]["name"]


def test_update_remove_and_delete_are_confirmed(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)
    assert approved_apply(runtime, "sw", request(op="update", key="spare", changes={"description": "parked"},
                                                request_id="req-update-1"))["result"] == "confirmed"
    assert device.vlans["spare"]["description"] == "parked"
    assert approved_apply(runtime, "sw", request(op="update", key="spare", changes={"description": None},
                                                request_id="req-update-2"))["result"] == "confirmed"
    assert "description" not in device.vlans["spare"]
    assert approved_apply(runtime, "sw", request(op="delete", key="spare", changes={},
                                                request_id="req-delete-1"))["result"] == "confirmed"
    assert "spare" not in device.vlans and clean(device) and device.saves == 3


def test_prediction_mismatch_is_reverted_by_the_timer_and_saved(tmp_path):
    device = FakeExos()
    device.drop_description = True
    record = approved_apply(make_runtime(tmp_path, device), "sw", request())
    assert record["result"] == "reverted" and record["reason"] == "prediction mismatch"
    assert "guest" not in device.vlans and clean(device)
    assert not device.unsaved and device.saves == 1


def test_unsaved_foreign_changes_are_refused_before_any_mutation(tmp_path):
    device = FakeExos()
    device.unsaved = True
    with pytest.raises(Rejected) as caught:
        approved_apply(make_runtime(tmp_path, device), "sw", request())
    assert "unsaved" in caught.value.reasons[0]
    assert caught.value.reason_codes == ["unsaved_configuration"]
    assert device.applied_blocks == []


def test_other_firmware_is_refused(tmp_path):
    device = FakeExos()
    device.firmware = "33.6.1"
    with pytest.raises(Rejected) as caught:
        approved_apply(make_runtime(tmp_path, device), "sw", request())
    assert "33.6.1" in caught.value.reasons[0]
    assert device.applied_blocks == []


def test_unexpected_account_blocks_before_any_mutation(tmp_path):
    device = FakeExos()
    device.accounts.append("intruder")
    runtime = make_runtime(tmp_path, device)
    with pytest.raises(Rejected) as caught:
        approved_apply(runtime, "sw", request())
    assert "accounts differ" in caught.value.reasons[0]
    assert runtime.store.blocked("sw")["reason"] == "administrator table"
    assert device.applied_blocks == []


def test_account_created_during_the_change_is_reverted_and_blocks(tmp_path):
    device = FakeExos()

    def create_account(fake, steps):
        if len(fake.applied_blocks) == 2:
            fake.accounts.append("sneaky")

    device.on_apply = create_account
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "sw", request())
    assert record["result"] == "reverted" and record["reason"] == "administrator table"
    assert "guest" not in device.vlans
    assert runtime.store.blocked("sw")["reason"] == "administrator table"


def test_leftover_safeguard_is_refused(tmp_path):
    device = FakeExos()
    device.profiles["netopsabcdefp"] = ["delete vlan guest"]
    with pytest.raises(Rejected) as caught:
        approved_apply(make_runtime(tmp_path, device), "sw", request())
    assert "still installed" in caught.value.reasons[0]
    assert device.applied_blocks == []


def test_timer_scheduled_elsewhere_is_removed_and_nothing_changes(tmp_path):
    device = FakeExos()
    device.timer_shift = 60
    record = approved_apply(make_runtime(tmp_path, device), "sw", request())
    assert record["result"] == "reverted" and record["reason"] == "safeguard not verified"
    assert "guest" not in device.vlans and clean(device) and not device.unsaved
    assert len(device.applied_blocks) == 3


def test_profile_that_reads_back_differently_is_removed_and_nothing_changes(tmp_path):
    device = FakeExos()
    device.body_override = ["show switch"]
    record = approved_apply(make_runtime(tmp_path, device), "sw", request())
    assert record["result"] == "reverted" and record["reason"] == "safeguard not verified"
    assert "guest" not in device.vlans and clean(device)


def test_refused_line_is_reverted(tmp_path):
    device = FakeExos()

    def refuse(fake, steps):
        fake.fail_at_line = 2 if len(fake.applied_blocks) == 2 else None

    device.on_apply = refuse
    record = approved_apply(make_runtime(tmp_path, device), "sw", request())
    assert record["result"] == "reverted" and "change_failed" in steps(record)
    assert "guest" not in device.vlans and clean(device)


def test_crash_after_the_change_is_settled_by_recover(tmp_path):
    device = FakeExos()

    def crash(fake, steps):
        if len(fake.applied_blocks) == 2:
            fake._run(steps)
            raise KeyboardInterrupt

    device.on_apply = crash
    runtime = make_runtime(tmp_path, device)
    with pytest.raises(KeyboardInterrupt):
        approved_apply(runtime, "sw", request())
    assert "guest" in device.vlans
    device.on_apply = None
    settled = execute.recover(make_runtime(tmp_path, device), "sw")
    assert [record["result"] for record in settled] == ["reverted"]
    assert "guest" not in device.vlans and clean(device)


def test_failed_save_after_confirmation_blocks(tmp_path):
    device = FakeExos()
    device.refuse_save = True
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "sw", request())
    assert record["result"] == "confirmed" and record["reason"] == "not persisted"
    assert "persist_failed" in steps(record)
    assert runtime.store.blocked("sw")["reason"] == "not persisted"


def test_foreign_change_in_the_window_is_reverted_not_saved_and_blocks(tmp_path):
    device = FakeExos()

    def foreign(fake, steps):
        if len(fake.applied_blocks) == 2:
            fake.vlans["DATA"]["description"] = "someone else"

    device.on_apply = foreign
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "sw", request(op="update", key="spare", changes={"description": "mine"}))
    assert record["result"] == "reverted" and record["reason"] == "the configuration also changed outside the plan"
    assert device.vlans["spare"]["description"] == "unused"
    assert device.saves == 0 and device.unsaved
    assert runtime.store.blocked("sw")["reason"] == "the configuration also changed outside the plan"


def foreign_description(fake):
    fake.vlans["DATA"]["description"] = "someone else"


def after_check_identity(device, action):
    reads, check_query = [], device.check_query

    def reading(command):
        answer = check_query(command)
        reads.append(command)
        if len(reads) == 2:
            action(device)
        return answer

    device.check_query = reading


def after_removal(device, action):
    apply_steps = device.apply

    def applying(steps, spec):
        accepted = apply_steps(steps, spec)
        if any(isinstance(step, str) and step.startswith("delete upm timer") for step in steps):
            action(device)
        return accepted

    device.apply = applying


def before_save(device, action):
    def saving(fake, steps):
        if steps and steps[0] == ("ask", "save configuration", b"(y/N)"):
            action(fake)

    device.on_apply = saving


def test_foreign_change_before_the_safeguard_is_removed_is_returned_by_the_safeguard(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)
    approved = preview_hash(runtime, "sw", request())
    after_check_identity(device, foreign_description)
    record = execute.apply(runtime, "sw", request(), expected_plan_sha256=approved)
    assert record["result"] == "reverted" and record["reason"] == "the configuration also changed outside the plan"
    assert "configuration outside the planned object changed" in record["differences"]
    # the check account reads before the snapshot, so the postcheck already finds the change
    assert "configuration outside the planned object changed" in record["postcheck_differences"]
    assert "postcheck_failed" in steps(record) and "confirm_start" not in steps(record)
    assert "guest" not in device.vlans and device.vlans["DATA"]["description"] == "someone else"
    assert clean(device) and device.saves == 0 and device.unsaved
    assert runtime.store.blocked("sw")["reason"] == "the configuration also changed outside the plan"


def test_unreadable_final_check_is_settled_by_the_safeguard(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)
    snapshot = device.snapshot
    taken = []

    def reading():
        taken.append(None)
        if len(taken) == 3:  # before the change, after it, before the confirmation
            raise RuntimeError("snapshot unavailable")
        return snapshot()

    approved = preview_hash(runtime, "sw", request())
    device.snapshot = reading
    record = execute.apply(runtime, "sw", request(), expected_plan_sha256=approved)
    assert record["result"] == "reverted" and record["reason"] == "final check unavailable"
    assert "final_check_failed" in steps(record) and "confirm_start" not in steps(record)
    assert "guest" not in device.vlans and clean(device) and device.saves == 1


def test_foreign_change_after_the_safeguard_is_removed_is_not_saved_and_blocks(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)
    after_removal(device, foreign_description)
    record = approved_apply(runtime, "sw", request())
    assert record["result"] == "unknown" and record["reason"] == "foreign change after the safeguard was removed"
    assert record["differences"] == ["configuration outside the planned object changed"]
    assert steps(record)[-2:] == ["confirm_start", "removal_check_failed"]
    assert device.vlans["guest"] == {"tag": "3999", "description": "guest wifi"} and clean(device)
    assert device.saves == 0 and device.unsaved
    assert runtime.store.blocked("sw")["reason"] == "foreign change after the safeguard was removed"


def test_safeguard_that_fires_during_the_removal_is_reported_as_reverted(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)

    def late(fake, steps):
        if any(isinstance(step, str) and step.startswith("delete upm timer") for step in steps):
            fake.advance(300)

    device.on_apply = late
    record = approved_apply(runtime, "sw", request())
    assert record["result"] == "reverted" and record["reason"] == "safeguard fired during confirmation"
    assert "guest" not in device.vlans and clean(device) and device.saves == 0


def test_foreign_change_during_the_save_is_recorded_and_blocks(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)
    before_save(device, foreign_description)
    record = approved_apply(runtime, "sw", request())
    assert record["result"] == "confirmed" and record["reason"] == "foreign change during save"
    assert record["differences"] == ["configuration outside the planned object changed"]
    assert steps(record)[-2:] == ["configuration_saved", "saved_check_failed"]
    assert device.saves == 1 and device.vlans["DATA"]["description"] == "someone else"
    assert runtime.store.blocked("sw")["reason"] == "foreign change during save"


def test_unreadable_check_after_the_save_blocks(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)

    def unreadable(fake):
        fake.unreadable = True

    before_save(device, unreadable)
    record = approved_apply(runtime, "sw", request())
    assert record["result"] == "confirmed" and record["reason"] == "saved configuration unverified"
    assert steps(record)[-2:] == ["configuration_saved", "saved_check_failed"]
    assert runtime.store.blocked("sw")["reason"] == "saved configuration unverified"


def test_clean_confirmation_checks_the_saved_configuration(tmp_path):
    device = FakeExos()
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "sw", request())
    assert record["result"] == "confirmed" and record["reason"] is None
    assert steps(record)[-3:] == ["check_identity_passed", "confirm_start", "configuration_saved"]
    assert runtime.store.blocked("sw") is None
