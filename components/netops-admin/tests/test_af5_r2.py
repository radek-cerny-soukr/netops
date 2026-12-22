"""FortiOS NTP regressions through the real executor and simulated SSH transport."""
from __future__ import annotations

import pytest

from netops_admin import execute, plugin_host, profiles
from netops_core.plugins.ft.plan import fortios_ntp
from netops_admin.errors import Rejected
from netops_core.plugins.ft.plan.fortios_tab_ntp import TABLE_NAMES
from test_fortios_ntp import (
    LabNtp, ZONE_REPLY, add_server, interrupted_apply, mode, run_ntp, runtime_for, simulated_profiles,
)


class ReviewNtp(LabNtp):
    fault = None
    injected = False
    cleanup_unreadable = False
    synchronized = True

    def snapshot(self):
        if self.fault == "removal-read-unavailable" and self.servers and not self.stitches:
            raise OSError("simulated snapshot failure")
        return super().snapshot()

    def query(self, command):
        if command == fortios_ntp.ZONE and self.servers and self.fault == "clock-unreadable-after-write":
            return ""
        if command == "show system global | grep timezone" and self.fault == "default-zone":
            return ""
        if command == fortios_ntp.ZONE:
            return "" if self.stitches and self.fault == "clock-unreadable" else ZONE_REPLY
        if command == fortios_ntp.EVENTS and self.stitches and not self.injected:
            if self.fault in {"spent", "fired-before-write"}:
                self.advance(300)
                self.injected = True
            if self.fault == "spent":
                self.advance(-300)
                self.rotate_log = True
        if command.startswith("show system automation-stitch "):
            if self.cleanup_unreadable and not self.stitches and self.applied_blocks:
                return "Command fail. Return code -61\n"
            if self.stitches and self.servers and self.fault in {"read-step", "read-expiry"} and not self.injected:
                self.advance(300 if self.fault == "read-expiry" else 20)
                self.injected = True
        return super().query(command)

    def _run(self, lines, automatic=False):
        if (self.fault == "remove-step" and not self.injected and self.servers
                and lines[0] == "config system automation-stitch" and lines[1].startswith("delete ")):
            self.advance(20)
            self.injected = True
        if (self.fault == "removal-differs" and self.servers and lines[0] == "config system automation-stitch"
                and lines[1].startswith("delete ")):
            self.ntp["syncinterval"] = "99"
        result = super()._run(lines, automatic)
        if self.ntp.get("type") == "custom":
            self.synchronized = False
        return result


def apply(runtime, request=None):
    request = add_server() if request is None else request
    preview = execute.preview(runtime, "lab", request)
    assert preview["result"] == "ready", preview
    return execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])


def steps(row):
    return {entry["step"]: entry["detail"] for entry in row["steps"]}


def assert_no_ntp_write(runtime):
    device = runtime.lab.device
    assert not device.servers
    assert all(block[0] != "config system ntp" for block in device.applied_blocks)


@pytest.mark.parametrize("cleanup_verified", [True, False])
def test_r4_failed_before_write_cleans_up_or_blocks_with_cause(run_ntp, cleanup_verified):
    device = ReviewNtp()
    device.fault = "clock-unreadable"
    device.cleanup_unreadable = not cleanup_verified
    runtime = run_ntp(device)
    row = apply(runtime)
    assert_no_ntp_write(runtime)
    assert "change_start" not in steps(row)
    assert "clock" in steps(row)["change_not_written"]
    if cleanup_verified:
        assert row["result"] == "reverted"
        assert runtime.store.blocked("lab") is None
        assert not runtime.lab.device.stitches
        assert "safeguard_removed" in steps(row)
    else:
        assert row["result"] == "unknown" and runtime.store.blocked("lab")
        assert "cleanup unverified" in row["reason"]
        assert "safeguard_removal_unverified" in steps(row)


def test_recover_leaves_unverified_prewrite_cleanup_to_the_operator(run_ntp):
    device = ReviewNtp()
    device.fault = "clock-unreadable"
    device.cleanup_unreadable = True
    runtime = run_ntp(device, prove_pending=False)
    row = apply(runtime)
    device = runtime.lab.device
    assert row["result"] == "unknown" and row["device_blocked"]
    assert "change_not_written" in steps(row) and "change_start" not in steps(row)
    assert "safeguard_removal_unverified" in steps(row)
    recorded = runtime.store.operation(row["change_id"])
    blocked = runtime.store.blocked("lab")
    writes = list(device.applied_blocks)

    device.cleanup_unreadable = False
    runtime.lab.store(device)
    assert execute.recover(runtime, "lab") == []
    assert runtime.store.operation(row["change_id"]) == recorded
    assert runtime.store.blocked("lab") == blocked
    assert runtime.lab.device.applied_blocks == writes
    assert_no_ntp_write(runtime)
    assert fortios_ntp.OPERATOR_UNBLOCK in row["reason"]
    assert execute.unblock(runtime, "lab", "Operator verified the simulated cleanup")
    assert runtime.store.blocked("lab") is None


def test_cancel_after_the_one_shot_fired_verifies_the_unchanged_ntp_state(run_ntp):
    device = ReviewNtp()
    device.fault = "fired-before-write"
    runtime = run_ntp(device, prove_pending=False)
    before = device.ntp_text()

    row = apply(runtime)

    device = runtime.lab.device
    assert device.event_times and not device.rotate_log
    assert row["result"] == "reverted" and runtime.store.blocked("lab") is None
    assert "safeguard_removed" in steps(row) and "change_start" not in steps(row)
    assert not (device.stitches or device.triggers or device.actions)
    assert device.ntp_text() == before
    assert_no_ntp_write(runtime)


@pytest.mark.parametrize("result", ["reverted", "unknown"])
def test_unblock_preview_explains_a_missing_journal_plan(run_ntp, result):
    device = ReviewNtp()
    device.fault = "clock-unreadable"
    device.cleanup_unreadable = result == "unknown"
    runtime = run_ntp(device, prove_pending=False)
    row = apply(runtime)
    device = runtime.lab.device
    assert row["result"] == result
    change = row["change_id"]
    row.pop("plan")
    runtime.store.save(row)
    if result == "reverted":
        runtime.store.block("lab", change, "operator review")
    blocked = runtime.store.blocked("lab")
    writes = list(device.applied_blocks)

    with pytest.raises(Rejected) as caught:
        execute.preview_unblock(runtime, "lab")
    assert caught.value.reason_codes == ["unblock_operator_only"]
    assert "has no stored plan" in caught.value.reasons[0]
    assert "admin unblock" in caught.value.reasons[0] and "admin recover" not in caught.value.reasons[0]
    assert runtime.store.blocked("lab") == blocked
    assert runtime.lab.device.applied_blocks == writes


def test_r5_verified_return_with_leftovers_points_to_operator_unblock(run_ntp, monkeypatch):
    runtime = run_ntp()
    interrupted_apply(runtime, monkeypatch, "change_applied")
    # Provide verified completion as an input to settlement. The product reader is covered in G1.
    monkeypatch.setattr(plugin_host.native("admin.exec_fortios"), "ntp_completion_observed", lambda *_: True)
    [row] = execute.recover(runtime, "lab")
    assert row["result"] == "reverted" and row["device_blocked"]
    assert runtime.lab.device.stitches
    with pytest.raises(Rejected) as refusal:
        execute.preview_unblock(runtime, "lab")
    assert refusal.value.reason_codes == ["unblock_operator_only"]
    assert execute.recover(runtime, "lab") == []
    assert "admin unblock" in row["reason"]
    assert "admin recover" not in " ".join(refusal.value.reasons)
    assert execute.unblock(runtime, "lab", "Operator inspected the simulated device")
    assert runtime.store.blocked("lab") is None


def test_r5_unknown_result_points_to_a_path_the_product_accepts(run_ntp, monkeypatch):
    runtime = run_ntp()
    interrupted_apply(runtime, monkeypatch, "change_applied")
    [row] = execute.recover(runtime, "lab")
    assert row["result"] == "unknown" and row["device_blocked"]
    assert runtime.lab.device.stitches
    with pytest.raises(Rejected) as refusal:
        execute.preview_unblock(runtime, "lab")
    assert refusal.value.reason_codes == ["unblock_state_unverified"]
    assert fortios_ntp.OPERATOR_UNBLOCK in row["reason"]
    assert "admin_unblock_preview" not in row["reason"] and "admin recover" not in row["reason"]
    assert fortios_ntp.OPERATOR_UNBLOCK in " ".join(refusal.value.reasons)
    assert execute.unblock(runtime, "lab", "Operator inspected the simulated device")
    assert runtime.store.blocked("lab") is None


def test_r6_settlement_keeps_the_original_readback_failure(run_ntp):
    device = LabNtp()
    device.check_text = "config system ntp\nend\n"
    runtime = run_ntp(device)
    row = apply(runtime)
    assert row["result"] == "unknown" and row["device_blocked"]
    assert steps(row)["check_identity_failed"] == "state differs"
    assert steps(row)["ntp_settlement_start"] == "check identity mismatch"
    assert "check identity mismatch" in row["reason"]


@pytest.mark.parametrize("fault, reason, removal_failed", [
    ("clock-unreadable-after-write", "NTP clock could not be verified", False),
    ("removal-differs", "NTP state differs after the safeguard was removed", True),
    ("removal-read-unavailable", "NTP state could not be verified after the safeguard was removed", True),
])
def test_r6_reason_survives_the_unverified_clock_and_the_failed_removal_check(run_ntp, fault, reason, removal_failed):
    device = ReviewNtp()
    device.fault = fault
    runtime = run_ntp(device)
    row = apply(runtime)
    assert row["result"] == "unknown" and row["device_blocked"], row
    assert steps(row)["ntp_settlement_start"] == reason
    assert row["reason"].startswith(reason + ". "), row["reason"]
    assert ("removal_check_failed" in steps(row)) == removal_failed


def test_r6_recover_names_the_interruption_in_the_result(run_ntp, monkeypatch):
    runtime = run_ntp()
    interrupted_apply(runtime, monkeypatch, "change_applied")
    [row] = execute.recover(runtime, "lab")
    assert row["result"] == "unknown"
    assert steps(row)["ntp_settlement_start"] == "NTP operation interrupted"
    assert row["reason"].startswith("NTP operation interrupted. ")


def test_r7_reads_default_timezone_from_full_configuration(run_ntp):
    # Shows the clock read (command and parser) with the simulated pending oracle; not the product pending evidence.
    # show full-configuration prints the time zone also at its default, so the read needs no default-zone fallback.
    assert fortios_ntp.ZONE == "show full-configuration system global"
    device = ReviewNtp()
    runtime = run_ntp(device)
    assert apply(runtime)["result"] == "confirmed"


SHIPPED_PROFILES = profiles.load_profiles()


def test_g1_start_event_without_completion_leaves_profile_unshipped(run_ntp, monkeypatch):
    assert all(("fortios", table) not in SHIPPED_PROFILES for table in TABLE_NAMES)
    runtime = run_ntp()
    # The test-only profiles exercise the journal recovery code for the unshipped tables.
    interrupted_apply(runtime, monkeypatch, "change_applied")
    writes = runtime.lab.device.applied_blocks
    [row] = execute.recover(runtime, "lab")
    assert runtime.lab.device.event_times and not runtime.lab.device.servers
    assert row["result"] == "unknown" and row["device_blocked"]
    assert runtime.lab.device.applied_blocks == writes


def spent_one_shot(run_ntp, **options):
    """The one-shot fired while its start event is hidden: the objects remain and the clock is back in the past."""
    device = ReviewNtp()
    device.fault = "spent"
    runtime = run_ntp(device, **options)
    row = apply(runtime)
    device = runtime.lab.device
    assert device.injected and device.rotate_log
    return runtime, row


def test_g2_spent_one_shot_with_hidden_start_event_cannot_guard_a_write(run_ntp):
    # The production `ntp_pending_observed` decides here (prove_pending=False): no simulator oracle is installed.
    runtime, row = spent_one_shot(run_ntp, prove_pending=False)
    assert row["result"] == "reverted" and runtime.store.blocked("lab") is None
    assert "change_start" not in steps(row)
    assert "not verified pending" in steps(row)["change_not_written"]
    assert_no_ntp_write(runtime)


def test_g2_objects_and_future_time_alone_would_guard_a_spent_one_shot(run_ntp, monkeypatch):
    # Control for the test above: an implementation that took the safeguard objects plus a future time for `pending`
    # (positive evidence replaced by True) writes under the spent one-shot, so this scenario detects it.
    monkeypatch.setattr(plugin_host.native("admin.exec_fortios"), "ntp_pending_observed", lambda *_: True)
    runtime, row = spent_one_shot(run_ntp, prove_pending=False)
    assert "change_start" in steps(row)
    assert any(block[0] == "config system ntp" for block in runtime.lab.device.applied_blocks)


def test_g2_without_positive_pending_evidence_no_change_is_sent(run_ntp):
    # With the product reader no apply reaches `confirmed`: the tests above and in test_fortios_ntp need the oracle.
    runtime = run_ntp(prove_pending=False)
    row = apply(runtime)
    assert row["result"] == "reverted" and runtime.store.blocked("lab") is None
    assert "not verified pending" in steps(row)["change_not_written"]
    assert not runtime.lab.device.stitches
    assert_no_ntp_write(runtime)


@pytest.mark.parametrize("fault", ["read-step", "read-expiry", "remove-step"])
def test_g3_clock_step_during_confirmation(run_ntp, fault):
    device = ReviewNtp()
    device.fault = fault
    runtime = run_ntp(device)
    row = apply(runtime)
    assert runtime.lab.device.injected
    assert row["clock_step_seconds"] == (300 if fault == "read-expiry" else 20)
    if fault == "read-step":
        assert row["result"] == "reverted"
        assert "confirm_start" not in steps(row) and "revert_now_start" in steps(row)
        assert not runtime.lab.device.servers and not runtime.lab.device.stitches
    elif fault == "read-expiry":
        assert row["result"] == "unknown" and row["device_blocked"]
        assert "confirm_start" not in steps(row) and "revert_now_start" not in steps(row)
        assert runtime.lab.device.event_times and runtime.lab.device.stitches
        assert "admin_unblock_preview" not in row["reason"] and "admin unblock" in row["reason"]
    else:
        assert row["result"] == "unknown" and row["device_blocked"]
        assert "confirm_start" in steps(row) and "configuration_saved" not in steps(row)
        assert "clock stepped during confirmation" in row["reason"]
        assert fortios_ntp.OPERATOR_UNBLOCK in row["reason"]


def test_g4_configuration_confirmation_does_not_claim_synchronization(run_ntp):
    # Shows the wording of `confirmed` with the simulated pending oracle; not the product pending evidence.
    runtime = run_ntp(ReviewNtp())
    assert apply(runtime)["result"] == "confirmed"
    row = apply(runtime, mode("custom"))
    assert row["result"] == "confirmed"
    assert not runtime.lab.device.synchronized
    assert "synchroniz" not in str(row).lower()


def test_g5_repository_fixtures_support_simulated_apply(run_ntp):
    # Shows that the fixtures load and parse in a simulated apply (pending oracle); not the product pending evidence.
    runtime = run_ntp()
    row = apply(runtime)
    assert row["result"] == "confirmed" and runtime.lab.device.servers["1"]["server"] == "ntp.example"
