"""Recover agrees with the live run about the confirmation of an interrupted change.

1. A confirmation the live run did not take as proven (`confirm_unverified`: here the Junos confirmation commit that
   completed with a warning other than the measured BGP license warning) is never reported `confirmed` by recover,
   although the device shows the change and the own timer has ended.
2. The identity the device assigned to the changed object (the FortiOS policy UUID of the `uuid_changed` warning)
   is bound before the confirmation; recover confirms only that object, not one deleted and created again with
   another UUID after the interruption.

Real path: execute.apply / execute.undo and execute.recover over the simulated devices of
test_junos_junos_system_services.py (measured vJunos-switch 26.2R1.7 commit and BGP answers) and
test_fortios_firewall_policies.py (measured FortiOS 7.6.8 policy readbacks); the interruption is a BaseException
raised at the named point of the live run, as in the recover tests of test_junos.py."""
import pytest

from netops_admin import execute
from netops_admin.fortinet_execution import exec_fortios
from test_fortios_firewall_policies import FIRST, MeasuredPolicies, approved, ask, runtime
from test_junos import NAME, make_runtime, steps
from test_junos_junos_system_services import LICENSE_ROWS, OTHER_WARNING, LicensedRoutingLab, _transit_import_apply, \
    _transit_lab


class Interrupted(BaseException):
    pass


class WarningConfirmationLab(LicensedRoutingLab):
    """The own netops-<id>-ok confirmation commit completes, but with a warning Admin does not accept."""

    def _commit(self, candidate, minutes, comment):
        answer = super()._commit(candidate, minutes, comment)
        if minutes is None and comment.endswith("-ok"):
            return LICENSE_ROWS.replace("warning: requires 'BGP' license", OTHER_WARNING) + answer
        return answer


def test_recover_after_an_unverified_confirmation_never_reports_confirmed(tmp_path, monkeypatch):
    target = _transit_lab(WarningConfirmationLab)
    runtime_ = make_runtime(tmp_path, target, simulate_unmeasured_profiles=True)
    settle = execute._settle_after_expiry

    def interrupted(runtime, access, record, plan, reason, due, **kwargs):
        if reason == "confirmation unverified":
            raise Interrupted()
        return settle(runtime, access, record, plan, reason, due, **kwargs)

    monkeypatch.setattr(execute, "_settle_after_expiry", interrupted)
    with pytest.raises(Interrupted):
        _transit_import_apply(runtime_)
    monkeypatch.setattr(execute, "_settle_after_expiry", settle)
    assert any((item["comment"] or "").endswith("-ok") for item in target.history) and not target.pending()
    blocks = len(target.applied_blocks)
    settled, = execute.recover(runtime_, NAME)
    assert {"confirm_start", "confirm_unverified"} <= set(steps(settled))
    assert settled["result"] == "unknown", (settled["reason"], steps(settled))
    assert settled["reason"] == "interrupted after an unverified confirmation; the device shows the change"
    assert len(target.applied_blocks) == blocks
    assert runtime_.store.blocked(NAME)["change_id"] == settled["change_id"]


def _interrupted_undo_with_new_uuid(tmp_path, monkeypatch):
    """Undo of a policy delete on a FortiOS without manual policy UUIDs: the restored policy gets a new UUID
    (`uuid_changed`); the run is interrupted right after the safeguard was removed for the confirmation."""
    device = MeasuredPolicies()
    device.manual_policy_uuid = False
    rt = runtime(tmp_path, device)
    record = approved(rt, device, ask("firewall-policies-delete-recover", "delete"))
    assert record["result"] == "confirmed", record
    reason = "restore position with a FortiOS-assigned UUID"
    preview = execute.preview_undo(rt, record["change_id"], reason, issue=True)
    assert preview["result"] == "ready", preview
    remove = exec_fortios.remove_safeguard

    def removed_then_interrupted(access, item, spec):
        removed = remove(access, item, spec)
        if removed and any(step["step"] == "confirm_start" for step in item.get("steps", [])):
            raise Interrupted()
        return removed

    monkeypatch.setattr(exec_fortios, "remove_safeguard", removed_then_interrupted)
    with pytest.raises(Interrupted):
        execute.undo(rt, record["change_id"], reason, preview["plan_sha256"])
    monkeypatch.setattr(exec_fortios, "remove_safeguard", remove)
    running, = rt.store.running("lab")
    assert running["confirm_identity"][0]["code"] == "uuid_changed"
    assert running["confirm_identity"][0]["new_uuid"] == device.policies[FIRST]["uuid"]
    return device, rt


def test_recover_confirms_the_object_whose_new_uuid_was_checked(tmp_path, monkeypatch):
    device, rt = _interrupted_undo_with_new_uuid(tmp_path, monkeypatch)
    settled, = execute.recover(rt, "lab")
    assert settled["result"] == "confirmed", (settled["reason"], steps(settled))
    assert settled["warnings"][0]["new_uuid"] == device.policies[FIRST]["uuid"]


def test_recover_never_confirms_a_policy_created_again_with_another_uuid(tmp_path, monkeypatch):
    device, rt = _interrupted_undo_with_new_uuid(tmp_path, monkeypatch)
    # after the interruption someone deleted the restored policy and created it again: same settings, another UUID
    device.policies[FIRST]["uuid"] = device._uuid()
    settled, = execute.recover(rt, "lab")
    assert settled["result"] == "unknown", (settled["reason"], steps(settled))
    assert "warnings" not in settled or settled["warnings"][0]["new_uuid"] != device.policies[FIRST]["uuid"]


@pytest.mark.parametrize("replaced", [False, True])
def test_recover_of_an_earlier_record_without_the_checked_identity_never_confirms(tmp_path, monkeypatch, replaced):
    """A journal record of an earlier version (confirm_start, no confirm_identity): the identity read now cannot be
    tied to the change, whether the restored policy kept its UUID or was deleted and created again with another."""
    device, rt = _interrupted_undo_with_new_uuid(tmp_path, monkeypatch)
    running, = rt.store.running("lab")
    del running["confirm_identity"]
    rt.store.save(running)
    if replaced:
        device.policies[FIRST]["uuid"] = device._uuid()
    settled, = execute.recover(rt, "lab")
    assert settled["result"] == "unknown", (settled["reason"], steps(settled))
    assert settled["reason"] == execute.UNPROVEN_IDENTITY
    assert "warnings" not in settled
    assert rt.store.blocked("lab")["change_id"] == settled["change_id"]
