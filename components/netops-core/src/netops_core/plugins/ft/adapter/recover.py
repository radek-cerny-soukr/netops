"""Fortinet journal checks for recovery and observed unblock."""

from netops_core.api import Rejected

from ..plan import fortiadc_certificate_import, fortios_ntp, fortios_tab_admin
from . import exec_fortios, fortios_maintenance, fortios_restore


def adc_compensation_pending(record):
    if record is None or (record.get("status"), record.get("result")) != ("finished", "unknown"):
        return False
    if (record.get("plan") or {}).get("platform") != "fortiadc":
        return False
    steps = {entry["step"] for entry in record.get("steps", [])}
    # Older journals recorded the failed read, inverse and verification individually.
    return ("change_start" in steps and ("compensation_recovery_pending" in steps or
            {"compensation_start", "compensation_failed", "revert_unverified"} <= steps))


def unverified_safeguard(record):
    if record is None or (record.get("status"), record.get("result"), record.get("reason")) != (
            "finished", "unknown", "safeguard not verified"):
        return None
    if fortios_ntp.applies(record["plan"]):
        return None
    names = [step.get("step") for step in record.get("steps", [])]
    if "safeguard_not_verified" not in names or "change_start" in names or names[-1:] == ["safeguard_removed"]:
        return None
    return record


def api_interrupted_before_write(plan, steps):
    return plan["table"] == fortios_tab_admin.API_TABLE and "change_start" not in steps


def matches_object_uuid(record, after):
    return "fortios_object_uuid" not in record or after.get("fortios_object_uuid") == record["fortios_object_uuid"]


def adc_primary(plan):
    return plan.get("fortiadc_ha_role") == "primary"


def require_unblock_plan(record):
    plan = record.get("plan")
    if not plan and record.get("kind") != fortiadc_certificate_import.KIND:
        raise Rejected(["operation %s has no stored plan; inspect the device, then run the operator command"
                        " admin unblock" % record["change_id"]], reason_codes=["unblock_operator_only"])
    if record.get("result") == "reverted" and plan and fortios_ntp.applies(plan):
        raise Rejected([fortios_ntp.OPERATOR_UNBLOCK], reason_codes=["unblock_operator_only"])


def require_unblock_kind(record):
    if record.get("kind") == fortiadc_certificate_import.KIND:
        raise Rejected(["run admin recover to verify the certificate import"], reason_codes=["unblock_operator_only"])
    if record.get("kind") in (fortios_maintenance.KIND, fortios_restore.KIND):
        raise Rejected(["Inspect the FortiOS maintenance result before running the operator command admin unblock"],
                       reason_codes=["unblock_operator_only"])


def ntp_leftovers(leftovers, record):
    """Include the NTP stitch when the adapter could not prove its absence."""
    return sorted({*leftovers, exec_fortios.safeguard_label(record["change_id"])})


def require_ntp_cleanup(plan):
    """Called only when safeguards remain, after checking the account baseline."""
    if fortios_ntp.applies(plan):
        raise Rejected([fortios_ntp.OPERATOR_UNBLOCK], reason_codes=["unblock_state_unverified"])
