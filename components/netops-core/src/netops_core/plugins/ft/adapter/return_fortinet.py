"""The Fortinet decisions and steps of the Admin return: the timed return of FortiOS and the FortiADC compensation.

The role keeps the locks, the journal and the order of the steps. It calls these functions at the place of each
condition, for every platform. `fortiadc` says whether the adapter of the operation is the FortiADC one, and `adc_step`
is the role's call of a FortiADC operation in the context of its session. A refusal is returned as the existing rules
in undo and compensation return it, and the role finishes the operation with it."""

from netops_core.host import AdminHost

from ..plan import fortios_ntp, fortios_tab_admin, schema_runtime
from . import fortiadc_admin_session_scope, undo
from .batch import checked_policy_return
from .compensation import adc_write_session_lost, defer_adc_compensation

__all__ = [
    "BACKEND_UNVERIFIED", "CREDENTIALS_UNVERIFIED", "adc_write_session_lost", "check_rollout",
    "checked_policy_return", "create_refusal", "defer_adc_compensation", "ha_return_failure", "ha_sync_refusal",
    "inverse_check", "needs_inverse_check", "ntp_plan", "post_audit", "postwrite_digest", "require_api_checksum",
    "schema_plan", "settle_ntp", "snmp_create_refusal", "snmp_delete_refusal", "snmp_inverse_check",
    "snmp_restored_check", "write_refusal",
]

BACKEND_UNVERIFIED = "backend health unverified"
CREDENTIALS_UNVERIFIED = "SNMPv3 credentials unverified"


# _settle_after_expiry --------------------------------------------------------------------------------------------

def schema_plan(plan):
    return schema_runtime.is_plan(plan)


def ntp_plan(plan):
    return fortios_ntp.applies(plan)


def settle_ntp(runtime, access, record, plan, device, *, reason, host: AdminHost, exec_fortios):
    return fortios_ntp.settle(runtime, access, record, plan, device, reason=reason, host=host,
                              exec_fortios=exec_fortios)


def require_api_checksum(fortios, access, plan):
    """fortios: the adapter is the FortiOS one, not the one of a schema transaction."""
    if fortios and plan["table"] == fortios_tab_admin.API_TABLE:
        if fortios_tab_admin.api_checksum(access) != plan["api_checksum"]:
            raise fortios_tab_admin.refuse("the timed return did not restore the API administrator checksum",
                                           fortios_tab_admin.MANAGEMENT_READBACK)


# _compensate -----------------------------------------------------------------------------------------------------

def needs_inverse_check(fortiadc, verdict):
    return fortiadc and (verdict is None or not verdict["object_matches"])


def inverse_check(adc_step, access, **step):
    """(finished record or None, verdict, snapshot text) before the inverse is written."""
    return adc_step("compensation.adc_inverse_check", access, **step)


def snmp_inverse_check(adc_step, access, plan, **step):
    if plan.get("fortiadc_snmp"):
        return adc_step("compensation.adc_snmp_inverse_check", access, plan=plan, **step)
    return None


def ha_return_failure(fortiadc, adc_step, access, plan, **step):
    if fortiadc and plan.get("fortiadc_ha_role") == "primary":
        return adc_step("compensation.adc_ha_compensation_failure", access, plan=plan, **step)
    return None


def snmp_restored_check(adc_step, access, plan, verdict, **step):
    if plan.get("fortiadc_snmp") and verdict["object_matches"]:
        return adc_step("compensation.adc_snmp_restored_check", access, plan=plan, **step)
    return None


# _execute_compensating -------------------------------------------------------------------------------------------

def write_refusal(fortiadc, access, plan):
    """None, or (reason, code)."""
    return undo.compensating_write_refusal(access, plan) if fortiadc else None


def create_refusal(fortiadc, access, plan):
    """None, or (reason, code)."""
    return undo.compensating_create_refusal(access, plan) if fortiadc and plan["op"] == "create" else None


def snmp_delete_refusal(adc_step, access, plan, snapshot):
    """None, or (step detail or None, reason, code)."""
    if plan.get("fortiadc_snmp") and plan["op"] == "delete":
        return adc_step("undo.compensating_snmp_delete_refusal", access, plan=plan, snapshot=snapshot)
    return None


def postwrite_digest(fortiadc, plan, text, verdict):
    """The digest of the written target, which a later compensation compares; None for another adapter."""
    if fortiadc and verdict["object_matches"]:
        return fortiadc_admin_session_scope.target_snapshot_digest(plan, text)
    return None


def check_rollout(fortiadc, adapter, access, device, plan, text, sleep):
    if fortiadc:
        adapter.rollout_postcheck(access, device, plan, text, sleep)


def post_audit(adc_step, access, **step):
    """None when the export read after the write passed the audit, else the settled record."""
    return adc_step("undo.fortiadc_post_audit", access, **step)


def ha_sync_refusal(fortiadc, access, plan, sleep):
    """None, or (reason, code)."""
    if fortiadc and plan.get("fortiadc_ha_role") == "primary":
        return undo.compensating_ha_sync_refusal(access, sleep)
    return None


def snmp_create_refusal(adc_step, access, plan):
    """None, or the reason."""
    if plan.get("fortiadc_snmp") and plan["op"] == "create":
        return adc_step("undo.compensating_snmp_create_refusal", access, plan=plan)
    return None
