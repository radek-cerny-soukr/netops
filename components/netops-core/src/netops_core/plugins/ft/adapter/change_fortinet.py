"""The FortiOS branches of the Admin change under the device safeguard and of its batch (A/execute_change).

The role keeps the order of the steps, the locks, the journal, the write, the confirmation and the audit calls. It asks
these functions at the place of each former branch and journals the refusal that one returns. A function whose branch
does not apply returns None, the value it was given, or does nothing. ``on_fortios`` says that the role selected the
FortiOS profile adapter (a schema transaction has another one), ``execution`` is the role's binding of that adapter and
``accounts`` are the role's checks of the administrator accounts. Errors are ``netops_core.api`` errors, which the role
translates.
"""

from __future__ import annotations

from functools import partial

from netops_core.api import OPERATION_UNFINISHED, Rejected, without_own_code
from netops_core.domain import Role
from netops_core.host import current_host, role_callback

from ..disclosure import fortios_redact
from ..plan import fortios, fortios_ntp, fortios_tab_admin, fortios_tables, normalize, privileges, schema_runtime
from . import batch, exec_fortios, meta, secret_object

SAFEGUARD_PREFIX = fortios.SAFEGUARD_PREFIX
NTP_UNVERIFIED = "NTP state could not be verified after the safeguard was removed"
NTP_DIFFERS = "NTP state differs after the safeguard was removed"


# --- the readback of the check account ----------------------------------------------------------------------------

class Readback:
    """Identity and ordering rules for one execution binding, including schema and unrelated adapters."""

    def __init__(self, adapter, execution):
        self.on_fortios = adapter is execution

    def needs_snapshot(self, plan):
        return self.on_fortios and plan["table"] == secret_object.COMMUNITY

    @staticmethod
    def identity_changed(verdict, created_uuid):
        # Both checks compare even a missing identity. A newly appearing UUID is also a change.
        return created_identity(verdict) != created_uuid


def management_readback(on_fortios, access, plan, due, device):
    """The readback of a management table; (observed state,) of an API administrator, whose postcheck ends there."""
    if on_fortios and plan["table"] in batch.MANAGEMENT_TABLES:
        state = batch.management_readback(access, plan, due, device, host=current_host(Role.ADMIN))
        if plan["table"] == batch.API_TABLE:
            return (state,)
    return None


def wait_for_readback(on_fortios, runtime, access, plan, due, device) -> None:
    """A FortiAP profile is broadcast and a managed switch port reaches its admin state before it is observed."""
    if on_fortios and plan["table"] == batch.WTP_PROFILE:
        batch.wireless_broadcast_readback(runtime, access, plan, due, device, host=current_host(Role.ADMIN))
    if on_fortios and plan["table"] == batch.SWITCH_PORT:
        batch.wait_switch_port(runtime, access, plan, due, device)


def check_created_uuid(plan, observed, created_uuid) -> None:
    if plan["platform"] == "fortios" and normalize.tracks_registered_fortios_uuid(
            plan, profiles=current_host(Role.ADMIN).profiles):
        batch.check_created_uuid(observed, created_uuid)


def community_readback(on_fortios, read_target, access, plan, after_text):
    """(observed state,) of an SNMP community, whose name both accounts must show; None for any other object."""
    if on_fortios and plan["table"] == secret_object.COMMUNITY:
        observed, targeted = read_target(access.check_query_status, plan)
        secret_object.matching_community_tag(after_text, targeted, plan["key"])
        return (current_host(Role.ADMIN).engine.observed_state(plan, observed),)
    return None


def readback_codes(platform, plan, codes) -> str:
    """The readback of a registered table names its refusal code (fortios_service_readback_unreadable)."""
    if codes and platform == "fortios" and fortios_tables.hooks(plan.get("table")) is not None:
        return " (%s)" % ", ".join(codes)
    return ""


# --- the identity of the object -----------------------------------------------------------------------------------

def created_identity(verdict):
    """The UUID that the write account read back for a created object."""
    return verdict.get("fortios_object_uuid")


def journal_identity(entry, created_uuid) -> None:
    """The journaled identity of the created object: the undo deletes only the object holding it."""
    if created_uuid is not None:
        entry["fortios_object_uuid"] = created_uuid


def new_identity(verdict):
    """The identity the device assigned to a recreated firewall policy (uuid_changed)."""
    return verdict.get("warnings", [])


def expected_identity(expected, identity):
    if identity:
        expected = {**expected, "uuid": identity[0]["new_uuid"]}
    return expected


def journal_new_identity(record, identity) -> None:
    if identity:
        # the identity the device assigned (FortiOS policy UUID) is bound before the confirmation, so recover after an
        # interruption confirms only this object, as the final and removal checks below do
        record["confirm_identity"] = identity


def journal_confirmed(record, identity, api_admin, api_after_checksum) -> None:
    if identity:
        record["warnings"] = identity
    if api_admin:
        record["api_after_checksum"] = api_after_checksum


def return_arguments(on_fortios, step) -> dict:
    """A FortiOS policy is read in the order it had before the step."""
    return {"before": True} if on_fortios and "policy_order" in step else {}


def checked_policy_return(access, plan, verdict):
    return batch.checked_policy_return(access, plan, verdict, host=current_host(Role.ADMIN))


# --- the trusthosts of an administrator ---------------------------------------------------------------------------

def changes_trusthost(plan) -> bool:
    return privileges.is_plan(plan)


def trusthost_refusal(trusthost, accounts, runtime, adapter, access, device, record, plan, *, monotonic):
    """(reason, fields of the refusal) when the approved plan no longer holds before the safeguard is installed."""
    if not trusthost:
        return None
    plan_changed = current_host(Role.ADMIN).execute.PLAN_CHANGED
    try:
        current = role_callback(accounts.check_write_state)(runtime, adapter, access, device, record, plan)
        checked_plan = plan.copy()
        role_callback(accounts.bind_plan)(access, device, checked_plan, current, adapter.clock, monotonic)
        if checked_plan != plan:
            raise Rejected([plan_changed], reason_codes=["plan_changed"])
    except Rejected as exc:
        # A coded refusal of the repeated checks (fortios_trusthost_cuts_management,
        # fortios_session_source_unknown, fortios_admin_scope) keeps its code and reason; an uncoded one is a change
        if exc.reason_codes and not without_own_code(exc):
            return "; ".join(exc.reasons) or plan_changed, dict(reason_codes=exc.reason_codes,
                                                                reason_details=exc.reason_details)
        return plan_changed, dict(reason_code="plan_changed")
    except Exception:
        return plan_changed, dict(reason_code="plan_changed")
    return None


def trusthost_write_refusal(trusthost, accounts, runtime, adapter, access, device, record, plan):
    """Why nothing may be written although the safeguard is installed."""
    if not trusthost:
        return None
    execute = current_host(Role.ADMIN).execute
    try:
        left = (execute.fire_at(record) - adapter.clock(access)).total_seconds()
        refused = adapter.before_write(access, record, left, device)
    except Exception:
        refused = "the trusthost safeguard could not be verified before writing"
    if refused is not None:
        return refused
    try:
        accounts.check_write_state(runtime, adapter, access, device, record, plan)
    except Exception:
        return execute.PLAN_CHANGED
    return None


def proves_trusthost(trusthost, accounts, runtime, device, record, observed) -> bool:
    """The accounts after the change are the approved ones; False when the plan changes no trusthost."""
    if trusthost:
        accounts.validate_record(runtime, device, record, observed, "after")
    return trusthost


def new_login(trusthost, accounts, access, device, plan, adapter, *, monotonic, fail_check):
    """(step, step of a failure, reason of the return, the new logins) of a trusthost change."""
    if not trusthost:
        return None
    return ("trust_fresh_logins", "trust_login_failed", "new administrator login unverified",
            partial(accounts.verify_fresh, access, device, plan, "after", adapter.clock, monotonic,
                    fail_check=fail_check))


def trusthost_too_late(trusthost, adapter, access, record, device) -> bool:
    return trusthost and ((current_host(Role.ADMIN).execute.fire_at(record) - adapter.clock(access)).total_seconds()
                          < device.confirm_margin_seconds)


def check_trusthost_removal(trusthost, accounts, runtime, adapter, access, device, record, after_removal) -> None:
    if trusthost:
        observed = accounts.observe(runtime, adapter, access, device, after_removal)
        accounts.validate_record(runtime, device, record, observed, "after")
        if not adapter.safeguard_absent(access, record):
            raise Rejected(["trusthost safeguard cleanup could not be verified"],
                           reason_codes=[OPERATION_UNFINISHED])


# --- the safeguard and the clock ----------------------------------------------------------------------------------

def ntp_safeguard(runtime, access, record, plan, device):
    """(clock sample, refusal) of an NTP change, whose safeguard is planned from the verified clock; the refusal is
    (reason, fields). (None, None) for any other plan."""
    if fortios_ntp.applies(plan):
        try:
            return fortios_ntp.safeguard(runtime, access, record, device), None
        except Rejected as exc:
            return None, (exc.reasons[0], dict(reason_code=exc.reason_codes[0]))
    return None, None


def ntp_checkpoint(runtime, access, record, plan, device, ntp_clock, *, phase, exec_fortios):
    return fortios_ntp.clock_checkpoint(runtime, access, record, plan, device, ntp_clock, phase=phase,
                                        host=current_host(Role.ADMIN), exec_fortios=exec_fortios)


def settle_ntp(runtime, access, record, plan, device, reason, *, exec_fortios):
    return fortios_ntp.settle(runtime, access, record, plan, device, reason=reason,
                              host=current_host(Role.ADMIN), exec_fortios=exec_fortios)


def log_access(on_fortios, plan):
    """The result of the check plan_prechecks made under the lock of this apply, before the token exists."""
    if on_fortios and exec_fortios.log_guarded(plan):
        return meta.LOG_ACCESS_VERIFIED
    return None


# --- before the write ---------------------------------------------------------------------------------------------

def runs_cycle(device, record, cycle_kinds) -> bool:
    return record.get("kind") in cycle_kinds and device.platform == "fortios"


def run_cycle(runtime, adapter, access, record, plan, device, due, requested):
    host = current_host(Role.ADMIN)
    return exec_fortios.run_switch_cycle(runtime, adapter, host.execute.as_api(access), record, plan, device, due,
                                         host=host)


def switch_port_changed(on_fortios, access, plan) -> bool:
    return (on_fortios and plan["table"] == fortios.SWITCH_PORT
            and batch.switch_port_changed(access, plan, host=current_host(Role.ADMIN)))


def changes_api_admin(on_fortios, plan) -> bool:
    return on_fortios and plan["table"] == fortios_tab_admin.API_TABLE


def api_prewrite(api_admin, access, plan):
    """(API administrator events before the write, refusal); the refusal is (reason, reason codes)."""
    if api_admin:
        try:
            return batch.api_prewrite(access, plan, current_host(Role.ADMIN).execute.PLAN_CHANGED), None
        except Rejected as exc:
            return None, (exc.reasons[0], exc.reason_codes)
    return None, None


def stop_api_before_write(runtime, access, record, plan, reason, reason_codes):
    return batch.stop_api_before_write(runtime, access, record, plan, reason, reason_codes,
                                       host=current_host(Role.ADMIN))


def phase2_prewrite(on_fortios, access, plan):
    """(reason, reason codes) when a Phase 2 update may write nothing."""
    if on_fortios and plan["table"] == fortios.PHASE2_TABLE and plan["op"] == "update":
        return batch.phase2_prewrite(access, plan, host=current_host(Role.ADMIN))
    return None


def stop_ipsec_before_write(runtime, access, record, plan, reason, reason_codes, *, token_revocation):
    return batch.stop_ipsec_before_write(runtime, access, record, plan, reason, reason_codes,
                                         host=current_host(Role.ADMIN), token_revocation=token_revocation)


def write_commands(api_admin, commands):
    return exec_fortios.api_write_commands(commands) if api_admin else commands


# --- after the write ----------------------------------------------------------------------------------------------

def audited_snapshot(execution, access, platform):
    """(text, audit input) of a FortiOS snapshot; None when the role reads the snapshot itself."""
    if platform == "fortios":
        return execution.snapshot_for_audit(access)
    return None


def is_transaction(plan) -> bool:
    return schema_runtime.is_plan(plan)


def bind_generated(plan, verdict) -> None:
    if schema_runtime.is_plan(plan):
        schema_runtime.bind_generated(plan, verdict["generated_bindings"])


def audit_source(execution, access, platform, after_text, audit_input):
    """The postcheck of every FortiOS plan reads the raw text too."""
    return execution.audit_source(access, after_text, audit_input) if platform == "fortios" else None


def transaction_audit(plan, audit_before, audited, policy, *, engine):
    """(new findings, coverage) of a schema transaction."""
    return schema_runtime.after_audit(plan, audit_before, audited, policy, engine=engine)


def public_findings(found, raw_after, access):
    """A finding over the raw text names no value the boundary hides."""
    if raw_after is None:
        return found
    forbidden = getattr(access, "fortios_redaction_values", ())
    configuration = current_host(Role.ADMIN).configuration
    return [fortios_redact.scrub(item, raw_after, forbidden=forbidden, configuration=configuration)
            if isinstance(item, str) else item for item in found]


def verify_api_change(api_admin, access, plan, api_events_before):
    """The checksum of the API administrators after the write."""
    return fortios_tab_admin.verify_api_change(access, plan, api_events_before) if api_admin else None


def check_api_removal(api_admin, access, api_after_checksum) -> None:
    if api_admin and fortios_tab_admin.api_checksum(access) != api_after_checksum:
        raise fortios_tab_admin.refuse("the API administrator checksum changed during safeguard removal",
                                       fortios_tab_admin.MANAGEMENT_READBACK)
