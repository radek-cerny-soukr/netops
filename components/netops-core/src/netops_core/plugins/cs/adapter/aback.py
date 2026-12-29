"""Cisco steps in Admin recovery, return, undo and one-shot operations.

The entry points take the arguments of the shared operation. Steps that need
later observations are bound per operation and run only when Admin calls them.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host


def __getattr__(name):
    # The complete archive implementation lives in backup_xe. Keep its objects
    # (including the compiled pattern and the private helpers) identical.
    prefix, _, member = name.partition("__")
    if prefix == "backup_xe" and member in (
            "MAGIC", "XE_VERSION", "_body", "_configuration", "_endpoint", "_firmware", "_read",
            "run", "status", "unseal"):
        from . import backup_xe

        return getattr(backup_xe, member)
    raise AttributeError(name)


@dataclass(frozen=True, slots=True)
class _Recovery:
    runtime: object

    def secret(self, device, record):
        from . import family_cisco_recover as recovery

        if recovery.snmp_user(record):
            return recovery.recover_snmp_user(self.runtime, device, record)
        return None

    def irreversible(self, device, record, plan, steps):
        from . import family_cisco_recover as recovery

        if recovery.capture_unfinished(plan, steps):
            return recovery._recover_capture(self.runtime, device, record, steps)
        if recovery.refresh_sent(plan, steps):
            from . import family_cisco_dispatch as dispatch

            return current_host(Role.ADMIN).execute.finish(self.runtime, record, "refresh-sent", dispatch.BGP_REFRESH_SENT)
        return None

    def channel_access(self, access, device, plan):
        from . import family_cisco_recover as recovery

        return recovery.channel_access(access, device, plan)

    def verify_sides(self, adapter, access, device, record, plan, text, steps, unverified, is_before, is_after):
        from . import family_cisco_recover as recovery, family_cisco_return as returning

        is_before = is_before and returning._snmp_notify_matches(access, plan, "before")
        is_after = is_after and returning._snmp_notify_matches(access, plan, "after")
        if is_after and recovery.account_plan(plan):
            is_after = recovery.account_after(self.runtime, adapter, access, device, record, plan,
                                              text.decode(), steps, unverified)
        return is_before, is_after

    def port_return(self, adapter, access, device, record, plan, is_before, steps, cycle_kinds):
        from . import family_cisco_recover as recovery

        if recovery.bounce_confirmed(device, record, steps):
            return recovery.recover_bounce(self.runtime, adapter, access, record, plan, is_before)
        if recovery.cycle(device, record, cycle_kinds):
            return recovery.recover_cycle(self.runtime, access, record, is_before, steps)
        return None


def execute_recover__recover(runtime, device_name: str):
    return _Recovery(runtime)


def execute_return___persist(runtime, adapter, access, record):
    """Report a restored baseline separately from a running-only change."""
    from . import family_cisco_return as returning

    plan = record["plan"]
    if returning.restores_baseline(adapter, record, plan):
        return plan, True, False
    return plan, False, returning.running_only(plan)


@dataclass(frozen=True, slots=True)
class _Return:
    runtime: object
    access: object
    record: dict
    plan: dict

    def require_notify_binding(self):
        from . import family_cisco_return as returning

        returning.require_notify_binding(self.access, self.plan)

    def banner_lost(self, access, record, plan, text, verdict):
        from . import family_cisco_return as returning

        return returning._exec_banner_lost(access, record, plan, text, verdict)

    def block_banner_loss(self, verdict):
        from . import family_cisco_return as returning

        return returning._block_exec_banner_loss(self.runtime, self.record, verdict)

    def forced_code(self):
        from . import family_cisco_dispatch as dispatch

        return dispatch.IOS_ENROLLMENT_FORCED

    def unverified_return(self):
        from . import family_cisco_return as returning

        return returning.unverified_return(self.plan)


def execute_return___revert_now(runtime, adapter, access, record, plan, reason, *, enrollment_forced=False,
                                recovering=False):
    return _Return(runtime, access, record, plan)


class _Settlement(_Return):
    def awaits_enrollment(self, adapter, reason):
        from . import family_cisco_return as returning

        return returning.awaits_enrollment(adapter, self.record, reason)

    def enrollment_deadline(self, due):
        from . import family_cisco_return as returning

        return returning.enrollment_deadline(self.runtime, self.access, self.record, due)

    def bounded_read(self, deadline, query, *args):
        from . import family_cisco_return as returning

        return returning.bounded_read(deadline, self.access, query, *args)

    def settlement_reserve(self):
        from . import family_cisco_return as returning

        return returning.settlement_reserve()

    def read_disarmed(self, adapter, verdict, lost, enrollment, settle_read):
        from . import family_cisco_return as returning

        if returning.reads_disarmed(adapter, verdict, lost, enrollment):
            return settle_read(adapter.safeguard_disarmed, self.record)

    def timer_absent(self, settle_read):
        from . import family_cisco_return as returning

        return returning.timer_absent(settle_read, self.record)


def execute_return___settle_after_expiry(runtime, access, record, plan, reason, due, *, persist_failure="not persisted",
                                         failure=None, at_once=None):
    return _Settlement(runtime, access, record, plan)


@dataclass(frozen=True, slots=True)
class _Unblock:
    device: object

    def unblock_access(self, access, plan):
        from . import family_cisco_undo as undo

        return undo.unblock_access(access, self.device, plan)

    def compares_check_view(self, plan):
        from . import family_cisco_undo as undo

        return undo.compares_check_view(self.device, plan)


def execute_unblock___unblock_check(runtime, device):
    return _Unblock(device)


@dataclass(frozen=True, slots=True)
class _UndoRequest:
    record: object

    def save_kinds(self):
        from . import family_cisco_undo as undo

        return undo.save_kinds()

    def refuse_checkpoint(self):
        from . import family_cisco_undo as undo

        undo.refuse_checkpoint(self.record)

    def refuse_returned_capture(self):
        from . import family_cisco_undo as undo

        undo.refuse_returned_capture(self.record)

    def check_password(self, plan, check):
        from ..plan.cisco_accounts import FIELD as account_field
        from . import family_cisco_undo as undo

        if check(plan, account_password=undo.account_password, account_field=account_field):
            raise Rejected(["restoring a prior local account password requires a new approved vault slot"],
                           reason_codes=["undo_not_applicable"])


def execute_undo__undo_request(record, reason: str, *, endpoint_impact=None):
    return _UndoRequest(record)


def execute_undo___profile_undo(record, plan, reason, *, endpoint_impact=None):
    from . import family_cisco_undo as undo

    return undo.inverse_changes


def _check_secret(runtime, original):
    from . import family_cisco_undo as undo

    if undo.created_snmp_user(original):
        current_host(Role.ADMIN).execute.count_rejection(runtime)
        raise Rejected(["the SNMP user has no independent credential identity for automatic undo"],
                       reason_codes=["undo_not_applicable"])


def execute_undo___undo(runtime, change_id, reason, expected_plan_sha256, *, changeset_owner, allow_lab=False,
                        endpoint_impact):
    return partial(_check_secret, runtime)


def execute_undo___preview_undo(runtime, change_id, reason, issue, *, allow_lab=False, endpoint_impact):
    return partial(_check_secret, runtime)


def oneshot__action_adapter(platform):
    if platform in ("ios", "iosxe"):
        from . import ios_cycle

        return ios_cycle if hasattr(ios_cycle, "ONESHOT_DRIVER") else None
    return NotImplemented


def oneshot__OffOn_context(plan):
    if plan["platform"] in ("ios", "iosxe"):
        return {"xe": plan["platform"] == "iosxe",
                "trunk": plan.get("port_impact", {}).get("discovery_tagged") is True}
    return {}
