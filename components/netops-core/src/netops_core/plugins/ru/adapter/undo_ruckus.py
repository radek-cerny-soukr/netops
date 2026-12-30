"""Ruckus part of the Admin undo and its preview: Unleashed plans and the ZoneFlex undo.

The role keeps the journal, the counted refusals and the common request; the errors raised here leave as its own.
"""

from __future__ import annotations

from netops_core.api import Rejected, StateUnreadable
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan import ruckus
from ..plan.zoneflex_admin import KIND

# The ZoneFlex undo and its preview answer a repeated request themselves.
UNDO_REPORTS_REPEAT = False
PREVIEW_REPORTS_REPEAT = False


def direct_undo(os):
    """Use the host return service after the role has checked the journal record."""
    return os in ("ruckus_unleashed", "ruckus_zoneflex")


def unreadable_plan(exc, unreadable):
    """The refusal of a stored plan that could not be read, with the reason of an unbound roaming plan."""
    if exc.reason_codes == ["ruckus_smart_roam_unbound"]:
        return StateUnreadable([*unreadable.reasons, *exc.reasons],
                               reason_codes=[*unreadable.reason_codes, *exc.reason_codes])
    return unreadable


# undo_request and _profile_undo ----------------------------------------------------------------------------------

def refuse_unreversible(record):
    if record is not None and record.get("kind") == KIND:
        raise Rejected(["a ZoneFlex change is undone through its own approved inverse"],
                       reason_codes=["undo_not_applicable"])


def refuse_unverified_create(plan):
    if plan.get("platform") == "ruckus" and plan["op"] == "create":
        if plan["table"] == ruckus.management.TRAP_TABLE and "ruckus_community_tag" not in plan:
            raise Rejected(["the original Ruckus trap plan has no approved community tag"],
                           reason_codes=["undo_not_applicable"])
        if plan["table"] == ruckus.ruckus_users.TABLE and "ruckus_user_login" not in plan:
            raise Rejected(["the original Ruckus local user plan has no password verification record"],
                           reason_codes=["undo_not_applicable"])


def takes_impact(plan) -> bool:
    return plan.get("platform") == "ruckus" and plan["table"] in ruckus.radio.TABLES


def inverse_changes(plan, op, key, before, after, changes, impact):
    if plan["platform"] == "ruckus":
        if op == "create" and plan["table"] == ruckus.TABLE:
            ruckus.restoration_security(before)
            for name in ruckus.SECURITY_FIELDS:
                changes.pop(name)
        if op == "update":
            if ruckus.passphrase_only(plan):
                raise Rejected(["the previous WLAN passphrase cannot be restored after a passphrase-only change"],
                               reason_codes=["undo_not_applicable"])
            changes = ruckus.undo_changes(plan, before, after, changes)
            if plan["table"] == ruckus.TABLE and ruckus.active_impact(after, before, changes):
                impact = key
    return changes, impact


# _undo and _preview_undo -----------------------------------------------------------------------------------------

def undoes(original) -> bool:
    return original.get("kind") == KIND


def undo(runtime, original, reason, expected_plan_sha256, *, changeset_owner, endpoint_impact, execution):
    """execution() gives the ZoneFlex execution with the profile directory of the role."""
    if changeset_owner is not None:
        raise Rejected(["ZoneFlex undo requires standalone approval"], reason_codes=["action_unsupported"])
    return execution().undo(
        runtime, original, reason, current_host(Role.ADMIN).execute.expected_plan(None, expected_plan_sha256),
        endpoint_impact=endpoint_impact)


def preview_undo(runtime, original, reason, *, issue, endpoint_impact, execution):
    return execution().preview_undo(
        runtime, original, reason, issue=issue, endpoint_impact=endpoint_impact)
