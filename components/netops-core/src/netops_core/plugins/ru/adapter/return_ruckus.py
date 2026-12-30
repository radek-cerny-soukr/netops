"""The Ruckus Unleashed decisions of the Admin compensation; the role keeps the locks, the journal and their order.

Every function takes the plan of any platform and answers None or False for another one. A decision is returned (the
reason, the result and the differences) and the role writes the step and finishes the operation with it."""

from netops_core.api import AccessError, Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan import ruckus
from . import exec_ruckus
from .dispatch_ruckus import PLATFORM

NOT_RECREATED = "compensation could not verify the recreated Ruckus object"


def _wlan(plan):
    return plan["platform"] == PLATFORM and plan["table"] == ruckus.TABLE


def _user(plan):
    return plan["platform"] == PLATFORM and plan["table"] == ruckus.ruckus_users.TABLE


def _reference(plan):
    return plan["platform"] == PLATFORM and plan["table"] in ruckus.management.CREATED_WITH_REFERENCE


def _recreates_wlan(plan):
    return _wlan(plan) and plan["op"] == "delete"


def _recreates_reference(plan):
    return _reference(plan) and plan["op"] == "delete"


# _compensate -----------------------------------------------------------------------------------------------------

def unverified_passphrase(plan):
    """A change of the passphrase alone cannot be compared with the state before."""
    if _wlan(plan) and ruckus.passphrase_only(plan):
        return ruckus.UNVERIFIED_PASSPHRASE
    return None


def inverse_refusal(access, plan, verdict, snapshot_text):
    """(result, reason, differences) when the inverse must not be written; verdict None: the state was unreadable."""
    verify = current_host(Role.ADMIN).engine.verify
    inverse = plan["inverse"]
    if _user(plan) and plan["op"] == "update":
        if verdict is None or plan["key"] not in ruckus.load(snapshot_text, plan["firmware"]).management.users:
            return "unknown", "compensation could not verify that the local user exists", None
    if _reference(plan) and plan["op"] == "create":
        # A global trap disable or a local-user delete must never remove an object that appeared independently.
        try:
            matches = verdict is not None and verify(plan, snapshot_text.encode("utf-8"),
                                                     expect="after")["result"] == "match"
        except Rejected:
            matches = False
        if not matches:
            return "unknown", "compensation could not identify the approved Ruckus state", None
        if plan["table"] == ruckus.management.TRAP_TABLE:
            try:
                _verify_trap(access, plan, plan["commands"], "after")
            except Exception:
                return "unknown", "compensation could not identify the approved trap receiver", None
    if _recreates_reference(plan):
        if verdict is None or not verify(plan, snapshot_text.encode("utf-8"), expect="after")["object_matches"]:
            return "unknown", "compensation could not verify that the Ruckus object is absent", None
        if _user(plan):
            try:
                password = exec_ruckus.user_password(access, inverse)
                exec_ruckus.require_user_password_tag(access, plan["key"], password,
                                                      plan.get("ruckus_user_password_tag"))
            except (AccessError, Rejected):
                return ("unknown", "compensation has no verified password from before the local user deletion", None)
        try:
            for command in inverse:
                exec_ruckus.resolve(command, access)
        except AccessError:
            return "unknown", "compensation could not resolve the original vault reference", None
    if _wlan(plan) and plan["op"] == "create":
        # The inverse of a create deletes the WLAN. Preserve memberships added since the create.
        try:
            ruckus.require_group_membership(exec_ruckus.group_memberships(access), plan["key"], present=True)
        except Rejected as exc:
            if verdict is None:
                return "unknown", exc.reasons[0], None
            return "revert-failed", exc.reasons[0], verdict["differences"]
    if _recreates_wlan(plan):
        if verdict is None:
            return "unknown", "cannot determine whether the WLAN is absent for recreation", None
        if ruckus.load(snapshot_text, plan["firmware"]).in_use(plan["key"]):
            return ("revert-failed", "the WLAN still exists and differs from its previous state",
                    verdict["differences"])
        try:
            ruckus.restoration_security(plan["predicted"]["before"])
        except Rejected as exc:
            return "revert-failed", exc.reasons[0], verdict["differences"]
    return None


def relay_update(adapter, plan, execution):
    """Compare the adapter views held by the role, including any operation-specific replacement."""
    return adapter is execution and plan["table"] == ruckus.RELAY_TABLE and plan["op"] == "update"


def relay_missing(plan, text):
    relays = ruckus.load(text, plan["firmware"]).relays
    return relays is not None and all(name.casefold() != plan["key"].casefold() for name in relays)


def defer_relay_compensation(runtime, record):
    execute = current_host(Role.ADMIN).execute
    reason = "The DHCP relay profile may be missing. Run recover when its state can be read and restored."
    execute.step(runtime, record, "relay_recovery_pending", reason)
    return execute.finish(runtime, record, "unknown", reason)


def relay_inverse(plan):
    """The lines that create a missing DHCP relay profile in its state before."""
    return ruckus.render_relay_state(plan["key"], plan["predicted"]["before"], replace=False)


def _verify_trap(access, plan, commands, side):
    exec_ruckus.verify_trap(access, commands, exec_ruckus.configuration(access, access.check_query),
                            plan["predicted"][side], tag=plan.get("ruckus_community_tag"))


def verify_recreated(access, plan):
    """The secret of a recreated local user or trap receiver, which the snapshot does not show."""
    if _recreates_reference(plan):
        if _user(plan):
            exec_ruckus.verify_user_password(access, plan["inverse"], plan["key"], plan["ruckus_user_password_tag"])
        else:
            _verify_trap(access, plan, plan["inverse"], "before")


def unreadable_recreation(plan):
    """The reason when the state after the recreation could not be read; None for another inverse."""
    if _recreates_reference(plan):
        return NOT_RECREATED
    if _recreates_wlan(plan):
        return ("WLAN recreation is unverified. If present, it has a new"
                " passphrase to set in the Unleashed web interface.")
    return None


def recreated_passphrase(plan, verdict):
    """A recreated WLAN has a new passphrase, so its return is not complete."""
    return ruckus.NEW_PASSPHRASE if _recreates_wlan(plan) and verdict["object_matches"] else None


def missing_recreation(plan, verdict):
    return NOT_RECREATED if _recreates_reference(plan) and not verdict["object_matches"] else None


def changed_passphrase(plan):
    """The written inverse of an update also generated a passphrase."""
    if _wlan(plan) and plan["op"] == "update" and ruckus.writes_passphrase(plan):
        return ruckus.CHANGED_PASSPHRASE
    return None


# _execute_compensating -------------------------------------------------------------------------------------------

def observe_arguments(plan):
    """The check after the write also compares the stored passphrase."""
    return {"after": True} if plan["platform"] == PLATFORM else {}


def generated_passphrase(plan, undo):
    """The warning of a confirmed WLAN write that generated a passphrase."""
    if not (_wlan(plan) and any(ruckus.PASSPHRASE_TOKEN in command for command in plan["commands"])):
        return None
    if undo:
        return ruckus.NEW_PASSPHRASE if plan["op"] == "create" else ruckus.CHANGED_PASSPHRASE
    return ruckus.CREATED_PASSPHRASE


def unverified_login(plan):
    """A created local user whose role does not allow the login that would verify the password."""
    if _user(plan) and plan["op"] == "create" and not plan["ruckus_user_login"]:
        return ruckus.ruckus_users.PASSWORD_UNVERIFIED
    return None
