"""The Ruckus decisions of the Admin recover; the role keeps the locks, the journal and their order."""

from contextlib import ExitStack

from netops_core.domain import Role
from netops_core.host import current_host

from ..plan import ruckus, zoneflex_admin
from . import return_ruckus


def owns(record):
    """A ZoneFlex record: its transaction keeps its own journal."""
    return record.get("kind") == zoneflex_admin.KIND


def recover_zoneflex(runtime, device, record, execution):
    """execution supplies the ZoneFlex execution with the profiles of the role."""
    return execution().recover(runtime, device, record)


def unverified_passphrase(plan, steps):
    """The reason why a started change of a WLAN passphrase alone cannot be verified; None for any other plan."""
    if plan["platform"] == "ruckus" and "change_start" in steps and ruckus.passphrase_only(plan):
        return "interrupted. " + ruckus.UNVERIFIED_PASSPHRASE
    return None


def relay_unconfirmed(relay_update, steps):
    """A started, unconfirmed update of a DHCP relay profile: the profile may be missing on the controller."""
    return relay_update and "change_start" in steps and "confirm_start" not in steps


def interrupted_relay(adapter, plan, steps, text, execution):
    """Only a started replacement can have left the relay temporarily absent."""
    return (return_ruckus.relay_update(adapter, plan, execution) and "change_start" in steps
            and return_ruckus.relay_missing(plan, text.decode("utf-8")))


def _generated(plan, side):
    return (plan["platform"] == "ruckus" and plan["table"] == ruckus.TABLE
            and any(ruckus.PASSPHRASE_TOKEN in command for command in plan[side]))


def confirmed_warning(plan):
    """The passphrase that a confirmed WLAN change left on the controller; None without a generated one."""
    if not _generated(plan, "commands"):
        return None
    return ruckus.CREATED_PASSPHRASE if plan["op"] == "create" else ruckus.CHANGED_PASSPHRASE


def returned_partially(plan, steps):
    """(result, warning) of a returned WLAN whose passphrase could not be restored; None for a complete return."""
    if "compensation_applied" not in steps or not _generated(plan, "inverse"):
        return None
    if plan["op"] == "delete":
        return "revert-failed", ruckus.NEW_PASSPHRASE
    return "reverted", ruckus.CHANGED_PASSPHRASE


def recovers_blocked(device):
    return device.platform == "ruckus"


def relay_recovery_pending(record):
    return (record and record.get("result") == "unknown"
            and any(item["step"] == "relay_recovery_pending" for item in record.get("steps", [])))


def recover_relay(runtime, record, execution, *, open_access, snapshot):
    """Retry a deferred return on a fresh access. Never overwrite an unrelated relay."""
    host = current_host(Role.ADMIN)
    execute = host.execute
    plan = execute.stored_plan(runtime, record)
    execute.step(runtime, record, "recovery_start")
    with ExitStack() as stack:
        try:
            access = stack.enter_context(open_access())
            text = snapshot(access, execution, plan["table"])
            before = host.engine.verify(plan, text.encode("utf-8"), expect="before")
            after = host.engine.verify(plan, text.encode("utf-8"), expect="after")
        except Exception as exc:
            execute.step(runtime, record, "recovery_access_failed", type(exc).__name__)
            return record
        if before["object_matches"] or after["object_matches"] or return_ruckus.relay_missing(plan, text):
            return execute.compensate(runtime, execution, access, record, plan, "interrupted")
    return execute.finish(runtime, record, "revert-failed", "DHCP relay profile differs from both planned states")
