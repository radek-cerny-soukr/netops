"""The Junos part of the planned operations: the batch, the clear, the restart and the failover of Junos.

engine_operations.py calls a step at a fixed point. The host supplies verification."""

from __future__ import annotations

import hashlib

from netops_core.api import Rejected
from netops_core import tested

PLATFORMS = ("junos",)
BATCH_PRECHECKS = ("One exclusive candidate and one commit confirmed",)
# The fields of one step that the plan of the batch does not keep.
STEP_FIELDS = ("junos_lag_capacity", "junos_rstp_root")


def check_batch_undo(platform, undo_plan, snapshot_raw, *, verify):
    if platform == "junos" and undo_plan and verify(undo_plan, snapshot_raw, "after")["result"] != "match":
        raise Rejected(["the configuration differs from the state the undo was planned against"],
                       reason_codes=["plan_changed"])


def check_batch_change(change):
    from . import junos_maintenance

    if change.op == "reboot" or change.table == junos_maintenance.TABLE:
        raise Rejected(["Junos reboot requires an individual operation"], reason_codes=["action_unsupported"])


def batch_commands(steps, field):
    from ..plan import junos

    return junos.batch_commands(steps, field)


def batch_snapshots(platform, plan, start, text, firmware, undo_plan):
    """The digests of the whole configuration before and after the batch."""
    from ..plan import junos

    if platform == "junos":
        plan["batch_snapshots"] = {side: junos.batch_snapshot_digest(junos.load(value, firmware))
                                   for side, value in (("before", start), ("after", text))}
        if plan["batch_snapshots"]["before"] == plan["batch_snapshots"]["after"]:
            raise Rejected(["the Junos batch does not change the configuration"], reason_codes=["action_unsupported"])
        if undo_plan and plan["batch_snapshots"]["after"] != undo_plan["batch_snapshots"]["before"]:
            raise Rejected(["the predicted undo does not restore the original configuration"],
                           reason_codes=["plan_changed"])


def clear(device, snapshot_text, request, target, before, firmware):
    """The decision of a clear, or None for another platform: after, scope, commands, firmware, support, snapshot hash,
    checks and rollback."""
    from ..plan import junos
    from . import junos_clear

    if device.platform != "junos":
        return None
    if request.op == "reboot":
        after = {name: before[name] for name in ("hostname", "model", "version")}
        scope = ["A new boot and fresh logins with both accounts must return the expected version."]
    elif request.op == "failover":
        after = junos.srx.predict_failover(target, before)
        scope = [f"Redundancy group {target.key} moves from {before['primary']} to {after['primary']}."]
    else:
        after, scope = junos_clear.prediction(request.table, target, before)
    commands = [target.write]
    firmware = (before["version"] if request.op == "reboot" else
                junos.firmware_of(snapshot_text) if request.op == "failover" else device.firmware)
    snapshot_hash = hashlib.sha256(snapshot_text.encode("utf-8")).hexdigest()
    if request.op == "reboot":
        support = tested.support("junos", firmware, ("26.2R1.7",), function="standalone reboot")
    elif request.op == "failover":
        support = {"status": tested.UNTESTED, "platform": "junos", "device_version": firmware,
                   "model": None, "tested_versions": [], "message": None}
    else:
        support = tested.support("junos", firmware, junos_clear.FIRMWARE, function="this clear operation")
    checks = ["target read with the check account"]
    rollback = ("A reboot has no Admin undo. Use the independent console if management does not return."
                if request.op == "reboot" else
                "Manual failover changes cluster state. Reset the redundancy group's manual override through "
                "the independent management path after reviewing the node state."
                if request.op == "failover" else
                "Cleared counters, learned entries and BGP refreshes cannot be restored by Admin.")
    return after, scope, commands, firmware, support, snapshot_hash, checks, rollback


def complete_clear(device, request, target, plan):
    """The fields of a plan that only a failover or a reboot has."""
    from . import junos_maintenance

    if request.op in ("failover", "reboot"):
        plan["endpoint_impact"] = target.key
    if request.op == "reboot":
        plan[junos_maintenance.WINDOW] = device.junos_reboot_return_seconds
        plan["host_key_fingerprint"] = device.host_key_fingerprint
        plan["prechecks"].append("Check admin_status within %d seconds of the reboot request." % plan[junos_maintenance.WINDOW])


def clear_tables():
    """The clear tables by platform."""
    from . import junos_clear

    return {"junos": junos_clear.TABLES}
