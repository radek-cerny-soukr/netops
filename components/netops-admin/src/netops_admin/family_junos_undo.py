"""Junos in the undo and the observed unblock; the shared order is in execute_undo and execute_unblock."""

from __future__ import annotations

from netops_admin import engine, junos_maintenance
from netops_admin.errors import OUTSIDE_PROFILE, Rejected
from netops_admin.execute_values import JUNOS_FAILOVER_KIND


def refuse_reboot(record):
    if record is not None and record.get("kind") == junos_maintenance.KIND:
        raise Rejected(["a Junos reboot has no Admin undo"], reason_codes=["undo_not_applicable"])


def refuse_failover(record):
    if record is not None and record.get("kind") == JUNOS_FAILOVER_KIND:
        raise Rejected(["Review the redundancy group and reset its manual override through dedicated management."],
                       reason_codes=["undo_not_applicable"])


def refuse_implicit_membership(plan, before):
    if (plan["platform"] == "junos" and plan["table"] == "vlan-membership"
            and before.get("mode", "access") == "access" and "access-vlan" not in before
            and any(line.startswith("set ") and line.endswith(" %s %s" % (engine.junos.MEMBERS, engine.junos.DEFAULT_VLAN))
                    for line in plan["inverse"])):
        raise Rejected(["the original plan does not record whether default VLAN membership was explicit"],
                       reason_codes=[OUTSIDE_PROFILE])


def inverse_changes(plan, profile, op, changes):
    if plan["platform"] == "junos" and profile.table == engine.junos_g140.LAG and op == "update":
        # The empty aggregate is a configuration form, reconstructed from the resulting state.
        changes.pop("empty-aggregate", None)
    return changes


def observe_arguments(adapter, plan, side):
    from netops_admin import exec_junos

    return {"side": side} if adapter is exec_junos and plan["table"] in engine.junos_g140.TABLES else {}
