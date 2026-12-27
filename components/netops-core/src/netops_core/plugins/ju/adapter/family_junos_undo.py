"""Junos in the undo and the observed unblock; the shared order is in execute_undo and execute_unblock."""

from __future__ import annotations

from netops_core.api import OUTSIDE_PROFILE, Rejected
from netops_core.domain import Role
from netops_core.host import current_host


def refuse_reboot(record):
    from . import junos_maintenance

    if record is not None and record.get("kind") == junos_maintenance.KIND:
        raise Rejected(["a Junos reboot has no Admin undo"], reason_codes=["undo_not_applicable"])


def refuse_failover(record, *, failover_kind):
    if record is not None and record.get("kind") == failover_kind:
        raise Rejected(["Review the redundancy group and reset its manual override through dedicated management."],
                       reason_codes=["undo_not_applicable"])


def refuse_implicit_membership(plan, before):
    from ..plan import junos

    if (plan["platform"] == "junos" and plan["table"] == "vlan-membership"
            and before.get("mode", "access") == "access" and "access-vlan" not in before
            and any(line.startswith("set ") and line.endswith(" %s %s" % (junos.MEMBERS, junos.DEFAULT_VLAN))
                    for line in plan["inverse"])):
        raise Rejected(["the original plan does not record whether default VLAN membership was explicit"],
                       reason_codes=[OUTSIDE_PROFILE])


def inverse_changes(plan, profile, op, changes):
    from ..plan import junos_g140

    if plan["platform"] == "junos" and profile.table == junos_g140.LAG and op == "update":
        # The empty aggregate is a configuration form, reconstructed from the resulting state.
        changes.pop("empty-aggregate", None)
    return changes


def observe_arguments(adapter, plan, side):
    from ..plan import junos_g140

    return {"side": side} if adapter is current_host(Role.ADMIN).execute.adapters()["junos"] and plan["table"] in junos_g140.TABLES else {}
