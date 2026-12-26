"""Junos in the apply, its dispatch and the preview; the shared order is in execute_apply and execute_preview."""

from __future__ import annotations

from netops_admin import engine, junos_aaa, junos_maintenance
from netops_admin.errors import Rejected
from netops_admin.execute_values import JUNOS_FAILOVER_KIND

# the part of the family in the refusal of an unknown clear
CLEAR_HELP = " Junos port-counters, fdb, arp, neighbor-discovery and bgp-neighbor-refresh,"


def undo_needs_opt_in(platform, table) -> bool:
    return platform == "junos" and table in junos_aaa.TABLES


def refuse_batched(change):
    if change.op == "reboot" or change.table == junos_maintenance.TABLE:
        raise Rejected(["Junos reboot requires an individual operation"], reason_codes=["action_unsupported"])


def restart_action(device, request) -> bool:
    """True for a valid reboot or chassis cluster failover."""
    if getattr(request, "op", None) == "reboot" or getattr(request, "table", None) == junos_maintenance.TABLE:
        junos_maintenance.target(device.platform, request)
        if junos_maintenance.TABLE in device.protected.get(junos_maintenance.TABLE, ()):
            raise Rejected(["reboot is protected on this device"], reason_codes=["junos_reboot_scope"])
        return True
    if getattr(request, "op", None) == "failover":
        if device.platform != "junos" or request.table != engine.junos.srx.FAILOVER:
            raise Rejected(["failover requires the Junos chassis-cluster-failover table"], reason_codes=["action_unsupported"])
        if request.endpoint_impact != request.key:
            raise Rejected(["failover requires endpoint_impact naming the redundancy group"],
                           reason_codes=["endpoint_impact_required"])
        return True
    return False


def action_kind(plan):
    """The record kind of a failover or a reboot, None for any other plan."""
    return (JUNOS_FAILOVER_KIND if plan["op"] == "failover"
            else junos_maintenance.KIND if plan["op"] == "reboot" else None)


def shows_impact(plan) -> bool:
    return plan["table"] == engine.junos.admin_access.DHCP
