"""Arista EOS in the undo and the observed unblock; the shared order is in execute_undo and execute_unblock."""

from __future__ import annotations

from dataclasses import replace

from netops_admin import eos_identity, eos_save
from netops_admin.errors import Rejected

SAVE_KINDS = (eos_save.KIND,)


def refuse_unreversible(record):
    from netops_admin import eos_maintenance, eos_snmp_user

    if record is not None and record.get("kind") == eos_snmp_user.KIND:
        raise Rejected([eos_snmp_user.RETURN], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == eos_maintenance.BOOT_KIND:
        raise Rejected([eos_maintenance.BOOT_RETURN], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == eos_maintenance.RESTORE_KIND:
        raise Rejected(["restore the encrypted backup of the preceding configuration"],
                       reason_codes=["undo_not_applicable"])


def account_password(plan) -> bool:
    """A local account key whose plan names the vault slot of its password."""
    from netops_admin import cisco_accounts

    return plan["table"] == eos_identity.KEY and cisco_accounts.FIELD in plan


def approved_request(plan, request, expected):
    if plan["platform"] == "eos" and plan["table"] in eos_identity.TABLES and expected is not None:
        request = replace(request, endpoint_impact=request.key)
    return request


def compares_check_view(device, plan) -> bool:
    from netops_admin import eos_l2

    return device.platform == "eos" and plan["table"] in (eos_l2.STP_PORT, eos_l2.STP_VLAN)
