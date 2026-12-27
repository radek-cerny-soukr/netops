"""Arista EOS in the undo and the observed unblock; the shared order is in execute_undo and execute_unblock."""

from __future__ import annotations

from dataclasses import replace

from netops_core.api import Rejected

SAVE_KINDS: tuple[str, ...]


def __getattr__(name: str):
    if name == "SAVE_KINDS":
        from . import eos_save

        globals()[name] = (eos_save.KIND,)
        return globals()[name]
    raise AttributeError(name)


def refuse_unreversible(record):
    from ..plan import eos_snmp_user
    from . import eos_maintenance

    if record is not None and record.get("kind") == eos_snmp_user.KIND:
        raise Rejected([eos_snmp_user.RETURN], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == eos_maintenance.BOOT_KIND:
        raise Rejected([eos_maintenance.BOOT_RETURN], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == eos_maintenance.RESTORE_KIND:
        raise Rejected(["restore the encrypted backup of the preceding configuration"],
                       reason_codes=["undo_not_applicable"])


def account_password(plan, *, account_field) -> bool:
    """A local account key whose plan names the vault slot of its password."""
    from ..plan import eos_identity

    return plan["table"] == eos_identity.KEY and account_field in plan


def approved_request(plan, request, expected):
    from ..plan import eos_identity

    if plan["platform"] == "eos" and plan["table"] in eos_identity.TABLES and expected is not None:
        request = replace(request, endpoint_impact=request.key)
    return request


def compares_check_view(device, plan) -> bool:
    from ..plan import eos_l2

    return device.platform == "eos" and plan["table"] in (eos_l2.STP_PORT, eos_l2.STP_VLAN)
