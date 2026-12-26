"""Cisco in the undo, its preview and the observed unblock; the shared order is in execute_undo and execute_unblock."""

from __future__ import annotations

from netops_admin import (
    cisco_capture_profiles, cisco_snmp_profile, cisco_snmp_vacm, cisco_tracking_profiles, iosxe_wlc_profiles,
)
from netops_admin.errors import Rejected


def save_kinds():
    from netops_admin import ios_save, nxos

    return nxos.SAVE_KIND, ios_save.KIND


def refuse_checkpoint(record):
    from netops_admin import cisco_restore

    if record["kind"] == cisco_restore.TABLE:
        raise Rejected(["checkpoint operations require a separate approved action"], reason_codes=["undo_not_applicable"])


def refuse_returned_capture(record):
    if (record is not None and record.get("status") == "finished" and record.get("result") == "reverted"
            and record.get("reason") == cisco_capture_profiles.SPAN_COMPLETE
            and (record.get("plan") or {}).get("platform") == "iosxe"):
        raise Rejected(["the temporary SPAN session already returned under the device safeguard"],
                       reason_codes=["undo_not_applicable"])


def account_password(plan) -> bool:
    """A local account whose plan names the vault slot of its password."""
    from netops_admin import cisco_accounts

    return plan["table"] == cisco_accounts.USER and cisco_accounts.FIELD in plan


def inverse_changes(profile, changes):
    if (profile.platform, profile.table) == ("iosxe", cisco_snmp_vacm.GROUP):
        changes.pop(cisco_snmp_vacm.GENERATED_NOTIFY, None)
    return changes


def created_snmp_user(original) -> bool:
    """The operation with a secret created an SNMP user, which has no automatic undo."""
    return original["plan"]["table"] == cisco_snmp_profile.USER


def unblock_access(access, device, plan):
    return iosxe_wlc_profiles.channel_access(access, device, plan["table"], plan["key"])


def compares_check_view(device, plan) -> bool:
    return cisco_tracking_profiles.ios_vrrp(device.platform, plan["table"])
