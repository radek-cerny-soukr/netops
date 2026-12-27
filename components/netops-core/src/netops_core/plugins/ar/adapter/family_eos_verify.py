"""Arista EOS steps of the plan verification."""

from __future__ import annotations

from netops_core.api import Rejected


def require_verifiable(plan) -> None:
    """Refuse a plan whose result a configuration alone cannot show."""
    from ..plan import eos_snmp_user
    from . import eos_maintenance

    if isinstance(plan, dict) and plan.get("table") == eos_maintenance.RESTORE_TABLE:
        raise Rejected(["a configuration alone cannot verify the EOS restore and its confirmation"],
                       reason_codes=[eos_maintenance.RESTORE_READ_CODE])
    if isinstance(plan, dict) and plan.get("table") == eos_maintenance.BOOT_TABLE:
        raise Rejected(["a configuration alone cannot verify the EOS boot image and reload"],
                       reason_codes=[eos_maintenance.BOOT_READ_CODE])
    if isinstance(plan, dict) and (plan.get("platform"), plan.get("table")) == ("eos", eos_snmp_user.TABLE):
        raise Rejected(["a configuration alone cannot verify the EOS SNMP user"],
                       reason_codes=[eos_snmp_user.UNVERIFIED])


def differences(plan, snapshot, expect) -> list:
    """The differences of the section that holds the planned object."""
    from ..plan import eos

    found = []
    if (plan["platform"], plan["table"]) == ("eos", eos.eos_dhcp.POOL):
        if not eos.eos_dhcp.pool_parent_matches(snapshot, plan, expect):
            found.append("the EOS DHCP server configuration section differs from the planned state")
    if (plan["platform"], plan["table"]) == ("eos", eos.eos_bgp.TABLE):
        if not eos.eos_bgp.parent_matches(snapshot, plan, expect):
            found.append("the EOS BGP router section differs from the planned state")
    return found
