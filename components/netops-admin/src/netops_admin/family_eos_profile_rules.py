"""Arista EOS rules of the Admin profiles.

profiles.py keeps the order of the checks and asks for a rule by its name at a fixed point."""

from __future__ import annotations

from netops_admin import eos_snmp_user

PLATFORMS = frozenset(("eos",))
SAVE_PROFILE = frozenset(("eos",))


def snmp_user_slots(platform, table):
    """The secret slots of the SNMPv3 user table; None for any other table."""
    return eos_snmp_user.SLOTS if (platform, table) == ("eos", eos_snmp_user.TABLE) else None
