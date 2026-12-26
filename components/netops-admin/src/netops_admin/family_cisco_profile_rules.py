"""Cisco IOS, IOS XE and NX-OS rules of the Admin profiles and the inventory.

profiles.py and config.py keep the order of the checks and ask for a rule by its name at a fixed point."""

from __future__ import annotations

from netops_admin import cisco_port_settings, cisco_snmp_profile

PLATFORMS = frozenset(("ios", "iosxe", "nxos"))
SAVE_PROFILE = frozenset(("ios", "iosxe", "nxos"))
# The opt-in tables shared with FortiOS: their Cisco platforms and the names in a refusal.
OPT_IN_PLATFORMS = {"ipsec-tunnel": (("ios", "iosxe"), "Cisco IOS or Cisco IOS XE")}


def snmp_user_slots(platform, table):
    """The secret slots of the SNMPv3 user table; None for any other table."""
    if platform in cisco_port_settings.PLATFORMS and table == cisco_snmp_profile.USER:
        return cisco_snmp_profile.USER_SLOTS
    return None
