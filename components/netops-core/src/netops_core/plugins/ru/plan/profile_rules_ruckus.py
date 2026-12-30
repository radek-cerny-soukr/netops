"""Ruckus Unleashed and ZoneFlex rules of the Admin profiles and the inventory.

The role keeps the order of the checks and asks for a rule by its name at a fixed point. What a rule needs of the
role arrives as a parameter."""

from __future__ import annotations

from . import ruckus_management_profiles, ruckus_radio_profiles, ruckus_users

# E23 Ruckus Unleashed tables and the attributes their modules read and write
E23_ATTRIBUTES = {
    ruckus_radio_profiles.TABLE: frozenset(ruckus_radio_profiles.FIELDS),
    ruckus_management_profiles.SNMP_TABLE: frozenset(("status", "contact", "location", "ro-community-ref")),
    ruckus_management_profiles.AAA_TABLE: frozenset(("type", "ip-addr", "port")),
}
RUCKUS_PROFILE_CONTRACTS = {
    ruckus_radio_profiles.ROAMING_TABLE: (("update",), (), frozenset(ruckus_radio_profiles.ROAMING_FIELDS)),
    ruckus_users.TABLE: (("create", "update"), ("delete",), frozenset(("full-name", "role", "password-ref"))),
    ruckus_management_profiles.TRAP_TABLE: (("create",), ("delete",), frozenset(("ip-addr", "community-ref"))),
}

PLATFORMS = frozenset(("ruckus", "ruckus_zoneflex"))
# The inventory: the enrolled host public key (with the name in a refusal) and the list of the WLANs Admin may write.
HOST_KEY_REQUIRED = {"ruckus_zoneflex": "ZoneFlex"}
WLANS = frozenset(("ruckus",))


def check_contract(profile, name, *, require, e23_attributes, contracts):
    """Refuse a profile that differs from the operations and the attributes of its adapter."""
    if profile.platform == "ruckus" and profile.table in e23_attributes:
        require(profile.ops == ("update",) and profile.table_scoped_key
                and (not profile.measured or profile.table == "wlan-tuning")
                and set(profile.attributes) == e23_attributes[profile.table],
                "%s: Ruckus E23 profile and adapter disagree" % name)
    if profile.platform == "ruckus" and profile.table in contracts:
        ops, undo_ops, attributes = contracts[profile.table]
        require((profile.ops, profile.undo_ops, set(profile.attributes)) == (ops, undo_ops, attributes)
                and profile.table_scoped_key, "%s: Ruckus profile and adapter disagree" % name)
