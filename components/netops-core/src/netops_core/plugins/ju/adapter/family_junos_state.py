"""Juniper: the part of the plan state that only Junos has, with its constants of engine_values.py.

engine_state.py and engine_digest.py ask at a fixed point, for every platform."""

from __future__ import annotations


BATCH_SYSTEM = "Junos"
UNMEASURED_FIELDS = {("junos", "interface"): frozenset({"speed", "auto-negotiation"})}
# a Junos IPv6 static route (its key holds ":")
UNMEASURED_KEYS: dict
# the Junos tables that accept endpoint_impact (a port in use: bounce, PoE, speed and MTU)
JUNOS_IMPACT_TABLES: tuple


def __getattr__(name: str):
    """Resolve plan constants only when the corresponding Junos layer is used."""
    if name == "UNMEASURED_KEYS":
        global UNMEASURED_KEYS
        from ..plan import junos

        UNMEASURED_KEYS = {("junos", junos.ROUTE_TABLE): ("ipv6", lambda key: ":" in key)}
        return UNMEASURED_KEYS
    if name == "JUNOS_IMPACT_TABLES":
        global JUNOS_IMPACT_TABLES
        from ..plan import junos, junos_g140

        JUNOS_IMPACT_TABLES = ("interface", junos.POE_TABLE, junos.POE_CYCLE_TABLE, junos.BOUNCE_TABLE, *junos_g140.TABLES, *junos.routing.BGP_TABLES,
                               *junos.fltr.TABLES, *junos.srx.TABLES, *junos.dhcp.TABLES, *junos.ADMIN_PROFILES)
        return JUNOS_IMPACT_TABLES
    raise AttributeError(name)


def preserves_default(profile, name):
    return profile.platform == "junos" and profile.table == "vlan-membership" and name == "access-vlan"


def read_only_state(profile, name):
    """Whether an attribute outside the profile is compared as read-only state."""
    return profile.platform == "junos" and profile.table == "vlan" and name == "l3-interface"


def check_view(plan, state):
    from ..plan import junos

    if plan.get("platform") == "junos":
        return junos.check_view(plan["table"], state)
    return state


def renames_vlan(profile, before, after):
    return profile.platform == "junos" and profile.table == "vlan" and before and after and before["name"] != after["name"]


def renamed_ports(snapshot, before, guarded):
    return snapshot.rename_ports(before["name"], guarded)


def always_linked(profile):
    """Whether the links of an object are read also without a protected name."""
    return (profile.platform, profile.table) == ("junos", "vlan")


def bind_profile(plan, bound):
    from ..plan import junos, junos_aaa, junos_g140

    if plan["platform"] == "junos" and plan["table"] in junos_g140.TABLES:
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
        for metadata in ("junos_lag_capacity", "junos_rstp_root"):
            if metadata in plan:
                bound[metadata] = plan[metadata]
    if plan["platform"] == "junos" and plan["table"] in (*junos.ADMIN_PROFILES, junos.srx.VPN):
        bound.update(table=plan["table"], op=plan["op"], key=plan["key"], rest_sha256=plan["rest_sha256"],
                     request_sha256=plan["request_sha256"])
    if junos_aaa.STATE in plan:
        bound[junos_aaa.STATE] = plan[junos_aaa.STATE]["tag"]
    if junos_aaa.AUTHORIZATION in plan:
        bound[junos_aaa.AUTHORIZATION] = plan[junos_aaa.AUTHORIZATION]
    if "junos_empty_bgp_group" in plan:
        bound["junos_empty_bgp_group"] = plan["junos_empty_bgp_group"]


def is_reboot(plan):
    return plan["op"] == "reboot"


def bind_reboot(plan, bound):
    """The window is a Junos field; a reboot of another platform binds the key, the request and the host key."""
    from . import junos_maintenance

    bound.update(key=plan["key"], request_sha256=plan["request_sha256"])
    for name in (junos_maintenance.WINDOW, "host_key_fingerprint"):
        if name in plan:
            bound[name] = plan[name]


def is_own(plan):
    return plan["platform"] == "junos"


def bind_stable(plan, bound):
    from . import junos_clear

    # counters, time stamps, TTE and message counters change by themselves; the object binds
    bound["before"] = junos_clear.stable(plan["table"], bound["before"])
    bound["after"] = junos_clear.stable(plan["table"], bound["after"])
