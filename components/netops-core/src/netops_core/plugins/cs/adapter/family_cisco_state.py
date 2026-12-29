"""Cisco: the part of the plan state that only IOS, IOS XE and NX-OS have, with the identity profiles that EOS shares.

engine_state.py and engine_digest.py ask at a fixed point, for every platform. engine_values.py imports this module with
the engine, so the planning modules of the platforms load on their first use."""

from __future__ import annotations

from netops_core.domain import Role
from netops_core.host import current_host

BATCH_NXOS = "NX-OS"
BATCH_IOS = ("IOS", "IOS XE")


def read_only_state(profile, name):
    """Whether an attribute outside the profile is compared as read-only state."""
    from ..plan import cisco_snmp_vacm

    return (profile.platform, profile.table, name) == ("iosxe", cisco_snmp_vacm.GROUP, cisco_snmp_vacm.GENERATED_NOTIFY)


def check_view(plan, state):
    from ..plan import cisco_tracking_profiles, ios, nxos

    if cisco_tracking_profiles.ios_vrrp(plan.get("platform"), plan.get("table")):
        return cisco_tracking_profiles.vrrp_effective_state(state)
    if plan.get("platform") == "nxos" and plan["table"] in nxos.LINK_TABLES:
        return nxos.link_check_view(plan["table"], state)
    if plan.get("platform") in ios.PLATFORMS and plan["table"] in ios.POE_TABLES:
        # show power inline of the check account names the admin mode; the maximum it prints is the default
        # of the hardware unless it is set, so the maximum is verified in the running configuration only
        return {name: value for name, value in state.items() if name != "max-milliwatts"}
    return state


def restores_idle_timeout(profile, name, value, *, undo):
    from ..plan import cisco_management_auth

    return (undo and (profile.platform, profile.table, name) == ("nxos", cisco_management_auth.VTY, "idle-timeout")
            and value == "0")


def is_view_mode(profile, name):
    from ..plan import cisco_snmp_vacm

    return (profile.platform, profile.table) == ("iosxe", cisco_snmp_vacm.VIEW) and name in cisco_snmp_vacm.MODES


def view_oids(value, *, undo):
    from ..plan import cisco_snmp_vacm

    return cisco_snmp_vacm.oid_list(value, undo=undo)


def bind_members(plan, bound):
    from ..plan import cisco_edge_gateway

    if "member_digests" in plan:
        bound["member_digests"] = plan["member_digests"]
        bound["member_rest_before"] = plan["rest_sha256"]
    if cisco_edge_gateway.NAT_VFR_FIELD in plan:
        bound[cisco_edge_gateway.NAT_VFR_FIELD] = plan[cisco_edge_gateway.NAT_VFR_FIELD]


def bind_batch_step(plan, bound):
    if plan.get("ios_batch_step"):
        bound.update(table=plan["table"], key=plan["key"], ios_batch_step=True, rest_sha256=plan["rest_sha256"])


def binds_object(plan):
    """Whether the digest binds the table, the key and the rest of the configuration."""
    from ..plan import cisco_routing, ios, nxos

    return (cisco_routing.registered(plan["platform"], plan["table"])
            or (plan["platform"] in ios.PLATFORMS and plan["table"] in ios.ios_services.TABLES)
            or (plan["platform"] == "iosxe" and plan["table"] in ios.ios_acl.TABLES)
            or (plan["platform"] == "nxos" and plan["table"] in (*nxos.LINK_TABLES, *nxos.ACL_TABLES,
                                                               *nxos.SERVICE_TABLES)))


def bind_profile(plan, bound):
    from ..plan import cisco_accounts, cisco_port_settings, cisco_snmp_vacm
    from . import cisco_identity

    if plan["platform"] in cisco_port_settings.PLATFORMS and plan["table"] in cisco_port_settings.TABLES:
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
        if "cisco_link_was_up" in plan:
            bound["cisco_link_was_up"] = plan["cisco_link_was_up"]
    if cisco_identity.supports(plan["platform"], plan["table"]):
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
    if cisco_snmp_vacm.OPERATIONAL_NOTIFY in plan:
        bound[cisco_snmp_vacm.OPERATIONAL_NOTIFY] = plan[cisco_snmp_vacm.OPERATIONAL_NOTIFY]
    if cisco_accounts.FIELD in plan:
        bound[cisco_accounts.FIELD] = plan[cisco_accounts.FIELD]
        current_host(Role.ADMIN).admin_accounts.family_cisco_state__bind_profile(plan, bound)


def is_refresh(plan):
    from ..plan import cisco_bgp_profiles, cisco_routing

    return plan["table"] == cisco_bgp_profiles.REFRESH and plan["platform"] in cisco_routing.PLATFORMS


def bind_refresh(plan, bound):
    for side in ("before", "after"):
        bound[side] = {key: value for key, value in bound[side].items() if key != "refresh-sent"}
    bound.update(key=plan["key"], request_sha256=plan["request_sha256"])


def is_capture(plan):
    from ..plan import cisco_capture_profiles

    return plan["table"] == cisco_capture_profiles.EPC and plan["platform"] == "iosxe"


def bind_capture(plan, bound):
    bound.update(key=plan["key"], request_sha256=plan["request_sha256"])


def volatile_counters(plan):
    """The fields of port-counters that advance by themselves; IOS and IOS XE also show the time of the last clear."""
    from ..plan import ios

    return ("counters", "last_clearing") if plan["platform"] in ios.PLATFORMS else ("counters",)


def is_ios_clear(plan):
    from ..plan import ios

    return plan["op"] == "clear" and plan["platform"] in ios.PLATFORMS


def bind_ios_clear(plan, bound):
    from ..plan import ios

    # Bind the selected identities. Use a fresh view of unrelated rows for the after-write comparison.
    for side in ("before", "after"):
        bound[side] = {"entries": [ios.clear_entry_identity(row) for row in bound[side].get("entries", ())]}


def stable_rows(plan):
    """The function that drops the changing values of a clear, None for another operation."""
    from ..plan import cisco_bgp_profiles
    from . import nxos_clear

    if plan["op"] == "clear" and plan["platform"] == "nxos" and plan["table"] != cisco_bgp_profiles.REFRESH:
        return nxos_clear.stable
    return None


def bind_exec_action(plan, bound):
    if plan["op"] in current_host(Role.ADMIN).profiles.CISCO_EXEC_ACTIONS:
        bound.update(table=plan["table"], op=plan["op"], key=plan["key"], snapshot_sha256=plan["snapshot_sha256"],
                     request_sha256=plan["request_sha256"])


def bind_removal(plan, bound):
    from ..plan import cisco_snmp_profile

    if plan["table"] == cisco_snmp_profile.USER:
        bound["snapshot_sha256"] = plan["snapshot_sha256"]
