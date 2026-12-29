"""The Cisco (IOS, IOS XE and NX-OS) fields and operations of a stored plan, asked by engine_read in its order."""

from __future__ import annotations

import re

from netops_core.api import Rejected, STATE_UNREADABLE
from netops_core.domain import Role
from netops_core.host import current_host
import netops_core.plugins.cs.adapter.cisco_maintenance as cisco_maintenance
import netops_core.plugins.cs.adapter.cisco_restore as cisco_restore
import netops_core.plugins.cs.adapter.ios_save as ios_save
import netops_core.plugins.cs.plan.cisco_accounts as cisco_accounts
import netops_core.plugins.cs.plan.cisco_bgp_profiles as cisco_bgp_profiles
import netops_core.plugins.cs.plan.cisco_capture_profiles as cisco_capture_profiles
import netops_core.plugins.cs.plan.cisco_edge_gateway as cisco_edge_gateway
import netops_core.plugins.cs.plan.cisco_port_settings as cisco_port_settings
import netops_core.plugins.cs.plan.cisco_routing as cisco_routing
import netops_core.plugins.cs.plan.cisco_snmp_profile as cisco_snmp_profile
import netops_core.plugins.cs.plan.cisco_snmp_vacm as cisco_snmp_vacm
import netops_core.plugins.cs.plan.ios as ios
import netops_core.plugins.cs.plan.nxos as nxos

# the fields that only a plan of the family may hold
OPTIONAL_FIELDS = frozenset((
    "member_digests", "ios_batch_step", "cisco_link_was_up", cisco_accounts.FIELD, cisco_edge_gateway.NAT_VFR_FIELD,
    cisco_snmp_vacm.OPERATIONAL_NOTIFY,
))
SAVE_PLATFORMS = ("nxos", *ios.PLATFORMS)
POE_CYCLE_TABLES = (ios.POE_CYCLE_TABLE,)


def check_notify_binding(plan) -> None:
    if cisco_snmp_vacm.OPERATIONAL_NOTIFY in plan and (
            (plan["platform"], plan["table"]) != ("iosxe", cisco_snmp_vacm.GROUP)
            or not isinstance(plan[cisco_snmp_vacm.OPERATIONAL_NOTIFY], str)
            or not cisco_snmp_vacm.GENERATED_VIEW.fullmatch(plan[cisco_snmp_vacm.OPERATIONAL_NOTIFY])):
        raise Rejected(["plan holds an invalid IOS XE generated notification binding"],
                       reason_codes=[STATE_UNREADABLE])


def check_link_state(plan) -> None:
    if "cisco_link_was_up" in plan and (
            plan["platform"] not in cisco_port_settings.PLATFORMS
            or plan["table"] not in cisco_port_settings.link.TABLES
            or type(plan["cisco_link_was_up"]) is not bool):
        raise Rejected(["plan holds an invalid Cisco link state"], reason_codes=[STATE_UNREADABLE])


def check_batch_step(plan) -> None:
    if "ios_batch_step" in plan and (plan["platform"] not in ios.PLATFORMS or plan["ios_batch_step"] is not True
                                    or plan["table"] not in ios.BATCH_TABLES):
        raise Rejected(["plan holds an invalid IOS batch step"], reason_codes=[STATE_UNREADABLE])


def refuses_endpoint_impact(plan) -> bool:
    """NX-OS accepts the confirmation only for some of its tables."""
    return (plan["platform"] == "nxos" and not nxos.impact_table(plan["table"])
            and plan["table"] not in cisco_port_settings.TABLES
            and not cisco_routing.registered("nxos", plan["table"])
            and plan["table"] not in current_host(Role.ADMIN).profiles.CISCO_EXEC_ACTIONS.values()
            and plan["table"] != cisco_bgp_profiles.REFRESH)


def discovers_neighbors(plan) -> bool:
    return ((plan["platform"] in ios.PLATFORMS and "oneshot" in plan)
            or (plan["platform"], plan["table"]) == ("nxos", nxos.BOUNCE_TABLE))


def port_impact_fields(plan) -> set[str]:
    nxos_impact = (plan["platform"] == "nxos" and
                   plan["table"] in ("interface", nxos.MEMBERSHIP_TABLE, nxos.BOUNCE_TABLE))
    return {"link", "mode", "vlan", "learned_macs"} if nxos_impact else set()


def reads_cdp(plan) -> bool:
    return plan["platform"] in (*ios.PLATFORMS, "nxos")


def check_accounts(plan) -> None:
    cisco_accounts.check_plan(plan)


def lacks_batch_mark(plan, step) -> bool:
    return plan["platform"] in ios.PLATFORMS and not step.get("ios_batch_step")


def check_exec_actions(plan) -> None:
    if plan["table"] == cisco_bgp_profiles.REFRESH and plan["platform"] in cisco_routing.PLATFORMS and (
            plan["op"] != "clear" or plan.get("endpoint_impact") != plan["key"]
            or plan["commands"] != [cisco_bgp_profiles.refresh_target(
                plan["platform"], plan["key"], {"mode": "soft-in"}).write]):
        raise Rejected(["plan holds an invalid Cisco BGP soft refresh"], reason_codes=[STATE_UNREADABLE])
    if plan["table"] == cisco_capture_profiles.EPC:
        cisco_capture_profiles.capture_from_plan(plan)


def check_wireless_clear(plan) -> None:
    if plan["table"] == ios.WIRELESS_CLIENT and (
            plan["platform"] != "iosxe" or plan["op"] != "clear"
            or plan.get("endpoint_impact") != plan["key"]
            or plan["commands"] != [ios.clear_target(ios.WIRELESS_CLIENT, plan["key"], {}).write]):
        raise Rejected(["plan holds an invalid wireless client clear"], reason_codes=[STATE_UNREADABLE])


def invalid_startup_save(plan) -> bool:
    """NX-OS saves with the plan form of EOS."""
    return (plan["op"] == "save" and plan["platform"] == "nxos"
            and not current_host(Role.ADMIN).save.valid_plan(plan))


def check_maintenance(plan) -> None:
    if plan["op"] == "save" and plan["platform"] in ios.PLATFORMS and not ios_save.valid_plan(plan):
        raise Rejected(["plan holds an invalid IOS save operation"], reason_codes=[STATE_UNREADABLE])
    if plan["op"] == cisco_restore.OP and not cisco_restore.valid_plan(plan):
        raise Rejected(["plan holds an invalid Cisco checkpoint operation"], reason_codes=[STATE_UNREADABLE])
    if plan["op"] == cisco_maintenance.OP and not cisco_maintenance.valid_upgrade_plan(plan):
        raise Rejected(["plan holds an invalid Cisco upgrade plan"], reason_codes=[STATE_UNREADABLE])


def check_clear_entries(plan) -> None:
    predicted = plan["predicted"]
    if (plan["op"] == "clear" and plan["platform"] in ios.PLATFORMS
            and plan["table"] not in ("port-counters", cisco_capture_profiles.EPC)):
        if any(not isinstance(side.get(field), list) or not all(isinstance(row, dict) for row in side[field])
               for side in predicted.values() for field in ("entries", "other_entries")):
            raise Rejected(["plan holds invalid IOS clear entries"], reason_codes=[STATE_UNREADABLE])


def cycles_inline_power(plan) -> bool:
    xe_inline_power = plan["platform"] == "iosxe" and plan["table"] == ios.POE_TABLE
    return xe_inline_power


def accepts_cycle_state(plan) -> bool:
    return (cycles_inline_power(plan) or (plan["platform"] in ios.PLATFORMS and plan["table"] in ios.ACTION_TABLES)
            or (plan["platform"] == "nxos" and plan["table"] == nxos.BOUNCE_TABLE))


def check_member_state(plan) -> None:
    if "member_digests" in plan:
        digests = plan["member_digests"]
        if (plan["platform"] not in ios.PLATFORMS or plan["table"] != ios.MEMBER_TABLE or not isinstance(digests, dict)
                or set(digests) != {"rest_after", "scope_before", "scope_after"}
                or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
                       for value in digests.values())):
            raise Rejected(["plan holds invalid EtherChannel digests"], reason_codes=[STATE_UNREADABLE])
    if cisco_edge_gateway.NAT_VFR_FIELD in plan:
        state = plan[cisco_edge_gateway.NAT_VFR_FIELD]
        if (not cisco_edge_gateway.ios_nat_vfr(plan["platform"], plan["table"], plan["firmware"], plan["key"])
                or not isinstance(state, dict) or set(state) != {"before", "after"}
                or any(type(value) is not bool for value in state.values())):
            raise Rejected(["plan holds invalid IOS NAT virtual reassembly state"], reason_codes=[STATE_UNREADABLE])


# The SNMPv3 user, the one object of the family with a vault secret ----------------------

def has_secret_object(plan) -> bool:
    return plan.get("platform") in cisco_port_settings.PLATFORMS and plan.get("table") == cisco_snmp_profile.USER


def secret_names():
    return cisco_snmp_profile.USER_SLOTS


def valid_secret_create(plan, refs, tags) -> bool:
    after = plan["predicted"]["after"] or {}
    key = plan["key"]
    group = after.get("group")
    return (plan["predicted"]["before"] is None and set(after) == {"group"} and tags is not None
            and isinstance(group, str) and cisco_snmp_profile.NAME.fullmatch(group)
            and cisco_snmp_profile.NAME.fullmatch(key)
            and plan["commands"] == ["configure terminal",
                                     cisco_snmp_profile.user_command(plan["platform"], key, group, refs),
                                     "end"])


def valid_secret_remove(plan) -> bool:
    before = plan["predicted"]["before"] or {}
    key, group = plan["key"], before.get("group")
    return (plan["predicted"]["after"] is None
            and set(before) == {"group"} and isinstance(group, str)
            and cisco_snmp_profile.NAME.fullmatch(group) and cisco_snmp_profile.NAME.fullmatch(key)
            and plan["commands"] == ["configure terminal",
                                     cisco_snmp_profile.user_remove_command(plan["platform"], key, group),
                                     "end"])
