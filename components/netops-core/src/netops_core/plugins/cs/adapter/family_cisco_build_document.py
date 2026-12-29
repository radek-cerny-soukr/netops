"""Cisco: the steps of the plan document that only IOS, IOS XE and NX-OS have.

engine_build_document.py calls a step at a fixed point and hands over the state `p` of the plan. Only that module
imports this one, on its first plan."""

from __future__ import annotations

from netops_core.api import OUTSIDE_PROFILE, Rejected


def prechecks(p):
    """Whether the prechecks of the plan are the ones of a routed IOS interface."""
    from ..plan import ios

    if p.platform in ios.PLATFORMS and p.profile.table == ios.L3_TABLE:
        p.reasons.extend(ios.prechecks(p.snapshot, p.profile, p.op, p.key, p.after, before=p.before))
        return True
    return False


def add_fields(p, document):
    from ..plan import cisco_snmp_vacm

    if p.snmp_notify is not None:
        document[cisco_snmp_vacm.OPERATIONAL_NOTIFY] = p.snmp_notify


def impact_table(p):
    """Whether endpoint_impact applies to the table, besides the port tables of every platform."""
    from ..plan import ios, nxos

    return ((p.platform == "nxos" and nxos.impact_table(p.profile.table))
            or (p.platform in ios.PLATFORMS and p.profile.table in ios.PORT_ACTION_TABLES)
            or (p.platform in ios.PLATFORMS and p.batch_step and p.profile.table in (ios.L3_TABLE, ios.MEMBER_TABLE)))


def _dhcp_impact(p):
    from ..plan import ios

    return p.platform in ios.PLATFORMS and p.profile.table in (ios.DHCP_POOL, ios.DHCP_RELAY)


def _snmp_impact(p):
    from ..plan import cisco_snmp_vacm

    return ((p.platform, p.profile.table) == ("iosxe", cisco_snmp_vacm.VIEW)
            or p.snmp_group and p.op == "update")


def check_snmp_impact(p):
    if _snmp_impact(p) and p.request.endpoint_impact != p.key:
        raise Rejected(["endpoint_impact must name the exact SNMP object"], reason_codes=["endpoint_impact_required"])


def takes_impact(p):
    from ..plan import ios

    ios_subinterface = p.platform == "ios" and p.profile.table == ios.L3_TABLE and ios.SUBINTERFACE.fullmatch(p.key)
    return (ios_subinterface or p.ios_acl_state or _dhcp_impact(p) or p.ios_service_state
            or p.cisco_routing_state or p.cisco_port_change or _snmp_impact(p))


def impact_note(p):
    if _dhcp_impact(p):
        return "Explicit DHCP impact accepted for %s" % p.key
    return None


def finish_document(p, document, *, decode_snapshot):
    from ..plan import cisco_edge_gateway, cisco_routing, ios

    if cisco_edge_gateway.ios_nat_vfr(p.platform, p.profile.table, p.snapshot.firmware, p.key):
        state = cisco_edge_gateway.nat_vfr_state(p.snapshot, p.key, p.after, p.undo_plan)
        document[cisco_edge_gateway.NAT_VFR_FIELD] = state
        document["rest_sha256"] = cisco_routing.digest(
            p.platform, p.snapshot, p.profile.table, p.key, omit_path=("interface " + p.key, cisco_edge_gateway.NAT_VFR))
        document["commands"] = cisco_edge_gateway.nat_vfr_commands(p.commands, p.after, state["after"])
        document["inverse"] = cisco_edge_gateway.nat_vfr_commands(p.inverse, p.before, state["before"])
    if p.platform in ios.PLATFORMS and p.profile.table == ios.MEMBER_TABLE:
        predicted_text = ios.member_snapshot_after(decode_snapshot(p.snapshot_raw), document)
        if p.batch_step:
            predicted_text = ios.batch_snapshot(predicted_text, p.snapshot.firmware, platform=p.platform)
        predicted_snapshot = ios.load(predicted_text, p.snapshot.firmware)
        document["member_digests"] = {
            "rest_after": ios.member_rest_digest(predicted_snapshot, p.key),
            "scope_before": ios.member_scope_digest(p.snapshot, p.key, p.before, p.after),
            "scope_after": ios.member_scope_digest(predicted_snapshot, p.key, p.before, p.after),
        }
        if p.journaled is not None and document["member_digests"]["scope_after"] != p.journaled["scope_before"]:
            raise Rejected(["the inverse will not restore the original EtherChannel configuration"],
                           reason_codes=[OUTSIDE_PROFILE])
