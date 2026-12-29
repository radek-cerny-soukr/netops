"""Cisco: the commands of a plan and their inverse for IOS, IOS XE and NX-OS, with the profiles that EOS shares.

engine_build_commands.py calls a step at a fixed point and hands over the state `p` of the plan. A step decides by
itself whether the plan is its own. Only engine_build_commands.py imports this module, on its first plan."""

from __future__ import annotations

from netops_core.api import DEVICE_STATE_CHANGED, Rejected, STATE_UNREADABLE


def render_routing(p):
    from ..plan import cisco_routing

    if p.cisco_routing_state:
        p.commands, p.inverse = cisco_routing.plan(p.platform, p.snapshot, p.profile.table, p.key, p.before, p.after,
                                               p.protected, p.request.endpoint_impact, p.adapter.short_name)


def render_ios_service(p):
    from ..plan import ios

    if p.ios_service_state:
        services = ios.ios_services
        services.prechecks(p.snapshot, p.profile.table, p.before, p.after, p.protected,
                           impact=p.request.endpoint_impact is not None, undo=p.undo)
        p.commands = ["configure terminal", *services.render(p.profile.table, p.key, p.before, p.after), "end"]
        p.inverse = ["configure terminal", *services.render(p.profile.table, p.key, p.after, p.before), "end"]
        if p.platform == "iosxe":
            p.checks.append("This change affects running-config; startup-config requires a separately approved save")


def render_ios_state(p):
    from ..plan import ios

    if p.platform in ios.PLATFORMS and p.profile.table in ios.STATE_TABLES:
        # Render from the before and after states so IOS can replace or remove just the changed settings.
        if p.profile.table == ios.L3_TABLE and ios.SUBINTERFACE.match(p.key) and ios.SUBINTERFACE.match(p.key).group(1).casefold() \
                in {name.casefold() for name in (p.protected or {}).get("interface", ())}:
            raise Rejected(["the parent port of subinterface %s is protected" % p.key], reason_codes=["port_protected"])
        if p.profile.table == ios.DHCP_RELAY:
            interface = ios.dhcp_interface(p.key)
            names = {interface.casefold(), interface.split(".", 1)[0].casefold()}
            if names & {name.casefold() for name in (p.protected or {}).get("interface", ())}:
                raise Rejected(["the relay interface or its parent is protected"], reason_codes=["port_protected"])
        p.commands = ios.render_state(p.profile.table, p.key, p.before, p.after)
        p.inverse = ios.render_state(p.profile.table, p.key, p.after, p.before)


def render_ios_member(p):
    from ..plan import ios

    if p.platform in ios.PLATFORMS and p.profile.table == ios.MEMBER_TABLE:
        guarded_interfaces = {name.casefold() for name in (p.protected or {}).get("interface", ())}
        interfaces = [p.key] + [ios.PORT_CHANNEL + group for group in ios.member_groups(p.before, p.after)]
        if p.platform == "iosxe":
            interfaces += [ios.short_name(name) for name in interfaces]
        if any(name.casefold() in guarded_interfaces for name in interfaces):
            raise Rejected(["an interface affected by the membership change is protected"],
                           reason_codes=["port_protected"])
        p.journaled = p.undo_plan.get("member_digests") if p.undo_plan is not None else None
        if p.journaled is None:
            # Older records can safely undo a mode-only change. They cannot establish what a join or leave altered.
            if p.undo_plan is not None and not (p.before and p.after and p.before["channel-group"] == p.after["channel-group"]):
                raise Rejected(["the original plan did not record the port-channel and port configuration"],
                               reason_codes=[STATE_UNREADABLE])
            p.commands, p.inverse = ios.render_member(p.snapshot, p.key, p.before, p.after)
        else:
            if ios.member_scope_digest(p.snapshot, p.key, p.before, p.after) != p.journaled["scope_after"]:
                raise Rejected(["the affected EtherChannel configuration differs from the original readback"],
                               reason_codes=[DEVICE_STATE_CHANGED])
            p.commands, p.inverse = list(p.undo_plan["inverse"]), list(p.undo_plan["commands"])


def render_ios_acl(p):
    from ..plan import ios

    if p.ios_acl_state:
        ios.ios_acl.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected)
        p.commands = ios.ios_acl.render(p.profile.table, p.key, p.before, p.after)
        p.inverse = ios.ios_acl.render(p.profile.table, p.key, p.after, p.before)
        if (p.platform == "ios" and p.profile.table == ios.ios_acl.ACL and p.key.startswith("ipv4:")
                and (ios.ios_acl.custom_numbers(p.before) or ios.ios_acl.custom_numbers(p.after))):
            p.checks.append("IOS 15.9 renumbers IPv4 ACL rules to 10, 20, 30, ... when the timed safeguard returns the "
                          "configuration (measured); an Admin undo restores the numbers exactly")


def render_nxos_state(p):
    from ..plan import nxos

    if p.nxos_state:
        if (p.nxos_physical and not p.undo and p.before is not None and p.after is not None
                and p.before.get("mode") != p.after.get("mode") and "admin-state" not in p.changes):
            # A mode change resets Ethernet to the destination mode's administrative default.
            if p.after.get("mode") == "routed":
                p.after["admin-state"] = "disabled"
            else:
                p.after.pop("admin-state", None)
        if p.profile.table in nxos.ACL_TABLES:
            nxos.acl_prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected)
        p.commands = nxos.render_state(p.profile.table, p.key, p.before, p.after, p.snapshot)
        p.inverse = nxos.render_state(p.profile.table, p.key, p.after, p.before, p.snapshot)


def render_identity(p):
    from ..plan import cisco_snmp_vacm
    from . import cisco_identity

    if p.cisco_identity_change:
        if p.snmp_group and p.undo_plan and p.before is None:
            p.after = cisco_snmp_vacm.with_notify(p.after, (p.undo_plan["predicted"]["before"] or {}).get(
                cisco_snmp_vacm.GENERATED_NOTIFY))
        p.commands, p.inverse = cisco_identity.render(p.platform, p.snapshot, p.profile.table, p.key, p.before, p.after, undo=p.undo,
                                                  generated_notify=p.snmp_notify)


def render_port_settings(p):
    from ..plan import cisco_port_settings

    if p.cisco_port_change:
        cisco_port_settings.validate(p.platform, p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected)
        p.commands = cisco_port_settings.render(p.platform, p.profile.table, p.key, p.before, p.after)
        p.inverse = cisco_port_settings.render(p.platform, p.profile.table, p.key, p.after, p.before)


def render_nxos_link(p):
    from ..plan import nxos

    if p.nxos_link:
        nxos.link_prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected)
        p.commands = nxos.render_link(p.snapshot, p.profile.table, p.key, p.before, p.after)
        p.inverse = nxos.render_link(p.snapshot, p.profile.table, p.key, p.after, p.before)


def render_nxos_service(p):
    from ..plan import nxos

    if p.nxos_service:
        p.checks.extend(nxos.service_prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected or {},
                                             p.request.endpoint_impact, undo=p.undo))
        p.commands = nxos.render_service(p.profile.table, p.key, p.before, p.after)
        p.inverse = nxos.render_service(p.profile.table, p.key, p.after, p.before)
