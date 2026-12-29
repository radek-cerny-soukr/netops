"""Cisco: the steps of the plan input that only IOS, IOS XE and NX-OS have, with the identity profiles that EOS shares.

engine_build_input.py calls a step at a fixed point and hands over the state `p` of the plan. A field that another step
of the plan reads is set for every platform. Only engine_build_input.py imports this module, on its first plan."""

from __future__ import annotations

from netops_core.api import OBJECT_PROTECTED, Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan.areq import profiles__CISCO_EXEC_ACTIONS as EXEC_ACTIONS


def mark_snapshot(p):
    from ..plan import ios

    if p.platform in ios.PLATFORMS:
        p.snapshot.platform = p.platform


def check_operation(p):
    """The profiles that need live reads and an operation of their own."""
    from ..plan import cisco_port_settings, cisco_snmp_profile

    if p.platform in cisco_port_settings.PLATFORMS and p.request.table == cisco_snmp_profile.USER:
        cisco_snmp_profile.reject_user_update(p.platform, p.request)
        raise Rejected(["a Cisco SNMPv3 user requires a live user inventory and vault slots"],
                       reason_codes=["secret_readback_unverified"])


def check_identity(p):
    if current_host(Role.ADMIN).admin_accounts.supports(p.platform, p.request.table):
        raise Rejected(["a Cisco identity change requires live management login checks"],
                       reason_codes=["action_unsupported"])


def table_state(p):
    """The kinds of the table that the later steps ask for."""
    from ..plan import cisco_port_auth, cisco_port_settings, cisco_routing, ios, nxos
    from . import cisco_identity

    p.nxos_state = p.platform == "nxos" and p.profile.table in nxos.STATE_TABLES + nxos.L2_STATE_TABLES
    p.nxos_link = p.platform == "nxos" and p.profile.table in nxos.LINK_TABLES
    p.nxos_service = p.platform == "nxos" and p.profile.table in nxos.SERVICE_TABLES
    p.ios_acl_state = p.platform in ios.PLATFORMS and p.profile.table in ios.ios_acl.TABLES
    p.cisco_routing_state = cisco_routing.registered(p.platform, p.profile.table)
    p.ios_service_state = p.platform in ios.PLATFORMS and p.profile.table in ios.ios_services.TABLES
    p.cisco_port_change = p.platform in cisco_port_settings.PLATFORMS and p.profile.table in cisco_port_settings.TABLES
    p.cisco_identity_change = cisco_identity.supports(p.platform, p.profile.table)
    if p.batch_step and (p.cisco_identity_change or p.cisco_port_change and p.profile.table == cisco_port_auth.TABLE):
        raise Rejected(["Cisco authentication and SNMP profiles require an individual operation"],
                       reason_codes=["action_unsupported"])


def scoped(p):
    return (p.cisco_identity_change or p.cisco_port_change or p.nxos_state or p.nxos_link or p.nxos_service
            or p.ios_acl_state or p.ios_service_state or p.cisco_routing_state)


def check_interface(p):
    from ..plan import nxos

    nxos_target = nxos.interface_target(p.profile.table, p.key) if p.platform == "nxos" else None
    if nxos_target and nxos.interface_protected(p.protected, nxos_target):
        raise Rejected(["interface %r is protected" % nxos_target], reason_codes=["port_protected"])


def interface_table(p):
    """Whether the key names an interface, so that the protected interfaces guard it."""
    from ..plan import nxos

    p.nxos_physical = p.nxos_state and p.profile.table == nxos.L3_TABLE and nxos.ETHERNET.fullmatch(p.key)
    return p.nxos_physical or (p.platform == "nxos" and p.profile.table in (nxos.MEMBERSHIP_TABLE, nxos.BOUNCE_TABLE))


def port_action(p):
    from ..plan import ios

    # a protected interface is protected for its bounce and its PoE changes too
    return p.platform in ios.PLATFORMS and p.profile.table in ios.PORT_ACTION_TABLES


def port_object(p):
    """Whether a protected object of the table is refused as a port."""
    from ..plan import ios

    return p.nxos_physical or p.nxos_link or (p.ios_acl_state and p.profile.table == ios.ios_acl.BINDING)


def protected_codes(p):
    return ["ios_acl_in_use"] if p.ios_acl_state else [OBJECT_PROTECTED]


def check_name(p):
    from ..plan import cisco_snmp_vacm

    p.snmp_group = (p.platform, p.profile.table) == ("iosxe", cisco_snmp_vacm.GROUP)
    if cisco_snmp_vacm.manages(p.platform, p.profile.table) and not p.undo:
        cisco_snmp_vacm.check_name(p.profile.table, p.key, p.snapshot.lines)


def own_entries(p):
    return p.cisco_routing_state or p.cisco_port_change or p.cisco_identity_change


def entries(p):
    from ..plan import cisco_port_settings, cisco_routing
    from . import cisco_identity

    if p.cisco_routing_state:
        return cisco_routing.entries(p.platform, p.snapshot, p.profile.table, p.key, p.adapter.Entry)
    if p.cisco_port_change:
        return cisco_port_settings.entries(p.platform, p.snapshot, p.profile.table, p.key, p.adapter.Entry)
    return cisco_identity.entries(p.platform, p.snapshot, p.profile.table, p.key, p.adapter.Entry)


def plan_notify(p, requested_changes):
    from ..plan import cisco_snmp_vacm

    if p.snmp_group:
        p.snmp_notify = cisco_snmp_vacm.plan_notify(p.entry.attributes if p.entry else None, requested_changes,
                                                    p.snmp_notify, p.undo_plan)


def convert_shared(p):
    """The port and identity profiles; an identity profile of EOS is converted here before its own conversion."""
    from ..plan import cisco_management_auth, cisco_port_settings

    if p.cisco_port_change:
        p.changes = cisco_port_settings.canonical_changes(p.platform, p.profile.table, p.changes)
    if p.cisco_identity_change and not p.undo:
        p.changes = cisco_management_auth.canonical_changes(p.platform, p.profile.table, p.changes)


def convert(p):
    from ..plan import ios, nxos

    if p.nxos_state and p.profile.table in nxos.ACL_TABLES:
        p.changes = nxos.canonical_acl_changes(p.profile.table, p.key, p.changes)
    if p.ios_acl_state:
        p.changes = ios.ios_acl.canonical_changes(p.profile.table, p.key, p.changes, xe=p.platform == "iosxe")
    if p.ios_service_state:
        p.changes = ios.ios_services.changes(p.changes)
        if p.profile.table == ios.ios_services.HOST and p.request.endpoint_impact is not None:
            raise Rejected(["static host changes do not take endpoint_impact"], reason_codes=["action_unsupported"])
