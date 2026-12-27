"""Arista: the steps of the plan input that only EOS has.

engine_build_input.py calls a step at a fixed point and hands over the state `p` of the plan. A field that another step
of the plan reads is set for every platform. Only engine_build_input.py imports this module, on its first plan."""

from __future__ import annotations

from netops_core.api import Rejected


def check_operation(p):
    from ..plan import eos_snmp_user
    from . import eos_maintenance

    if p.platform == "eos" and p.request.table in eos_maintenance.TABLES | {eos_snmp_user.TABLE}:
        raise Rejected(["EOS maintenance needs live reads and an individual operation"],
                       reason_codes=["action_unsupported"])


def table_state(p):
    """The kinds of the table that the later steps ask for."""
    from ..plan import eos

    p.eos_state = p.platform == "eos" and p.profile.table in eos.eos_l3.TABLES
    p.eos_acl_state = p.platform == "eos" and p.profile.table in eos.eos_acl.TABLES
    p.eos_l2_state = p.platform == "eos" and p.profile.table in eos.eos_l2.TABLES
    p.eos_routing_state = p.platform == "eos" and p.profile.table in eos.eos_routing.TABLES
    p.eos_bgp_state = p.platform == "eos" and p.profile.table == eos.eos_bgp.TABLE
    p.eos_dhcp_state = p.platform == "eos" and p.profile.table in eos.eos_dhcp.TABLES
    p.eos_service_state = p.platform == "eos" and p.profile.table in eos.eos_services.TABLES
    p.eos_e21_state = p.platform == "eos" and p.profile.table in eos.E21_TABLES


def scoped(p):
    return (p.eos_state or p.eos_acl_state or p.eos_l2_state or p.eos_routing_state
            or p.eos_bgp_state or p.eos_dhcp_state or p.eos_service_state or p.eos_e21_state)


def check_interface(p):
    from ..plan import eos

    eos_target = eos.interface_target(p.profile.table, p.key) if p.platform == "eos" else None
    if eos_target and eos.interface_protected(p.protected, eos_target):
        raise Rejected(["interface %r is protected" % eos_target], reason_codes=["port_protected"])


def port_action(p):
    # EOS port maintenance: a protected interface is protected for its bounce and PoE cycle too
    from ..plan import eos

    return p.platform == "eos" and p.profile.table in (eos.BOUNCE_TABLE, eos.POE_TABLE)


def port_object(p):
    """Whether a protected object of the table is refused as a port."""
    return p.eos_l2_state


def convert(p):
    from ..plan import eos

    if p.platform == "eos":
        p.changes = eos.canonical_changes(p.profile.table, p.key, p.changes)
