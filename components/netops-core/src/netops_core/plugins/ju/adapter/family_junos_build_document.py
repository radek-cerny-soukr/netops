"""Juniper: the steps of the plan document that only Junos has.

engine_build_document.py calls a step at a fixed point and hands over the state `p` of the plan. Only that module
imports this one, on its first plan."""

from __future__ import annotations


def prechecks(p):
    """Whether the prechecks of the plan are the ones of a Junos module of its own."""
    from ..plan import junos

    if p.platform == "junos" and p.profile.table in junos.ADMIN_MODULES:
        p.reasons.extend(junos.ADMIN_MODULES[p.profile.table].prechecks(
            p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected, p.request.endpoint_impact, p.undo))
    elif p.platform == "junos" and p.profile.table in junos.routing.TABLES:
        p.reasons.extend(junos.routing.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected,
                                                 getattr(p.request, "endpoint_impact", None), p.undo))
    elif p.platform == "junos" and p.profile.table in junos.fltr.TABLES:
        p.reasons.extend(junos.fltr.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected,
                                              getattr(p.request, "endpoint_impact", None), p.undo))
    elif p.platform == "junos" and p.profile.table in junos.srx.TABLES:
        p.reasons.extend(junos.srx.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected,
                                             getattr(p.request, "endpoint_impact", None), p.undo))
    elif p.platform == "junos" and p.profile.table in junos.dhcp.TABLES:
        p.reasons.extend(junos.dhcp.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected,
                                              getattr(p.request, "endpoint_impact", None), p.undo))
    else:
        return False
    return True


def add_state_schema(p, document):
    from ..plan import junos

    if p.platform == "junos" and p.profile.table == "interface":
        document["state_schema"] = junos.INTERFACE_STATE_SCHEMA


def membership(p):
    """The VLAN membership of Junos is no port table for endpoint_impact."""
    return p.platform == "junos" and p.profile.table != "interface"


def impact_table(p):
    """Whether endpoint_impact applies to the table, besides the port tables of every platform."""
    from ..plan import junos
    from .family_junos_state import JUNOS_IMPACT_TABLES

    return ((p.platform == "junos" and p.profile.table in JUNOS_IMPACT_TABLES)
            or (p.platform == "junos" and p.batch_step and p.profile.table in junos.BATCH_IMPACT_TABLES))


def default_route(p):
    from ..plan import junos

    return (p.platform == "junos" and p.profile.table == junos.ROUTE_TABLE
            and junos.route_network(p.key).prefixlen == 0)


def impact_note(p):
    from ..plan import junos

    if default_route(p):
        return "Explicit endpoint impact accepted for the default route " + p.key
    if p.platform == "junos" and p.profile.table in junos.routing.BGP_TABLES:
        return "Explicit endpoint impact accepted for %s: routing may change" % p.key
    if p.platform == "junos" and p.profile.table in junos.fltr.TABLES:
        return "Explicit endpoint impact accepted for %s: traffic may be filtered" % p.key
    if p.platform == "junos" and p.profile.table in junos.srx.TABLES:
        return "Explicit impact accepted for %s: a security boundary changes" % p.key
    if p.platform == "junos" and p.profile.table == junos.admin_access.DHCP:
        return ("Explicit impact accepted for the entire VLAN %s: DHCP snooping may"
                " affect all clients in that VLAN" % p.request.endpoint_impact)
    if p.platform == "junos" and p.profile.table in junos.ADMIN_PROFILES:
        return "Explicit endpoint impact accepted for " + p.key
    if p.platform == "junos" and p.profile.table in junos.dhcp.TABLES:
        return "Explicit endpoint impact accepted for %s: DHCP service may change" % p.key
    return None


def finish_document(p, document):
    from ..plan import junos_routing

    # A standalone deletion and its inverse have no peers. A batch can change the peers in other steps.
    if (p.platform == "junos" and p.profile.table == junos_routing.GROUP and not p.batch_step
            and (p.op == "delete" or (p.op == "create" and p.undo and p.undo_plan
                                      and p.undo_plan["op"] == "delete"))):
        document["junos_empty_bgp_group"] = True
    if p.lag_capacity is not None:
        document["junos_lag_capacity"] = p.lag_capacity
    if p.rstp_root is not None:
        document["junos_rstp_root"] = p.rstp_root
