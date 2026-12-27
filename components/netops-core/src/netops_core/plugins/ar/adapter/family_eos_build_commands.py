"""Arista: the commands of a plan and their inverse for EOS.

engine_build_commands.py calls a step at a fixed point and hands over the state `p` of the plan. A step decides by
itself whether the plan is its own. Only engine_build_commands.py imports this module, on its first plan."""

from __future__ import annotations


def render_routing(p):
    from ..plan import eos

    if p.eos_routing_state:
        eos.eos_routing.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected or {})
        p.commands = eos.eos_routing.render(p.profile.table, p.key, p.before, p.after)
        p.inverse = eos.eos_routing.render(p.profile.table, p.key, p.after, p.before)


def render_bgp(p):
    from ..plan import eos

    if p.eos_bgp_state:
        drop_router, new_router = eos.eos_bgp.prechecks(
            p.snapshot, p.key, p.before, p.after, p.protected, p.request.endpoint_impact, p.undo_plan,
        )
        p.commands = eos.eos_bgp.render(p.key, p.before, p.after, drop_parent=drop_router)
        p.inverse = eos.eos_bgp.render(p.key, p.after, p.before, drop_parent=new_router)


def render_dhcp(p):
    from ..plan import eos

    if p.eos_dhcp_state:
        eos.eos_dhcp.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected,
                              impact=p.request.endpoint_impact, undo=p.undo)
        if p.profile.table == eos.eos_dhcp.POOL and p.before is None:
            p.checks.append("EOS cannot verify whether an external DHCP server already serves the SVI's L2 network")
        drop_parent = p.profile.table == eos.eos_dhcp.POOL and p.after is None and eos.eos_dhcp.drop_created_parent(
            p.snapshot, p.key, p.undo_plan)
        new_parent = p.profile.table == eos.eos_dhcp.POOL and eos.eos_dhcp.SERVER not in p.snapshot.lines
        p.commands = eos.eos_dhcp.render(p.profile.table, p.key, p.before, p.after, drop_parent=drop_parent)
        p.inverse = eos.eos_dhcp.render(p.profile.table, p.key, p.after, p.before, drop_parent=new_parent)


def render_acl(p):
    from ..plan import eos

    if p.eos_acl_state:
        eos.eos_acl.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected)
        p.commands = eos.eos_acl.render(p.profile.table, p.key, p.before, p.after)
        p.inverse = eos.eos_acl.render(p.profile.table, p.key, p.after, p.before)


def render_l3(p):
    from ..plan import eos

    if p.eos_state:
        eos.eos_l3.prechecks(p.snapshot, p.profile.table, p.key, p.op, p.before, p.after, p.protected)
        p.commands = eos.eos_l3.render(p.profile.table, p.key, p.before, p.after)
        p.inverse = eos.eos_l3.render(p.profile.table, p.key, p.after, p.before)


def render_service(p):
    from ..plan import eos

    if p.eos_service_state:
        services = eos.eos_services
        services.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.request.endpoint_impact,
                           undo_create=p.undo and p.undo_plan is not None and p.undo_plan["op"] == "create")
        p.commands = services.render(p.profile.table, p.key, p.before, p.after)
        p.inverse = services.render(p.profile.table, p.key, p.after, p.before)


def render_e21(p):
    from ..plan import eos

    if p.eos_e21_state:
        e21 = eos.e21_module(p.profile.table)
        e21.prechecks(p.snapshot, p.profile.table, p.key, p.op, p.before, p.after, p.request.endpoint_impact, p.protected or {},
                      undo=bool(p.undo))
        p.commands = e21.render(p.profile.table, p.key, p.before, p.after)
        p.inverse = e21.render(p.profile.table, p.key, p.after, p.before)


def render_l2(p):
    from ..plan import eos

    if p.eos_l2_state:
        eos.eos_l2.prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected or {})
        p.commands = eos.eos_l2.render(p.profile.table, p.key, p.before, p.after)
        p.inverse = eos.eos_l2.render(p.profile.table, p.key, p.after, p.before)
