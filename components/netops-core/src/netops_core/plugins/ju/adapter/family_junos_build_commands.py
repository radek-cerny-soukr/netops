"""Juniper: the commands of a plan and their inverse for Junos.

engine_build_commands.py calls a step at a fixed point and hands over the state `p` of the plan. A step decides by
itself whether the plan is its own. Only engine_build_commands.py imports this module, on its first plan."""

from __future__ import annotations


def render_link(p):
    from ..plan import junos_g140

    if p.junos_link_change:
        junos_g140.prepare(p.snapshot, p.profile.table, p.key, p.before, p.after, p.op, p.undo,
                          getattr(p.request, "endpoint_impact", None))
        junos_g140.protect(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected)
        if p.profile.table == junos_g140.LAG:
            original_capacity = p.undo_plan.get("junos_lag_capacity") if p.undo_plan else None
            p.lag_capacity = junos_g140.capacity_plan(p.snapshot, p.key, p.after, original_capacity)
            if p.lag_capacity["before"] != p.lag_capacity["after"]:
                p.checks.append("Junos chassis aggregate device-count: %s → %s" %
                              (p.lag_capacity["before"] or "unset", p.lag_capacity["after"] or "unset"))
            reverse = {"before": p.lag_capacity["after"], "after": p.lag_capacity["before"]}
            p.commands = junos_g140.render(p.profile.table, p.key, p.before, p.after, p.lag_capacity)
            p.inverse = junos_g140.render(p.profile.table, p.key, p.after, p.before, reverse)
        else:
            p.original = p.undo_plan.get("junos_rstp_root") if p.undo_plan else None
            p.rstp_root, other_port_settings = junos_g140.rstp_layout(p.snapshot, p.profile.table, p.key, p.after, p.original)
            reverse = {"before": p.rstp_root["after"], "after": p.rstp_root["before"]}
            p.commands = junos_g140.render(p.profile.table, p.key, p.before, p.after, rstp=p.rstp_root,
                                         other_port_settings=other_port_settings)
            p.inverse = junos_g140.render(p.profile.table, p.key, p.after, p.before, rstp=reverse,
                                        other_port_settings=other_port_settings)


def own_protection(p):
    """Whether render_link has checked the protected objects of the change."""
    return p.junos_link_change


def render_state(p):
    from ..plan import junos

    if p.platform == "junos" and p.profile.table in junos.STATE_TABLES:
        # a Junos VLAN or port VLAN membership is rendered from its whole state before and after, in
        # the source that configures it (the port, an interface-range or a group); a rename moves the references
        p.restore = (p.undo_plan["inverse"]
                   if p.undo_plan and p.profile.table in (junos.srx.POLICY, *junos.srx.NAT) else None)
        p.commands = junos.render_state(p.snapshot, p.profile.table, p.key, p.before, p.after, p.restore,
                                      incremental_members=p.batch_step)
        p.inverse = junos.render_inverse(p.snapshot, p.profile.table, p.key, p.before, p.after, incremental_members=p.batch_step)
        p.checks.extend(junos.notes(p.snapshot, p.profile.table, p.op, p.key, p.before, p.after))
    if p.platform == "junos" and p.enrollment_probe:
        p.commands = junos.enrollment_commands(p.commands)
