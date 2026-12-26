"""The Ruckus step of the plan commands of Admin.

The role calls a step at a fixed point and hands over the state `p` of the plan; a step decides by itself whether the
plan is its own."""


def render_relay(p):
    if p.platform == "ruckus" and p.profile.table == p.ruckus.RELAY_TABLE and p.op == "update":
        p.commands = p.ruckus.render_relay_state(p.key, p.after)
        p.inverse = p.ruckus.render_relay_state(p.key, p.before)
