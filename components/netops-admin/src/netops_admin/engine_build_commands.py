"""Render the commands of a plan and their inverse for the platform."""

from __future__ import annotations

import netops_admin
from netops_admin import plugin_host
from netops_admin.errors import OBJECT_PROTECTED, Rejected


def render_commands(p):
    """Render the commands of a plan and their inverse for the platform.

    The steps of one vendor are in its plugin or in its family_* file. Each is called for every platform and decides by
    itself; the order of the calls is the order of the refusals."""
    render = plugin_host.cisco_layer("plan.aplan").engine_build_commands__render_commands(p)
    render_initial, render_acl, render_final = map(plugin_host.converting(), render)
    eos = plugin_host.family_layer("eos", "adapter.family_eos_build_commands")
    junos = plugin_host.family_layer("junos", "adapter.family_junos_build_commands")
    extreme = plugin_host.family_layer("exos", "plan.build_commands_extreme")
    fortinet = plugin_host.family_layer("fortios", "plan.build_commands_fortinet")
    ruckus = plugin_host.ru_layer("plan.build_commands_ruckus")
    junos.render_link(p)
    touched = [] if junos.own_protection(p) else netops_admin.engine._protected_references(
        p.snapshot, p.profile, p.protected, p.key, p.before, p.after)
    if touched:
        raise Rejected(["the object holds a reference to protected object %s before or after the change"
                        % ", ".join(repr(name) for name in touched)],
                       reason_codes=["port_protected"]
                       if fortinet.port_protected(p) or extreme.port_protected(p, touched) else [OBJECT_PROTECTED])
    fortinet.check_group(p, fortios=netops_admin.engine.fortios)
    ruckus.render_relay(p)
    extreme.render_membership(p)
    extreme.render_vlan(p)
    junos.render_state(p)
    render_initial()
    extreme.render_aggregation(p)
    extreme.render_routing(p)
    extreme.render_l3(p)
    extreme.render_dhcp(p)
    extreme.render_service(p, exact_undo=netops_admin.engine._exos_exact_undo)
    eos.render_routing(p)
    eos.render_bgp(p)
    eos.render_dhcp(p)
    render_acl()
    eos.render_acl(p)
    eos.render_l3(p)
    eos.render_service(p)
    eos.render_e21(p)
    eos.render_l2(p)
    render_final()
