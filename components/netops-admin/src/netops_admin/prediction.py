from __future__ import annotations

from . import plugin_host

from . import cisco_identity, cisco_port_settings, eos, ios, junos, nxos

acl = plugin_host.xt_layer("plan.exos_acl")
exos = plugin_host.xt_layer("plan.exos")
exos_g44 = plugin_host.xt_layer("plan.exos_g44")
exos_g46 = plugin_host.xt_layer("plan.exos_g46")
membership = plugin_host.xt_layer("plan.membership")


fortios_text = plugin_host.exports("prediction").fortios_text


def audited(text, plan):
    if "ports" not in plan:
        return text
    states = plan.get("predicted", {})
    grouped = plan["table"] == "vlan" and exos.plan_kind(states.get("before"), states.get("after")) == "ports"
    if not grouped and plan["table"] not in ("vlan-membership", "ports"):
        return text
    snapshot = exos.load(text, plan["firmware"])
    snapshot.inventory = frozenset(plan["ports"])
    implied = sorted(membership.implicit_default(snapshot), key=exos.port_order)
    lines = "".join("configure vlan %s add ports %s untagged\n" % (membership.DEFAULT_VLAN, port) for port in implied)
    return (text if text.endswith("\n") else text + "\n") + lines


def snapshot_after(text, plan):
    if plan.get("oneshot"):
        return text
    schema_runtime = plugin_host.exports("schema_runtime")
    if schema_runtime.is_plan(plan):
        return schema_runtime.snapshot_after(text, plan, host=plugin_host.host())
    state = plan["predicted"]["after"]
    key, table = plan["key"], plan["table"]
    if plan["platform"] in cisco_port_settings.PLATFORMS and table in cisco_port_settings.TABLES:
        return cisco_port_settings.snapshot_after(text, plan)
    if cisco_identity.supports(plan["platform"], table):
        return cisco_identity.snapshot_after(text, plan)
    if plan["platform"] == "eos":
        return eos.snapshot_after(text, plan)
    if plan["platform"] == "nxos":
        return nxos.snapshot_after(text, plan)
    if plan["platform"] in ios.PLATFORMS:
        return ios.snapshot_after(text, plan)
    if plan["platform"] == "junos":
        return junos.snapshot_after(text, plan)
    if plan["platform"] == "fortios":
        return plugin_host.plugin_call("prediction.snapshot_after", "fortios", dict(text=text, plan=plan))
    snapshot = exos.load(text, plan["firmware"])
    if "ports" in plan:
        snapshot.inventory = frozenset(plan["ports"])
    if table == "vlan-membership":
        return membership.prediction(snapshot, key, state)
    if table == acl.POLICY:
        return text
    if table == acl.BINDING:
        kept = [command for command in snapshot.commands if not acl.owns_binding(command, key)]
        added = acl.render_binding(key, state) if state else []
        return "\n".join(membership.modular(snapshot, kept, added, module="acl")) + "\n"
    if table == "vlan" and exos.plan_kind(plan["predicted"]["before"], state) is not None:
        return exos.predicted_text(snapshot, plan, text)
    if table == exos.exos_vlan_vr.VR:
        with plugin_host.converting():
            return exos.exos_vlan_vr.prediction(snapshot, table, key, state, exos.exos_vlan_vr.plan_type(plan))
    if table in exos.SCOPED_TABLES:
        with plugin_host.converting():
            return exos.scoped_module(table).prediction(snapshot, table, key, state)
    if table in exos_g44.TABLES:
        return exos_g44.prediction(snapshot, table, key, state, plan["predicted"]["before"])
    if table in exos.DHCP_TABLES:
        return exos.dhcp_prediction(snapshot, table, key, state)
    if table in exos_g46.TABLES:
        return exos_g46.prediction(snapshot, table, key, state)
    if table in exos.STATE_TABLES:
        return exos.state_prediction(snapshot, table, key, state)
    owns_l3 = snapshot.owns_vlan_l3(key)
    kept = []
    for command in snapshot.commands:
        own = (exos.port_owned(command, table, key) if table in exos.PORT_TABLES
               else snapshot._is_own(command, key, l3=owns_l3,
                                     edge=exos.edge_expected(plan["predicted"]["before"], state)))
        if not own:
            kept.append(command)
    lines = []
    if table == "inline-power":
        added = ["disable inline-power ports %s" % key] if (state or {}).get("admin-state") == "disabled" else []
        return "\n".join(membership.modular(snapshot, kept, added, module="poe")) + "\n"
    if state is not None:
        if table in ("ports", exos.BOUNCE_TABLE):
            if state.get("admin-state") == "disabled":
                lines += ["disable port %s" % key]
            if "display-string" in state:
                lines += ["configure ports %s display-string %s" % (key, state["display-string"])]
            if "description-string" in state:
                lines += ['configure ports %s description-string "%s"' % (key, state["description-string"])]
        else:
            lines += ["create vlan %s" % key]
            if "tag" in state:
                lines += ["configure vlan %s tag %s" % (key, state["tag"])]
            if "description" in state:
                lines += ['configure vlan %s description "%s"' % (key, state["description"])]
            lines += exos.l3_config_lines(key, state)
    return "\n".join(membership.modular(snapshot, kept, lines)) + "\n"
