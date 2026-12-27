from __future__ import annotations

from . import plugin_host

from . import cisco_identity, cisco_port_settings, ios, nxos

extreme = plugin_host.xt_layer("plan.operations_extreme")
fortinet = plugin_host.family_layer("fortios", "plan.operations_fortinet")


fortios_text = plugin_host.exports("prediction").fortios_text


def audited(text, plan):
    if "ports" not in plan:
        return text
    return extreme.audited(text, plan)


def snapshot_after(text, plan):
    if plan.get("oneshot"):
        return text
    schema_runtime = plugin_host.exports("schema_runtime")
    if schema_runtime.is_plan(plan):
        return schema_runtime.snapshot_after(text, plan, host=plugin_host.host())
    table = plan["table"]
    if plan["platform"] in cisco_port_settings.PLATFORMS and table in cisco_port_settings.TABLES:
        return cisco_port_settings.snapshot_after(text, plan)
    if cisco_identity.supports(plan["platform"], table):
        return cisco_identity.snapshot_after(text, plan)
    if plan["platform"] == "eos":
        return plugin_host.family_layer("eos", "plan.eos").snapshot_after(text, plan)
    if plan["platform"] == "nxos":
        return nxos.snapshot_after(text, plan)
    if plan["platform"] in ios.PLATFORMS:
        return ios.snapshot_after(text, plan)
    if plan["platform"] == "junos":
        return plugin_host.family_layer("junos", "plan.junos").snapshot_after(text, plan)
    if plan["platform"] in fortinet.BATCH_PLATFORMS:
        return fortinet.snapshot_after(text, plan)
    return extreme.snapshot_after(text, plan)
