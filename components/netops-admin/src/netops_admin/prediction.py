from __future__ import annotations

from . import plugin_host

extreme = plugin_host.xt_layer("plan.operations_extreme")
fortinet = plugin_host.family_layer("fortios", "plan.operations_fortinet")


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
    cs = plugin_host.cisco_layer("adapter.aprep")
    with plugin_host.converting(plugin_host.host):
        predicted = cs.prediction__snapshot_after(text, plan)
    if predicted is not NotImplemented:
        return predicted
    planner = plugin_host.family_layer("arista_eos", "plan.eos")
    if plan["platform"] in planner.PREDICTION_PLATFORMS:
        return plugin_host.family_layer(plan["platform"], "plan.eos").snapshot_after(text, plan)
    with plugin_host.converting(plugin_host.host):
        predicted = cs.platform_snapshot_after(text, plan)
    if predicted is not NotImplemented:
        return predicted
    planner = plugin_host.family_layer("juniper_junos", "plan.junos")
    if plan["platform"] in planner.PREDICTION_PLATFORMS:
        return plugin_host.family_layer(plan["platform"], "plan.junos").snapshot_after(text, plan)
    if plan["platform"] in fortinet.BATCH_PLATFORMS:
        return fortinet.snapshot_after(text, plan)
    return extreme.snapshot_after(text, plan)
