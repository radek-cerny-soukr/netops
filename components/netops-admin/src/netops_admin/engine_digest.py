"""The digest that binds a plan."""

from __future__ import annotations

from netops_admin import family_cisco_state as cisco, plugin_host
from netops_admin.engine_values import EXOS_AAA_REST, EXOS_SAVE_MODE
from netops_admin.slots import SECRET_REMOVE
from netops_core import tested
from netops_core.config.policy import policy_digest as _digest
from netops_core.plan_state import SECURITY_MODES


# For firmware outside the tested versions, the digest binds the firmware_support status (without a message).
# Plans for tested firmware retain the digest format used in 1.0.10 and 1.0.11.
def plan_digest(plan, *, legacy_adc_tls=False) -> str:
    """Bind the plan to the device alias, platform and firmware as well as the change and predicted states.

    The fields of one vendor are bound by its plugin or its family_*_state.py file. Each is called for every platform and
    decides by itself; FortiOS and FortiADC plans have a digest of their own in the plugin."""
    extreme = plugin_host.xt_layer("plan.state_extreme")
    fortinet = plugin_host.family_layer("fortios", "plan.state_fortinet")
    ruckus = plugin_host.ru_layer("plan.state_ruckus")

    if plan["platform"] in fortinet.PLATFORMS:
        return plugin_host.plugin_call("digest.plan_digest", plan["platform"],
                                       dict(plan=plan, legacy_adc_tls=legacy_adc_tls))
    if "batch_steps" in plan:
        return _digest({
            "device": plan["device"], "platform": plan["platform"], "firmware": plan["firmware"],
            "request": plan["request_sha256"],
            **({"snapshots": plan["batch_snapshots"]} if "batch_snapshots" in plan else {}),
            **({"snapshot_input": plan["snapshot_input"], "secret_digest": plan.get("secret_digest")}
               if "snapshot_input" in plan else {}),
            "steps": [(step["table"], step["op"], step["key"], step["plan_sha256"], step["rest_sha256"])
                      for step in plan["batch_steps"]],
            # Effective security modes and the gate basis, when present in the stored plan.
            **({SECURITY_MODES: plan[SECURITY_MODES]} if SECURITY_MODES in plan else {}),
        })
    bound = {"device": plan["device"], "platform": plan["platform"], "firmware": plan["firmware"],
             "commands": plan["commands"], "inverse": plan["inverse"],
             "before": plan["predicted"]["before"], "after": plan["predicted"]["after"]}
    eos = plugin_host.family_layer("eos", "adapter.family_eos_state")
    junos = plugin_host.family_layer("junos", "adapter.family_junos_state")
    junos.bind_profile(plan, bound)
    cisco.bind_members(plan, bound)
    ruckus.bind_digest(plan, bound)
    cisco.bind_batch_step(plan, bound)
    if cisco.binds_object(plan) or extreme.binds_object(plan) or eos.binds_object(plan):
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
    cisco.bind_profile(plan, bound)
    eos.bind_maintenance(plan, bound)
    if plan["op"] in ("clear", "save", "failover", "reboot", "execute"):
        bound.update(table=plan["table"], op=plan["op"], snapshot_sha256=plan["snapshot_sha256"])
        if junos.is_reboot(plan):
            junos.bind_reboot(plan, bound)
        elif cisco.is_refresh(plan):
            cisco.bind_refresh(plan, bound)
        elif cisco.is_capture(plan):
            cisco.bind_capture(plan, bound)
        elif plan["table"] == "port-counters" and not junos.is_own(plan):
            # Active counters can advance between preview and apply. The target, link state and configuration bind.
            volatile = cisco.volatile_counters(plan)
            bound["before"] = {key: value for key, value in bound["before"].items() if key not in volatile}
        elif cisco.is_ios_clear(plan):
            cisco.bind_ios_clear(plan, bound)
        stabilize = cisco.stable_rows(plan) or eos.stable_rows(plan)
        if stabilize is not None:
            bound["before"], bound["after"] = stabilize(bound["before"]), stabilize(bound["after"])
        elif junos.is_own(plan):
            junos.bind_stable(plan, bound)
    if plan["op"] == "save":
        bound["request_sha256"] = plan["request_sha256"]
        extreme.bind_save(plan, bound)
    cisco.bind_exec_action(plan, bound)
    extreme.bind_secrets(plan, bound, rest_field=EXOS_AAA_REST)
    if "oneshot" in plan:
        bound.update(oneshot=plan["oneshot"], table=plan["table"], key=plan["key"], op=plan["op"])
    extreme.bind_policy_file(plan, bound)
    # Fields bound as they are. A change in the effective security modes between preview and apply changes the digest.
    for name in ("cycle_state", "acl_attachment_links", "link_before", "lag_members", "state_schema",
                 "endpoint_impact", "port_impact", "cycle_action", SECURITY_MODES):
        if name in plan:
            bound[name] = plan[name]
    extreme.bind_save_mode(plan, bound, mode_field=EXOS_SAVE_MODE)
    if "secret_operation" in plan:
        # the kind, the vault references and the tags of their values (a vault entry changed between
        # the preview and the apply changes the plan_sha256), the identity of a removal and its attempt (request_id)
        bound.update(table=plan["table"], key=plan["key"], op=plan["op"], rest_sha256=plan["rest_sha256"],
                     secret_operation=plan["secret_operation"])
        for name in ("secret_refs", "secret_tags", "secret_identity", "undo_of"):
            if name in plan:
                bound[name] = plan[name]
        if plan["secret_operation"] == SECRET_REMOVE:
            bound["request_id"] = plan["request_id"]
            cisco.bind_removal(plan, bound)
    if "snapshot_input" in plan:
        bound["snapshot_input"] = plan["snapshot_input"]
        # The Ruckus listing has no secret tags. Other marked plans bind even a missing digest as None.
        if plan["platform"] not in ruckus.PLATFORMS:
            bound["secret_digest"] = plan.get("secret_digest")
    status = (plan.get("firmware_support") or {}).get("status", tested.TESTED)
    if status != tested.TESTED:
        bound["firmware_support"] = status
    return _digest(bound)
