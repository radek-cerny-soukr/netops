"""Changeset inputs, approval digests and the inverse planning check."""
from __future__ import annotations

import json

from netops_admin import engine, execute, family_ruckus, plugin_host, prediction
from netops_core import registry
from netops_core.api import Family
from netops_core import changeset as core
from netops_core.changeset import difference, input_metadata, matches, preview_digest, sha, step_request_id, text, undo_digest
from netops_admin.changeset import STEP_SHARED_FIELDS, STEP_UNSUPPORTED_KINDS, STEP_UNSUPPORTED_OPS
from netops_admin.errors import DEVICE_STATE_CHANGED, OUTSIDE_PROFILE, Rejected
from netops_admin.profiles import SECRET_REF, load_profiles
from netops_admin.request import BATCH, DEVICE, REQUEST_FIELDS, ProfileBatch, parse_request

CHILD_REASON = "Changeset operation"
CHILD_USER_REQUEST = "Execute one approved changeset step"


def refuse(code, reason, **detail):
    return plugin_host.to_role(core.refuse(code, reason, **detail))


def identifier(value):
    with plugin_host.converting():
        return core.identifier(value)


def reason_text(value):
    with plugin_host.converting():
        return core.reason_text(value)


def raw_document(document):
    with plugin_host.converting():
        return core.raw_document(document)


def step_input(document, index, body, *, legacy=False):
    shared = ({"reason": document["reason"], "user_request": document["user_request"]} if legacy else
              {"reason": CHILD_REASON, "user_request": CHILD_USER_REQUEST})
    shared["request_id"] = step_request_id(document["changeset_id"], index)
    if not isinstance(body, dict) or not matches(DEVICE, body.get("device")):
        raise refuse("changeset_input_invalid", "Each step must name an inventory device", index=index)
    if "operations" in body:
        if set(body) <= {"device", "operations"}:
            try:
                parse_request(json.dumps(body | shared).encode("utf-8"))
            except Rejected:
                raise refuse("changeset_input_invalid", "Invalid schema request in this step", index=index) from None
            raise refuse("changeset_step_unsupported", "Schema operations cannot be steps", index=index)
        raise refuse("changeset_input_invalid", "Invalid fields in this step", index=index)
    if not {"device", "table", "op", "key", "changes"} <= set(body) <= REQUEST_FIELDS.difference(STEP_SHARED_FIELDS):
        raise refuse("changeset_input_invalid", "Invalid fields in this step", index=index)
    plugin_host.family_layer("junos", "adapter.acli").changeset_model__step_input(body, index)
    if body["op"] in STEP_UNSUPPORTED_OPS:
        raise refuse("changeset_step_unsupported", "An operational request cannot be a changeset step", index=index)
    if body["table"] == BATCH and isinstance(body["changes"], list):
        # The ordinary batch parser rejects operational requests before it can report the indexed exclusion.
        for nested, item in enumerate(body["changes"], 1):
            if isinstance(item, dict) and item.get("op") in STEP_UNSUPPORTED_OPS:
                raise refuse("changeset_step_unsupported", "An operational request cannot be a batch item",
                             index="%d.%d" % (index, nested))
    try:
        return parse_request(json.dumps(body | shared, ensure_ascii=False).encode("utf-8"))
    except Rejected:
        raise refuse("changeset_input_invalid", "This step does not have the shape of an Admin profile request",
                     index=index) from None


def eligibility(runtime, device, request, index):
    # Use the cycle dispatch of Admin MCP to find the one-shot actions that a changeset excludes.
    from netops_admin.mcp_server import _cycle

    if device.platform == "fabric_engine":
        raise refuse("changeset_step_not_returnable",
                     "Fabric Engine requires standalone safeguard and persistence approvals", index=index)

    batch = isinstance(request, ProfileBatch)
    for i, item in enumerate(request.changes if batch else (request,), 1):
        at = "%d.%d" % (index, i) if batch else index
        profile = load_profiles().get((device.platform, item.table))
        _, action = _cycle(runtime, {"device": device.name, "table": item.table})
        writes_secret = profile and any(
            attr.type == SECRET_REF and name in item.changes for name, attr in profile.attributes.items())
        if (item.op in STEP_UNSUPPORTED_OPS or item.table in STEP_UNSUPPORTED_KINDS or action is not None
                or (profile and profile.action is not None) or writes_secret):
            raise refuse("changeset_step_unsupported", "This operation cannot be a changeset step", index=at)
        if device.platform in ("fortios", "fortiadc"):
            plugin_host.exports("changeset", device.platform).eligibility(device.platform, item.table, item.op, at)
        running_only = ((device.platform == "exos" and item.table in execute._adapters()[device.platform].RUNNING_ONLY)
                        or registry.layer(Family.CISCO, "adapter.acli").changeset_model__eligibility(device, item))
        if running_only:
            raise refuse("changeset_step_not_returnable", "This table has no supported persistent return", index=at)


def inverse(device, request, plan, before_text):
    original = {"change_id": "0" * 32, "device": device.name, "kind": "change", "status": "finished",
                "result": "confirmed", "plan": plan}
    if device.platform == "ruckus" and family_ruckus.planning().writes_passphrase(plan):
        raise Rejected(["a WLAN passphrase cannot be returned"], reason_codes=[OUTSIDE_PROFILE])
    opposite, _ = execute.undo_request(original, "Validate changeset inverse")
    manual_policy_uuid = (device.platform != "fortios"
                          or plugin_host.exports("changeset").inverse_manual_policy_uuid(plan))
    if isinstance(request, ProfileBatch):
        batch, predicted = engine.build_batch(
            device.platform, before_text.encode("utf-8"), request, plan["firmware"], device.protected,
            device=device.name, manual_policy_uuid=manual_policy_uuid)
        if engine.SECURITY_MODES in plan:
            # the approved plan binds the admin_gate mode of its preview (execute.gate_plan); the rebuilt one too
            batch = dict(batch, **{engine.SECURITY_MODES: plan[engine.SECURITY_MODES]})
            batch["plan_sha256"] = engine.plan_digest(batch)
        if batch["plan_sha256"] != plan["plan_sha256"]:
            raise Rejected(["the original batch prediction did not match"], reason_codes=[DEVICE_STATE_CHANGED])
        returned, _ = engine.build_batch(
            device.platform, predicted.encode("utf-8"), opposite, plan["firmware"], device.protected,
            device=device.name, undo_plan=plan, manual_policy_uuid=manual_policy_uuid)
        commands_fit = returned["batch_steps"] if device.platform == "fortios" else [returned]
    else:
        predicted = prediction.snapshot_after(before_text, plan)
        returned = engine.build_plan(
            device.platform, predicted.encode("utf-8"), opposite, plan["firmware"], device.protected,
            ports=plan.get("ports"), undo=True, device=device.name, undo_plan=plan, manual_policy_uuid=manual_policy_uuid,
            vdom=plan.get("vdom"))
        if returned["predicted"]["after"] != plan["predicted"]["before"]:
            raise Rejected(["the inverse would not restore the original object state"],
                           reason_codes=[OUTSIDE_PROFILE])
        commands_fit = [returned]
    return commands_fit


def check_trunk_addition(plan, snapshot_text):
    """A create-and-attach batch must preserve the explicit trunk baseline and native VLAN."""
    steps = plan.get("batch_steps", ())
    platform = plan["platform"]
    eos = plugin_host.family_layer("eos", "adapter.acli")
    junos = plugin_host.family_layer("junos", "adapter.acli")
    cs = registry.layer(Family.CISCO, "adapter.acli")
    if platform not in (*cs.trunk_platforms(), eos.TRUNK_PLATFORM, junos.TRUNK_PLATFORM) or len(steps) < 2:
        return
    *vlans, port = steps
    if ((port["table"], port["op"]) != ("vlan-membership", "update")
            or any((vlan["table"], vlan["op"]) != ("vlan", "create") for vlan in vlans)):
        return
    before, after = port["predicted"]["before"], port["predicted"]["after"]
    before_native, after_native = before.get("native-vlan"), after.get("native-vlan")
    new_ids = {str(vlan["key"]) for vlan in vlans}

    def unrelated(new, desired):
        return new.isdisjoint(desired) and str(after_native) not in new_ids

    if cs.handles_trunk(platform):
        from netops_admin.switch_values import vlan_numbers

        with plugin_host.converting():
            baseline = cs.changeset_model__check_trunk_addition(
                new_ids, after, before, vlan_numbers=plugin_host._service(vlan_numbers), unrelated=unrelated)
    elif platform == junos.TRUNK_PLATFORM:
        baseline = junos.changeset_model__check_trunk_addition(
            vlans, after, before, plan, port, snapshot_text, unrelated=unrelated)
    else:
        from netops_admin.switch_values import vlan_numbers

        baseline = eos.changeset_model__check_trunk_addition(
            new_ids, after, before, vlan_numbers=plugin_host._service(vlan_numbers), unrelated=unrelated)
    if baseline is None:
        return
    new, desired, previous, explicit = baseline
    if (before.get("mode") != "trunk" or not explicit or not previous or previous != desired - new
            or before_native != after_native):
        raise refuse("action_unsupported", "The trunk addition must preserve the explicit VLAN list baseline and native VLAN",
                     key=port["key"], table=port["table"])


def valid_state(kind, value, changeset_id):
    return core.valid_state(kind, value, changeset_id, platforms=engine._adapters())
