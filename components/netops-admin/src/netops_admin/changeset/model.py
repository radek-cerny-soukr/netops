"""Changeset inputs, approval digests and the inverse planning check."""
from __future__ import annotations

import json
import re

from netops_admin import engine, execute, fortiadc, fortiadc_certificate_import, fortios_tables, ios, junos, prediction
from netops_core import tested
from netops_admin.changeset import (
    DOCUMENT_FIELDS, ID_PATTERN, MAX_FILE_BYTES, MAX_STEPS, MIN_STEPS, STEP_SHARED_FIELDS,
    STEP_UNSUPPORTED_KINDS, STEP_UNSUPPORTED_OPS, step_request_id,
)
from netops_admin.errors import Rejected
from netops_admin.profiles import SECRET_REF, load_profiles
from netops_admin.request import BATCH, DEVICE, MAX_REASON, MAX_USER_REQUEST, REQUEST_FIELDS, ProfileBatch, parse_request
from netops_admin.state import CHANGE_NAME, _number

CHILD_REASON = "Changeset operation"
CHILD_USER_REQUEST = "Execute one approved changeset step"


def refuse(code, reason, **detail):
    return Rejected([reason], reason_codes=[code], reason_details=[dict(code=code, **detail)] if detail else [])


def identifier(value):
    if not matches(ID_PATTERN, value):
        raise refuse("changeset_input_invalid", "Use a changeset ID of 5 to 60 letters, digits, dots, underscores or hyphens")
    return value


def reason_text(value):
    if not text(value, MAX_REASON):
        raise refuse("changeset_input_invalid", "A nonempty reason of at most 500 characters is required")
    return value


def text(value, size):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= size


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def sha(value):
    return matches(execute.PLAN_SHA256, value)


def raw_document(document):
    try:
        if (not isinstance(document, dict) or set(document) != set(DOCUMENT_FIELDS)
                or len(json.dumps(document, ensure_ascii=False, separators=(",", ":"),
                                  allow_nan=False).encode("utf-8")) > MAX_FILE_BYTES):
            raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise refuse("changeset_input_invalid", "Supply the four changeset fields in at most 64 KiB of JSON") from None
    identifier(document["changeset_id"])
    reason_text(document["reason"])
    if not text(document["user_request"], MAX_USER_REQUEST):
        raise refuse("changeset_input_invalid", "A nonempty user_request of at most 4000 characters is required")
    if not isinstance(document["steps"], list) or not MIN_STEPS <= len(document["steps"]) <= MAX_STEPS:
        raise refuse("changeset_input_invalid", "Supply 2 to 8 steps")
    return document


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
    if body["op"] == "reboot" or body["table"] == "system-reboot":
        raise refuse("changeset_step_unsupported", "Junos reboot requires a standalone operation", index=index)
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
        registered = fortios_tables.hooks(item.table) if device.platform == "fortios" else None
        _, action = _cycle(runtime, {"device": device.name, "table": item.table})
        writes_secret = profile and any(
            attr.type == SECRET_REF and name in item.changes for name, attr in profile.attributes.items())
        secret_object = registered and registered.secret_attrs and item.op in ("create", "delete")
        if (item.op in STEP_UNSUPPORTED_OPS or item.table in STEP_UNSUPPORTED_KINDS or action is not None
                or (profile and profile.action is not None) or writes_secret or secret_object
                or (device.platform == "fortiadc" and item.table in (fortiadc.CERT_MEMBER, fortiadc_certificate_import.KIND))):
            raise refuse("changeset_step_unsupported", "This operation cannot be a changeset step", index=at)
        running_only = ((device.platform == "exos" and item.table in execute.exec_exos.RUNNING_ONLY)
                        or (device.platform == "iosxe" and item.table in engine.ios.ios_services.TABLES))
        if (registered is not None and registered.changeset_step is False) or running_only:
            raise refuse("changeset_step_not_returnable", "This table has no supported persistent return", index=at)


def inverse(device, request, plan, before_text):
    original = {"change_id": "0" * 32, "device": device.name, "kind": "change", "status": "finished",
                "result": "confirmed", "plan": plan}
    if device.platform == "ruckus" and engine.ruckus.writes_passphrase(plan):
        raise Rejected(["a WLAN passphrase cannot be returned"])
    opposite, _ = execute.undo_request(original, "Validate changeset inverse")
    original_steps = plan.get("batch_steps", [plan])
    manual_policy_uuid = all("policy_uuid_generated" not in step for step in original_steps)
    if isinstance(request, ProfileBatch):
        batch, predicted = engine.build_batch(
            device.platform, before_text.encode("utf-8"), request, plan["firmware"], device.protected,
            device=device.name, manual_policy_uuid=manual_policy_uuid)
        if engine.SECURITY_MODES in plan:
            # the approved plan binds the admin_gate mode of its preview (execute.gate_plan); the rebuilt one too
            batch = dict(batch, **{engine.SECURITY_MODES: plan[engine.SECURITY_MODES]})
            batch["plan_sha256"] = engine.plan_digest(batch)
        if batch["plan_sha256"] != plan["plan_sha256"]:
            raise Rejected(["the original batch prediction did not match"])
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
            raise Rejected(["the inverse would not restore the original object state"])
        commands_fit = [returned]
    return commands_fit


def check_trunk_addition(plan, snapshot_text):
    """A create-and-attach batch must preserve the explicit trunk baseline and native VLAN."""
    steps = plan.get("batch_steps", ())
    platform = plan["platform"]
    if platform not in (*ios.PLATFORMS, "eos", "junos") or len(steps) < 2:
        return
    *vlans, port = steps
    if ((port["table"], port["op"]) != ("vlan-membership", "update")
            or any((vlan["table"], vlan["op"]) != ("vlan", "create") for vlan in vlans)):
        return
    before, after = port["predicted"]["before"], port["predicted"]["after"]
    before_native, after_native = before.get("native-vlan"), after.get("native-vlan")
    new_ids = {str(vlan["key"]) for vlan in vlans}
    if platform == "junos":
        new = {vlan["predicted"]["after"]["name"] for vlan in vlans}
        desired = set(after.get("trunk-vlans", "").split())
    else:
        new = {int(vid) for vid in new_ids}
        requested = after.get("allowed-vlans", "all" if after.get("mode") == "trunk" else "none")
        desired = ios.vlan_numbers(requested)
    if new.isdisjoint(desired) and str(after_native) not in new_ids:
        return
    if platform == "junos":
        previous = set(before.get("trunk-vlans", "").split())
        snapshot = junos.load(snapshot_text, plan["firmware"])
        _, owners, unsupported = snapshot.owners(port["table"], port["key"])
        explicit = not unsupported and "members" in owners and all(source.kind == "interface" for source in owners.values())
    else:
        allowed = before.get("allowed-vlans", "all")
        explicit = allowed not in ("all", "none") and requested != "all"
        previous = ios.vlan_numbers(allowed)
    if (before.get("mode") != "trunk" or not explicit or not previous or previous != desired - new
            or before_native != after_native):
        raise refuse("action_unsupported", "The trunk addition must preserve the explicit VLAN list baseline and native VLAN",
                     key=port["key"], table=port["table"])


def input_metadata(document, requests, *, legacy=False):
    order = [[i, request.device, request.fingerprint()] for i, request in enumerate(requests, 1)]
    if legacy:  # Compare an already executed legacy record without creating another legacy record.
        return dict(order=order, reason_sha256=engine._digest(document["reason"]),
                    user_request_sha256=engine._digest(document["user_request"]),
                    reason_characters=len(document["reason"]), user_request_characters=len(document["user_request"]))
    return {"order": order}


def preview_digest(changeset_id, metadata, steps):
    legacy = "reason_sha256" in metadata
    return engine._digest({
        "version": 1 if legacy else 2, "changeset_id": changeset_id,
        **({field: metadata[field] for field in ("reason_sha256", "user_request_sha256")} if legacy else {}),
        "steps": [[step[name] for name in ("index", "device", "pin", "platform", "firmware",
                                          "firmware_support_status", "request_sha256", "plan_sha256")]
                  for step in steps],
    })


def undo_digest(changeset_id, steps, manual, *, legacy_reason=None):
    return engine._digest({
        "version": 1 if legacy_reason is not None else 2, "changeset_id": changeset_id,
        **({"reason_sha256": legacy_reason} if legacy_reason is not None else {}),
        "steps": [[step[name] for name in ("index", "undo_of", "device", "pin", "undo_request_sha256", "plan_sha256")]
                  for step in steps],
        "manual_steps": [[item.get(name) for name in ("index", "change_id", "status", "result", "code")]
                         for item in manual],
    })


def difference(old, new):
    before, after = old["order"], new["order"]
    if before != after and sorted(row[1:] for row in before) == sorted(row[1:] for row in after):
        return "order"
    for left, right in zip(before, after):
        if left != right:
            return right[0]
    if len(before) != len(after):
        return min(len(before), len(after)) + 1
    for index, (left, right) in enumerate(zip(old["plan_sha256"], new["plan_sha256"]), 1):
        if left != right:
            return index
    return "undetermined"


def _metadata(value):
    if not isinstance(value, dict):
        return False
    if "reason_sha256" in value and (
            not sha(value.get("reason_sha256")) or not sha(value.get("user_request_sha256"))
            or type(value.get("reason_characters")) is not int or type(value.get("user_request_characters")) is not int):
        return False
    return (isinstance(value.get("order"), list)
            and all(isinstance(row, list) and len(row) == 3 and row[0] == i and matches(DEVICE, row[1]) and sha(row[2])
                    for i, row in enumerate(value["order"], 1))
            and MIN_STEPS <= len(value["order"]) <= MAX_STEPS)


def _step(value, *, undo=False):
    if not isinstance(value, dict):
        return False
    return (type(value.get("index")) is int and 1 <= value["index"] <= MAX_STEPS
            and matches(DEVICE, value.get("device")) and text(value.get("pin"), 200)
            and text(value.get("request_id"), 64) and sha(value.get("plan_sha256"))
            and sha(value.get("undo_request_sha256" if undo else "request_sha256"))
            and isinstance(value.get("platform"), str) and value["platform"] in engine.ADAPTERS
            and (matches(CHANGE_NAME, value.get("undo_of"))
                 and value["request_id"] == "undo-" + value["undo_of"] if undo else
                 text(value.get("firmware"), 200) and value.get("firmware_support_status") in tested.STATUSES))


def _steps(value, *, undo=False):
    return (isinstance(value, list) and (1 if undo else MIN_STEPS) <= len(value) <= MAX_STEPS
            and all(_step(step, undo=undo) for step in value)
            and [step["index"] for step in value] == sorted({step["index"] for step in value}, reverse=undo)
            and len({step["pin"] for step in value}) == len(value))


def _manual(value):
    return (isinstance(value, list) and len(value) <= MAX_STEPS
            and all(isinstance(item, dict) and type(item.get("index")) is int
                    and 1 <= item["index"] <= MAX_STEPS and isinstance(item.get("code"), str)
                    and matches(DEVICE, item.get("device"))
                    and (item.get("change_id") is None or matches(CHANGE_NAME, item["change_id"]))
                    and text(item.get("status"), 32) and (item.get("result") is None or text(item["result"], 32))
                    for item in value))


RUN = re.compile(r"[0-9a-f]{16}")


def _progress(steps, changeset_id, run, *, undo=False):
    return _steps(steps, undo=undo) and all(
        item.get("state") in ("not-run", "started", "confirmed", "reverted", "stopped", "unverified")
        and ("owner" not in item or item["owner"] == "%s/%s/%02d" % (changeset_id, run, item["index"]))
        and (item.get("change_id") is None or matches(CHANGE_NAME, item["change_id"]))
        and (item.get("foreign_change_id") is None or matches(CHANGE_NAME, item["foreign_change_id"]))
        and ("owner" in item or item["state"] == "not-run" or item.get("no_operation") is True)
        for item in steps)


def _apply_binding(value, changeset_id):
    metadata, steps = value.get("input"), value.get("steps")
    return (_metadata(metadata) and _steps(steps)
            and metadata["order"] == [[step["index"], step["device"], step["request_sha256"]] for step in steps]
            and all(step["request_id"] == step_request_id(changeset_id, step["index"]) for step in steps)
            and value.get("changeset_sha256") == preview_digest(changeset_id, metadata, steps))


def valid_state(kind, value, changeset_id):
    if kind == "tickets":
        generation = value.get("generation")
        return (value.get("kind") in ("apply", "undo") and sha(value.get("sha256"))
                and matches(CHANGE_NAME, value.get("server_instance")) and _number(value.get("issued_at"))
                and isinstance(generation, dict) and MIN_STEPS <= len(generation) <= MAX_STEPS
                and all(matches(DEVICE, name) and sha(digest) for name, digest in generation.items()))
    if value.get("changeset_id") != changeset_id or value.get("version") != 1:
        return False
    if kind == "previews":
        history = value.get("history")
        current = value.get("current")
        return (isinstance(history, list) and len(history) <= 4 and all(
            _metadata(item) and sha(item.get("changeset_sha256")) and isinstance(item.get("plan_sha256"), list)
            and len(item["plan_sha256"]) == len(item["order"]) and all(map(sha, item["plan_sha256"])) for item in history)
            and (current is None or isinstance(current, dict) and _apply_binding(current, changeset_id)))
    if kind == "undo-previews":
        reason = value.get("reason_sha256")
        return (("reason_sha256" not in value or sha(reason)) and _steps(value.get("steps"), undo=True)
                and _manual(value.get("manual_steps")) and value.get("changeset_undo_sha256") == undo_digest(
                    changeset_id, value["steps"], value["manual_steps"], legacy_reason=reason))
    runs = value.get("undo_runs")
    return (kind == "records" and _apply_binding(value, changeset_id)
            and matches(RUN, value.get("run")) and value.get("status") in ("running", "interrupted", "finished")
            and _progress(value.get("steps"), changeset_id, value["run"])
            and isinstance(runs, list) and all(
                isinstance(item, dict) and matches(RUN, item.get("run"))
                and item.get("status") in ("running", "interrupted", "finished")
                and sha(item.get("changeset_undo_sha256"))
                and ("reason_sha256" not in item or sha(item["reason_sha256"]))
                and _manual(item.get("manual_steps")) and _progress(item.get("steps"), changeset_id, item["run"], undo=True)
                for item in runs))
