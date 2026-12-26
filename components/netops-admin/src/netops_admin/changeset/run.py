"""Ordered execution and operator-directed return of approved changesets."""
from __future__ import annotations

from copy import deepcopy
import re
import secrets

from netops_admin import audit, blocking, execute, readiness
from netops_admin.changeset import ID_PATTERN, ORDER_NOTE, UNDO_REQUEST_ID, step_request_id
from netops_admin.changeset import model
from netops_admin.changeset.journal import Journal
from netops_admin.errors import BudgetExhausted, OUTSIDE_PROFILE, Rejected
from netops_admin.request import ProfileBatch
from netops_admin.state import CHANGE_NAME, OPERATION_STATUSES

CODE = re.compile(r"[a-z][a-z0-9_]{0,79}")
# not-configured is the record of an earlier version without a notification channel
GOOD_NOTIFICATION = ("sent", "not-required", "not-configured")
NO_UNDO = "There are no verified changeset steps to return"
STATE_ERROR = "The changeset state or audit could not be verified"
PREVIEW_REQUIRED = "Preview this changeset before approving its hash"
TARGET_CHANGED = "The inventory device or its pinned host key differs from the preview"


def _codes(values):
    return list(dict.fromkeys(value for value in values if model.matches(CODE, value))) or ["unspecified_refusal"]


def _details(items):
    # Never persist request text, snapshot fragments or transport diagnostics.
    return [{key: value for key, value in item.items()
             if (key == "code" and model.matches(CODE, value))
             or (key in ("expected", "actual") and model.sha(value))
             or (key == "change_id" and model.matches(CHANGE_NAME, value))
             or (key == "budget" and value in ("rejected_hour", "journal_records", "device_hour", "global_day"))}
            for item in items if isinstance(item, dict) and model.matches(CODE, item.get("code"))]


def _error(error):
    if isinstance(error, Rejected):
        return _codes(error.reason_codes), _details(error.reason_details)
    return ["state_unreadable"], []


def _result_error(codes, details=()):
    return {"result": "rejected", "reason_codes": codes, "reason_details": list(details)}


def _changed(expected, actual, difference="undetermined"):
    return model.refuse("changeset_plan_changed", "Approve a fresh preview of this changeset",
                        expected=expected if model.sha(expected) else None, actual=actual,
                        first_different_step=difference)


def _journal(runtime, document):
    return Journal(runtime, model.identifier(document.get("changeset_id") if isinstance(document, dict) else None))


def _requests(runtime, document):
    model.raw_document(document)
    devices, requests, pins = [], [], set()
    for index, body in enumerate(document["steps"], 1):
        request = model.step_input(document, index, body)
        device = runtime.config.devices.get(request.device)
        if device is None:
            raise model.refuse("changeset_target_changed", TARGET_CHANGED, index=index)
        if device.host_key_fingerprint in pins:
            raise model.refuse("changeset_input_invalid", "A pinned device may appear only once", index=index)
        pins.add(device.host_key_fingerprint)
        devices.append(device)
        requests.append(request)
    return devices, requests


def _target(runtime, step):
    device = runtime.config.devices.get(step["device"])
    if (device is None or device.host_key_fingerprint != step["pin"]
            or (step.get("platform") is not None and device.platform != step["platform"])):
        raise model.refuse("changeset_target_changed", TARGET_CHANGED, index=step["index"])
    return device


def _doctor(runtime, devices):
    return [{"index": index, "device": device.name, "local_ready": report["local_ready"], "checks": [
        {"check": check["check"], "status": check["status"],
         "reason_codes": _codes(check.get("reason_codes") or [])}
        for check in report["checks"] if check["status"] not in readiness.ADVISORY]}
        for index, device in enumerate(devices, 1) for report in [readiness.doctor(runtime, device.name, local=True)]]


def _budget(runtime, devices, weights):
    # Project the same records the ordinary admission checks would count. No quota is reserved.
    projected = runtime.store.records()
    now = runtime.store.budget_now()
    summary = {"budget_changes": sum(weights), "undo_budget_changes": sum(weights),
               "journal_records": len(weights), "undo_journal_records": len(weights), "reason_codes": []}
    for phase in ("apply", "undo"):
        for device, weight in zip(devices, weights):
            try:
                execute._budgets(runtime, device, weight, records=projected)
            except BudgetExhausted as error:
                summary["reason_codes"] = ["budget_exhausted" if phase == "apply" else "undo_capacity_low"]
                summary["reason_details"] = _details(error.reason_details)
                return summary
            projected.append({"device": device.name, "status": "running", "budget_at_epoch": now,
                              "budget_changes": weight})
    return summary


def _planned_step(runtime, index, device, request):
    step = {"index": index, "request_id": request.request_id, "device": device.name}
    prepared = []
    try:
        answer, _ = execute._preview(runtime, device.name, request, changeset=True,
                                     plan_out=lambda plan, text: prepared.append((plan, text)))
    except Exception as error:
        codes, details = _error(error)
        return step | _result_error(codes, details), None
    if answer["result"] == "known-request":
        return step | _result_error(["request_id_reused"], [{"code": "request_id_reused", "change_id": answer["change_id"]}]), None
    if answer["result"] != "ready":
        return step | _result_error(_codes(answer["reason_codes"]), _details(answer["reason_details"])), None
    plan, before_text = prepared[0]
    try:
        model.check_trunk_addition(plan, before_text)
    except Rejected as error:
        return step | _result_error(error.reason_codes, error.reason_details) | {"reasons": error.reasons}, None
    try:
        inverse = model.inverse(device, request, plan, before_text)
        limit = runtime.config.limits["plan_commands"]
        if any(len(part[field]) > limit for part in inverse for field in ("commands", "inverse")):
            raise Rejected(["the inverse exceeds the plan size limit"], reason_codes=[OUTSIDE_PROFILE])
    except (Rejected, ValueError, KeyError, AttributeError, TypeError):
        return step | _result_error(["changeset_step_not_returnable"]), None
    binding = dict(step, pin=device.host_key_fingerprint, platform=plan["platform"], firmware=plan["firmware"],
                   firmware_support_status=plan["firmware_support"]["status"], request_sha256=request.fingerprint(),
                   plan_sha256=plan["plan_sha256"])
    return answer | step, binding


def _audit_preview(journal, kind, response):
    allowed = ("index", "device", "request_id", "plan_sha256", "result")
    journal.runtime.audit.check_writable()
    journal.runtime.audit.event(
        "changeset-preview", changeset_id=journal.id, phase=kind, result=response["result"],
        sha256=response.get("changeset_sha256", response.get("changeset_undo_sha256")),
        steps=[{name: step[name] for name in allowed if name in step} for step in response["steps"]],
        manual_steps=[{"index": step["index"], "code": step["code"]} for step in response.get("manual_steps", [])])


def preview(runtime, document, *, issue):
    journal = _journal(runtime, document)
    with journal.lock():
        journal.take_ticket()
        if journal.read("records") is not None:
            raise model.refuse("changeset_id_reused", "This changeset ID was already used")
        previous = journal.read("previews") or {"version": 1, "changeset_id": journal.id, "history": []}
        if previous.get("current") is not None:
            journal.write("previews", dict(previous, current=None))
        response = {"result": "rejected", "not_atomic": True, "order_note": ORDER_NOTE,
                    "steps": [], "doctor_local": [], "budget": {}}
        try:
            devices, requests = _requests(runtime, document)
            metadata = model.input_metadata(document, requests)
            response["doctor_local"] = _doctor(runtime, devices)
            unready = [row for row in response["doctor_local"] if not row["local_ready"]]
            if unready:
                response["steps"] = [{"index": row["index"], "device": row["device"],
                                      "request_id": step_request_id(journal.id, row["index"]),
                                      "result": "rejected",
                                      "reason_codes": _codes([code for check in row["checks"]
                                                               for code in check["reason_codes"]])}
                                     for row in unready]
            else:
                for index, (device, request) in enumerate(zip(devices, requests), 1):
                    model.eligibility(runtime, device, request, index)
                bindings = []
                for index, (device, request) in enumerate(zip(devices, requests), 1):
                    answer, binding = _planned_step(runtime, index, device, request)
                    response["steps"].append(answer)
                    if binding is None:
                        response.update(_result_error(answer["reason_codes"]))
                        break
                    bindings.append(binding)
                if len(bindings) == len(requests):
                    weights = [len(request.changes) if isinstance(request, ProfileBatch) else 1 for request in requests]
                    response["budget"] = _budget(runtime, devices, weights)
                    codes = response["budget"]["reason_codes"]
                    if not codes:
                        response.update(result="ready", changeset_sha256=model.preview_digest(journal.id, metadata, bindings))
                    else:
                        response.update(_result_error(codes, response["budget"]["reason_details"]))
        except Rejected as error:
            codes = _codes(error.reason_codes)
            indexed = [item["index"] for item in error.reason_details if "index" in item]
            response.update(_result_error(codes, [{"code": codes[0], "index": index} for index in indexed]))
            response["steps"] = [dict(_result_error(codes), index=index) for index in indexed]
        if response["result"] == "rejected" and "reason_codes" not in response:
            response["reason_codes"] = _codes([code for step in response["steps"] for code in step["reason_codes"]])
        try:
            _audit_preview(journal, "apply", response)
        except Exception:
            raise model.refuse("state_unreadable", STATE_ERROR) from None
        if response["result"] == "ready":
            digest = response["changeset_sha256"]
            history = dict(metadata, changeset_sha256=digest, plan_sha256=[step["plan_sha256"] for step in bindings])
            current = {"input": metadata, "changeset_sha256": digest, "steps": bindings}
            recent = [item for item in previous["history"] if "reason_sha256" not in item]
            journal.write("previews", dict(previous, history=([history] + recent)[:4], current=current))
            if issue:
                journal.issue("apply", digest, bindings)
        return response


class OperationIndex:
    def __init__(self, runtime):
        self.runtime = runtime
        self.by_request = {}
        self.by_owner = {}
        for operation in runtime.store.records():
            self.by_request.setdefault(operation["request_id"], []).append(operation)
            owner = operation.get("changeset_owner")
            if isinstance(owner, str):
                self.by_owner.setdefault(owner, []).append(operation)

    def lookup(self, step):
        owner = step.get("owner")
        owned = self.by_owner.get(owner, [])
        request = step["request_id"]
        fingerprint = step.get("undo_request_sha256", step.get("request_sha256"))
        records = self.by_request.get(request, [])
        matches = [op for op in owned if op["request_id"] == request and op["device"] == step["device"]
                   and op["request_sha256"] == fingerprint
                   and (op.get("plan") or {}).get("plan_sha256") == step["plan_sha256"]]
        known = self.runtime.store.request(request)
        if len(owned) == len(matches) == len(records) == 1:
            if known is None or known["change_id"] == matches[0]["change_id"]:
                return matches[0], None
            return None, known["change_id"]
        foreign = owned or records
        if foreign:
            return None, foreign[0]["change_id"]
        if step.get("foreign_change_id") is not None:
            return None, step["foreign_change_id"]
        if known is not None and (known["request_sha256"] != fingerprint or known["device"] != step["device"]):
            return None, known["change_id"]
        return None, None


def _clean(runtime, operation, result):
    if (operation.get("status") != "finished" or operation.get("result") != result
            or operation.get("notification") not in GOOD_NOTIFICATION
            or blocking.blocks(operation.get("result"), operation.get("reason"))):
        return False
    blocked = runtime.store.blocked(operation["device"])
    return blocked is None or blocked.get("change_id") != operation["change_id"]


def _summarize(step, operation):
    step.update(change_id=operation["change_id"], operation_status=operation["status"],
                operation_result=operation.get("result"), notification=operation.get("notification"))


def _stop(step, codes, details=()):
    step["state"] = "stopped"
    step["reason_codes"] = codes
    step["reason_details"] = list(details)


def _next_action(step):
    if step.get("notification") in ("failed", "sending", "pending", "waived"):
        return "Inspect notification delivery and run admin notify-retry"
    if step.get("operation_status") == "running":
        return "Run admin recover for this device and inspect changeset status"
    if step["state"] == "unverified":
        return "Inspect this device manually and check changeset status"
    return "Inspect changeset status and preview the return of any applied steps"


def _execute_step(runtime, step, invoke):
    returned = error = None
    try:
        returned = invoke(step)
    except Exception as exc:
        error = exc
    operation, foreign = OperationIndex(runtime).lookup(step)
    if operation is not None:
        _summarize(step, operation)
    if foreign is not None:
        step["foreign_change_id"] = foreign
        _stop(step, ["changeset_step_foreign"])
    elif error is not None:
        _stop(step, *_error(error))
        if operation is None:
            if isinstance(error, Rejected):
                step["no_operation"] = True
            else:
                step["state"] = "unverified"
    elif (operation is None or not isinstance(returned, dict)
          or returned.get("change_id") != operation["change_id"]
          or returned.get("status") not in OPERATION_STATUSES):
        _stop(step, ["state_unreadable"])
        if operation is None:
            step["state"] = "unverified"
    elif _clean(runtime, returned, "confirmed") and _clean(runtime, operation, "confirmed"):
        step["state"] = "confirmed"
    else:
        outcome = returned if not _clean(runtime, returned, "confirmed") else operation
        codes = outcome.get("reason_codes") or []
        if outcome.get("notification") not in GOOD_NOTIFICATION and outcome.get("status") == "finished":
            codes = [*codes, "notification_pending"]
        _stop(step, _codes(codes), _details(outcome.get("reason_details") or []))


def _run(journal, record, progress, kind, invoke, finish):
    runtime = journal.runtime
    steps, run = progress["steps"], progress["run"]
    stopped = None
    try:
        runtime.audit.check_writable()
        runtime.audit.event("changeset-start", changeset_id=journal.id, phase=kind, run=run,
                            sha256=progress["changeset_sha256" if kind == "apply" else "changeset_undo_sha256"],
                            steps=[{"index": step["index"], "device": step["device"],
                                    "plan_sha256": step["plan_sha256"]} for step in steps])
        for step in steps:
            stopped = step
            try:
                _target(runtime, step)
            except Rejected as error:
                step["no_operation"] = True
                _stop(step, *_error(error))
            else:
                step.update(state="started", owner="%s/%s/%02d" % (journal.id, run, step["index"]),
                            started_at=audit.now_utc())
                journal.write("records", record)
                _execute_step(runtime, step, invoke)
            journal.write("records", record)
            runtime.audit.event(
                "changeset-step", changeset_id=journal.id, phase=kind, run=run, device=step["device"],
                **{name: step[name] for name in ("index", "state", "change_id", "foreign_change_id",
                                                "notification", "reason_codes", "plan_sha256") if name in step})
            if step["state"] != "confirmed":
                break
        else:
            stopped = None
        result = finish(stopped)
        runtime.audit.event("changeset-result", changeset_id=journal.id, phase=kind, run=run, result=result,
                            stopped_at=stopped["index"] if stopped else None,
                            unverified=[step["index"] for step in steps if step["state"] == "unverified"])
    except Exception:
        # Keep any owned ID already read and the durable start marker for any operation still to be reconciled.
        stopped = stopped or next((step for step in steps if step["state"] != "confirmed"), steps[-1])
        if "owner" not in stopped:
            stopped["no_operation"] = True
        _stop(stopped, ["state_unreadable"])
        result = "unknown"
    progress.update(status="finished", result=result, record_persisted=True, finished_at=audit.now_utc(),
                    stopped_at=stopped["index"] if stopped else None,
                    stop_reason=(stopped["reason_codes"][0] if stopped else None),
                    reason_codes=(stopped["reason_codes"] if stopped else []),
                    next_action=_next_action(stopped) if stopped else
                    ("Inspect manual_steps before completing the return" if result == "unknown" else None))
    try:
        journal.write("records", record)
    except Rejected:
        progress.update(result="unknown", record_persisted=False,
                        next_action="The changeset record could not be saved. Inspect changeset status and reconcile it")
    return progress


def apply(runtime, document, expected_changeset_sha256, *, ticket):
    journal = _journal(runtime, document)
    with journal.lock():
        approval = journal.take_ticket() if ticket else None
        record = journal.read("records")
        # An ID may not be reused, even if its previous target is now absent from inventory.
        model.raw_document(document)
        if record is not None:
            legacy = "reason_sha256" in record["input"]
            requests = [model.step_input(document, i, step, legacy=legacy)
                        for i, step in enumerate(document["steps"], 1)]
            if record["input"] != model.input_metadata(document, requests, legacy=legacy):
                raise model.refuse("changeset_id_reused", "This ID belongs to another changeset input")
            if expected_changeset_sha256 != record["changeset_sha256"]:
                raise _changed(expected_changeset_sha256, record["changeset_sha256"])
            return _status(runtime, record, True)
        if not model.sha(expected_changeset_sha256):
            raise _changed(expected_changeset_sha256, None)
        _, requests = _requests(runtime, document)
        metadata = model.input_metadata(document, requests)
        previews = journal.read("previews") or {}
        approved = previews.get("current")
        if approved is None:
            raise model.refuse("changeset_preview_required", PREVIEW_REQUIRED)
        expected, actual = expected_changeset_sha256, approved["changeset_sha256"]
        if expected != actual or metadata != approved["input"]:
            past = next((item for item in previews["history"] if item["changeset_sha256"] == expected), None)
            difference = "undetermined"
            if past is not None:
                current = dict(metadata, plan_sha256=[step["plan_sha256"] for step in approved["steps"]])
                difference = model.difference(past, current)
            raise _changed(expected, actual, difference)
        if ticket:
            journal.redeem(approval, "apply", actual, approved["steps"])
        record = dict(approved, changeset_id=journal.id, version=1, run=secrets.token_hex(8), status="running",
                      result="unknown", created_at=audit.now_utc(), undo_runs=[],
                      steps=[dict(step, state="not-run") for step in approved["steps"]])
        journal.create(record)

        def invoke(step):
            model.eligibility(runtime, runtime.config.devices[step["device"]], requests[step["index"] - 1], step["index"])
            return execute.apply(runtime, step["device"], requests[step["index"] - 1],
                                 expected_plan_sha256=step["plan_sha256"], changeset_owner=step["owner"])

        def finish(stopped):
            if stopped is None:
                return "confirmed"
            if stopped["index"] == 1 and (stopped.get("no_operation") or stopped.get("foreign_change_id")):
                return "rejected"
            return "unknown"

        return _run(journal, record, record, "apply", invoke, finish)


def _record(journal):
    found = journal.read("records")
    if found is None:
        raise model.refuse("changeset_not_found", "No changeset matches this ID")
    return found


def _interrupted(journal, record, interrupt=False):
    progress = [part for part in [record, *record["undo_runs"]] if part["status"] == "running"]
    if progress and not interrupt:
        raise model.refuse("changeset_running", "The changeset is recorded as running. Inspect it with undo --preview --interrupted")
    if progress:
        for part in progress:
            part.update(status="interrupted", result="unknown", interrupted_at=audit.now_utc(),
                        next_action="Recover any running device operations and review the undo preview")
        journal.write("records", record)


def _manual(step, operation, code, *, foreign=None):
    change_id = operation["change_id"] if operation else step.get("change_id")
    status = operation["status"] if operation else "unverified"
    result = operation.get("result") if operation else None
    if foreign is not None:
        change_id, status = foreign, "foreign"
    next_action = {
        "operation_unfinished": "Run admin recover on this device, then preview again",
        "notification_pending": "Inspect notification delivery and run admin notify-retry",
        "device_blocked": "Verify the state manually or with admin_unblock_preview, then follow the operator unblock procedure",
        "changeset_step_foreign": "Inspect the foreign operation with admin_status and reconcile the device manually",
        "state_unreadable": "Verify the device configuration manually before attempting any return",
    }[code]
    return {"index": step["index"], "device": step["device"], "change_id": change_id, "status": status,
            "result": result, "code": code, "next_action": next_action}


def _manual_code(operation):
    if operation["status"] == "running":
        return "operation_unfinished"
    if operation.get("notification") not in GOOD_NOTIFICATION:
        return "notification_pending"
    return "device_blocked"


def _selection(runtime, record, lookup=None):
    if lookup is None:
        lookup = OperationIndex(runtime)
    selected, manual = [], []
    attempts = {}
    for run in record["undo_runs"]:
        for step in run["steps"]:
            if "owner" in step and not step.get("no_operation"):
                attempts.setdefault(step["request_id"], []).append(step)
    for step in reversed(record["steps"]):
        if step["state"] == "not-run" or step.get("no_operation"):
            continue
        operation, foreign = lookup.lookup(step)
        if foreign is not None:
            manual.append(_manual(step, None, "changeset_step_foreign", foreign=foreign))
            continue
        if operation is None:
            # A started marker may refer to an archived operation. Absence proves nothing.
            manual.append(_manual(step, None, "state_unreadable"))
            continue
        if operation.get("result") == "rejected" or _clean(runtime, operation, "reverted"):
            continue
        if not _clean(runtime, operation, "confirmed"):
            manual.append(_manual(step, operation, _manual_code(operation)))
            continue
        request_id = "undo-" + operation["change_id"]
        previous = attempts.get(request_id, [])
        existing = lookup.by_request.get(request_id, [])
        indexed = runtime.store.request(request_id)
        own = next((found for attempt in previous for found, _ in [lookup.lookup(attempt)] if found), None)
        if own is not None:
            if not _clean(runtime, own, "confirmed"):
                manual.append(_manual(step, own, _manual_code(own)))
        elif existing or (indexed and not previous):
            foreign = existing[0]["change_id"] if existing else indexed["change_id"]
            manual.append(_manual(step, None, "changeset_step_foreign", foreign=foreign))
        elif previous:
            manual.append(_manual(step, None, "state_unreadable"))
        else:
            selected.append((step, operation))
    return selected, manual


def _return_request(operation):
    request, _ = execute.undo_request(operation, model.CHILD_REASON)
    if not UNDO_REQUEST_ID.fullmatch(request.request_id) or request.request_id != "undo-" + operation["change_id"]:
        raise model.refuse("changeset_step_not_returnable", "This operation has no ordinary undo request")
    return request


def undo_preview(runtime, changeset_id, reason, *, issue, interrupted=False):
    journal = Journal(runtime, model.identifier(changeset_id))
    with journal.lock():
        journal.take_ticket()
        journal.discard("undo-previews")
        model.reason_text(reason)
        record = _record(journal)
        _interrupted(journal, record, interrupted)
        selected, manual = _selection(runtime, record)
        response = {"result": "rejected", "steps": [], "manual_steps": manual,
                    "not_atomic": True, "order_note": ORDER_NOTE}
        bindings = []
        if not selected:
            response.update(_result_error(["undo_not_applicable"]), reasons=[NO_UNDO])
        for step, operation in selected:
            part = {"index": step["index"], "device": step["device"], "undo_of": operation["change_id"]}
            try:
                _target(runtime, step)
                request = _return_request(operation)
                answer = execute.preview_undo(runtime, operation["change_id"], model.CHILD_REASON, allow_lab=False)
            except Exception as error:
                codes, details = _error(error)
                answer = _result_error(codes, details)
            if answer["result"] != "ready":
                answer = _result_error(_codes(answer["reason_codes"]), _details(answer["reason_details"]))
                response["steps"].append(part | answer)
                response.update(answer)
                break
            response["steps"].append(part | answer)
            bindings.append(dict(part, pin=step["pin"], platform=step["platform"],
                                 request_id=request.request_id, undo_request_sha256=request.fingerprint(),
                                 plan_sha256=answer["plan_sha256"]))
        if bindings and len(bindings) == len(selected):
            digest = model.undo_digest(journal.id, bindings, manual)
            response.update(result="ready", changeset_undo_sha256=digest, incomplete=bool(manual))
        try:
            _audit_preview(journal, "undo", response)
        except Exception:
            raise model.refuse("state_unreadable", STATE_ERROR) from None
        if response["result"] == "ready":
            journal.write("undo-previews", {"version": 1, "changeset_id": journal.id,
                          "changeset_undo_sha256": digest,
                          "steps": bindings, "manual_steps": manual})
            if issue:
                journal.issue("undo", digest, record["steps"])
        return response


def _undo_selection(runtime, record, approved):
    selected, manual = _selection(runtime, record)
    expected = approved["changeset_undo_sha256"]
    if ([(step["index"], operation["change_id"]) for step, operation in selected]
            != [(step["index"], step["undo_of"]) for step in approved["steps"]]
            or manual != approved["manual_steps"]):
        raise _changed(expected, None, "selection")
    for (original, operation), step in zip(selected, approved["steps"]):
        if original["pin"] != step["pin"] or original["device"] != step["device"]:
            raise _changed(expected, None, step["index"])
        try:
            request = _return_request(operation)
        except Rejected:
            raise _changed(expected, None, step["index"]) from None
        if request.fingerprint() != step["undo_request_sha256"]:
            raise _changed(expected, None, step["index"])


def undo(runtime, changeset_id, reason, expected_changeset_undo_sha256, *, ticket):
    journal = Journal(runtime, model.identifier(changeset_id))
    with journal.lock():
        approval = journal.take_ticket() if ticket else None
        model.reason_text(reason)
        record = _record(journal)
        _interrupted(journal, record)
        if not model.sha(expected_changeset_undo_sha256):
            raise _changed(expected_changeset_undo_sha256, None)
        approved = journal.read("undo-previews")
        if approved is None:
            raise model.refuse("changeset_preview_required", PREVIEW_REQUIRED)
        expected, actual = expected_changeset_undo_sha256, approved["changeset_undo_sha256"]
        if "reason_sha256" in approved or expected != actual:
            raise _changed(expected, actual)
        _undo_selection(runtime, record, approved)
        if ticket:
            journal.redeem(approval, "undo", actual, record["steps"])
        progress = dict(approved, run=secrets.token_hex(8), status="running", result="unknown",
                        created_at=audit.now_utc(), steps=[dict(step, state="not-run") for step in approved["steps"]])
        record["undo_runs"].append(progress)
        journal.write("records", record)

        def invoke(step):
            operation = runtime.store.operation(step["undo_of"])
            request = _return_request(operation)
            if request.fingerprint() != step["undo_request_sha256"]:
                raise _changed(expected, None, step["index"])
            answer = execute.preview_undo(runtime, step["undo_of"], model.CHILD_REASON, issue=True, allow_lab=False)
            if answer["result"] != "ready":
                raise Rejected(["This step's undo preview was refused"], reason_codes=answer["reason_codes"],
                               reason_details=answer["reason_details"])
            if answer["plan_sha256"] != step["plan_sha256"]:
                raise model.refuse("plan_changed", execute.PLAN_CHANGED, expected=step["plan_sha256"],
                                   actual=answer["plan_sha256"])
            return execute.undo(runtime, step["undo_of"], model.CHILD_REASON, expected_plan_sha256=step["plan_sha256"],
                                changeset_owner=step["owner"])

        def finish(stopped):
            selected, manual = _selection(runtime, record)
            # A concurrent recovery cannot certify work outside the approved selection.
            progress["manual_steps"] = manual or approved["manual_steps"]
            if stopped is not None:
                return "revert-failed"
            return "unknown" if selected or progress["manual_steps"] else "reverted"

        return _run(journal, record, progress, "undo", invoke, finish)


def _derived(runtime, step, lookup):
    result = dict(step)
    if "owner" not in step or step.get("no_operation"):
        return result
    operation, foreign = lookup.lookup(step)
    if foreign is not None:
        result["foreign_change_id"] = foreign
        _stop(result, ["changeset_step_foreign"])
    elif operation is None:
        result["state"] = "unverified"
    else:
        _summarize(result, operation)
        if step["state"] == "started" and operation["status"] == "finished":
            result["state"] = "confirmed" if _clean(runtime, operation, "confirmed") else "stopped"
    return result


def _undo_reverted(runtime, record, undo, lookup):
    if undo["manual_steps"]:
        return False
    for step in undo["steps"]:
        if step["state"] not in ("started", "confirmed"):
            return False
        operation, foreign = lookup.lookup(step)
        if foreign is not None or operation is None or not _clean(runtime, operation, "confirmed"):
            return False
    selected, manual = _selection(runtime, record, lookup)
    return not selected and not manual


def _status(runtime, record, steps):
    look = deepcopy(record)
    if "reason_sha256" in look["input"]:
        look.pop("input")
    for item in look["undo_runs"]:
        item.pop("reason_sha256", None)
    undo = record["undo_runs"][-1] if record["undo_runs"] else None
    unfinished_undo = undo is not None and undo["status"] != "finished"
    lookup = OperationIndex(runtime) if steps or unfinished_undo else None
    if undo is None:
        look["derived_state"] = record["result"] if record["status"] == "finished" else record["status"]
    elif not unfinished_undo:
        look["derived_state"] = undo["result"]
    else:
        look["derived_state"] = "reverted" if _undo_reverted(runtime, record, undo, lookup) else undo["status"]
    if steps:
        for part in [look, *look["undo_runs"]]:
            part["steps"] = [_derived(runtime, step, lookup) for step in part["steps"]]
    else:
        look.pop("steps")
        for part in look["undo_runs"]:
            part.pop("steps")
    return look


def status(runtime, changeset_id, *, steps):
    journal = Journal(runtime, model.identifier(changeset_id))
    record = journal.read("records")
    return _status(runtime, record, steps) if record is not None else None


def listing(runtime):
    directory = runtime.store.root / "changesets" / "records"
    if directory.is_symlink() or directory.parent.is_symlink():
        raise runtime.store.unreadable(directory)
    records = [status(runtime, path.stem, steps=False) for path in sorted(directory.glob("*.json"))
               if model.matches(ID_PATTERN, path.stem)]
    return {"result": "ready", "changesets": [record for record in records if record is not None]}
