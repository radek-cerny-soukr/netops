"""Preview tickets, journal steps, closing of a record, notifications and limits.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import hashlib
import json
import re

from netops_core import api

import netops_admin
from netops_admin import plugin_host
from netops_admin.slots import RESULT_REMOVED, SECRET_KINDS
from netops_admin.blocking import blocks
from netops_admin.errors import (
    ADMIN_CONFIGURATION_INVALID, BudgetExhausted, DeviceBusy, OBJECT_MISSING, Rejected, StateUnreadable,
    VALUE_INVALID,
)
from netops_admin.execute_values import (
    DAY, FAILURE_DETAIL_LIMIT, HOUR, PREVIEW_NOT_ISSUED, UNDELIVERED,
)


def _generation(runtime, device_name: str) -> str:
    """The journal state of a device an issued preview is bound to: its operations with their status and result,
    and its block. Any operation, result or block (also one that ends where it began) makes another value."""
    operations = sorted([record["change_id"], record.get("status"), record.get("result")]
                        for record in runtime.store.records()
                        if record.get("device") == device_name or device_name in record.get("pair_devices", ()))
    document = {"operations": operations, "block": runtime.store.blocked(device_name)}
    data = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def _issue_preview(runtime, device_name: str, kind: str, subject: str, sha256: str) -> None:
    runtime.store.issue_preview(device_name, kind, {"subject": subject, "sha256": sha256,
                                                    "generation": _generation(runtime, device_name),
                                                    "issued_at": runtime.store.budget_now()})


def _redeem_preview(runtime, device_name: str, kind: str, subject: str, sha256: str, code: str, *, minimum_age=0) -> float:
    """Take the latest matching preview unless its reconnect delay has not elapsed."""
    now = runtime.store.budget_now()
    early = False

    def keep_early(ticket):
        nonlocal early
        early = (ticket["subject"] == subject and ticket["sha256"] == sha256
                 and 0 <= now - ticket["issued_at"] < minimum_age
                 and ticket["generation"] == _generation(runtime, device_name))
        return early

    if minimum_age:
        ticket = runtime.store.take_preview(device_name, kind, keep=keep_early)
        if early:
            raise Rejected(["Retry this approved preview at least %d seconds after preview to space SSH logins"
                            % minimum_age], reason_codes=[code])
    else:
        ticket = runtime.store.take_preview(device_name, kind)
    if (ticket is None or ticket["subject"] != subject or ticket["sha256"] != sha256
            or not minimum_age <= now - ticket["issued_at"] <= netops_admin.execute.PREVIEW_TICKET_SECONDS
            or ticket["generation"] != _generation(runtime, device_name)):
        preview_name = "PoE cycle preview" if kind == "poe-cycle" else f"admin_{kind}_preview"
        raise Rejected([PREVIEW_NOT_ISSUED % (preview_name, netops_admin.execute.PREVIEW_TICKET_SECONDS)], reason_codes=[code],
                       reason_details=[{"code": code, "expected": sha256}])
    return ticket["issued_at"]


def _change_failure(plan, exc) -> str:
    """The detail of a change_failed step: the error type and the lines the device accepted; on ExtremeXOS and Ruckus
    Unleashed also the answer of the device that the error names (for example "IP address ... is not configured in
    virtual router ...", 4220 live test), on one line, with the vault values already removed by the transport and every
    secret value masked by the rules of the platform (_error_detail). The answer to an Unleashed line that types a
    secret is not shown at all: a wrapped echo can hold a part of the value, which no mask of the whole value finds."""
    extreme = plugin_host.xt_layer("adapter.dispatch_extreme")
    ruckus = plugin_host.ru_layer("adapter.dispatch_ruckus")

    accepted = getattr(exc, "accepted_lines", 0)
    detail = "%s after %d lines" % (type(exc).__name__, accepted)
    platform = (plan or {}).get("platform")
    if platform not in (*extreme.ANSWER_PLATFORMS, *ruckus.ANSWER_PLATFORMS):
        return detail
    refused = plan["commands"][accepted:accepted + 1]
    if ruckus.withholds_answer(platform, refused):
        return "%s: line %d carries a secret; its answer is not shown" % (detail, accepted + 1)
    return _error_detail(plan, exc, detail)


def _error_detail(plan, exc, detail) -> str:
    """``detail`` followed by the text of an AccessError (the transport or device answer Admin names in it) on one
    line: ExtremeXOS through its dialect rules (exos_secrets.redact), Ruckus Unleashed through its secret labels
    (exec_ruckus.masked), every platform through the core redaction of the secret classes, control characters as "?",
    cut to FAILURE_DETAIL_LIMIT like a change_failed detail.
    Another exception keeps only ``detail`` (its text was not written for the journal)."""
    from netops_admin.access import AccessError
    extreme = plugin_host.family_layer("exos", "adapter.dispatch_extreme")
    ruckus = plugin_host.ru_layer("adapter.dispatch_ruckus")

    from netops.redaction import redact as core_redact

    if not isinstance(exc, AccessError):
        return detail
    answer = re.sub(r"^line (\d+) was refused by the device: ", r"line \1 refused: ", " ".join(str(exc).split()))
    platform = (plan or {}).get("platform")
    answer = ruckus.redacted_answer(platform, extreme.redacted_answer(platform, answer))
    answer = re.sub(r"[^\x20-\x7e]", "?", " ".join(str(core_redact(answer)[0]).split()))
    if not answer:
        return detail
    text = "%s: %s" % (detail, answer)
    return text if len(text) <= FAILURE_DETAIL_LIMIT else text[:FAILURE_DETAIL_LIMIT - 3] + "..."


def _step(runtime, record, name, detail=None):
    from netops_admin import audit

    record.setdefault("steps", []).append({"step": name, "at": audit.now_utc(), "detail": detail})
    runtime.store.save(record)
    runtime.audit.event("step", change_id=record["change_id"], device=record["device"], step=name, detail=detail)


def _token_revocation(runtime, adapter, record, plan, removed):
    from netops_admin.fortinet_execution import exec_fortios
    fortinet = plugin_host.family_layer("fortios", "adapter.dispatch_fortinet")

    fortinet._token_revocation(runtime, adapter, record, plan, removed, exec_fortios=exec_fortios,
                               host=plugin_host.host)


def _started_batch_steps(record):
    return {event["detail"] for event in record["steps"] if event["step"] == "batch_step_start"}


def _start_batch_step(runtime, record, index):
    record["batch_results"][index - 1]["result"] = "started"
    netops_admin.execute._step(runtime, record, "batch_step_start", str(index))


def export_state(config) -> tuple:
    from netops_admin import audit

    return audit.export_state(config.export_status_file, config.limits, audit_file=config.audit_file,
                              require_audit_file=config.export_status_require_audit_file)


def _audit_start(runtime, record, **fields):
    identity = {key: record[key] for key in ("change_id", "request_id", "device")}
    runtime.audit.event("start", **identity, **fields,
                        **({"lab_measurement": True} if record.get("profile_measurement") else {}))
    if record.get("profile_measurement"):
        runtime.audit.event("change", **identity, plan_sha256=fields["plan_sha256"], lab_measurement=True)


def _keep_model(runtime, record) -> None:
    """The model of an ExtremeXOS device (System Type of show switch) that this operation read, kept in the record:
    admin_status of the change in a later call names it in firmware_support like the reply of the apply or undo (4220
    and 5320 live tests: model null in every status)."""
    from netops_admin.access import observed_model
    extreme = plugin_host.family_layer("exos", "adapter.dispatch_extreme")

    device = runtime.config.devices.get(record.get("device"))
    if getattr(device, "platform", None) not in extreme.MODEL_PLATFORMS or record.get("device_model"):
        return
    model = observed_model(device.name)
    if isinstance(model, str) and re.fullmatch(r"[\x21-\x7e][\x20-\x7e]{0,63}", model):
        record["device_model"] = model


def _finish(runtime, record, result, reason=None, differences=None, reason_code=None, *, verified_clear_config=False,
            reason_codes=None, reason_details=None, block=False, verified_measurement=False):
    from netops_admin import audit, admin_accounts

    record["status"] = "finished"
    record["finished_at_epoch"] = netops_admin.execute.time.time()
    record["result"] = result
    record["reason"] = reason
    if result == "reverted" and record.get("batch_results"):
        # A failed step may have been refused before its write started.
        started_steps = _started_batch_steps(record)
        for step in record["batch_results"]:
            if str(step["index"]) in started_steps and step["result"] in ("started", "verified", "failed"):
                step.setdefault("rollback", "safeguard-verified")
                if step["result"] != "failed":
                    step["result"] = "reverted"
    if result == "rejected":
        # a refusal recorded here carries the same machine fields as a refusal raised before the operation
        record["reason_codes"] = list(reason_codes) if reason_codes else [reason_code or "unspecified_refusal"]
        record["reason_details"] = list(reason_details or [])
    elif result in ("unknown", "reverted") and reason_code is not None:
        record["reason_codes"] = [reason_code]
        record["reason_details"] = []
    record["differences"] = differences or []
    _keep_model(runtime, record)
    measurement = record.get("profile_measurement")
    if verified_measurement and measurement and result in ("confirmed", RESULT_REMOVED):
        record["measured_evidence"] = [{"platform": measurement["platform"], "version": measurement["version"],
                                        "date": audit.now_utc()[:10], "operations": [measurement["operation"]],
                                        "change_id": record["change_id"], "device": record["device"],
                                        "plan_sha256": record["plan"]["plan_sha256"], "lab": True}]
    state, _why = export_state(runtime.config)
    record["audit_delivery"] = "pending" if state in ("acknowledged", "pending") else state
    # without a configured notification channel no delivery is owed (1.0.20 wrote not-configured)
    record["notification"] = "pending" if runtime.notifier is not None else "not-required"
    if block or (blocks(result, reason) and not verified_clear_config):
        runtime.store.block(record["device"], record["change_id"], reason or result)
        record["device_blocked"] = True
    elif result == "unknown":
        record["device_blocked"] = False
    runtime.store.save(record)
    runtime.audit.event(
        "result", change_id=record["change_id"], request_id=record["request_id"], device=record["device"],
        status="finished", result=result, reason=reason, differences=len(record["differences"]),
        notification=record["notification"], audit_delivery=record["audit_delivery"],
        safeguard=record.get("safeguard", {}).get("fire_at"),
        **({"lab_measurement": True} if measurement else {}),
        **({"measured_evidence": record["measured_evidence"]} if "measured_evidence" in record else {}),
    )
    if result == "confirmed" and admin_accounts.is_plan(record.get("plan", {})):
        admin_accounts.finalize(runtime, record)
    with plugin_host.converting(plugin_host.host):
        plugin_host.cisco_layer("adapter.aapply").execute_journal___finish(runtime, record, result)
    if runtime.notifier is not None:
        netops_admin.execute._deliver_notification(runtime, record)
    return record


def _note_notification(runtime, record, value) -> None:
    def change(current):
        current["notification"] = value
        return True

    runtime.store.update(record["change_id"], change)
    record["notification"] = value


def _deliver_notification(runtime, record) -> None:
    from netops_admin import public_output

    previous = record.get("notification")
    if previous in UNDELIVERED:
        _note_notification(runtime, record, "sending")
    try:
        # A retry can outlive the original block or use a journal written before the flag existed.
        blocked = runtime.store.blocked(record["device"]) is not None
        result = runtime.notifier(public_output.public_record(dict(record, device_blocked=blocked)))
    except Exception:
        result = "failed"
    outcome = result if result in ("sent", "failed") else "failed"
    _note_notification(runtime, record, "waived" if outcome == "failed" and previous == "waived" else outcome)
    runtime.audit.event("delivery", change_id=record["change_id"], device=record["device"],
                        notification=outcome, audit_delivery=record.get("audit_delivery"))


def notify_retry(runtime, change_id: str) -> dict:
    runtime.audit.check_writable()
    record = runtime.store.operation(change_id)
    if record is None or record.get("status") != "finished":
        raise Rejected(["no finished operation matches"], reason_codes=[OBJECT_MISSING])
    if runtime.notifier is None:
        raise Rejected(["notification is not configured"], reason_codes=[ADMIN_CONFIGURATION_INVALID])
    with runtime.store.lock(record["device"]):
        record = runtime.store.operation(change_id)
        if record.get("notification") != "sent":
            netops_admin.execute._deliver_notification(runtime, record)
    return record


def status_record(runtime, record) -> dict:
    family_junos_dispatch = plugin_host.family_layer("junos", "adapter.family_junos_dispatch")
    check = family_junos_dispatch.running_check(record, verify_reboot=family_junos_dispatch.verify_reboot)
    if check is None and (record.get("status") != "finished" or record.get("audit_delivery") != "pending"):
        return record
    with ExitStack() as stack:
        try:
            stack.enter_context(runtime.store.lock(record["device"]))
        except DeviceBusy:
            # A writer may have marked the operation finished while it still holds the device lock.
            return record
        current = runtime.store.operation(record["change_id"])
        if current is None:
            return record
        if check is not None and current.get("status") == "running":
            device = runtime.config.devices.get(record["device"])
            if device is None or runtime.access_factory is None:
                return current
            try:
                stack.enter_context(netops_admin.execute._target_lock(device))
            except Rejected:
                return current
            return check(runtime, device, current, now=netops_admin.execute.time.time)
        return netops_admin.execute.refresh_delivery(runtime, current)


def refresh_delivery(runtime, record) -> dict:
    from netops_admin import audit

    if record.get("status") != "finished" or record.get("audit_delivery") != "pending":
        return record
    state, _why = export_state(runtime.config)
    status_time = audit.export_updated_at(runtime.config.export_status_file)
    finished_at = record.get("finished_at_epoch")
    if not (state == "acknowledged" and status_time is not None and finished_at is not None and status_time > finished_at):
        return record
    acknowledged = []

    def acknowledge(current):
        if (current.get("status") != "finished" or current.get("audit_delivery") != "pending"
                or current.get("finished_at_epoch") != finished_at):
            return False
        current["audit_delivery"] = "acknowledged"
        acknowledged.append(True)
        return True

    try:
        saved = runtime.store.update(record["change_id"], acknowledge)
    except StateUnreadable:
        raise
    except Rejected:
        return record
    if acknowledged:
        runtime.audit.event("delivery", change_id=saved["change_id"], device=saved["device"],
                            notification=saved.get("notification"), audit_delivery="acknowledged")
    return saved


def _undelivered(runtime, device_name: str, *, records=None) -> list:
    if records is None:
        records = runtime.store.records()
    return sorted(record["change_id"] for record in records
                  if (record.get("device") == device_name or device_name in record.get("pair_devices", ()))
                  and record.get("status") == "finished"
                  and record.get("notification") in UNDELIVERED)


def _block_accounts(runtime, device) -> None:
    runtime.store.block(device.name, None, "administrator table")
    runtime.audit.event("administrative", device=device.name, action="blocked: administrator table",
                        reason_characters=0, change_id=None)


@contextmanager
def _undoing(runtime):
    """The runtime of one call while it runs undo or preview_undo: refused requests of an hour must not keep a confirmed
    change on the device. The other limits, a blocked device and the approval apply to an undo like to every change."""
    before, runtime.undoing = runtime.undoing, True
    try:
        yield
    finally:
        runtime.undoing = before


def _budgets(runtime, device, changes=1, *, records=None, own_changes=None) -> None:
    extreme = plugin_host.family_layer("exos", "adapter.dispatch_extreme")
    fortinet = plugin_host.family_layer("fortios", "adapter.dispatch_fortinet")
    linux = plugin_host.lx_layer("adapter.dispatch_linux")
    ruckus = plugin_host.ru_layer("adapter.dispatch_ruckus")
    IRREVERSIBLE_KINDS = netops_admin.execute._irreversible_kinds()

    if type(changes) is not int or not 1 <= changes <= 32:
        raise Rejected(["the transaction change count must be in 1..32"], reason_codes=[VALUE_INVALID])
    limits, now = runtime.config.limits, runtime.store.budget_now()
    if not getattr(runtime, "undoing", False) and runtime.store.rejections_since(now - HOUR) >= limits["rejections_per_hour"]:
        raise BudgetExhausted(["the budget of rejected requests for this hour is exhausted"], reason_details=[{"code": "budget_exhausted", "budget": "rejected_hour"}])
    if records is None:
        records = runtime.store.records()
    if len(records) >= limits["journal_records"]:
        raise BudgetExhausted(["the journal holds its maximum number of operations; archive it before new changes"], reason_details=[{"code": "budget_exhausted", "budget": "journal_records"}])
    # a Linux and a ZoneFlex change count from their start, these other kinds from their change_start step
    family_eos_dispatch = plugin_host.family_layer("eos", "adapter.family_eos_dispatch")
    counted_kinds = (*linux.counted_kinds(), *ruckus.counted_kinds())
    started_kinds = (*IRREVERSIBLE_KINDS, *fortinet.counted_kinds(), *SECRET_KINDS,
                     *family_eos_dispatch._eos_individual_kinds().values())
    counted = [record for record in records if "safeguard" in record or record.get("status") == "running"
               or any(record.get("pair_transactions", ())) or record.get("kind") in counted_kinds
               or extreme.account_transaction(record)
               or ((record.get("kind") in started_kinds
                    or (record.get("plan") or {}).get("oneshot"))
                   and any(step["step"] == "change_start" for step in record["steps"]))]
    started = [(record.get("budget_at_epoch", record.get("created_at_epoch")) or 0, record.get("budget_changes", 1)) for record in counted]
    mine = [(record.get("budget_at_epoch", record.get("created_at_epoch")) or 0,
             1 if record.get("pair_devices") else record.get("budget_changes", 1)) for record in counted
            if record.get("device") == device.name or device.name in record.get("pair_devices", ())]
    if sum(weight for moment, weight in mine if moment >= now - HOUR) + (
        changes if own_changes is None else own_changes
    ) > limits["changes_per_device_per_hour"]:
        raise BudgetExhausted(["the budget of changes on this device for this hour is exhausted"], reason_details=[{"code": "budget_exhausted", "budget": "device_hour"}])
    if sum(weight for moment, weight in started if moment >= now - DAY) + changes > limits["changes_per_day"]:
        raise BudgetExhausted(["the budget of changes for this day is exhausted"], reason_details=[{"code": "budget_exhausted", "budget": "global_day"}])


def _counts_as_rejection(exc: Exception) -> bool:
    """A busy device counts against the hourly limit. An exhausted budget never does."""
    return isinstance(exc, (Rejected, api.Rejected)) and not isinstance(exc, BudgetExhausted)


def _count_rejection(runtime) -> None:
    try:
        runtime.store.note_rejection(runtime.store.budget_now())
    except (OSError, Rejected):
        pass


def _count_preview_rejection(runtime, endpoint_impact, reason_codes) -> None:
    """Count a refused preview, unless it named no endpoint_impact and its only refusal asks for one: that answer tells
    the caller what to approve."""
    if endpoint_impact is not None or set(reason_codes) != {"endpoint_impact_required"}:
        netops_admin.execute._count_rejection(runtime)
