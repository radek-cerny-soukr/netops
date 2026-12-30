"""The Fabric Engine transaction of the Admin: plan, journal record, guarded write, outcome, undo and recovery.

The transaction keeps its own journal record. The role supplies its steps, locks, budgets and audit through the host of
the call; netops_admin.execute_fabric_engine is only the binding to this module."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, replace
import json
import secrets
import time

from netops_core.api import AccessError, Rejected
from netops_core.domain import Role
from netops_core.host import current_host, role_callback
from netops_core.profile_request import ProfileBatch, Request
from netops_core.session import SessionError

from ..identity import fabric_engine
from ..identity.fabric_engine_config import JOURNAL_KINDS
from ..plan import fabric_engine_accounts, fabric_engine_admin
from . import exec_fabric_engine, fabric_engine_execution, fabric_engine_save, readiness_extreme
from . import transaction_ops_fabric_engine as operations

FABRIC_ENGINE_KIND, FABRIC_ENGINE_RESTART_KIND, FABRIC_ENGINE_PAIR_KIND = JOURNAL_KINDS


@contextmanager
def _fabric_engine_session(runtime, device):
    execute = current_host(Role.ADMIN).execute

    try:
        access = execute.as_api(role_callback(runtime.access_factory)(device))
        with access.fabric_engine_shell() as writer, access.fabric_engine_shell(check=True) as checker:
            yield writer, checker
    except (AccessError, SessionError) as error:
        code = ("fabric_engine_read_timeout" if getattr(error, "code", None) in ("timeout", "idle_timeout")
                else "fabric_engine_read_unavailable")
        raise Rejected(["Fabric Engine ACLI session could not be verified"], reason_codes=[code]) from None


def _fabric_engine_status(shell):
    return exec_fabric_engine.countdown(fabric_engine_save.read(shell, fabric_engine.SOFTWARE))


def _fabric_engine_enrolled_status(proof, checker):
    """The scheduled reset in the software reply that the check account gave for this proof."""
    if proof.check_software is None:
        return _fabric_engine_status(checker)
    return exec_fabric_engine.countdown(proof.check_software)


def _fabric_engine_audit_after(device, identity, before, text):
    audit_gate = current_host(Role.ADMIN).audit_gate
    platform, policy = device.platform, device.audit_policy
    context = readiness_extreme.fabric_engine_snapshot(text, identity)
    coverage = audit_gate.evaluate(platform, text, policy, None, before, context=context)
    blocking = audit_gate.new_blocking(platform, before, text, device.name, policy, context=context)
    if blocking:
        raise Rejected(["Fabric Engine audit findings: " + ", ".join(blocking)],
                       reason_codes=["fabric_engine_audit_findings"])
    return coverage


def _fabric_engine_audit(device, identity, baseline, predicted, *, audit_baseline):
    """audit_baseline is the role's audit_gate.baseline."""
    execute = current_host(Role.ADMIN).execute
    context = readiness_extreme.fabric_engine_snapshot(baseline, identity)
    before = audit_baseline(device.platform, baseline, device.name, device.audit_policy, context=context)
    return before, execute.fabric_engine_audit_after(device, identity, before, predicted)


def _fabric_engine_prepared(runtime, device, request, writer, checker, *, preview_only, original=None,
                            expected_plan=None, fabric_engine_plan):
    """fabric_engine_plan is the role's engine.fabric_engine_plan."""
    host = current_host(Role.ADMIN)
    execute = host.execute
    if not isinstance(request, Request) or isinstance(request, ProfileBatch):
        raise Rejected(["Fabric Engine requires a single profile request"], reason_codes=["action_unsupported"])
    if device.protected_device:
        raise Rejected(["Fabric Engine target is protected"], reason_codes=["protected_device"])
    proof = host.enrollment.fabric_engine_evidence(runtime, device, writer, checker)
    if _fabric_engine_enrolled_status(proof, checker) is not None:
        raise Rejected(["Fabric Engine already has a scheduled reset"], reason_codes=["fabric_engine_foreign_timer"])
    configs = fabric_engine_save.snapshot(writer, allow_unparsed=request.table == fabric_engine_save.TABLE)
    if request.table == fabric_engine_save.TABLE:
        if request.op != "save" or request.key != fabric_engine_save.TABLE or request.changes or request.endpoint_impact:
            raise Rejected(["Fabric Engine startup-config requires save with empty changes"],
                           reason_codes=["action_unsupported"])
        change = None
        preview = (fabric_engine_save.preview(configs, target=proof.binding) if preview_only
                   else fabric_engine_save.verify_plan(configs, proof.binding, expected_plan))
        audit_state = execute.fabric_engine_audit(device, proof.identity, configs.startup_text, configs.running_text)
    else:
        change = fabric_engine_plan(device, request, proof, configs, writer, checker, original=original)
        recovery_command = getattr(change.domain_plan, "recovery_command", None)
        if len(change.commands) + bool(recovery_command) > runtime.config.limits["plan_commands"]:
            raise Rejected(["Fabric Engine plan command limit exceeded"], reason_codes=["plan_commands"])
        if request.table == "vlan" and request.op == "delete":
            operations.require_empty_fabric_engine_vlan(checker, request.key)
        preview = change.preview()
        if original is not None:
            # the approval of an undo belongs to one attempt: the next attempt has another ID, so another hash
            attempt = {"undo_of": original["change_id"], "request_id": request.request_id}
            preview.update(attempt, plan_sha256=fabric_engine_save.digest(dict(attempt,
                                                                               plan_sha256=change.plan_sha256)))
            if not preview_only and preview["plan_sha256"] != expected_plan:
                raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
        elif not preview_only:
            change.check_approval(configs, expected_plan)
        if isinstance(change.domain_plan, (fabric_engine_accounts.AccountPlan, fabric_engine_accounts.SnmpUserPlan)):
            preview.update(timer_minutes=None, safeguard="explicit-inverse")
        preview["commands"] = list(change.commands)
        preview["inverse"] = list(change.domain_plan.commands if change.reverse else change.domain_plan.inverse)
        if recovery_command is not None:
            preview["recovery_command"] = recovery_command
        audit_state = execute.fabric_engine_audit(device, proof.identity, configs.running_text, change.predicted_text)
    support = proof.firmware_support()
    return proof, change, dict(preview, platform=device.platform, firmware=proof.identity.version,
                               table=request.table, op=request.op, key=request.key,
                               firmware_support=support, audit_coverage=audit_state[1]), audit_state


def _fabric_engine_start(runtime, device, request, plan, *, undo_of=None, kind=FABRIC_ENGINE_KIND,
                         paired=None, fingerprint=None, second=None):
    host = current_host(Role.ADMIN)
    execute = host.execute
    fingerprint = fingerprint or request.fingerprint()
    record = {
        "kind": kind, "change_id": secrets.token_hex(16),
        "request_id": request.request_id, "request_sha256": fingerprint, "device": device.name,
        "status": "running", "result": None, "plan": plan, "steps": [], "created_at": host.audit.now_utc(),
        "created_at_epoch": time.time(), "budget_at_epoch": runtime.store.budget_now(),
        **(paired or {}),
        **({"undo_of": undo_of} if undo_of is not None else {}),
    }
    with runtime.store.admission():
        execute.check_submission_owner(runtime, request.request_id)
        if paired is None:
            known = execute.known(runtime, device, request)
        else:
            known = runtime.store.operation_for_request(request.request_id)
            if known is not None and (known.get("kind") != kind or known["request_sha256"] != fingerprint):
                raise Rejected([execute.REUSED_REQUEST], reason_codes=["request_id_reused"])
        if known is not None:
            return known, False
        execute.budgets(runtime, device)
        if second is not None:
            execute.budgets(runtime, second, changes=2, own_changes=1)
            record["budget_changes"] = 2
        runtime.store.save(record)
        runtime.store.remember_request(request.request_id, record["change_id"], fingerprint, device.name)
    execute.audit_start(runtime, record, platform=device.platform, firmware=plan["firmware"], table=request.table,
                        op=request.op, key=request.key, request_sha256=fingerprint, plan_sha256=plan["plan_sha256"])
    return record, True


def _fabric_engine_pair_start(runtime, devices, request, fingerprint, plan, paired, *, undo_of):
    return _fabric_engine_start(runtime, devices[0], request, plan, undo_of=undo_of, kind=FABRIC_ENGINE_PAIR_KIND,
                                paired=paired, fingerprint=fingerprint, second=devices[1])


def _fabric_engine_executor(runtime, device, writer, proof, record, *, planned_here=False):
    execute = current_host(Role.ADMIN).execute

    def journal(transaction):
        record["fabric_engine_transaction"] = asdict(transaction)
        execute.step(runtime, record, "fabric_engine_" + transaction.phase, getattr(transaction, "reason", None))

    def load():
        value = record.get("fabric_engine_transaction")
        if value is None:
            return None
        if "boot" in value:
            return exec_fabric_engine.Record(**dict(value, boot=tuple(value["boot"])))
        return exec_fabric_engine.SaveRecord(**value)

    # Every caller holds the journal's device lock and the host-key target lock for this scope.
    return exec_fabric_engine.Executor(
        writer, proof, load=load, journal=journal,
        exclusive=lambda: True, clock=time.time,
        confirm_margin_seconds=device.confirm_margin_seconds, planned_here=planned_here)


def _fabric_engine_outcome(runtime, record, error=None):
    execute = current_host(Role.ADMIN).execute
    transaction = record.get("fabric_engine_transaction", {})
    phase = transaction.get("phase")
    if phase in ("confirmed", "saved"):
        if transaction.get("reason"):
            record["reason_codes"] = [transaction["reason"]]
        else:
            record.pop("reason_codes", None)
        return execute.finish(runtime, record, "confirmed")
    if phase == "recovered":
        record.pop("reason_codes", None)
        return execute.finish(runtime, record, "reverted", reason_code=transaction.get("reason"))
    code = transaction.get("reason") or (error.reason_codes[0] if error is not None else None)
    if phase == "refused" or phase is None and error is not None:
        reason = error.reasons[0] if error is not None else (code or "Fabric Engine refused the operation")
        return execute.finish(runtime, record, "rejected", reason, reason_code=code)
    # Leave an ambiguous write in the running journal so recovery can observe it without replaying it.
    record.update(result="unknown", reason_codes=[code or "fabric_engine_recovery_required"])
    runtime.store.save(record)
    return record


def _fabric_engine_run(runtime, device, writer, checker, proof, request, plan, change, audit_state,
                       verify=None, undo_of=None, credentials=None):
    host = current_host(Role.ADMIN)
    execute = host.execute
    record, created = _fabric_engine_start(runtime, device, request, plan, undo_of=undo_of)
    if not created:
        return record
    record["audit_before"], record["audit_coverage"] = audit_state
    if change is not None and change.domain_plan is not None:
        record["fabric_engine_inverse"] = fabric_engine_admin.inverse_data(change)
    runtime.store.save(record)
    if change is not None and request.table in fabric_engine_admin.ACCOUNT_TYPES:
        return operations._fabric_engine_account_run(runtime, device, writer, checker, proof, record, change, verify,
                                                     credentials)
    # Every caller built the plan from the proof and the configurations of these sessions, under the locks it still holds.
    executor = _fabric_engine_executor(runtime, device, writer, proof, record, planned_here=True)
    error = None
    try:
        if change is None:
            executor.save(expected_plan_sha256=plan["plan_sha256"], boot=(plan["selected"], plan["backup"]))
        else:
            armed = executor.arm(change, expected_plan_sha256=change.plan_sha256)
            if armed.phase == "armed":
                verified = executor.apply(armed, change, credentials=credentials)
                if verified.phase == "verified":
                    with ExitStack() as stack:
                        if getattr(change.domain_plan, "prompt_transition", None) is not None:
                            access = execute.as_api(role_callback(runtime.access_factory)(device))
                            checker = stack.enter_context(access.fabric_engine_shell(check=True))
                            checker.enable()
                        operations._fabric_engine_check(runtime, device, checker, proof, record, verified, verify,
                                                        executor)
                    execute.step(runtime, record, "fabric_engine_audit_verified")
                    executor.confirm(verified)
    except host.audit_gate.Incomplete as exc:
        error = Rejected(exc.reasons, reason_codes=["fabric_engine_audit_incomplete"])
    except Rejected as exc:
        error = exc
    except (AccessError, SessionError):
        error = Rejected(["Fabric Engine command completion could not be verified"],
                         reason_codes=["fabric_engine_session_lost"])
    result = _fabric_engine_outcome(runtime, record, error)
    if result["status"] == "running" and "fabric_engine_recovery_failed" in result.get("reason_codes", ()):
        record["warnings"] = ["Fabric Engine could not verify IS-IS re-enablement. Check the independent console."]
        runtime.store.save(record)
        if runtime.notifier is not None:
            execute.note_notification(runtime, record, "pending")
            execute.deliver_notification(runtime, record)
    return result


def _require_fabric_engine_approval(expected_plan):
    """Every Fabric Engine write input (apply, save, undo, restore, pair) carries the approved plan hash. A missing,
    empty, non-string or malformed hash is refused before the journal is consulted or anything is written."""
    execute = current_host(Role.ADMIN).execute
    if not isinstance(expected_plan, str) or not execute.PLAN_SHA256.fullmatch(expected_plan):
        raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
    return expected_plan


def _fabric_engine_apply(runtime, device, request, expected_plan, *, original=None, fabric_engine_plan):
    """fabric_engine_plan is the role's engine.fabric_engine_plan."""
    execute = current_host(Role.ADMIN).execute
    _require_fabric_engine_approval(expected_plan)
    with runtime.store.lock(device.name), execute.device_lock(device):
        if original is not None:
            request = _fabric_engine_undo_attempt(runtime, original, request)
        execute.check_submission_owner(runtime, request.request_id)
        known = execute.known(runtime, device, request)
        if known is not None:
            execute.check_known_plan(known, expected_plan)
            return known
        _fabric_engine_write_preflight(runtime, device)
        with execute.fabric_engine_session(runtime, device) as (writer, checker):
            proof, change, plan, audit_state = _fabric_engine_prepared(
                runtime, device, request, writer, checker, preview_only=False, original=original,
                expected_plan=expected_plan, fabric_engine_plan=fabric_engine_plan)
            verify = None
            credentials = None
            if change is not None:
                try:
                    credentials = fabric_engine_admin.credentials(change.domain_plan, change.reverse)
                except fabric_engine_execution.Refused as exc:
                    raise Rejected(["Fabric Engine credentials are unavailable"], reason_codes=[exc.code]) from None
                access = runtime.access_factory(device)
                verify = lambda shell, running: fabric_engine_admin.admin_verify(shell, running, change,
                                                                                 access=access, secrets=credentials,
                                                                                 writer=writer)
            if original is not None:
                execute.redeem_preview(runtime, device.name, "undo", original["change_id"], expected_plan,
                                       "plan_changed")
            result = _fabric_engine_run(runtime, device, writer, checker, proof, request, plan, change,
                                        audit_state, verify, undo_of=None if original is None else original["change_id"],
                                        credentials=credentials)
        if result["status"] == "running" and result.get("fabric_engine_transaction", {}).get("mode") == "account":
            result = operations._recover_fabric_engine_account(runtime, device, result, credentials)
            if result["status"] == "running" and runtime.notifier is not None:
                execute.note_notification(runtime, result, "pending")
                execute.deliver_notification(runtime, result)
        return result


def _fabric_engine_write_preflight(runtime, device):
    execute = current_host(Role.ADMIN).execute
    same_target = (item.name for item in runtime.config.devices.values()
                   if item.host_key_fingerprint == device.host_key_fingerprint)
    if (any(record.get("kind") in (FABRIC_ENGINE_KIND, FABRIC_ENGINE_RESTART_KIND)
            for name in same_target for record in runtime.store.running(name))
            or any(record.get("kind") == FABRIC_ENGINE_PAIR_KIND and record.get("status") == "running"
                   and device.host_key_fingerprint in record.get("pair_targets", ())
                   for record in runtime.store.records())):
        raise Rejected(["Fabric Engine has an unresolved change, save or restore"],
                       reason_codes=["fabric_engine_recovery_required"])
    execute.write_preflight(runtime, device)


def _fabric_engine_undo_request(runtime, original, reason, endpoint_impact):
    parse_request = current_host(Role.ADMIN).request.parse_request
    if (original["status"] != "finished" or original["result"] != "confirmed"
            or "fabric_engine_inverse" not in original or original.get("undo_of")):
        raise Rejected(["Fabric Engine change has no approved inverse"], reason_codes=["undo_not_applicable"])
    device = runtime.config.devices.get(original["device"])
    if device is None or device.platform != "fabric_engine":
        raise Rejected(["Fabric Engine enrollment changed"], reason_codes=["plan_changed"])
    plan = original["plan"]
    impact_tables = {"isis", "spbm", "bgp-neighbor", "ospf-interface", "ip-interface",
                     "static-route", "snmp-host", "ntp-server", "syslog-host"}
    if plan["table"] in impact_tables and endpoint_impact != plan["key"]:
        raise Rejected(["Fabric Engine undo requires approval of the affected object"],
                       reason_codes=["endpoint_impact_required"])
    inverse = {"create": "delete", "delete": "create", "update": "update"}[plan["op"]]
    request = parse_request(json.dumps(dict(device=device.name, table=plan["table"], op=inverse, key=plan["key"],
                                           changes={}, reason=reason, user_request="Undo approved Fabric Engine change",
                                           request_id="undo-" + original["change_id"],
                                           endpoint_impact=endpoint_impact)).encode())
    return device, request


def _fabric_engine_undo_attempt(runtime, original, request):
    """Keep the request ID for duplicates and advance it after a settled failed inverse."""
    while True:
        previous = runtime.store.operation_for_request(request.request_id)
        if (previous is None or previous.get("kind") != FABRIC_ENGINE_KIND
                or previous.get("undo_of") != original["change_id"] or previous["device"] != original["device"]
                or previous["status"] != "finished" or previous["result"] not in ("rejected", "reverted")):
            return request
        request = replace(request, request_id="undo-" + previous["change_id"])


def _fabric_engine_recovery_pending(runtime, record, code):
    record.update(result="unknown", reason_codes=[code])
    runtime.store.save(record)
    return record


def _recover_fabric_engine(runtime, device, record):
    host = current_host(Role.ADMIN)
    execute = host.execute
    if record.get("fabric_engine_transaction", {}).get("mode") == "account":
        return operations._recover_fabric_engine_account(runtime, device, record)
    try:
        with execute.fabric_engine_session(runtime, device) as (writer, checker):
            proof = host.enrollment.fabric_engine_evidence(runtime, device, writer, checker)
            executor = _fabric_engine_executor(runtime, device, writer, proof, record)
            transaction = executor.load()
            if transaction is None:
                return execute.finish(runtime, record, "rejected", "No Fabric Engine write was started",
                                      reason_code="fabric_engine_interrupted_before_write")
            if transaction.binding != proof.binding:
                raise Rejected(["The Fabric Engine recovery target changed"], reason_codes=["plan_changed"])
            if transaction.phase in ("confirmed", "saved", "recovered", "refused"):
                return _fabric_engine_outcome(runtime, record)
            if isinstance(transaction, exec_fabric_engine.SaveRecord):
                if (_fabric_engine_status(writer) is not None or _fabric_engine_status(checker) is not None):
                    raise Rejected(["Fabric Engine recovery awaits the reset deadline"],
                                   reason_codes=["fabric_engine_recovery_required"])
                fabric_engine_save.verify_saved(fabric_engine_save.snapshot(writer, allow_unparsed=True), record["plan"])
                executor.journal(exec_fabric_engine.SaveRecord(transaction.binding, transaction.plan_sha256, "saved"))
                return _fabric_engine_outcome(runtime, record)
            table = record["plan"]["table"]
            inverse = record.get("fabric_engine_inverse")
            verify = None
            if table in fabric_engine_admin.ACCOUNT_TYPES and inverse is not None:
                @role_callback
                def verify():
                    return fabric_engine_admin.verify_account_recovery(
                        checker, table, inverse, reverse=bool(record.get("undo_of")))
            executor.observe_recovery(transaction, verify=verify)
    except Rejected as exc:
        return _fabric_engine_outcome(runtime, record, exc)
    return _fabric_engine_outcome(runtime, record)
