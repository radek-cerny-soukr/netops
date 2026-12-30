"""A change under the device safeguard, and the batch.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

from dataclasses import replace
import datetime

from netops_core import api

import netops_admin
from netops_admin import plugin_host
from netops_admin.plugin_host import as_api
from netops_admin import engine
from netops_admin.blocking import CHANGED_OUTSIDE_PLAN
from netops_admin.errors import DEVICE_STATE_CHANGED, PRECONDITION_FAILED, Rejected
from netops_admin.execute_values import (
    CYCLE_KINDS, FIRED_DURING_CONFIRMATION, FIRE_AT_FORMAT, RETURNED_DURING_CONFIRMATION,
)


def _postcheck_observed(runtime, adapter, access, plan, device, due, *, created_uuid=None):
    ft = plugin_host.family_layer("fortios", "adapter.change_fortinet")

    state, observed = _check_account_read(runtime, adapter, access, plan, device, due)
    if observed is not None:
        ft.check_created_uuid(plan, observed, created_uuid)
    return state


def _check_account_read(runtime, adapter, access, plan, device, due):
    """(state, observation) of the check account; the observation is None when it holds no UUID to compare."""
    from netops_admin.fortinet_execution import Readback, exec_fortios
    ft = plugin_host.family_layer("fortios", "adapter.change_fortinet")
    on_fortios = Readback(adapter, exec_fortios).on_fortios

    state = ft.management_readback(on_fortios, as_api(access), plan, due, device)
    if state is not None:
        return state[0], None
    link = plugin_host.cisco_layer("adapter.aapply").execute_change___check_account_read(
        runtime, access, plan, device, due)
    if link is not None:
        return link[0], None
    ft.wait_for_readback(on_fortios, runtime, as_api(access), plan, due, device)
    if not plugin_host.family_layer("eos", "adapter.aapply").execute_change__check_account_read(adapter, plan):
        family_junos_change = plugin_host.family_layer("junos", "adapter.family_junos_change")
        observed = adapter.observe(access, plan, **family_junos_change.observe_arguments(adapter))
        return engine.observed_state(plan, observed), observed
    deadline = min(runtime.monotonic() + 30, due - device.confirm_margin_seconds)
    expected = engine.check_view(plan, plan["predicted"]["after"])
    while True:
        remaining = deadline - runtime.monotonic()
        saved_limit = getattr(access, "read_seconds", None)
        access.read_seconds = max(1, min(remaining, 5))
        try:
            observed = adapter.observe(access, plan)
        finally:
            access.read_seconds = saved_limit
        if observed == expected or deadline - runtime.monotonic() <= 2:
            return observed, None
        runtime.sleep(2)


def _batch_write(runtime, adapter, access, record, plan, device, spec, due, undo):
    ft = plugin_host.family_layer("fortios", "adapter.change_fortinet")
    steps = [dict(step, safeguard_id=record["change_id"]) for step in plan["batch_steps"]]
    results = record["batch_results"]
    for step, result in zip(steps, results):
        index = result["index"]

        def sent(number=1):
            if number == 1:
                netops_admin.execute._start_batch_step(runtime, record, index)

        try:
            current = access.snapshot()
            if engine.verify(step, current.encode("utf-8"), "before")["result"] != "match":
                raise Rejected(["batch step starting state differs from the approved plan"],
                               reason_codes=[DEVICE_STATE_CHANGED])
            checked = dict(step, prechecks=list(step["prechecks"]))
            adapter.batch_prechecks(access, device, checked, current, (), undo=undo)
            if engine.plan_digest(checked) != step["plan_sha256"]:
                raise Rejected(["batch step impact differs from the approved plan"],
                               reason_codes=[DEVICE_STATE_CHANGED])
            refused = adapter.before_write(access, record, due - runtime.monotonic(), device)
            if refused is not None:
                raise Rejected([refused], reason_codes=[PRECONDITION_FAILED])
            access.line_sent = sent
            try:
                access.apply(step["commands"], spec)
            finally:
                access.line_sent = None
            verdict = engine.verify(step, access.snapshot().encode("utf-8"))
            if verdict["result"] != "match":
                raise Rejected(["batch step configuration readback differs"], reason_codes=[DEVICE_STATE_CHANGED])
            # a created policy step is checked against the UUID the write account read back, as a single create
            created_uuid = ft.created_identity(verdict)
            seen = _postcheck_observed(runtime, adapter, access, step, device, due, created_uuid=created_uuid)
            expected = engine.check_view(step, step["predicted"]["after"])
            if verdict.get("warnings"):
                # a firewall policy the device recreated under a UUID of its own
                expected = {**expected, "uuid": verdict["warnings"][0]["new_uuid"]}
                record.setdefault("warnings", []).extend(verdict["warnings"])
            if seen != expected:
                raise Rejected(["batch step check account readback differs"], reason_codes=[DEVICE_STATE_CHANGED])
        except Exception as exc:
            attempted = result["result"] == "started"
            result.update(result="failed", failure=type(exc).__name__)
            if isinstance(exc, (Rejected, api.Rejected)):
                result["reason_codes"] = list(exc.reason_codes)
            netops_admin.execute._step(runtime, record, "batch_step_failed", str(index))
            return _batch_return(runtime, adapter, access, record, plan, device, spec, due,
                                 steps[:index if attempted else index - 1])
        result["result"] = "verified"
        ft.journal_identity(result, created_uuid)
        netops_admin.execute._step(runtime, record, "batch_step_verified", str(index))
    return None


def _batch_return(runtime, adapter, access, record, plan, device, spec, due, steps):
    from netops_admin.fortinet_execution import exec_fortios
    ft = plugin_host.family_layer("fortios", "adapter.change_fortinet")

    reason = "profile batch step failed"
    try:
        for index in range(len(steps), 0, -1):
            step = steps[index - 1]
            before = engine.verify(step, access.snapshot().encode("utf-8"), "before")
            if before["result"] != "match":
                # A command can fail after an earlier line modified the same object. Its
                # approved inverse may run while the rest of the configuration still matches.
                if not before["rest_matches"] or adapter.before_write(access, record, due - runtime.monotonic(), device):
                    raise Rejected(["batch inverse cannot be verified against its starting state"],
                                   reason_codes=[DEVICE_STATE_CHANGED])
                access.apply(step["inverse"], spec)
                if engine.verify(step, access.snapshot().encode("utf-8"), "before")["result"] != "match":
                    raise Rejected(["batch inverse readback differs"], reason_codes=[DEVICE_STATE_CHANGED])
            observed = adapter.observe(access, step, **ft.return_arguments(adapter is exec_fortios, step))
            seen = engine.observed_state(step, observed)
            if seen != engine.check_view(step, step["predicted"]["before"]):
                raise Rejected(["batch inverse check account readback differs"], reason_codes=[DEVICE_STATE_CHANGED])
            result = record["batch_results"][index - 1]
            result["rollback"] = "verified"
            if result["result"] != "failed":
                result["result"] = "reverted"
            netops_admin.execute._step(runtime, record, "batch_step_reverted", str(index))
        if not _returned(plan, access.snapshot().encode("utf-8")):
            raise Rejected(["batch return did not restore the starting configuration"],
                           reason_codes=[DEVICE_STATE_CHANGED])
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "batch_return_unverified", type(exc).__name__)
        access.line_guard = None
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, reason, due)
    access.line_guard = None
    if not adapter.remove_safeguard(access, record, spec):
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "confirmation unverified", due)
    netops_admin.execute._step(runtime, record, "safeguard_removed")
    if not _returned(plan, access.snapshot().encode("utf-8")):
        return netops_admin.execute._finish(runtime, record, "unknown", "batch return changed during safeguard removal")
    if not netops_admin.execute._persist(runtime, adapter, access, record):
        return netops_admin.execute._finish(runtime, record, "reverted", "not persisted")
    return netops_admin.execute._finish(runtime, record, "reverted", reason)


def _execute(runtime, adapter, access, record, plan, device, undo=False, *, adc_scope=None,
             approval_issued_at=None) -> dict:
    from netops_admin import audit_gate, prediction, admin_accounts, oneshot, secret_object
    from netops_admin.access import AccessError, fresh_ssh_readback
    from netops_admin.fortinet_execution import Readback, exec_fortios
    xt = plugin_host.xt_layer("adapter.change_extreme")
    ft = plugin_host.family_layer("fortios", "adapter.change_fortinet")
    cisco = plugin_host.cisco_layer("adapter.aapply")
    readback = Readback(adapter, exec_fortios)
    on_fortios = readback.on_fortios

    def rejected(reason, refusal):
        return netops_admin.execute._finish(runtime, record, "rejected", reason, **refusal)

    if plan.get("oneshot"):
        return oneshot.run(runtime, adapter, access, record, plan, device, approval_issued_at=approval_issued_at)
    change_id, spec = record["change_id"], netops_admin.execute._spec(record)
    cisco_identity_change = cisco.execute_change___execute("changes_identity", plan)
    try:
        spec = xt.write_spec(spec, as_api(access), plan)
    except Rejected as exc:
        return rejected(exc.reasons[0], dict(reason_codes=exc.reason_codes))
    refusal = cisco.execute_change___execute("bounce_refusal", adapter, record, access, device, plan)
    if refusal is not None:
        step, *answer = refusal
        if step is not None:
            netops_admin.execute._step(runtime, record, *step)
        return rejected(*answer)
    trusthost = ft.changes_trusthost(plan)
    refusal = ft.trusthost_refusal(trusthost, admin_accounts, runtime, adapter, access, device, record, plan,
                                   monotonic=netops_admin.execute.time.monotonic)
    if refusal is not None:
        return rejected(*refusal)
    if netops_admin.execute._compensating(adapter):
        return netops_admin.execute._execute_compensating(runtime, adapter, access, record, plan, device, undo=undo, adc_scope=adc_scope)
    device = replace(device, safeguard_seconds=netops_admin.execute._countdown(adapter, device, record))
    eos = plugin_host.family_layer("eos", "adapter.aapply")
    junos = plugin_host.family_layer("junos", "adapter.aapply")
    family_eos_change = plugin_host.family_layer("eos", "adapter.family_eos_change")
    family_junos_change = plugin_host.family_layer("junos", "adapter.family_junos_change")
    staged = eos.execute_change__execute("changes_in_session", adapter, plan)
    atomic_batch = junos.execute_change__execute("commits_batch", adapter, plan)
    watched = netops_admin.execute._watched(adapter)
    ntp_clock, refusal = ft.ntp_safeguard(runtime, as_api(access), record, plan, device)
    if refusal is not None:
        return rejected(*refusal)
    if ntp_clock is None and watched:
        record["safeguard"] = {"fire_at": adapter.FIRE_AT_TEXT, "name": adapter.safeguard_label(change_id)}
    elif ntp_clock is None:
        try:
            fire_at = adapter.clock(access) + datetime.timedelta(seconds=device.safeguard_seconds)
        except Exception as exc:
            netops_admin.execute._step(runtime, record, "clock_unreadable", type(exc).__name__)
            return netops_admin.execute._finish(runtime, record, "rejected", "device clock", reason_code="device_clock_unreadable")
        record["safeguard"] = {"fire_at": fire_at.strftime(FIRE_AT_FORMAT), "name": adapter.safeguard_label(change_id)}
    record["safeguard"]["seconds"] = device.safeguard_seconds
    log_access = ft.log_access(on_fortios, plan)
    if log_access is not None:
        netops_admin.execute._step(runtime, record, "safeguard_log_access_verified", log_access)
    netops_admin.execute._step(runtime, record, "safeguard_install")
    for step in junos.execute_change__execute("install_steps", atomic_batch):
        netops_admin.execute._step(runtime, record, step)

    pending_step = None

    def next_batch_step(index):
        # The atomic adapter identifies the next edit after checking the preceding reply.
        nonlocal pending_step
        pending_step = index

    def batch_line_sent(_number):
        nonlocal pending_step
        if pending_step is not None:
            netops_admin.execute._start_batch_step(runtime, record, pending_step)
            pending_step = None

    requested = runtime.monotonic()
    try:
        if not atomic_batch and getattr(adapter, "INSTALL_JOURNAL", False) is True:
            # the adapter notes in record["safeguard"] which objects its own session proved it created, line by line;
            # each note is saved at once, so recover knows them after an interruption of the installation
            problems = adapter.install_safeguard(access, record, plan, device, spec,
                                                 journal=lambda: runtime.store.save(record))
        elif not atomic_batch:
            problems = adapter.install_safeguard(access, record, plan, device, spec)
        else:
            problems, requested, failed_index = family_junos_change.install_batch(
                runtime, adapter, as_api(access), record, plan, spec, requested, next_batch_step, batch_line_sent,
                started_batch_steps=plugin_host._service(netops_admin.execute._started_batch_steps))
            if failed_index is not None:
                netops_admin.execute._step(runtime, record, "batch_step_failed", str(failed_index))
    except Exception as exc:
        from netops_admin.access import AccessError

        cause = "AccessError: %s" % exc if isinstance(exc, AccessError) else type(exc).__name__
        problems = ["safeguard installation failed (%s)" % cause]
    due = runtime.monotonic() + device.safeguard_seconds
    # the end of the own timer on the monotonic clock of Admin (watched adapters only), counted from before the
    # request, so never later than the device ends it
    timer_end = netops_admin.execute._timer_end(adapter, device, record, requested) if watched else None
    if watched:
        due = timer_end
    if problems and watched:
        # a timer whose installation the own session did not prove is never confirmed, returned or saved over
        netops_admin.execute._step(runtime, record, "safeguard_not_verified", problems[0])
        if record["safeguard"].get("install") == "refused":
            return netops_admin.execute._finish(runtime, record, "rejected", "safeguard refused by the device",
                           reason_code=record["safeguard"].get("refused_code")
                           or getattr(adapter, "REFUSED_REASON_CODE", "rollback_timer_pending"))
        if junos.execute_change__execute("candidate_discarded", atomic_batch, record,
                                          started_batch_steps=plugin_host._service(netops_admin.execute._started_batch_steps)):
            return netops_admin.execute._finish(runtime, record, "reverted", problems[0])
        if getattr(adapter, "discard_installation", None) is not None:
            # an adapter whose unfinished installation can block the device (NX-OS: a job armed before its checkpoint
            # holds it) removes at once what its own session proved it created, and nothing else
            return netops_admin.execute._discard_installation(runtime, adapter, access, record, plan, "safeguard not verified")
        return netops_admin.execute._finish(runtime, record, "unknown", "safeguard not verified")
    if problems:
        netops_admin.execute._step(runtime, record, "safeguard_not_verified", problems[0])
        returned = eos.execute_change__execute("session_returned", staged, adapter, as_api(access), record, plan, spec,
                                               check_returned=plugin_host._service(netops_admin.execute._returned))
        if returned is not None:
            return netops_admin.execute._finish(runtime, record, "reverted" if returned else "unknown", "configuration session unverified")
        cleaned = adapter.remove_safeguard(access, record, spec)
        if cleaned and not netops_admin.execute._persist(runtime, adapter, access, record):
            return netops_admin.execute._finish(runtime, record, "reverted", "not persisted")
        pending = None if cleaned else getattr(adapter, "cleanup_pending", lambda _record: None)(record)
        if pending is not None:
            netops_admin.execute._step(runtime, record, "safeguard_cleanup_pending", pending)
        return netops_admin.execute._finish(runtime, record, "reverted" if cleaned else "unknown", "safeguard not verified")
    runtime.store.save(record)
    netops_admin.execute._step(runtime, record, "safeguard_verified")
    refused = ft.trusthost_write_refusal(trusthost, admin_accounts, runtime, adapter, access, device, record, plan)
    if refused is not None:
        netops_admin.execute._step(runtime, record, "change_not_written", refused)
        return admin_accounts.stop_before_write(runtime, adapter, access, record, plan, device)
    cycles = plugin_host.cisco_steps(cisco.execute_change___execute("cycles"))
    for family in (ft, cycles, family_eos_change, family_junos_change, xt):
        if family.runs_cycle(device, record, CYCLE_KINDS):
            with plugin_host.converting():
                return family.run_cycle(runtime, adapter, access, record, plan, device, due, requested)
    if ft.switch_port_changed(on_fortios, as_api(access), plan):
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "managed switch port state changed", due)
    if watched and not atomic_batch:
        refused = adapter.before_write(access, record, timer_end - runtime.monotonic(), device)
        if refused is not None:
            netops_admin.execute._step(runtime, record, "change_not_written", refused)
            return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "no time left to write", due)
        guard = getattr(adapter, "line_guard_for", None)
        if guard is not None:
            # an adapter whose change session ends with a commit that restarts the timer (Junos) judges each line
            # itself: the lines up to that commit need the time of the commit, the lines after it nothing more
            access.line_guard = guard(plan["commands"], lambda: timer_end - runtime.monotonic())
        else:
            access.line_guard = lambda: adapter.line_allowed(timer_end - runtime.monotonic())

    def ntp_checkpoint(phase=None):
        if ntp_clock is None:
            return None
        return ft.ntp_checkpoint(runtime, as_api(access), record, plan, device, ntp_clock, phase=phase,
                                 exec_fortios=plugin_host.capability("execution", "fortios"))

    def ntp_settled(reason):
        if ntp_clock is None:
            return None
        return ft.settle_ntp(runtime, as_api(access), record, plan, device, reason,
                             exec_fortios=plugin_host.capability("execution", "fortios"))

    completed = ntp_checkpoint("before-write")
    if completed is not None:
        return completed
    failed = cisco.execute_change___execute("identity_recheck_failure", cisco_identity_change, runtime, adapter, access,
                                            device, record, plan)
    if failed is not None:
        netops_admin.execute._step(runtime, record, "identity_recheck_failed", failed)
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "Cisco identity pre-write recheck failed", due)
    api_admin = ft.changes_api_admin(on_fortios, plan)
    api_events_before, refusal = ft.api_prewrite(api_admin, as_api(access), plan)
    if refusal is not None:
        netops_admin.execute._step(runtime, record, "change_not_written", refusal[0])
        return ft.stop_api_before_write(runtime, as_api(access), record, plan, *refusal)
    refusal = ft.phase2_prewrite(on_fortios, as_api(access), plan)
    if refusal is not None:
        netops_admin.execute._step(runtime, record, "change_not_written", refusal[0])
        return ft.stop_ipsec_before_write(
            runtime, as_api(access), record, plan, *refusal,
            token_revocation=plugin_host._service(
                lambda rt, rec, change, removed: netops_admin.execute._token_revocation(rt, adapter, rec, change, removed)))
    if not atomic_batch:
        netops_admin.execute._step(runtime, record, "change_start")
    sent = runtime.monotonic()
    try:
        try:
            # an atomic batch was activated by installing its commit-confirmed timer
            if "batch_steps" in plan and not atomic_batch:
                settled = _batch_write(runtime, adapter, access, record, plan, device, spec, due, undo)
                if settled is not None:
                    return settled
            elif not (staged or atomic_batch):
                cisco.execute_change___execute("recheck_before_write", adapter, access, device, plan)
                write_spec = family_junos_change.write_spec(
                    runtime.store.secret_tag_key, access, spec, plan,
                    cisco.execute_change___execute("write_spec", cisco_identity_change, access, spec, plan))
                accepted = access.apply(ft.write_commands(api_admin, plan["commands"]), write_spec)
                cisco.execute_change___execute("require_accepted", cisco_identity_change, accepted, plan)
        finally:
            if watched:
                access.line_guard = None
        netops_admin.execute._step(runtime, record, "change_applied")
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "change_failed", netops_admin.execute._change_failure(plan, exc))
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "change failed", due, failure=exc)
    answered = runtime.monotonic()
    fresh_ssh_readback(access)
    restarted = junos.execute_change__execute("restarted_timer", atomic_batch, adapter, as_api(access), record)
    if restarted is not None:
        problems, failure = restarted
        runtime.store.save(record)
        if problems:
            netops_admin.execute._step(runtime, record, "safeguard_rearm_unverified", problems[0])
            return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "safeguard not verified after the change", due,
                                        failure=failure)
        netops_admin.execute._step(runtime, record, "safeguard_rearmed", record["safeguard"].get("device_expiry") or record["safeguard"]["fire_at"])
        if watched:
            # the restarted timer protects the readback and the confirmation (counted on the monotonic clock)
            timer_end = due = netops_admin.execute._restarted_end(adapter, device, record, requested, sent, answered)

    def new_logins(text):
        return [login for login in (
            xt.new_login(access, device, plan),
            ft.new_login(trusthost, admin_accounts, access, device, plan, adapter,
                         monotonic=netops_admin.execute.time.monotonic,
                         fail_check=runtime.simulate_trust_check_login_failure),
            cisco.execute_change___execute("new_login", cisco_identity_change, runtime, access, device, plan, spec, text,
                                           due),
        ) if login is not None]

    # The check account reads first and the snapshot of the write account after it. A plan whose check reading needs
    # that snapshot, a batch and a change of a login read the check account after the snapshot.
    delayed = any(("batch_steps" in plan, cisco_identity_change, trusthost, api_admin, ntp_clock is not None))
    check_reads_first = not (delayed or readback.needs_snapshot(plan) or new_logins(None))
    checked = check_failure = None
    if check_reads_first:
        try:
            checked = _check_account_read(runtime, adapter, access, plan, device, due)
        except Exception as exc:
            check_failure = exc
    cause = "administrator table"
    try:
        snapshot = ft.audited_snapshot(exec_fortios, access, device.platform)
        after_text, audit_input = (access.snapshot(), None) if snapshot is None else snapshot
        accounts = cisco.execute_change___execute("accounts_after", cisco_identity_change, runtime, adapter, access,
                                                  device, record, plan, after_text)
        if accounts is NotImplemented:
            accounts = admin_accounts.observe(runtime, adapter, access, device, after_text)
        if not (ft.proves_trusthost(trusthost, admin_accounts, runtime, device, record, accounts)
                or cisco.execute_change___execute("journals_accounts", cisco_identity_change, record, accounts)
                or admin_accounts.match(record, accounts)):
            raise Rejected(["the administrator accounts changed during the operation"],
                           reason_codes=[DEVICE_STATE_CHANGED])
        cause = "postcheck rejected"
        family_junos_change.bind_committed_secret(runtime.store.secret_tag_key, access, plan, after_text)
        verdict = admin_accounts.verify(runtime, plan, after_text.encode("utf-8"), "after")
    except Rejected as exc:
        cause = getattr(exc, "category", cause)
        netops_admin.execute._step(runtime, record, "postcheck_failed", cause)
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, cause, due, failure=exc)
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "postcheck_failed", netops_admin.execute._error_detail(plan, exc, type(exc).__name__))
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "postcheck unavailable", due, failure=exc)
    completed = ntp_checkpoint()
    if completed is not None:
        return completed
    if verdict["result"] != "match":
        netops_admin.execute._step(runtime, record, "postcheck_failed", "%d differences" % len(verdict["differences"]))
        record["postcheck_differences"] = verdict["differences"]
        reason = "prediction mismatch"
        if checked is not None and checked[0] == engine.check_view(plan, plan["predicted"]["after"]):
            # The check account saw the change in place, so the later snapshot shows what happened since: the state
            # before is a return, and a difference outside the object blocks, whoever made it.
            if _returned(plan, after_text.encode("utf-8"), access=access, record=record):
                reason = _returned_reason(adapter)
            elif verdict["object_matches"]:
                reason = CHANGED_OUTSIDE_PLAN
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, reason, due)
    ft.bind_generated(plan, verdict)
    netops_admin.execute._step(runtime, record, "postcheck_passed")
    try:
        policy = record.get("audit_policy")
        raw_after = ft.audit_source(exec_fortios, access, device.platform, after_text, audit_input)
        audited = prediction.audited(raw_after or after_text, plan)
        if ft.is_transaction(plan):
            found, record["audit_coverage"] = ft.transaction_audit(plan, record["audit_before"], audited, policy,
                                                                   engine=plugin_host.native("schema.engine"))
        else:
            record["audit_coverage"] = audit_gate.evaluate(device.platform, audited, policy, audit_gate.plan_tables(plan),
                                                           record["audit_before"])
            audit_gate.check_policy(plan, policy, audited, record["audit_before"])
            found = audit_gate.new_blocking(device.platform, record["audit_before"], audited, device.name, policy,
                                            ft.SAFEGUARD_PREFIX + record["change_id"][:12] + "-",
                                            admin_accounts.audit_tolerance(plan))
    except audit_gate.Incomplete as exc:
        netops_admin.execute._step(runtime, record, "audit_incomplete", exc.summary)
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "audit incomplete", due)
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "audit_failed", type(exc).__name__)
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "audit unavailable", due)
    if found:
        record["audit_findings"] = ft.public_findings(found, raw_after, access)
        netops_admin.execute._step(runtime, record, "audit_failed", "%d new findings" % len(found))
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "audit finding", due)
    netops_admin.execute._step(runtime, record, "audit_passed", "%d rules, %d findings before, none new%s"
          % (audit_gate.rule_count(device.platform), audit_gate.finding_count(record["audit_before"]),
             audit_gate.unevaluated_note(record["audit_before"])))
    check_plans = [plan["batch_steps"][-1]] if "batch_steps" in plan else [plan]
    created_uuid = ft.created_identity(verdict)
    try:
        if check_failure is not None:
            raise check_failure
        check_plans = family_junos_change.check_plans(atomic_batch, adapter, plan, after_text, check_plans)
        for index, check_plan in enumerate(check_plans, 1):
            if checked is not None:
                seen, observed = checked
                if observed is not None:
                    ft.check_created_uuid(check_plan, observed, created_uuid)
            else:
                state = ft.community_readback(on_fortios, secret_object.read_target, access, check_plan, after_text)
                seen = (_postcheck_observed(runtime, adapter, access, check_plan, device, due, created_uuid=created_uuid)
                        if state is None else state[0])
            api_after_checksum = ft.verify_api_change(api_admin, as_api(access), plan, api_events_before)
            new_identity = ft.new_identity(verdict)
            expected = ft.expected_identity(engine.check_view(check_plan, check_plan["predicted"]["after"]), new_identity)
            if seen != expected:
                netops_admin.execute._step(runtime, record, "check_identity_failed", "state differs")
                return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "check identity mismatch", due)
            if junos.execute_change__execute("verifies_step", atomic_batch, record, index):
                netops_admin.execute._step(runtime, record, "batch_step_verified", str(index))
    except Exception as exc:
        detail = type(exc).__name__
        detail += ft.readback_codes(device.platform, plan, exc.reason_codes if isinstance(exc, (Rejected, api.Rejected)) else ())
        netops_admin.execute._step(runtime, record, "check_identity_failed", detail)
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "check identity unavailable", due, failure=exc)
    completed = ntp_checkpoint()
    if completed is not None:
        return completed
    netops_admin.execute._step(runtime, record, "check_identity_passed")
    for login in new_logins(after_text):
        verified, failed, reason, log_in = login
        try:
            sessions = log_in()
        except Exception as exc:
            netops_admin.execute._step(runtime, record, failed, type(exc).__name__)
            return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, reason, due)
        netops_admin.execute._step(runtime, record, verified, sessions)
    if record.get("kind") == "enrollment":
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "enrollment self-test", due)
    left = cisco.execute_change___execute("left_to_safeguard", plan)
    if left is not None:
        step, detail, reason = left
        netops_admin.execute._step(runtime, record, step, detail)
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, reason, due)
    if ntp_clock is None:
        try:
            remaining = (timer_end - runtime.monotonic() if watched
                         else (netops_admin.execute._fire_at(record) - adapter.clock(access)).total_seconds())
        except Exception:
            remaining = -1
        if remaining < device.confirm_margin_seconds:
            netops_admin.execute._step(runtime, record, "confirm_skipped", "too close to the safeguard")
            return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "no time left to confirm", due)
    try:
        if check_reads_first and junos.execute_change__execute("refuses_foreign_commit", adapter):
            last, final = after_text.encode("utf-8"), verdict
        else:
            # The audit took time: a change of someone else since the snapshot is found while the safeguard is armed.
            last = access.snapshot().encode("utf-8")
            final = admin_accounts.verify(runtime, plan, last, "after")
        cisco.execute_change___execute("require_identity", cisco_identity_change, runtime, adapter, access, device,
                                       record, plan, last.decode(), "before")
        if ft.trusthost_too_late(trusthost, adapter, access, record, device):
            netops_admin.execute._step(runtime, record, "confirm_skipped", "too close to the trusthost safeguard")
            return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "no time left to confirm", due)
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "final_check_failed", type(exc).__name__)
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "final check unavailable", due, failure=exc)
    if (final["result"] != "match" or final.get("warnings", []) != new_identity
            or readback.identity_changed(final, created_uuid)):
        netops_admin.execute._step(runtime, record, "final_check_failed", "%d differences" % len(final["differences"]))
        record["final_check_differences"] = final["differences"]
        fired = (_returned_reason(adapter)
                 if not (trusthost or cisco.execute_change___execute("return_unproven", cisco_identity_change))
                 and _returned(plan, last, access=access, record=record)
                 else "foreign change")
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, fired, due)
    ft.journal_identity(record, created_uuid)
    ft.journal_new_identity(record, new_identity)
    completed = ntp_checkpoint("before-confirm")
    if completed is not None:
        return completed
    netops_admin.execute._step(runtime, record, "confirm_start")
    if not adapter.remove_safeguard(access, record, spec):
        netops_admin.execute._step(runtime, record, "confirm_unverified")
        return netops_admin.execute._settle_after_expiry(runtime, access, record, plan, "confirmation unverified", due)
    netops_admin.execute._token_revocation(runtime, adapter, record, plan, True)
    try:
        after_removal = access.snapshot()
        text = after_removal.encode("utf-8")
        removed = admin_accounts.verify(runtime, plan, text, "after")
        cisco.execute_change___execute("require_identity", cisco_identity_change, runtime, adapter, access, device,
                                       record, plan, after_removal, "during")
        ft.check_api_removal(api_admin, as_api(access), api_after_checksum)
        ft.check_trusthost_removal(trusthost, admin_accounts, runtime, adapter, access, device, record, after_removal)
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "removal_check_failed", type(exc).__name__)
        settled = ntp_settled(ft.NTP_UNVERIFIED)
        if settled is not None:
            return settled
        return netops_admin.execute._finish(runtime, record, "unknown", "final check unavailable")
    completed = ntp_checkpoint("after-confirm")
    if completed is not None:
        return completed
    if (removed["result"] != "match" or removed.get("warnings", []) != new_identity
            or readback.identity_changed(removed, created_uuid)):
        netops_admin.execute._step(runtime, record, "removal_check_failed", "%d differences" % len(removed["differences"]))
        settled = ntp_settled(ft.NTP_DIFFERS)
        if settled is not None:
            return settled
        if (not (trusthost or cisco.execute_change___execute("return_unproven", cisco_identity_change))
                and _returned(plan, text, access=access, record=record)):
            return netops_admin.execute._finish(runtime, record, "reverted", _returned_reason(adapter))
        return netops_admin.execute._finish(runtime, record, "unknown", "foreign change after the safeguard was removed",
                       removed["differences"])
    ft.journal_confirmed(record, new_identity, api_admin, api_after_checksum)
    refusal = xt.separate_save_refusal(netops_admin.execute._adapter_key(plan["platform"], plan["table"]), as_api(access), plan)
    if refusal is not None:
        detail, *answer = refusal
        netops_admin.execute._step(runtime, record, "pre_persist_check_failed", detail)
        return netops_admin.execute._finish(runtime, record, "unknown", *answer)
    if not netops_admin.execute._persist(runtime, adapter, access, record):
        return netops_admin.execute._finish(runtime, record, "confirmed", "not persisted")
    if record["steps"][-1]["step"] == "configuration_saved":
        try:
            saved = engine.verify(plan, xt.saved_snapshot(access).encode("utf-8"), expect="after")
        except Exception as exc:
            netops_admin.execute._step(runtime, record, "saved_check_failed", type(exc).__name__)
            return netops_admin.execute._finish(runtime, record, xt.saved_check_result(exc), "saved configuration unverified")
        if saved["result"] != "match":
            netops_admin.execute._step(runtime, record, "saved_check_failed", "%d differences" % len(saved["differences"]))
            return netops_admin.execute._finish(runtime, record, "confirmed", "foreign change during save", saved["differences"])
    return netops_admin.execute._finish(runtime, record, "confirmed", verified_measurement=True)


def _returned_reason(adapter) -> str:
    """The reason of a confirmation that found the state before the change again. Only an adapter that reads the end
    of its own timer (FIRING_OBSERVED) may name the safeguard as its cause; on FortiOS (a one-shot stitch stays
    configured after it ran) and classic IOS the equal state alone does not prove who returned it."""
    return FIRED_DURING_CONFIRMATION if getattr(adapter, "FIRING_OBSERVED", False) else RETURNED_DURING_CONFIRMATION


def _returned(plan, text, *, access=None, record=None) -> bool:
    ft = plugin_host.family_layer("fortios", "adapter.change_fortinet")

    try:
        verdict = engine.verify(plan, text, expect="before")
        if verdict["result"] != "match":
            return False
        if verdict.get("warnings"):
            if access is None:
                return False
            record["warnings"] = ft.checked_policy_return(as_api(access), plan, verdict)
        return True
    except Exception:
        return False
