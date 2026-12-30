"""Change and return on a platform without a device timer.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

from contextlib import ExitStack

import netops_admin
from netops_admin import family_ruckus, plugin_host
from netops_admin.plugin_host import as_api
from netops_admin import engine
from netops_admin.blocking import BLOCKING_REASONS
from netops_admin.errors import DEVICE_STATE_CHANGED, Rejected


def _compensate(runtime, adapter, access, record, plan, reason, *, recovering=False, adc_postwrite=None,
                adc_snmp_create_checked=False):
    """Return an unverified change of a platform without an on-device timer: the inverse is written in this run.

    The inverse is written only when the planned object is not in its state before; the result is then judged by a
    fresh snapshot against the side before, as after an on-device return."""
    from netops_admin.access import fresh_ssh_readback
    from netops_admin.fortinet_execution import adc_step, exec_fortiadc
    extreme = plugin_host.xt_layer("adapter.return_extreme")
    fortinet = plugin_host.family_layer("fortiadc", "adapter.return_fortinet")
    ruckus = plugin_host.ru_layer("adapter.return_ruckus")
    # The same adapter that takes undo prechecks owns the FortiADC compensation steps.
    fortiadc = plugin_host.family_layer("fortiadc", "adapter.prepare_fortinet").prechecks_take_undo(
        adapter, exec_fortiadc)

    netops_admin.execute._step(runtime, record, "compensation_start", reason)
    if extreme.writes_file(plan):
        try:
            extreme.recover_stage(access)
        except Rejected:
            netops_admin.execute._step(runtime, record, "compensation_stage_unverified")
            return netops_admin.execute._finish(runtime, record, "unknown", "policy staging cleanup unverified")
    inverse_written = False
    if fortinet.adc_write_session_lost(fortiadc, as_api(access)):
        return fortinet.defer_adc_compensation(plugin_host.host(), runtime, record, reason)
    unverified = ruckus.unverified_passphrase(plan)
    if unverified is not None:
        return netops_admin.execute._finish(runtime, record, "unknown", "%s. %s" % (reason, unverified))
    relay = family_ruckus._ruckus_relay_update(adapter, plan)
    snapshot_text = None
    try:
        snapshot_text = netops_admin.execute._snapshot(access, adapter, plan["table"])
        verdict = engine.verify(plan, snapshot_text.encode("utf-8"), expect="before")
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "compensation_state_unreadable", type(exc).__name__)
        if relay:
            return family_ruckus._defer_ruckus_relay_compensation(runtime, record)
        if recovering or fortinet.adc_write_session_lost(fortiadc, as_api(access)):
            return fortinet.defer_adc_compensation(plugin_host.host(), runtime, record, reason)
        verdict = None
    if fortinet.needs_inverse_check(fortiadc, verdict):
        result, verdict, snapshot_text = fortinet.inverse_check(
            adc_step, access, runtime=runtime, record=record, plan=plan, reason=reason,
            snapshot=plugin_host._service(lambda: netops_admin.execute._snapshot(access, adapter, plan["table"])),
            verdict=verdict, snapshot_text=snapshot_text, adc_postwrite=adc_postwrite)
        if result is not None:
            return result
    if verdict is None or not verdict["object_matches"]:
        inverse = plan["inverse"]
        result = fortinet.snmp_inverse_check(adc_step, access, plan, runtime=runtime, record=record, reason=reason,
                                             recovering=recovering, adc_postwrite=adc_postwrite,
                                             adc_snmp_create_checked=adc_snmp_create_checked)
        if result is not None:
            return result
        refusal = ruckus.inverse_refusal(as_api(access), plan, verdict, snapshot_text)
        if refusal is not None:
            result, refused, differences = refusal
            return netops_admin.execute._finish(runtime, record, result, refused, differences)
        if relay and family_ruckus._ruckus_relay_missing(plan, snapshot_text):
            inverse = ruckus.relay_inverse(plan)
        try:
            spec = netops_admin.execute._compensating_spec(record, access, compensation=True)
            with plugin_host.converting() if extreme.is_file_access(access) else ExitStack():
                access.apply(inverse, spec)
            inverse_written = True
            netops_admin.execute._step(runtime, record, "compensation_applied")
        except Exception as exc:
            netops_admin.execute._step(runtime, record, "compensation_failed",
                  "%s after %d lines" % (type(exc).__name__, getattr(exc, "accepted_lines", 0)))
        if fortinet.adc_write_session_lost(fortiadc, as_api(access)):
            return fortinet.defer_adc_compensation(plugin_host.host(), runtime, record, reason)
        fresh_ssh_readback(access)
        try:
            snapshot_text = netops_admin.execute._snapshot(access, adapter, plan["table"])
            verdict = engine.verify(plan, snapshot_text.encode("utf-8"), expect="before")
            if verdict["object_matches"]:
                ruckus.verify_recreated(access, plan)
        except Exception as exc:
            netops_admin.execute._step(runtime, record, "revert_unverified", netops_admin.execute._error_detail(plan, exc, type(exc).__name__))
            unverified = ruckus.unreadable_recreation(plan)
            if unverified is not None:
                return netops_admin.execute._finish(runtime, record, "unknown", unverified)
            if relay:
                return family_ruckus._defer_ruckus_relay_compensation(runtime, record)
            if recovering or fortinet.adc_write_session_lost(fortiadc, as_api(access)):
                return fortinet.defer_adc_compensation(plugin_host.host(), runtime, record, reason)
            return netops_admin.execute._finish(runtime, record, "unknown", reason)
        warning = ruckus.recreated_passphrase(plan, verdict)
        if warning is not None:
            netops_admin.execute._step(runtime, record, "compensation_partial", warning)
            return netops_admin.execute._finish(runtime, record, "revert-failed", warning, verdict["differences"])
        unverified = ruckus.missing_recreation(plan, verdict)
        if unverified is not None:
            return netops_admin.execute._finish(runtime, record, "unknown", unverified)
    else:
        netops_admin.execute._step(runtime, record, "compensation_not_needed", "the object is in its state before")
    failure = fortinet.ha_return_failure(fortiadc, adc_step, access, plan, runtime=runtime, record=record)
    if failure is not None:
        return failure
    if verdict is None:
        return netops_admin.execute._finish(runtime, record, "unknown", reason)
    result = fortinet.snmp_restored_check(adc_step, access, plan, verdict, runtime=runtime, record=record)
    if result is not None:
        return result
    if verdict["result"] == "match":
        netops_admin.execute._step(runtime, record, "compensation_verified")
        warning = ruckus.changed_passphrase(plan) if inverse_written else None
        if warning is not None:
            netops_admin.execute._step(runtime, record, "compensation_partial", warning)
            reason = "%s. %s" % (reason, warning)
        return netops_admin.execute._finish(runtime, record, "reverted", reason)
    if verdict["object_matches"]:
        kept = reason if reason in BLOCKING_REASONS else "foreign change"
        return netops_admin.execute._finish(runtime, record, "reverted", kept, verdict["differences"])
    if relay and family_ruckus._ruckus_relay_missing(plan, snapshot_text):
        return family_ruckus._defer_ruckus_relay_compensation(runtime, record)
    return netops_admin.execute._finish(runtime, record, "revert-failed", reason, verdict["differences"])


def _execute_compensating(runtime, adapter, access, record, plan, device, undo=False, *, adc_scope=None) -> dict:
    """The change on a platform without an on-device timer (FortiADC): written, read back by the write and the check
    account and confirmed; any failure after the write is returned by the inverse in this run (_compensate)."""
    from netops_admin.access import SHARED_SSH_PLATFORMS, fresh_ssh_readback
    from netops_admin.fortinet_execution import adc_step, exec_fortiadc
    extreme = plugin_host.xt_layer("adapter.return_extreme")
    fortinet = plugin_host.family_layer("fortiadc", "adapter.return_fortinet")
    ruckus = plugin_host.ru_layer("adapter.return_ruckus")
    # The same adapter that takes undo prechecks owns the FortiADC compensation steps.
    fortiadc = plugin_host.family_layer("fortiadc", "adapter.prepare_fortinet").prechecks_take_undo(
        adapter, exec_fortiadc)
    postwrite = None

    def compensate(reason, *, adc_snmp_create_checked=False):
        return _compensate(runtime, adapter, access, record, plan, reason, adc_postwrite=postwrite,
                           adc_snmp_create_checked=adc_snmp_create_checked)

    refusal = fortinet.write_refusal(fortiadc, as_api(access), plan)
    if refusal is not None:
        refused, code = refusal
        return netops_admin.execute._finish(runtime, record, "rejected", refused, reason_code=code)
    record["safeguard"] = {"fire_at": "none", "name": adapter.safeguard_label(record["change_id"]),
                           "mechanism": adapter.RETURN_MECHANISM}
    runtime.store.save(record)
    netops_admin.execute._step(runtime, record, "compensation_armed", "no on-device timer; an unverified change is returned in this run")
    netops_admin.execute._step(runtime, record, "change_start")
    refusal = fortinet.create_refusal(fortiadc, as_api(access), plan)
    if refusal is not None:
        refused, code = refusal
        return netops_admin.execute._finish(runtime, record, "rejected", refused, reason_code=code)
    refusal = fortinet.snmp_delete_refusal(
        adc_step, access, plan, plugin_host._service(lambda: netops_admin.execute._snapshot(access, adapter, plan["table"])))
    if refusal is not None:
        detail, refused, code = refusal
        if detail is not None:
            netops_admin.execute._step(runtime, record, "snmp_credentials_unverified", detail)
        return netops_admin.execute._finish(runtime, record, "rejected", refused, reason_code=code)
    try:
        spec = netops_admin.execute._compensating_spec(record, access)
        with plugin_host.converting() if extreme.is_file_access(access) else ExitStack():
            access.apply(plan["commands"], spec)
        netops_admin.execute._step(runtime, record, "change_applied")
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "change_failed", netops_admin.execute._change_failure(plan, exc))
        return compensate("change failed")
    if plan["platform"] in SHARED_SSH_PLATFORMS:
        # a VLAN of IOS and a policy file of EXOS; FortiADC and Ruckus keep their one session
        fresh_ssh_readback(access)
    cause = "administrator table"
    try:
        after_text = netops_admin.execute._snapshot(access, adapter, plan["table"])
        with plugin_host.converting():
            accounts = adapter.accounts_check(access, device, after_text)
        if accounts != record["accounts"]:
            raise Rejected(["the administrator accounts changed during the operation"],
                           reason_codes=[DEVICE_STATE_CHANGED])
        cause = "postcheck rejected"
        verdict = engine.verify(plan, after_text.encode("utf-8"), expect="after")
        postwrite = fortinet.postwrite_digest(fortiadc, plan, after_text, verdict)
    except Rejected as exc:
        cause = getattr(exc, "category", cause)
        netops_admin.execute._step(runtime, record, "postcheck_failed", cause)
        return compensate(cause)
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "postcheck_failed", netops_admin.execute._error_detail(record.get("plan"), exc, type(exc).__name__))
        return compensate("postcheck unavailable")
    if verdict["result"] != "match":
        netops_admin.execute._step(runtime, record, "postcheck_failed", "%d differences" % len(verdict["differences"]))
        record["postcheck_differences"] = verdict["differences"]
        return compensate("prediction mismatch")
    try:
        fortinet.check_rollout(fortiadc, adapter, access, device, plan, after_text, runtime.sleep)
    except Rejected as exc:
        netops_admin.execute._step(runtime, record, "postcheck_failed", exc.reason_codes[0])
        return compensate(fortinet.BACKEND_UNVERIFIED)
    netops_admin.execute._step(runtime, record, "postcheck_passed")
    if fortiadc:
        returned = fortinet.post_audit(adc_step, access, runtime=runtime, record=record, plan=plan, device=device,
                                       adc_scope=adc_scope, compensate=plugin_host._service(compensate))
        if returned is not None:
            return returned
    else:
        netops_admin.execute._step(runtime, record, "audit_not_run", adapter.AUDIT_NOT_RUN[2])
    refusal = fortinet.ha_sync_refusal(fortiadc, as_api(access), plan, runtime.sleep)
    if refusal is not None:
        refused, code = refusal
        netops_admin.execute._step(runtime, record, "postcheck_failed", code)
        netops_admin.execute._step(runtime, record, "compensation_recovery_pending", code)
        return netops_admin.execute._finish(runtime, record, "unknown", refused, reason_code=code)
    try:
        attributes = adapter.observe(access, plan, **ruckus.observe_arguments(plan))
        seen = engine.observed_state(plan, attributes)
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "check_identity_failed", type(exc).__name__)
        return compensate("check identity unavailable")
    if seen != engine.check_view(plan, plan["predicted"]["after"]):
        netops_admin.execute._step(runtime, record, "check_identity_failed", "state differs")
        return compensate("check identity mismatch")
    refusal = fortinet.snmp_create_refusal(adc_step, access, plan)
    if refusal is not None:
        netops_admin.execute._step(runtime, record, "check_identity_failed", refusal)
        return compensate(fortinet.CREDENTIALS_UNVERIFIED, adc_snmp_create_checked=True)
    netops_admin.execute._step(runtime, record, "check_identity_passed")
    if record.get("kind") == "enrollment":
        return compensate("enrollment self-test")
    netops_admin.execute._step(runtime, record, "confirm_start")
    if not netops_admin.execute._persist(runtime, adapter, access, record):
        return netops_admin.execute._finish(runtime, record, "confirmed", "not persisted")
    warning = ruckus.generated_passphrase(plan, undo)
    if warning is not None:
        if undo:
            netops_admin.execute._step(runtime, record, "undo_partial", warning)
        return netops_admin.execute._finish(runtime, record, "confirmed", warning)
    warning = ruckus.unverified_login(plan)
    if warning is not None:
        return netops_admin.execute._finish(runtime, record, "confirmed", warning)
    return netops_admin.execute._finish(runtime, record, "confirmed")
