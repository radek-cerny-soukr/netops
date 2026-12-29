"""Saving a change and returning it with the device safeguard.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

from netops_core.host import role_callback

import netops_admin
from netops_admin import plugin_host
from netops_admin.plugin_host import as_api
from netops_admin import engine
from netops_admin.blocking import BLOCKING_REASONS
from netops_admin.errors import Rejected
from netops_admin.execute_values import EXOS_RUNNING_ONLY, EXPIRY_ONLY_REASONS


def _return_extreme():
    return plugin_host.xt_layer("adapter.return_extreme")


def _persist(runtime, adapter, access, record) -> bool:
    extreme = _return_extreme()

    with plugin_host.converting():
        plan, restored, running_only = plugin_host.cisco_layer("adapter.aback").execute_return___persist(
            runtime, adapter, access, record)
    if restored:
        return True
    if (running_only
            or (extreme.configures(plan) and netops_admin.execute._exos_save_mode(plan) == EXOS_RUNNING_ONLY)):
        netops_admin.execute._step(runtime, record, "running_configuration_only")
        return True
    try:
        saved = adapter.persist(access, netops_admin.execute._spec(record))
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "persist_failed", type(exc).__name__)
        return False
    if saved:
        netops_admin.execute._step(runtime, record, "configuration_saved")
        extreme.record_save(runtime, access, record, plan)
    return True


def _keeps_safeguard(adapter) -> bool:
    """The on-device safeguard is still installed after the immediate return of the adapter (NX-OS: rollback
    leaves the scheduler job, the schedule and the checkpoint, which are removed only after the return is proven);
    IOS ends its own timer with configure revert now."""
    return getattr(adapter, "REVERT_NOW_KEEPS_SAFEGUARD", False) is True


@plugin_host.converting()
def _revert_now(runtime, adapter, access, record, plan, reason, *, enrollment_forced=False, recovering=False):
    """Return a failed change at once with the own on-device safeguard (IOS: configure revert now, NX-OS: rollback
    to the own checkpoint file); None when the adapter could not prove it (the safeguard is not the own one or
    is still pending, or the object is not seen in its state before while the safeguard is still armed), then the
    caller waits for the expiry. recover removes an armed safeguard only when the whole snapshot equals the state
    before, unless the inverse only restores the planned objects."""
    from netops_admin import admin_accounts
    from netops_admin.access import fresh_ssh_readback

    steps = plugin_host.cisco_layer("adapter.aback").execute_return___revert_now(
        runtime, adapter, access, record, plan, reason, enrollment_forced=enrollment_forced, recovering=recovering)
    steps = plugin_host.cisco_steps(steps)

    netops_admin.execute._step(runtime, record, "revert_now_start", reason)
    keeps = _keeps_safeguard(adapter)
    try:
        reverted = adapter.revert_now(access, record, netops_admin.execute._spec(record))
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "revert_now_unverified", "%s; waiting for the expiry of the safeguard"
              % type(exc).__name__)
        return None
    if not reverted:
        netops_admin.execute._step(runtime, record, "revert_now_unverified", "waiting for the expiry of the safeguard")
        return None
    netops_admin.execute._step(runtime, record, "revert_now_done")
    fresh_ssh_readback(access)
    try:
        returned = access.snapshot()
        verdict = admin_accounts.verify(runtime, plan, returned.encode("utf-8"), "before")
        if verdict["object_matches"]:
            steps.require_notify_binding()
        lost = steps.banner_lost(access, record, plan, returned, verdict)
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "revert_unverified", netops_admin.execute._error_detail(plan, exc, type(exc).__name__))
        if keeps:
            # the safeguard is still armed and returns the change at its time
            return None
        return netops_admin.execute._finish(runtime, record, "unknown", reason)
    if lost:
        return steps.block_banner_loss(verdict)
    if keeps:
        whole = recovering and (not getattr(adapter, "REVERT_NOW_OBJECT_ONLY", False) or
                                not _return_extreme().same_dump_end(access, record))
        if not verdict["object_matches"] or whole and verdict["result"] != "match":
            netops_admin.execute._step(runtime, record, "revert_unverified",
                                       "the configuration differs from the state before" if verdict["object_matches"]
                                       else "the object is not in its state before")
            return None
        cleaned = adapter.remove_safeguard(access, record, netops_admin.execute._spec(record))
        netops_admin.execute._step(runtime, record, "safeguard_removed" if cleaned else "safeguard_removal_unverified")
        netops_admin.execute._token_revocation(runtime, adapter, record, plan, cleaned)
        if not cleaned:
            return netops_admin.execute._finish(runtime, record, "unknown", "safeguard cleanup unverified")
    if verdict["result"] == "match":
        if not netops_admin.execute._persist(runtime, adapter, access, record):
            return netops_admin.execute._finish(runtime, record, "reverted", "not persisted")
        if enrollment_forced:
            return netops_admin.execute._finish(runtime, record, "reverted", reason, reason_code=steps.forced_code(), block=True)
        return netops_admin.execute._finish(runtime, record, "reverted", reason)
    if verdict["object_matches"]:
        unverified = steps.unverified_return()
        if unverified is not None:
            return netops_admin.execute._finish(runtime, record, "unknown", unverified, verdict["differences"])
        kept = reason if reason in BLOCKING_REASONS else "foreign change"
        return netops_admin.execute._finish(runtime, record, "reverted", kept, verdict["differences"])
    return netops_admin.execute._finish(runtime, record, "revert-failed", reason, verdict["differences"])


def _adopt_change_head(runtime, adapter, access, record, until) -> None:
    """An adapter whose change commit becomes the head of its timer (Junos) records it again before the immediate
    return when the read right after the change failed; the read may use only the time before `until` on the
    monotonic clock of Admin (the end of the timer less the budget of the return), so the budget stays whole."""
    deadline = netops_admin.execute._Deadline(runtime, until - runtime.monotonic(), "too little of the safeguard left to read its head")
    try:
        adopted = deadline.read(access, adapter.adopt_change_head, record)
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "change_head_unverified", type(exc).__name__)
        return
    if adopted:
        netops_admin.execute._step(runtime, record, "change_head_adopted", record["safeguard"].get("device_expiry"))


@plugin_host.converting()
def _settle_after_expiry(runtime, access, record, plan, reason, due, *, persist_failure="not persisted", failure=None,
                         at_once=None):
    """Return a change by its safeguard. at_once: recover decided whether an interrupted change is returned now or by the
    end of its timer (_returns_at_once); without it the reason decides (EXPIRY_ONLY_REASONS)."""
    from netops_admin import admin_accounts
    from netops_admin.access import SSHConnectionRefused, fresh_ssh_readback
    from netops_admin.fortinet_execution import exec_fortios
    fortinet = plugin_host.family_layer("fortios", "adapter.return_fortinet")

    # Timed cycles pass the caught plugin error as data, outside the raising boundary.
    if failure is not None:
        failure = plugin_host.to_role(failure)
    if isinstance(failure, SSHConnectionRefused):
        failure = failure.rejection()
    if isinstance(failure, Rejected) and failure.reason_codes == [SSHConnectionRefused.default_code]:
        record["reason_codes"] = failure.reason_codes
        record["reason_details"] = failure.reason_details
    if fortinet.ntp_plan(plan):
        return fortinet.settle_ntp(runtime, as_api(access), record, plan, runtime.config.devices[record["device"]],
                                   reason=reason, host=plugin_host.host(),
                                   exec_fortios=plugin_host.capability("execution", "fortios"))
    adapter = netops_admin.execute._adapter(plan["platform"], fortinet.schema_plan(plan), plan["table"])
    if netops_admin.execute._compensating(adapter):
        return netops_admin.execute._compensate(runtime, adapter, access, record, plan, reason)
    if at_once is None:
        immediate = reason not in EXPIRY_ONLY_REASONS
    else:
        immediate = at_once
    if getattr(adapter, "revert_now", None) is not None and immediate:
        # an adapter whose immediate return takes long (NX-OS rollback) sets its budget: with less of the
        # own timer left (due is its end on the monotonic clock of Admin) the timer is awaited first, so the return
        # never runs together with the timed return of the device
        budget = getattr(adapter, "REVERT_NOW_SECONDS", None)
        family_junos_return = plugin_host.family_layer("junos", "adapter.family_junos_return")
        if family_junos_return.adopts_change_head(runtime, adapter, budget, due):
            _adopt_change_head(runtime, adapter, access, record, due - budget)
        if budget is not None and due - runtime.monotonic() < budget:
            netops_admin.execute._step(runtime, record, "revert_now_skipped", "too little of the safeguard left; waiting for its expiry")
        else:
            settled = _revert_now(runtime, adapter, access, record, plan, reason, recovering=at_once is True)
            if settled is not None:
                return settled
    steps = plugin_host.cisco_layer("adapter.aback").execute_return___settle_after_expiry(
        runtime, plugin_host.cisco_access(access), record, plan, reason, due,
        persist_failure=persist_failure, failure=failure, at_once=at_once)
    steps = plugin_host.cisco_steps(steps)
    enrollment = steps.awaits_enrollment(adapter, reason)
    deadline = None
    if enrollment:
        deadline, refusal = steps.enrollment_deadline(due)
        if refusal is not None:
            code, detail, forced = refusal
            netops_admin.execute._step(runtime, record, code, detail)
            if forced is not None:
                # The adapter rechecks ownership in the same interactive session before sending the return.
                settled = _revert_now(runtime, adapter, access, record, plan, forced, enrollment_forced=True)
                if settled is not None:
                    return settled
            return netops_admin.execute._finish(runtime, record, "unknown", detail, reason_code=code)

    def settle_read(query, *args):
        if deadline is None:
            return query(access, *args)
        return steps.bounded_read(deadline, query, *args)

    try:
        if not enrollment:
            netops_admin.execute._wait_for_expiry(runtime, adapter, access, record, due)
        fresh_ssh_readback(access)
        after_expiry, verdict = netops_admin.execute._returned_snapshot(
            runtime, access, lambda: settle_read(lambda reader: reader.snapshot()),
            lambda text: admin_accounts.verify(runtime, plan, text.encode("utf-8"), "before"),
            deadline, steps.settlement_reserve() if enrollment else 0)
        if verdict["object_matches"]:
            steps.require_notify_binding()
        if admin_accounts.is_plan(plan) and verdict["object_matches"]:
            device = runtime.config.devices[record["device"]]
            accounts = admin_accounts.observe(runtime, adapter, access, device, after_expiry)
            admin_accounts.validate_record(runtime, device, record, accounts, "before")
            admin_accounts.verify_fresh(access, device, plan, "before", adapter.clock, netops_admin.execute.time.monotonic)
        if verdict["object_matches"]:
            fortinet.require_api_checksum(adapter is exec_fortios, as_api(access), plan)
            warnings = fortinet.checked_policy_return(as_api(access), plan, verdict, host=plugin_host.host())
            if warnings:
                record["warnings"] = warnings
        lost = settle_read(steps.banner_lost, record, plan, after_expiry, verdict)
        disarmed = steps.read_disarmed(adapter, verdict, lost, enrollment, role_callback(settle_read))
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "revert_unverified", netops_admin.execute._error_detail(plan, exc, type(exc).__name__))
        return netops_admin.execute._finish(runtime, record, "unknown", reason)
    if lost:
        return steps.block_banner_loss(verdict)
    if not verdict["object_matches"] and getattr(adapter, "REVERT_AFTER_EXPIRY", False) is True:
        # the timed return ran but the object is not in its state before (a line written late, or a change of
        # someone else after the return): the adapter returns to its own saved state before giving up
        netops_admin.execute._step(runtime, record, "expiry_not_returned", "%d differences" % len(verdict["differences"]))
        settled = _revert_now(runtime, adapter, access, record, plan, reason)
        if settled is not None:
            return settled
    if (verdict["result"] != "match" and not verdict["object_matches"] and not adapter.FIRING_OBSERVED
            and not (disarmed if enrollment else adapter.safeguard_disarmed(access, record))):
        netops_admin.execute._step(runtime, record, "safeguard_kept", "firing not proven")
        revoke = getattr(adapter, "revoke_token", None)
        revoked = None if revoke is None else revoke(access, record, netops_admin.execute._spec(record))
        if revoked is not None:
            netops_admin.execute._step(runtime, record, "safeguard_token_revoked" if revoked else "safeguard_token_revoke_unverified")
        return netops_admin.execute._finish(runtime, record, "unknown", reason, verdict["differences"])
    if enrollment:
        cleaned = steps.timer_absent(role_callback(settle_read))
    else:
        cleaned = adapter.remove_safeguard(access, record, netops_admin.execute._spec(record))
    netops_admin.execute._step(runtime, record, "safeguard_removed" if cleaned else "safeguard_removal_unverified")
    netops_admin.execute._token_revocation(runtime, adapter, record, plan, cleaned)
    if verdict["result"] == "match":
        if not cleaned:
            return netops_admin.execute._finish(runtime, record, "unknown", "safeguard cleanup unverified")
        if not netops_admin.execute._persist(runtime, adapter, access, record):
            return netops_admin.execute._finish(runtime, record, "reverted", persist_failure)
        return netops_admin.execute._finish(runtime, record, "reverted", reason)
    if verdict["object_matches"]:
        unverified = steps.unverified_return()
        if unverified is not None:
            return netops_admin.execute._finish(runtime, record, "unknown", unverified, verdict["differences"])
        kept = reason if reason in BLOCKING_REASONS else "foreign change"
        return netops_admin.execute._finish(runtime, record, "reverted", kept, verdict["differences"])
    return netops_admin.execute._finish(runtime, record, "revert-failed", reason, verdict["differences"])


def _discard_installation(runtime, adapter, access, record, plan, reason):
    """Remove the safeguard of a change that was never sent (unverified or interrupted installation): only the
    objects whose creation the own session proved; the result is judged by a fresh snapshot against the side before.
    What cannot be removed that way stays (unknown, the device is blocked); the adapter notes the manual procedure in
    the journal record."""
    try:
        cleaned, detail = adapter.discard_installation(access, record, netops_admin.execute._spec(record))
    except Exception as exc:
        cleaned, detail = False, type(exc).__name__
    if not cleaned:
        netops_admin.execute._step(runtime, record, "safeguard_removal_unverified", detail)
        return netops_admin.execute._finish(runtime, record, "unknown", reason if reason == "safeguard not verified"
                       else "interrupted safeguard installation; manual cleanup needed")
    netops_admin.execute._step(runtime, record, "safeguard_removed", detail)
    try:
        verdict = engine.verify(plan, access.snapshot().encode("utf-8"), expect="before")
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "revert_unverified", netops_admin.execute._error_detail(plan, exc, type(exc).__name__))
        return netops_admin.execute._finish(runtime, record, "unknown", reason)
    if verdict["result"] == "match":
        if not netops_admin.execute._persist(runtime, adapter, access, record):
            return netops_admin.execute._finish(runtime, record, "reverted", "not persisted")
        return netops_admin.execute._finish(runtime, record, "reverted", reason)
    if verdict["object_matches"]:
        return netops_admin.execute._finish(runtime, record, "reverted", "foreign change", verdict["differences"])
    return netops_admin.execute._finish(runtime, record, "unknown", reason, verdict["differences"])
