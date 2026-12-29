"""Unblocking of a device.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

import datetime


import netops_admin
from netops_admin import plugin_host
from netops_admin.plugin_host import as_api
from netops_admin import engine
from netops_admin.blocking import MCP_UNBLOCK_RESULTS, MCP_UNBLOCK_SIDE, unblock_digest
from netops_admin.errors import BudgetExhausted, DEVICE_STATE_CHANGED, OBJECT_MISSING, Rejected, VALUE_INVALID, shown
from netops_admin.execute_values import (
    MAX_UNBLOCK_REASON, PLAN_SHA256, UNBLOCK_CHANGED, UNDELIVERED,
)


def unblock(runtime, device_name: str, reason: str) -> bool:
    if device_name not in runtime.config.devices:
        raise Rejected(["device %s is not configured" % shown(device_name)], reason_codes=[OBJECT_MISSING])
    runtime.audit.check_writable()
    with runtime.store.lock(device_name):
        blocked = runtime.store.blocked(device_name)
        removed = blocked is not None and runtime.store.unblock(device_name, blocked)
        if removed:
            runtime.store.clear_baseline(device_name)
            runtime.audit.event("administrative", device=device_name, action="unblock",
                                reason_characters=len(reason), change_id=blocked.get("change_id"))
        waived = 0
        for change_id in netops_admin.execute._undelivered(runtime, device_name):
            if _waived(runtime, change_id):
                runtime.audit.event("administrative", device=device_name, action="notification waived",
                                    reason_characters=len(reason), change_id=change_id)
                waived += 1
    return removed or waived > 0


def since_on_sent(record, now=None):
    """Seconds since the journaled on_sent step of a one-shot action, or None without one.

    The journal stores whole UTC seconds taken after the on command was acknowledged, so one second is taken off for
    the truncation. The estimate uses the wall clock, so a forward step increases it and a backward step decreases it. If
    the estimate is negative, no LLDP age is below it."""
    sent = [event.get("at") for event in record.get("steps", []) if event.get("step") == "on_sent"]
    if not sent or not isinstance(sent[-1], str):
        return None
    try:
        at = datetime.datetime.strptime(sent[-1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    return (netops_admin.execute.time.time() if now is None else now) - at.timestamp() - 1


def _unblock_check(runtime, device):
    """read the actual device for MCP admin_unblock; returns the block, its operation, the side and digest.

    Only the block of an unknown operation of a profile plan qualifies, and only when the write account reads the
    device exactly on the after side of its plan, the check account reads the same object state, no safeguard is
    left and the administrator accounts equal the baseline. Nothing is written.
    A revert-failed operation, a schema transaction and the state before stay the operator commands."""
    from netops_admin import admin_accounts, oneshot
    from netops_admin.access import operation
    undo_extreme = plugin_host.xt_layer("adapter.undo_extreme")
    undo_fortinet = plugin_host.family_layer("fortios", "adapter.undo_fortinet")
    family_eos_undo = plugin_host.family_layer("eos", "adapter.family_eos_undo")
    family_junos_undo = plugin_host.family_layer("junos", "adapter.family_junos_undo")

    blocked = runtime.store.blocked(device.name)
    if blocked is None:
        return None
    record = runtime.store.operation(blocked["change_id"]) if blocked.get("change_id") else None
    if record is not None and record.get("device") == device.name and record.get("status") == "finished":
        undo_fortinet.require_unblock_plan(record)
    if (record is None or record.get("device") != device.name or record.get("status") != "finished"
            or record.get("result") not in MCP_UNBLOCK_RESULTS):
        raise Rejected(["the block of device %s (%s, operation %s, result %s) is not the block of an unknown"
                        " operation; a person investigates, runs admin recover if needed and lifts it with the"
                        " operator command admin unblock"
                        % (device.name, blocked.get("reason"), blocked.get("change_id") or "none",
                           (record or {}).get("result") or "none")],
                       reason_codes=["unblock_operator_only"])
    if runtime.store.running(device.name):
        raise Rejected(["an unfinished operation exists on this device; a person runs admin recover first"],
                       reason_codes=["operation_unfinished"])
    undo_fortinet.require_unblock_kind(record)
    plan = netops_admin.execute._stored_plan(runtime, record)
    undo_fortinet.require_write_scope(device, plan)
    undo_fortinet.refuse_schema_unblock(device, record, plan)
    if "batch_steps" in plan:
        raise Rejected(["check the state of each profile batch step and run the operator command admin unblock"],
                       reason_codes=["unblock_operator_only"])
    if admin_accounts.is_plan(plan):
        raise Rejected(["trusthost operation %s on device %s ended without a verified result. A person must check"
                        " the administrator slots and management access through the rescue account before running"
                        " the operator command admin unblock" % (record["change_id"], device.name)],
                       reason_codes=["unblock_operator_only"])
    adapter = netops_admin.execute._adapter(plan["platform"], undo_fortinet.is_schema_plan(plan), plan["table"])
    try:
        with operation(runtime.access_factory(device)) as access:
            steps = plugin_host.cisco_layer("adapter.aback").execute_unblock___unblock_check(runtime, device)
            steps = plugin_host.cisco_steps(steps)
            access = steps.unblock_access(access, plan)
            access = undo_fortinet.schema_access(access, device, plan)
            adapter_key = netops_admin.execute._adapter_key(plan["platform"], plan["table"])
            file_access = undo_extreme.file_access(adapter_key, as_api(access), plan)
            if file_access is not None:
                access = file_access
            text = netops_admin.execute._snapshot(access, adapter, plan["table"])
            accounts = admin_accounts.observe(runtime, adapter, access, device, text)
            with plugin_host.converting():
                leftovers = adapter.leftovers(access)
            leftovers = undo_fortinet.unblock_leftovers(as_api(access), plan, record, leftovers)
            side = engine.observed_side(plan, text.encode("utf-8"))
            kwargs = {**family_junos_undo.observe_arguments(adapter, plan, side),
                      **undo_fortinet.observe_arguments(plan, side)}
            seen = None
            if side is not None:
                with plugin_host.converting():
                    observed = adapter.observe(access, plan, **kwargs)
                seen = engine.observed_state(plan, observed)
            if plan.get("oneshot") and not oneshot.driver_for(plan).oneshot_restored(
                    access, plan, record.get("cycle", {}), since_on=netops_admin.execute.since_on_sent(record)):
                raise Rejected(["the port or its powered endpoint has not returned"],
                               reason_codes=[DEVICE_STATE_CHANGED])
    except Exception as exc:
        detail = "; ".join(exc.reasons) if isinstance(exc, Rejected) else type(exc).__name__
        raise Rejected(["the actual state of device %s could not be verified: %s" % (device.name, detail)],
                       reason_codes=["unblock_state_unverified"]) from None
    try:
        admin_accounts.check_baseline(runtime, device, accounts, preview=True, reconcile=False)
    except Rejected:
        raise Rejected(["the administrator accounts changed since the last operation; a person investigates and"
                        " lifts the block with the operator command admin unblock"],
                       reason_codes=["unblock_operator_only"]) from None
    if leftovers:
        undo_fortinet.require_ntp_cleanup(plan)
        raise Rejected(["a safeguard is still installed on the device: %s; a person runs admin recover"
                        % ", ".join(leftovers)], reason_codes=["unblock_state_unverified"])
    if side is None:
        raise Rejected(["the device matches neither the state before nor the state after operation %s; a person"
                        " investigates" % record["change_id"]], reason_codes=["unblock_state_unverified"])
    if side != MCP_UNBLOCK_SIDE:
        raise Rejected(["the device is in the state before operation %s (its change is not on the device); MCP"
                        " admin_unblock lifts only a block whose change is verified on the device: a person"
                        " investigates, runs admin recover if needed and lifts the block with the operator command"
                        " admin unblock" % record["change_id"]], reason_codes=["unblock_operator_only"])
    expected = plan["predicted"][side]
    if (plan.get("oneshot") or steps.compares_check_view(plan)
            or family_eos_undo.compares_check_view(device, plan)):
        expected = engine.check_view(plan, expected)
    if seen != expected:
        raise Rejected(["the check account sees the object in another state than the write account (%s side of"
                        " operation %s)" % (side, record["change_id"])], reason_codes=["unblock_state_unverified"])
    state = plan["predicted"][side]
    return blocked, record, side, state, unblock_digest(device.name, blocked, record, side, state)


def _unblock_answer(device, checked) -> dict:
    from netops_admin import public_output

    blocked, record, side, state, digest = checked
    plan = record["plan"]
    return {
        "device": device.name,
        "blocked": {"reason": blocked.get("reason"), "change_id": blocked.get("change_id")},
        "change_id": record["change_id"],
        "operation_result": record.get("result"),
        "operation_reason": record.get("reason"),
        "table": plan.get("table"), "op": plan.get("op"), "key": plan.get("key"),
        "observed": side,
        "object": public_output.project(state),
        "unblock_sha256": digest,
        "effect": ("lifts only the block; the operation stays %s and is not confirmed, the device keeps the %s state,"
                   " the account baseline and undelivered notifications are kept" % (record.get("result"), side)),
    }


def _unblock_device(runtime, device_name: str):
    device = runtime.config.devices.get(device_name)
    if device is None:
        raise Rejected(["device %s is not configured" % shown(device_name)], reason_codes=[OBJECT_MISSING])
    return device


def preview_unblock(runtime, device_name: str, issue=False) -> dict:
    """Every check of admin_unblock without a change: the device is read, nothing is written or journaled.

    issue (MCP admin_unblock_preview with mcp_undo enabled): the earlier preview of the device is withdrawn and a ready
    one is recorded as the one whose unblock_sha256 admin_unblock accepts."""
    try:
        device = _unblock_device(runtime, device_name)
        with runtime.store.lock(device.name), netops_admin.execute._target_lock(device):
            if issue:
                runtime.store.withdraw_preview(device.name, "unblock")
            checked = _unblock_check(runtime, device)
            if issue and checked is not None:
                netops_admin.execute._issue_preview(runtime, device.name, "unblock", checked[1]["change_id"], checked[4])
    except BudgetExhausted:
        raise
    except Rejected:
        netops_admin.execute._count_rejection(runtime)
        raise
    if checked is None:
        return {"result": "not-blocked", "device": device.name}
    return dict(_unblock_answer(device, checked), result="ready")


def unblock_observed(runtime, device_name: str, reason: str, expected_unblock_sha256) -> dict:
    """MCP admin_unblock: lift the block approved by its admin_unblock_preview after reading the device again.

    Unlike the operator command admin unblock it keeps the account baseline and undelivered notifications, and lifts
    only the block of an unknown or revert-failed operation; the operation result is not changed."""
    try:
        device = _unblock_device(runtime, device_name)
        if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_UNBLOCK_REASON:
            raise Rejected(["reason must be a non-empty text of at most %d characters" % MAX_UNBLOCK_REASON],
                           reason_codes=[VALUE_INVALID])
        if not isinstance(expected_unblock_sha256, str) or not PLAN_SHA256.fullmatch(expected_unblock_sha256):
            raise Rejected(["expected_unblock_sha256 must be 64 lowercase hexadecimal characters"],
                           reason_codes=[VALUE_INVALID])
        runtime.audit.check_writable()
        with runtime.store.lock(device.name), netops_admin.execute._target_lock(device):
            checked = _unblock_check(runtime, device)
            if checked is None:
                return {"result": "not-blocked", "device": device.name}
            blocked, record, side, state, digest = checked
            # only the hash of the issued preview, once; the refusal never names
            # the current digest, which the action would accept
            netops_admin.execute._redeem_preview(runtime, device.name, "unblock", record["change_id"], expected_unblock_sha256,
                            "unblock_changed")
            if digest != expected_unblock_sha256:
                raise Rejected([UNBLOCK_CHANGED], reason_codes=["unblock_changed"],
                               reason_details=[{"code": "unblock_changed", "expected": expected_unblock_sha256}])
            runtime.store.unblock(device.name, blocked)
            netops_admin.execute._step(runtime, record, "unblocked_observed_%s" % side)
            runtime.audit.event("administrative", device=device.name, action="unblock observed %s" % side,
                                reason_characters=len(reason), change_id=record["change_id"])
    except BudgetExhausted:
        raise
    except Rejected:
        netops_admin.execute._count_rejection(runtime)
        raise
    return dict(_unblock_answer(device, checked), result="unblocked")


def _waived(runtime, change_id: str) -> bool:
    changed = []

    def waive(current):
        if current.get("notification") not in UNDELIVERED:
            return False
        current["notification"] = "waived"
        changed.append(True)
        return True

    runtime.store.update(change_id, waive)
    return bool(changed)
