"""Irreversible operations: clear, save, checkpoint, BGP refresh and Junos restart.

The steps of one vendor are in family_cisco_clear, family_eos_clear, family_junos_clear and the plugins.
Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

import hashlib


import netops_admin
from netops_admin import plugin_host
from netops_admin.errors import Rejected
from netops_admin.execute_values import PLAN_CHANGED


def _execute_save(runtime, access, record):
    from netops_admin.access import fresh_ssh_readback

    plan = record["plan"]
    approved = plan["predicted"]["before"]
    cisco = plugin_host.cisco_layer("adapter.aapply").execute_clear___execute_save(plan["platform"])
    family = (plugin_host.cisco_steps(cisco) if cisco is not None
              else plugin_host.family_layer("eos", "adapter.family_eos_clear"))
    reader = access if cisco is not None else plugin_host.as_api(access)
    try:
        diff, current = family.read_save(reader, approved)
        if diff != approved or current != plan["snapshot_sha256"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    except Rejected as exc:
        return netops_admin.execute._finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return netops_admin.execute._finish(runtime, record, "rejected", "save preflight is unreadable",
                       reason_code=family.SAVE_UNREADABLE)
    netops_admin.execute._step(runtime, record, "change_start")
    try:
        if access.apply(plan["commands"], netops_admin.execute._spec(record)) != 1:
            return netops_admin.execute._finish(runtime, record, "unknown", "save command acceptance unverified")
        netops_admin.execute._step(runtime, record, "change_applied")
        fresh_ssh_readback(access)
        reason = family.unsaved(reader, plan["predicted"]["after"])
        if reason is not None:
            return netops_admin.execute._finish(runtime, record, "unknown", reason)
        if family.save_digest(access.snapshot()) != plan["snapshot_sha256"]:
            return netops_admin.execute._finish(runtime, record, "unknown", "foreign change during save")
    except Exception:
        return netops_admin.execute._finish(runtime, record, "unknown", "save outcome unverified")
    netops_admin.execute._step(runtime, record, "postcheck_passed")
    return netops_admin.execute._finish(runtime, record, "confirmed")


def _execute_clear(runtime, access, record, request) -> dict:
    """The order of the steps is shared; the module of the family answers where the vendors differ. Its clear_traits:
    own-run (run_clear does the whole operation), recheck (recheck_clear before the start), recovery (recover_clear
    instead of a clear), timed (the readback needs the moment of the send), own-send (send_clear sends the command),
    refused-unsent (a refusal of the send sent nothing), named-failure (a failed clear names its code), exact-readback
    (no entry can be learned again), config-verified (a mismatch leaves no configuration to restore)."""
    from netops_admin.access import fresh_ssh_readback

    plan = record["plan"]
    platform = plan["platform"]
    target = netops_admin.execute._clear_target(platform, request)
    fortinet = plugin_host.family_layer("fortios", "adapter.clear_fortinet")
    extreme = plugin_host.xt_layer("adapter.clear_extreme")
    clock = None
    cisco = None
    if platform in fortinet.PLATFORMS:
        family = fortinet
    elif platform in extreme.PLATFORMS:
        family = extreme
    else:
        junos = plugin_host.family_layer("junos", "adapter.family_junos_dispatch")
        eos = plugin_host.family_layer("eos", "adapter.family_eos_dispatch")
        for dispatch, load in (
            (junos, lambda: plugin_host.family_layer(platform, "adapter.family_junos_clear")),
            (eos, lambda: plugin_host.family_layer(platform, "adapter.family_eos_clear")),
        ):
            if platform in dispatch.clear_kinds():
                family = load()
                clock = family.CLEAR_CLOCK
                break
        else:
            cisco = plugin_host.cisco_layer("adapter.aapply").execute_clear___execute_clear()
            family = plugin_host.cisco_steps(cisco)
    traits = family.clear_traits(plan, target)
    if "own-run" in traits:
        options = {"now": netops_admin.execute.time.time} if clock == "run" else {}
        runner_access = plugin_host.cisco_access(access) if cisco is not None else access
        return family.run_clear(runtime, runner_access, record, target, request, **options)
    spec = netops_admin.execute._spec(record)
    if "recheck" in traits:
        refusal = family.recheck_clear(runtime, access, record, target)
        if refusal is not None:
            return netops_admin.execute._finish(runtime, record, "rejected", refusal[0], reason_code=refusal[1])
    netops_admin.execute._step(runtime, record, "change_start")
    if "recovery" in traits:
        try:
            after = family.recover_clear(runtime, access, record, target, spec)
        except Exception as exc:
            netops_admin.execute._step(runtime, record, "postcheck_failed", netops_admin.execute._error_detail(record.get("plan"), exc, type(exc).__name__))
            return netops_admin.execute._finish(runtime, record, "unknown", family.RECOVERY_UNREADABLE)
        mismatch = family.recovery_mismatch(record, after)
        if mismatch is not None:
            return netops_admin.execute._finish(runtime, record, "unknown", mismatch)
        netops_admin.execute._step(runtime, record, "postcheck_passed")
        return netops_admin.execute._finish(runtime, record, "confirmed")
    timed = "timed" in traits
    sent = before = None

    def mark_sent():
        nonlocal sent
        if guard is not None and not guard():
            return False
        sent = runtime.monotonic()
        return True

    if timed:
        guard = access.line_guard
        access.line_guard = mark_sent
    try:
        if "own-send" in traits:
            accepted, before = family.send_clear(runtime, access, record, target, spec)
        else:
            accepted = access.apply(plan["commands"], spec)
    except Rejected as exc:
        if "refused-unsent" in traits:
            netops_admin.execute._step(runtime, record, "change_refused", exc.reason_codes[0])
            return netops_admin.execute._finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
        netops_admin.execute._step(runtime, record, "change_failed", type(exc).__name__)
        return netops_admin.execute._finish(runtime, record, "unknown", "clear command acceptance unverified",
                       **({"reason_code": exc.reason_codes[0]} if "named-failure" in traits else {}))
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "change_failed", type(exc).__name__)
        return netops_admin.execute._finish(runtime, record, "unknown", "clear command acceptance unverified")
    finally:
        if timed:
            access.line_guard = guard
    if accepted != 1:
        netops_admin.execute._step(runtime, record, "change_failed", "no accepted command")
        return netops_admin.execute._finish(runtime, record, "unknown", "clear command acceptance unverified")
    netops_admin.execute._step(runtime, record, "change_applied")
    try:
        fresh_ssh_readback(access)
        options = {"now": netops_admin.execute.time.time} if clock == "readback" else {}
        matches, current_hash = family.read_back_clear(runtime, plugin_host.as_api(access) if options else access,
                                                       record, target, spec=spec, sent=sent, before=before, **options)
        if current_hash is None:
            current_hash = hashlib.sha256(access.snapshot().encode("utf-8")).hexdigest()
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "postcheck_failed", netops_admin.execute._error_detail(record.get("plan"), exc, type(exc).__name__))
        if "named-failure" in traits:
            reason, code = family.readback_failure(exc.reason_codes if isinstance(exc, Rejected) else None)
            return netops_admin.execute._finish(runtime, record, "unknown", reason, reason_code=code)
        return netops_admin.execute._finish(runtime, record, "unknown", "clear readback unavailable")
    if current_hash != plan["snapshot_sha256"]:
        netops_admin.execute._step(runtime, record, "postcheck_failed", "configuration differs")
        return netops_admin.execute._finish(runtime, record, "unknown", "foreign change")
    if not matches:
        netops_admin.execute._step(runtime, record, "postcheck_failed", "operational state differs")
        return netops_admin.execute._finish(runtime, record, "unknown", "clear readback mismatch",
                       verified_clear_config="config-verified" in traits)
    relearned = (0 if "exact-readback" in traits
                 else sum(1 for entry in record["readback"].get("entries", ()) if entry.get("relearned")))
    if relearned:
        # live traffic learned the target again after the clear; this is not a mismatch
        netops_admin.execute._step(runtime, record, "relearned", "%d entries learned again after the clear" % relearned)
    netops_admin.execute._step(runtime, record, "postcheck_passed")
    return netops_admin.execute._finish(runtime, record, "confirmed")
