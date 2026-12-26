"""The Cisco part of execute_clear: checkpoint, IOS save, BGP refresh, packet capture and the clear and save steps of
IOS, IOS XE and NX-OS.

Reach the journal steps and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

import netops_admin
from netops_admin import (
    cisco_bgp_profiles, cisco_capture_profiles, cisco_routing, engine, family_cisco_dispatch, family_cisco_prepare,
    nxos_clear,
)
from netops_admin.errors import Rejected
from netops_admin.execute_values import PLAN_CHANGED

SAVE_UNREADABLE = "nxos_save_diff_unreadable"


def _execute_cisco_checkpoint(runtime, access, record, device, request, adapter):
    from netops_admin import cisco_restore

    plan = record["plan"]
    selected = cisco_restore.target(device.platform, request)
    spec = netops_admin.execute._spec(record)
    try:
        running = netops_admin.execute._snapshot(access, adapter, request.table)
        reasons = adapter.prechecks(access, device, running, spec, saving=True)
        if reasons:
            raise Rejected(reasons, reason_codes=["cisco_checkpoint_preflight"])
        before, _, _, _ = cisco_restore.prepare(access, device, selected, running, plan["firmware"])
        if before != plan["predicted"]["before"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        if selected.operation == "restore":
            latest = netops_admin.execute._snapshot(access, adapter, request.table)
            if cisco_restore.configuration_digest(device.platform, plan["firmware"], latest) != before["running_sha256"]:
                raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    except Rejected as exc:
        return netops_admin.execute._finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return netops_admin.execute._finish(runtime, record, "rejected", "checkpoint recheck is unreadable", reason_code="cisco_read_unreadable")
    netops_admin.execute._step(runtime, record, "change_start")
    try:
        cisco_restore.dispatch(access, selected, running, spec)
        netops_admin.execute._step(runtime, record, "change_applied")
        observed, _ = cisco_restore.observe(access, selected, netops_admin.execute._snapshot(access, adapter, request.table), plan["firmware"])
        if cisco_restore.verified(plan, observed):
            if selected.operation == "restore":
                # startup-config keeps its contents until a separately approved save
                netops_admin.execute._step(runtime, record, "running_configuration_only")
            netops_admin.execute._step(runtime, record, "postcheck_passed")
            return netops_admin.execute._finish(runtime, record, "confirmed")
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "postcheck_failed", netops_admin.execute._error_detail(record.get("plan"), exc, type(exc).__name__))
    return netops_admin.execute._finish(runtime, record, "unknown", "checkpoint outcome could not be verified")


def _execute_ios_save(runtime, access, record):
    from netops_admin import ios
    from netops_admin import exec_ios, ios_save
    from netops_admin.access import fresh_ssh_readback

    plan = record["plan"]
    try:
        if exec_ios.pending(access) is not None:
            raise Rejected(["an IOS revert timer is pending"], reason_codes=["rollback_timer_pending"])
        if ios_save.read(access, plan["firmware"]) != plan["predicted"]["before"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    except Rejected as exc:
        return netops_admin.execute._finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return netops_admin.execute._finish(runtime, record, "rejected", "IOS save preflight is unreadable",
                       reason_code="ios_save_diff_unreadable")
    netops_admin.execute._step(runtime, record, "change_start")
    try:
        if not exec_ios.persist(access, netops_admin.execute._spec(record)):
            return netops_admin.execute._finish(runtime, record, "unknown", "save command acceptance unverified")
        netops_admin.execute._step(runtime, record, "change_applied")
        fresh_ssh_readback(access)
        if ios_save.read(access, plan["firmware"]) != plan["predicted"]["after"]:
            return netops_admin.execute._finish(runtime, record, "unknown", "saved configuration does not match the approved running configuration")
        ios.privilege(access.check_query(exec_ios.QUERY_PRIVILEGE))
    except Exception:
        return netops_admin.execute._finish(runtime, record, "unknown", "save outcome unverified")
    netops_admin.execute._step(runtime, record, "postcheck_passed")
    return netops_admin.execute._finish(runtime, record, "confirmed")


def save_digest(text):
    from netops_admin import nxos

    return nxos.save_snapshot_digest(text)


def read_save(access, approved):
    """The save diff and the snapshot digest right before the save."""
    from netops_admin import exec_nxos

    exec_nxos.save_prechecks(access)
    current = save_digest(access.snapshot())
    return exec_nxos.read_save_diff(access), current


def unsaved(access, expected):
    """The reason why the save is not confirmed, or None."""
    from netops_admin import exec_nxos

    if exec_nxos.read_save_diff(access) != expected:
        return "running and startup still differ after save"
    return None


def _execute_cisco_bgp_refresh(runtime, access, record, target, request):
    from netops_admin.access import fresh_ssh_readback

    plan = record["plan"]
    platform = plan["platform"]
    device = runtime.config.devices[plan["device"]]
    try:
        text = access.snapshot()
        if cisco_bgp_profiles.config_digest(platform, text) != plan["snapshot_sha256"]:
            raise cisco_routing.refuse(PLAN_CHANGED, "plan_changed")
        before = family_cisco_prepare._cisco_bgp_prechecks(access, device, target, request, text)
        stable = ("peer", "remote-as", "established", "dropped")
        if any(before[name] != plan["predicted"]["before"][name] for name in stable):
            raise cisco_routing.refuse(PLAN_CHANGED, "plan_changed")
    except Rejected as exc:
        return netops_admin.execute._finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "change_refused", type(exc).__name__)
        return netops_admin.execute._finish(runtime, record, "rejected", "BGP preflight unavailable",
                       reason_code="clear_readback_unreadable")
    netops_admin.execute._step(runtime, record, "change_start")
    try:
        if access.apply(plan["commands"], netops_admin.execute._spec(record)) != 1:
            return netops_admin.execute._finish(runtime, record, "unknown", "BGP soft refresh acceptance unverified")
        netops_admin.execute._step(runtime, record, "change_applied")
        fresh_ssh_readback(access)
        for _attempt in range(10):
            runtime.sleep(3)
            after = cisco_bgp_profiles.refresh_read(access, target)
            record["readback"] = after
            if after["state"] != "established" or any(after[name] != before[name] for name in stable):
                break
            if after["refresh-sent"] > before["refresh-sent"]:
                if cisco_bgp_profiles.config_digest(platform, access.snapshot()) == plan["snapshot_sha256"]:
                    netops_admin.execute._step(runtime, record, "bgp_refresh_sent")
                    return netops_admin.execute._finish(runtime, record, "refresh-sent", family_cisco_dispatch.BGP_REFRESH_SENT)
                break
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "postcheck_failed", netops_admin.execute._error_detail(record.get("plan"), exc, type(exc).__name__))
    return netops_admin.execute._finish(runtime, record, "unknown", "BGP refresh dispatch with an unchanged session and configuration was not verified")


def _execute_capture(runtime, access, record, target):
    from netops_admin import ios
    from netops_admin.access import AccessError

    plan = record["plan"]
    device = runtime.config.devices[record["device"]]
    try:
        snapshot = access.snapshot()
        if ios.clear_snapshot_digest(snapshot) != plan["snapshot_sha256"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        cisco_capture_profiles.capture_prechecks(access, device, target, snapshot)
    except Rejected as exc:
        return netops_admin.execute._finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except (AccessError, TimeoutError):
        return netops_admin.execute._finish(runtime, record, "rejected", "capture preflight unavailable", reason_code="capture_scope")
    netops_admin.execute._step(runtime, record, "change_start")
    try:
        record["readback"] = cisco_capture_profiles.run_capture(
            access, netops_admin.execute._spec(record), target, runtime.sleep,
            export_started=lambda: netops_admin.execute._step(runtime, record, "capture_export_started"))
        if ios.clear_snapshot_digest(access.snapshot()) != plan["snapshot_sha256"]:
            return netops_admin.execute._finish(runtime, record, "unknown", "running configuration changed during capture")
    except (Rejected, AccessError, TimeoutError):
        netops_admin.execute._step(runtime, record, "postcheck_failed", "capture export or cleanup could not be verified")
        return netops_admin.execute._finish(runtime, record, "unknown", "capture export or cleanup could not be verified")
    netops_admin.execute._step(runtime, record, "postcheck_passed")
    return netops_admin.execute._finish(runtime, record, "confirmed")


def clear_traits(plan, target):
    """What the shared clear asks of this family (see execute_clear._execute_clear)."""
    if isinstance(target, (cisco_capture_profiles.CaptureTarget, cisco_bgp_profiles.RefreshTarget)):
        return frozenset(("own-run",))
    if plan["platform"] == "nxos":
        return frozenset(("timed",) if plan["table"] in ("port-counters", "mac-address-table") else ())
    # A complete but inconclusive IOS XE clear readback leaves no configuration to restore.
    return frozenset(("own-send", "refused-unsent", *(("config-verified",) if plan["platform"] == "iosxe" else ())))


def run_clear(runtime, access, record, target, request):
    if isinstance(target, cisco_capture_profiles.CaptureTarget):
        return _execute_capture(runtime, access, record, target)
    return _execute_cisco_bgp_refresh(runtime, access, record, target, request)


def send_clear(runtime, access, record, target, spec):
    from netops_admin import exec_ios

    return exec_ios.write_clear(access, spec, target, record["plan"])


def read_back_clear(runtime, access, record, target, *, spec, sent, before):
    from netops_admin import ios
    from netops_admin import exec_ios, exec_nxos

    plan = record["plan"]
    if plan["platform"] == "nxos":
        observed = exec_nxos.observe_clear(access, plan["table"], target)
        since_send = None if sent is None else runtime.monotonic() - sent
        matches, record["readback"] = nxos_clear.readback(
            plan, observed, netops_admin.execute.time.time() - record["created_at_epoch"], since_send=since_send)
        return matches, nxos_clear.config_digest(access.snapshot())
    before = before if plan["platform"] == "iosxe" else plan["predicted"]["before"]
    if target.table == engine.cisco_port_auth.REAUTH:
        seconds = runtime.config.devices[record["device"]].reauth_readback_seconds
        deadline = netops_admin.execute._Deadline(runtime, seconds, "reauthentication readback timed out")
        while True:
            try:
                observed = deadline.read(access, exec_ios.observe_clear, target, floor=0)
            except Rejected as exc:
                if exc.reason_codes != ["clear_readback_unreadable"] or not deadline.poll(2, reserve=1):
                    raise
                continue
            matches, record["readback"] = exec_ios.clear_readback(target, before, observed,
                                                                 platform=plan["platform"])
            if matches or not deadline.poll(2, reserve=1):
                break
    else:
        observed = exec_ios.observe_clear(access, target)
        matches, record["readback"] = exec_ios.clear_readback(target, before, observed, platform=plan["platform"])
    return matches, ios.clear_snapshot_digest(access.snapshot())
