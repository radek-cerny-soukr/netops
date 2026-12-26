"""The Junos part of execute_clear: the restart and the clear steps of Junos.

Reach the journal steps and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

import hashlib

import netops_admin
from netops_admin import junos_maintenance
from netops_admin.errors import Rejected
from netops_admin.execute_values import PLAN_CHANGED


def _execute_junos_reboot(runtime, access, record):
    from netops_admin.access import AccessError

    plan = record["plan"]
    before = plan["predicted"]["before"]
    try:
        snapshot = access.snapshot()
        current, device_requested_at = junos_maintenance.observe(access)
        if current != before or hashlib.sha256(snapshot.encode("utf-8")).hexdigest() != plan["snapshot_sha256"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        junos_maintenance.prechecks(access, snapshot, netops_admin.execute._spec(record))
    except Rejected as exc:
        return netops_admin.execute._finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except (AccessError, TimeoutError):
        return netops_admin.execute._finish(runtime, record, "rejected", "Junos reboot preflight read failed",
                       reason_code=junos_maintenance.UNVERIFIED)
    record.update(requested_at=netops_admin.execute.time.time(), device_requested_at=device_requested_at)
    netops_admin.execute._step(runtime, record, "change_start")
    if not junos_maintenance.send(access, netops_admin.execute._spec(record)):
        deadline = netops_admin.execute._Deadline(runtime, junos_maintenance.STATUS_READ_SECONDS, "Junos reboot dispatch readback timed out")
        try:
            observed, _ = deadline.read(access, junos_maintenance.observe, floor=0)
        except Rejected:
            observed = None
        if observed == before:
            return netops_admin.execute._finish(runtime, record, "rejected", "The reboot confirmation was not sent and the boot is unchanged",
                           reason_code="junos_reboot_not_dispatched")
        return netops_admin.execute._finish(runtime, record, "unknown", "Junos reboot confirmation dispatch could not be verified",
                       reason_code=junos_maintenance.UNVERIFIED)
    record["result"] = "restarting"
    netops_admin.execute._step(runtime, record, "change_applied")
    return record


def _verify_junos_reboot(runtime, device, record):
    from netops_admin.access import AccessError, operation

    def unverified():
        return netops_admin.execute._finish(runtime, record, "unknown", "Junos post-reboot version, management or configuration is unverified",
                       reason_code=junos_maintenance.UNVERIFIED)

    steps = {step["step"] for step in record["steps"]}
    if "postcheck_passed" in steps:
        return netops_admin.execute._finish(runtime, record, "confirmed")
    if "change_start" not in steps:
        return netops_admin.execute._finish(runtime, record, "rejected", "interrupted before any mutation",
                       reason_code="interrupted_before_mutation")
    if "change_applied" not in steps or record.get("requested_at") is None or record.get("device_requested_at") is None:
        return unverified()
    plan = netops_admin.execute._stored_plan(runtime, record)
    expires = record["requested_at"] + plan.get(junos_maintenance.WINDOW, junos_maintenance.RETURN_SECONDS)
    remaining = expires - netops_admin.execute.time.time()
    if remaining <= 0 or device.platform != plan["platform"] or device.host_key_fingerprint != plan.get("host_key_fingerprint"):
        return unverified()
    deadline = netops_admin.execute._Deadline(runtime, min(remaining, junos_maintenance.STATUS_READ_SECONDS), "Junos reboot readback timed out")
    try:
        with operation(runtime.access_factory(device)) as access:
            observed, _ = deadline.read(access, junos_maintenance.observe, floor=0)
            if not junos_maintenance.new_boot(observed, plan["predicted"]["before"], record["device_requested_at"]):
                return unverified() if netops_admin.execute.time.time() >= expires else record
            record["readback"] = observed
            if any(observed[name] != value for name, value in plan["predicted"]["after"].items()):
                return unverified()
            snapshot = deadline.read(access, lambda reader: reader.snapshot(), floor=0)
    except (AccessError, TimeoutError, Rejected):
        return unverified() if netops_admin.execute.time.time() >= expires else record
    if netops_admin.execute.time.time() >= expires or hashlib.sha256(snapshot.encode("utf-8")).hexdigest() != plan["snapshot_sha256"]:
        return unverified()
    netops_admin.execute._step(runtime, record, "postcheck_passed")
    return netops_admin.execute._finish(runtime, record, "confirmed")


def clear_traits(plan, target):
    """What the shared clear asks of this family (see execute_clear._execute_clear)."""
    if isinstance(target, junos_maintenance.Target):
        return frozenset(("own-run",))
    return frozenset(("own-send",) if plan["op"] == "failover" else ())


def run_clear(runtime, access, record, target, request):
    return _execute_junos_reboot(runtime, access, record)


def send_clear(runtime, access, record, target, spec):
    from netops_admin import exec_junos_srx

    plan = record["plan"]
    current = access.snapshot()
    if hashlib.sha256(current.encode("utf-8")).hexdigest() != plan["snapshot_sha256"]:
        raise Rejected(["Configuration changed after the approved failover plan."], reason_codes=["plan_changed"])
    exec_junos_srx.failover_prechecks(access, runtime.config.devices[record["device"]], target,
                                       plan["predicted"]["before"], current)
    return int(exec_junos_srx.send_failover(access, target, plan["predicted"]["before"])), None


def read_back_clear(runtime, access, record, target, *, spec, sent, before):
    from netops_admin import exec_junos, exec_junos_srx

    plan = record["plan"]
    if plan["op"] == "failover":
        matches, record["readback"] = exec_junos_srx.read_failover(access, plan, target, runtime.sleep)
    else:
        matches, record["readback"] = exec_junos.read_back_clear(access, plan, target, runtime.sleep)
    return matches, None
