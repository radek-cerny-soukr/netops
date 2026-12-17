"""FortiOS clear execution: the scoped session clear and the FortiOS branches of the clear readback.

The role keeps the operation state (locks, record store, journal) and the dispatcher over the platforms. It calls
these functions with its runtime, access and record and receives the finished result of the operation. Services of
the role (journal step, finish, command spec, the plan-changed text) come through ``host.execute``.
"""

from __future__ import annotations

from netops_core.api import AccessError, Rejected
from netops_core.host import AdminHost

from ..plan import fortios, fortios_ap, fortios_lease
from . import exec_fortios


def execute_fortios_clear(runtime, access, record, target, *, host: AdminHost) -> dict:
    """The scoped clear of FortiOS sessions: observe the approved sessions under a filter, clear, read back."""
    execute = host.execute
    plan = record["plan"]
    approved = plan["predicted"]["before"]
    protected = runtime.config.devices[record["device"]].protected
    attempted = False

    def clear_and_read(query):
        nonlocal attempted
        before = exec_fortios.clear_observe(query, target, protected=protected)
        if before != approved:
            raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
        execute.step(runtime, record, "change_start")
        attempted = True
        if access.apply([fortios.SESSION_CLEAR], execute.spec(record)) != 1:
            raise AccessError("the session clear command was not acknowledged")
        execute.step(runtime, record, "change_applied")
        return exec_fortios.clear_observe(query, target)

    try:
        if exec_fortios.clear_checksum(access) != plan["snapshot_sha256"]:
            raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
        after = exec_fortios.with_clear_filter(access, target, plan["firmware"], clear_and_read)
        checked = exec_fortios.clear_checked_observation(access, target, plan["firmware"])
        record["readback"] = checked
        if exec_fortios.clear_checksum(access, check=True) != plan["snapshot_sha256"]:
            execute.step(runtime, record, "postcheck_failed", "configuration differs")
            return execute.finish(runtime, record, "unknown", "foreign change")
    except Rejected as exc:
        execute.step(runtime, record, "postcheck_failed" if attempted else "change_refused",
                     ", ".join(exc.reason_codes))
        return execute.finish(runtime, record, "unknown" if attempted else "rejected", " / ".join(exc.reasons),
                              reason_code=exc.reason_codes[0])
    except AccessError:
        execute.step(runtime, record, "change_failed", "clear command acceptance unverified")
        return execute.finish(runtime, record, "unknown", "clear command acceptance unverified")
    cleared = {entry["serial"] for entry in approved["entries"]}
    if any(entry["serial"] in cleared for view in (after, checked) for entry in view["entries"]):
        execute.step(runtime, record, "postcheck_failed", "one or more original sessions remain")
        return execute.finish(runtime, record, "unknown", "clear readback mismatch")
    execute.step(runtime, record, "postcheck_passed")
    return execute.finish(runtime, record, "confirmed")


def ipsec_recovery_mismatch(readback, after, plan):
    """The reason an IPsec tunnel recovery is not confirmed by its readback, or None when it is."""
    if after.rest_digest(fortios.PHASE2_TABLE, "") != plan["snapshot_sha256"]:
        return "configuration changed during IPsec recovery"
    if readback["after"] != plan["predicted"]["after"] or (
            plan["predicted"]["before"]["up"] and not (readback["down_observed"] or readback["sas_replaced"])):
        return "IPsec recovery transition was not observed"
    return None


def readback_wireless(runtime, access, record, target, *, host: AdminHost):
    """Read the associated stations until the target has left (four reads). Returns (matches, config digest)."""
    plan = record["plan"]
    for attempt in range(4):
        if attempt:
            runtime.sleep(0.25)
        stations = fortios_ap.stations(exec_fortios.clear_query(access, fortios_ap.STATIONS, check=True))
        if target.key not in stations:
            break
    matches = target.key not in stations
    record["readback"] = {"mac": target.key, "associated": not matches}
    snapshot = fortios.load(access.snapshot(), plan["firmware"], requests=host.request)
    return matches, fortios_lease.config_digest(snapshot)


def readback_lease(access, record, target, *, host: AdminHost):
    """Compare the DHCP lease list with the released lease. Returns (matches, config digest)."""
    plan = record["plan"]
    observed = exec_fortios.observe_clear(access, target)
    matches, record["readback"] = fortios_lease.readback(plan, observed)
    snapshot = fortios.load(access.snapshot(), plan["firmware"], requests=host.request)
    return matches, fortios_lease.config_digest(snapshot)
