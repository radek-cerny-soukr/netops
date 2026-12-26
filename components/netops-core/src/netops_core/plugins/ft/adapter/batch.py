"""FortiOS parts of the Admin execution: profile batches, API administrator and IPsec stops, postcheck readbacks.

Ported from A/execute.py (1.0.23): ``_require_batch_identity``, ``_checked_policy_return``,
``_stop_api_before_write``, ``_stop_ipsec_before_write``, the FortiOS branches of ``_postcheck_observed`` and the
FortiOS pre-write checks of ``_execute``. The role keeps the locks, the journal and the dispatch between families;
it passes the plugin the services it needs through ``host`` and translates ``api.Rejected`` into its own error.
"""

from netops_core.api import ANSWER_UNREADABLE, DEVICE_STATE_CHANGED, Rejected
from netops_core.host import AdminHost

from ..plan import fortios, fortios_tab_admin, fortios_tab_wifi
from . import exec_fortios

API_TABLE = fortios_tab_admin.API_TABLE
MANAGEMENT_TABLES = fortios_tab_admin.MANAGEMENT_TABLES
WTP_PROFILE = fortios_tab_wifi.WTP_PROFILE
SWITCH_PORT = fortios.SWITCH_PORT
PHASE2_TABLE = fortios.PHASE2_TABLE


def require_batch_identity(undo_plan, identity, before_text, *, host: AdminHost):
    """The undo of a profile batch deletes a created object only while it still holds the UUID its step journaled;
    a step journaled without it (before the binding) proves no identity. Checked before any write."""
    for index, journaled in sorted(identity.items()):
        step = undo_plan["batch_steps"][index - 1]
        uuid = fortios.object_uuid(journaled)
        if uuid is None:
            raise Rejected(["step %d of the original batch has no verified object identity" % index],
                           reason_codes=["undo_identity_mismatch"])
        entry = (fortios.load(before_text, step["firmware"], requests=host.request).entries(step["table"])
                 or {}).get(step["key"])
        if entry is None or fortios.object_uuid(entry.value("uuid")) != uuid:
            raise Rejected(["the object identity of step %d differs from the original creation" % index],
                           reason_codes=["undo_identity_mismatch"])


def checked_policy_return(access, plan, verdict, *, host: AdminHost):
    warnings = verdict.get("warnings", [])
    if warnings:
        expected = {**plan["predicted"]["before"], "uuid": warnings[0]["new_uuid"]}
        seen = host.engine.observed_state(plan, exec_fortios.observe(access, plan, before=True, host=host))
        if seen != expected:
            raise Rejected(["the check account could not verify the restored firewall policy and UUID"],
                           reason_codes=[DEVICE_STATE_CHANGED])
    return warnings


def stop_api_before_write(runtime, access, record, plan, reason, reason_codes, *, host: AdminHost):
    """Disarm an unused inverse without restoring over an administrator's concurrent change."""
    execute = host.execute
    access.line_guard = None
    if not (exec_fortios.safeguard_absent(access, record)
            or exec_fortios.remove_safeguard(access, record, execute.spec(record))):
        execute.step(runtime, record, "safeguard_removal_unverified")
        return execute.finish(runtime, record, "unknown", "safeguard cleanup unverified")
    execute.step(runtime, record, "safeguard_removed")
    # Sample after verified cleanup: the timer could fire while the removal is in progress.
    try:
        disarmed_in_time = exec_fortios.clock(access) < execute.fire_at(record)
    except Exception:
        disarmed_in_time = False
    if not disarmed_in_time:
        return execute.finish(runtime, record, "unknown",
                              "the timed inverse may have run; inspect the FortiOS API administrator and event log",
                              reason_code="fortios_api_safeguard_expiry_unverified")
    try:
        verdict = host.engine.verify(plan, access.snapshot().encode("utf-8"), expect="before")
        unchanged = (verdict["result"] == "match" and
                     fortios_tab_admin.api_checksum(access) == plan["api_checksum"])
    except Exception:
        return execute.finish(runtime, record, "unknown", "API administrator starting state could not be verified")
    execute.step(runtime, record, "starting_state_verified" if unchanged else "starting_state_changed")
    return execute.finish(runtime, record, "rejected", reason, reason_codes=reason_codes)


def stop_ipsec_before_write(runtime, access, record, plan, reason, reason_codes, *, host: AdminHost,
                            token_revocation):
    """Remove the unused safeguard of a Phase 2 update whose selector changed or vanished before the write: nothing
    was written, and the timed inverse must not write the earlier values over the change of another administrator.
    ``token_revocation(runtime, record, plan, removed)`` is the role's journal entry for the webhook token."""
    execute = host.execute
    access.line_guard = None
    if not (exec_fortios.safeguard_absent(access, record)
            or exec_fortios.remove_safeguard(access, record, execute.spec(record))):
        execute.step(runtime, record, "safeguard_removal_unverified")
        token_revocation(runtime, record, plan, False)
        return execute.finish(runtime, record, "unknown", "safeguard cleanup unverified")
    execute.step(runtime, record, "safeguard_removed")
    token_revocation(runtime, record, plan, True)
    # sampled after the verified removal: the timer could fire while the removal is in progress
    try:
        disarmed_in_time = exec_fortios.clock(access) < execute.fire_at(record)
    except Exception:
        disarmed_in_time = False
    if not disarmed_in_time:
        return execute.finish(runtime, record, "unknown",
                              "the timed inverse may have run before the safeguard was removed")
    return execute.finish(runtime, record, "rejected", reason, reason_codes=reason_codes)


def management_readback(access, plan, due, device, *, host: AdminHost):
    """FortiOS branch of ``_postcheck_observed`` for the management tables; an API administrator ends there."""
    return exec_fortios.verify_management_readback(access, plan, due - device.confirm_margin_seconds, host=host)


def wireless_broadcast_readback(runtime, access, plan, due, device, *, host: AdminHost):
    """FortiOS branch of ``_postcheck_observed`` for a FortiAP profile: the broadcast readback under its deadline."""
    deadline = host.execute.Deadline(runtime, min(60, due - device.confirm_margin_seconds - runtime.monotonic()),
                                     "FortiAP broadcast readback deadline reached")
    deadline.read(access, lambda check_access: exec_fortios.verify_wireless_broadcast(
        check_access, plan, lambda: deadline.poll(2, reserve=1)), floor=0)


def wait_switch_port(runtime, access, plan, due, device):
    """FortiOS branch of ``_postcheck_observed`` for a managed switch port: wait for the planned admin state."""
    before, after = (plan["predicted"][side].get("status", "up") for side in ("before", "after"))
    if before != after:
        exec_fortios.wait_switch_state(runtime, access, plan["key"], lambda state: state["admin"] == after,
                                       min(due - device.confirm_margin_seconds, runtime.monotonic() + 10))


def check_created_uuid(observed, created_uuid):
    """The check account read the UUID the write account read for a created object (a FortiOS create the role
    found to track a registered UUID)."""
    seen_uuid = fortios.object_uuid((observed or {}).get("uuid"))
    if created_uuid is None or seen_uuid is None:
        # an identity neither account read is no identity: two missing UUIDs never match
        raise Rejected(["the accounts read no identity for the created object"], reason_codes=[ANSWER_UNREADABLE])
    if seen_uuid != created_uuid:
        raise Rejected(["the two accounts read different identities for the created object"],
                       reason_codes=[DEVICE_STATE_CHANGED])


def switch_port_changed(access, plan, *, host: AdminHost):
    """``_execute``: the managed switch port no longer holds the state the cycle plan started from."""
    try:
        current = exec_fortios.switch_port_preflight(access, plan, host=host)
    except Rejected:
        current = None
    return current != plan["cycle_state"]


def api_prewrite(access, plan, plan_changed):
    """``_execute``: the API administrator events before the write; the checksum must be the planned one."""
    events = fortios_tab_admin.api_events(access)
    if fortios_tab_admin.api_checksum(access) != plan["api_checksum"]:
        raise Rejected([plan_changed], reason_codes=["plan_changed"])
    return events


def phase2_prewrite(access, plan, *, host: AdminHost):
    """``_execute``: right before a Phase 2 update the selector exists and the check account reads it in the planned
    starting state (its fingerprint). Returns None, or ``(reason, reason_codes)`` when nothing may be written."""
    try:
        observed = exec_fortios.observe(access, plan, before=True, host=host)
        if observed is None:
            raise Rejected(["the Phase 2 selector no longer exists"], reason_codes=["plan_changed"])
        if host.engine.observed_state(plan, observed) != host.engine.check_view(plan, plan["predicted"]["before"]):
            raise Rejected(["the Phase 2 selector changed after the approved preview"],
                           reason_codes=["plan_changed"])
    except Exception as exc:
        reason = (exc.reasons[0] if isinstance(exc, Rejected)
                  else "the Phase 2 selector could not be read before the write")
        codes = exc.reason_codes if isinstance(exc, Rejected) else ["clear_readback_unreadable"]
        return reason, codes
    return None
