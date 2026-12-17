"""FortiADC branch of the Admin compensation: the inverse of an unverified change on a device without an on-device timer.

Carried over from Admin ``execute`` (1.0.23: ``_adc_write_session_lost``, ``_fortiadc_audit_read``,
``_defer_adc_compensation``, ``_adc_ha_compensation_failure`` and the FortiADC blocks of ``_compensate``). The role keeps
the state (locks, the record, the store) and the dispatcher ``_compensate``; every function here takes the host, the
runtime and the record as arguments and returns the value the role returns (a finished record) or None to continue.
The FortiADC adapter and its session scope are passed as values (``adapter``, ``scope``): they belong to the adapter
point of the plugin and are not imported here.
"""
from netops_core.api import AuditSessionLost, Rejected
from netops_core.host import AdminHost
from netops_core.plugins.ft.adapter import fortiadc_snmp
from netops_core.plugins.ft.plan import fortiadc, fortiadc_plan


def adc_write_session_lost(is_fortiadc, access):
    """True when the adapter is the FortiADC one and its write session has been lost."""
    return is_fortiadc and getattr(access, "write_session_lost", lambda: False)()


def fortiadc_audit_read(host: AdminHost, access):
    """The FortiADC export for the auditor rules before a write: a lost write session refuses as an unreadable read."""
    try:
        return access.fortiadc_audit_read()
    except AuditSessionLost as exc:
        raise host.access.fortiadc_audit_rejected(exc.failure) from None


def defer_adc_compensation(host: AdminHost, runtime, record, reason):
    host.execute.step(runtime, record, "compensation_recovery_pending",
                      "FortiADC state must be verified in a new write session")
    return host.execute.finish(runtime, record, "unknown", reason)


def adc_ha_compensation_failure(host: AdminHost, runtime, access, record, plan, adapter):
    """After a compensation on the HA primary: None when the member state and the check view match the state before."""
    try:
        adapter.verify_ha_sync(access, runtime.sleep)
    except Rejected as exc:
        host.execute.step(runtime, record, "compensation_recovery_pending", exc.reason_codes[0])
        return host.execute.finish(runtime, record, "unknown", exc.reasons[0])
    try:
        observed = host.engine.observed_state(plan, adapter.observe(access, plan))
        if observed == host.engine.check_view(plan, plan["predicted"]["before"]):
            return None
    except Exception:
        pass
    reason = "check account could not verify FortiADC compensation"
    host.execute.step(runtime, record, "compensation_recovery_pending", reason)
    return host.execute.finish(runtime, record, "unknown", reason)


def adc_inverse_check(host: AdminHost, runtime, record, adapter, scope, access, plan, reason, snapshot, verdict,
                      snapshot_text, adc_postwrite):
    """The FortiADC part of ``_compensate`` before the inverse is written (the object is not in its state before).

    Returns ``(result, verdict, snapshot_text)``: ``result`` is the finished record when the compensation ends here,
    else None and the caller continues with the returned verdict and snapshot. ``snapshot()`` re-reads the snapshot
    text for the plan's table."""
    try:
        fortiadc.require_ha_write(access, plan.get("fortiadc_ha_role"))
    except Rejected as exc:
        host.execute.step(runtime, record, "compensation_recovery_pending", exc.reason_codes[0])
        return (host.execute.finish(runtime, record, "unknown", exc.reasons[0], reason_code=exc.reason_codes[0]),
                verdict, snapshot_text)
    try:
        snapshot_text = snapshot()
        verdict = host.engine.verify(plan, snapshot_text.encode("utf-8"), expect="before")
        conflict = None if verdict["object_matches"] else scope.compensation_conflict(
            plan, snapshot_text, record.get("fortiadc_health_check_pools_before", ()), adc_postwrite)
        if plan["table"] == "system status" and not verdict["object_matches"]:
            if not host.engine.verify(plan, snapshot_text.encode("utf-8"), expect="after")["object_matches"]:
                conflict = "the hostname differs from the planned write"
    except Exception:
        if adc_write_session_lost(True, access):
            return defer_adc_compensation(host, runtime, record, reason), verdict, snapshot_text
        conflict = "the compensation target or its dependencies could not be read"
    if (conflict is None and not verdict["object_matches"] and plan["table"] == fortiadc_plan.TABLE
            and plan["op"] == "create"):
        inverse_plan = {**plan, "op": "delete", "prechecks": [],
                        "predicted": {"before": plan["predicted"]["after"], "after": None}}
        try:
            adapter.plan_prechecks(access, runtime.config.devices[record["device"]], inverse_plan, snapshot_text,
                                   undo=True)
        except Rejected as exc:
            conflict = exc.reasons[0]
        except Exception:
            if adc_write_session_lost(True, access):
                return defer_adc_compensation(host, runtime, record, reason), verdict, snapshot_text
            conflict = "the compensation target's pool use could not be evaluated"
    if conflict:
        host.execute.step(runtime, record, "compensation_conflict", conflict)
        return (host.execute.finish(runtime, record, "unknown", "compensation requires intervention: " + conflict),
                verdict, snapshot_text)
    return None, verdict, snapshot_text


def adc_snmp_inverse_check(host: AdminHost, runtime, record, adapter, scope, access, plan, reason, recovering,
                           adc_postwrite, adc_snmp_create_checked):
    """The SNMPv3 recheck before an inverse is written. Returns the finished record, or None to write the inverse."""
    try:
        if plan["op"] == "create" and adc_snmp_create_checked and not recovering:
            # The held operation already observed absence, a successful write, and both readbacks.
            # Recheck the full export and the independent account before deleting without a poll.
            audited = access.fortiadc_audit_read()
            digest, _ = scope.fingerprint(audited, plan, side="after")
            if (adc_postwrite is None or digest != plan.get("fortiadc_audit_rest_sha256")
                    or not scope.target_matches(audited, plan)
                    or adapter.observe(access, plan) != plan["predicted"]["after"]):
                raise fortiadc_snmp.refusal("the SNMPv3 compensation target or scope changed")
        else:
            if getattr(access, "secret_bundle", None) is None:
                fortiadc_snmp.bind_bundle(access, plan, runtime.store.secret_tag_key(), profiles=host.profiles)
            if plan["op"] == "create":
                fortiadc_snmp.prove_credentials(access, plan, host=host)
            else:
                fortiadc_plan.require_create_absent(access.query, plan)
    except Exception:
        if adc_write_session_lost(True, access):
            return defer_adc_compensation(host, runtime, record, reason)
        host.execute.step(runtime, record, "compensation_conflict",
                          "SNMPv3 recovery could not verify the target or vault")
        return host.execute.finish(runtime, record, "unknown", "compensation requires intervention",
                                   reason_code="secret_readback_unverified")
    return None


def adc_snmp_restored_check(host: AdminHost, runtime, record, adapter, access, plan):
    """After the inverse matched: the restored SNMPv3 user as the check account and the vault see it. None when proven."""
    try:
        before = plan["predicted"]["before"]
        if adapter.observe(access, plan) != before:
            raise fortiadc_snmp.refusal("the check account disagrees on the restored SNMPv3 user")
        if before is not None:
            if getattr(access, "secret_bundle", None) is None:
                fortiadc_snmp.bind_bundle(access, plan, runtime.store.secret_tag_key(), profiles=host.profiles)
            fortiadc_snmp.prove_credentials(access, plan, host=host)
    except Exception:
        host.execute.step(runtime, record, "revert_unverified", "SNMPv3 restoration could not be verified")
        return host.execute.finish(runtime, record, "unknown", "SNMPv3 restoration is unverified",
                                   reason_code="secret_readback_unverified")
    return None
