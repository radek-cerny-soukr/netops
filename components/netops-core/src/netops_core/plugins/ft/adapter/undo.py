"""Fortinet part of the Admin undo and of the compensating execution (the FortiOS and FortiADC branches of
A/execute: ``_fortiadc_post_audit``, ``_raw_batch_prediction`` and the Fortinet branches of ``_execute_compensating``,
``undo_request``, ``_profile_undo`` and ``undo``).

The role keeps the dispatch between the families, the journal, the locks and the runtime. It calls these functions
with what it holds and translates the ``netops_core.api`` errors raised here into its own. A function that decides a
refusal on the role's behalf returns ``None`` or the refusal (reason, code), and the role finishes the operation with
it exactly where the 1.0.23 branch did.

Services of the role are reached only through ``host``: ``host.execute.step``, ``host.execute.finish``,
``host.engine``, ``host.profiles``, ``host.request.parse_request``, ``host.audit_gate`` (the A/audit_gate module: ``evaluate``,
``plan_tables``, ``new_blocking``, ``rule_count``, ``finding_count``, ``unevaluated_note``, ``NOT_EVALUATED``,
``AUDIT_UNREADABLE``, ``Incomplete``).
"""

from __future__ import annotations

import json

from netops_core.api import AuditSessionLost, Rejected
from netops_core.host import AdminHost

from ..plan import fortiadc, fortiadc_plan, fortios, fortios_scoped_actions, fortios_tab_wifi, normalize, prediction
from . import fortiadc_admin_session_scope, fortiadc_snmp
from .meta import ADC_ACTION_KIND, ADC_ENC_COVERAGE, BatchUndoIdentity

FORTIOS_RESTORE_KIND = "fortios-restore"
CERTIFICATE_IMPORT_KIND = "certificate-import"


# the audit of the FortiADC export after the write ----------------------------------------------------------------

def _defer_adc_compensation(host: AdminHost, runtime, record, reason):
    host.execute.step(runtime, record, "compensation_recovery_pending",
                      "FortiADC state must be verified in a new write session")
    return host.execute.finish(runtime, record, "unknown", reason)


def fortiadc_post_audit(host: AdminHost, runtime, access, record, plan, device, adc_scope, compensate):
    """the FortiADC export read after the write against the audit before; None when it passed.

    An unreadable export returns the change (audit unavailable), an incomplete evaluation too (audit incomplete), a
    new blocking finding as well (audit finding); a lost write session leaves the return to recover."""
    gate = host.audit_gate
    step = host.execute.step
    before = record["audit_before"]
    try:
        after = access.fortiadc_audit_read()
        record["audit_coverage"].update(gate.evaluate(
            device.platform, after.text, None, gate.plan_tables(plan), before, context=after.context))
        found = gate.new_blocking(device.platform, before, after.text, device.name, None, context=after.context)
        digest, encrypted = fortiadc_admin_session_scope.fingerprint(after, plan, side="after")
        for field in fortiadc_admin_session_scope.unverified_fields(adc_scope or {}, encrypted):
            record["audit_coverage"][ADC_ENC_COVERAGE + field] = gate.NOT_EVALUATED
        matches = fortiadc_admin_session_scope.target_matches(after, plan, host=host)
    except AuditSessionLost as exc:
        step(runtime, record, "audit_failed", exc.failure)
        return _defer_adc_compensation(host, runtime, record, "audit unavailable")
    except gate.Incomplete as exc:
        step(runtime, record, "audit_incomplete", exc.summary)
        return compensate("audit incomplete")
    except Rejected as exc:
        failure = next((detail.get("class") for detail in exc.reason_details if isinstance(detail, dict)
                        and detail.get("code") == gate.AUDIT_UNREADABLE), None)
        step(runtime, record, "audit_failed", failure or "unreadable")
        return compensate("audit unavailable")
    except Exception as exc:
        step(runtime, record, "audit_failed", type(exc).__name__)
        return compensate("audit unavailable")
    if found:
        record["audit_findings"] = found
        step(runtime, record, "audit_failed", "%d new findings" % len(found))
        return compensate("audit finding")
    approved = plan.get("fortiadc_audit_rest_sha256")
    if approved and digest != approved:
        step(runtime, record, "audit_configuration_changed")
        return compensate("foreign change")
    if not matches:
        step(runtime, record, "audit_target_mismatch")
        return compensate("audit target mismatch")
    step(runtime, record, "audit_passed", "%d rules, %d findings before, none new%s"
         % (gate.rule_count(device.platform), gate.finding_count(before), gate.unevaluated_note(before)))
    return None


def raw_batch_prediction(host: AdminHost, raw_text, plan):
    """The predicted raw text of a FortiOS batch for the audit gate: its steps applied in order to the raw text."""
    text = raw_text
    for step in plan["batch_steps"]:
        text = prediction.snapshot_after(text, step, host=host)
    return text


# the FortiADC branches of the compensating execution -------------------------------------------------------------

def _refusal(exc):
    return exc.reasons[0], exc.reason_codes[0]


def compensating_write_refusal(access, plan):
    """FortiADC: the HA role of the write is required before the change starts. None, or (reason, code)."""
    try:
        fortiadc.require_ha_write(access, plan.get("fortiadc_ha_role", "standalone"))
    except Rejected as exc:
        return _refusal(exc)
    return None


def compensating_create_refusal(access, plan):
    """FortiADC create: the target must be absent. None, or (reason, code) with a fixed text for an unreadable
    state."""
    try:
        fortiadc_plan.require_create_absent(access.query, plan)
    except Rejected as exc:
        return _refusal(exc)
    except Exception:
        return "FortiADC create target could not be checked", "state_unreadable"
    return None


def compensating_snmp_delete_refusal(host: AdminHost, access, plan, snapshot):
    """FortiADC SNMPv3 delete: the state and the credentials are proved before the deletion.

    snapshot() is the role's read of the table. Returns None, or (step detail or None, reason, code); the role
    records the step ``snmp_credentials_unverified`` with the detail when it is not None."""
    try:
        text = snapshot().encode("utf-8")
        if host.engine.verify(plan, text, expect="before")["result"] != "match":
            raise fortiadc_snmp.refusal("the SNMPv3 state changed before deletion")
        fortiadc_snmp.prove_credentials(access, plan, host=host)
    except Rejected as exc:
        return (exc.reasons[0], *_refusal(exc))
    except Exception:
        return None, "the SNMPv3 state or credentials changed before deletion", "secret_readback_unverified"
    return None


def compensating_ha_sync_refusal(access, sleep):
    """FortiADC primary: the HA peer takes the change. None, or (reason, code)."""
    try:
        fortiadc.verify_ha_sync(access, sleep)
    except Rejected as exc:
        return _refusal(exc)
    return None


def compensating_snmp_create_refusal(host: AdminHost, access, plan):
    """FortiADC SNMPv3 create: the credentials work after the write. None, or the reason."""
    try:
        fortiadc_snmp.prove_credentials(access, plan, host=host)
    except Rejected as exc:
        return exc.reasons[0]
    return None


# the Fortinet branches of undo_request ---------------------------------------------------------------------------

def refuse_unreversible(record):
    """The kinds of record that have no Admin undo: a FortiOS restore, a FortiADC operational action and a
    FortiADC certificate import. Raises Rejected(undo_not_applicable); returns when the kind is not one of them."""
    kind = None if record is None else record.get("kind")
    if kind == FORTIOS_RESTORE_KIND:
        raise Rejected(["a FortiOS restore returns through admin fortios-restore --undo with its own approved preview"],
                       reason_codes=["undo_not_applicable"])
    if kind == ADC_ACTION_KIND:
        raise Rejected(["FortiADC operational actions have no Admin undo"], reason_codes=["undo_not_applicable"])
    if kind == CERTIFICATE_IMPORT_KIND:
        raise Rejected(["certificate import has no Admin undo"], reason_codes=["undo_not_applicable"])


def batch_undo_request(host: AdminHost, record, plan, reason, profile_undo):
    """The undo of a FortiOS profile batch: one request that undoes the steps in reverse order.

    profile_undo(record, step, reason) is the role's ``_profile_undo``. Returns (request, identity); the identity
    maps the index of each step with a tracked object UUID to the UUID the journal holds, and is empty when there
    is none (the role then expects any state)."""
    changes = [profile_undo(record, step, reason)[0] for step in reversed(plan["batch_steps"])]
    results = record.get("batch_results") or []
    identity = BatchUndoIdentity(
        (index, (results[index - 1] if index <= len(results) else {}).get("fortios_object_uuid"))
        for index, step in enumerate(plan["batch_steps"], 1) if normalize.tracks_registered_fortios_uuid(step, profiles=host.profiles))
    body = {"device": record["device"], "table": "batch", "op": "update", "key": "batch",
            "reason": reason, "user_request": "undo of operation %s" % record["change_id"],
            "request_id": "undo-%s" % record["change_id"], "changes": [
                {"table": step.table, "op": step.op, "key": step.key, "changes": step.changes,
                 **({"endpoint_impact": step.endpoint_impact} if step.endpoint_impact else {})} for step in changes]}
    return host.request.parse_request(json.dumps(body).encode("utf-8")), identity


# the FortiOS branches of _profile_undo ---------------------------------------------------------------------------

def undo_impact(plan, key, impact):
    """An AP that was offline during authorization can be serving clients when undo is approved."""
    if plan["platform"] == "fortios" and plan["table"] == fortios_tab_wifi.WTP:
        return key
    return impact


def undo_key(plan, key, after):
    """The undo of a rename of a firewall address names it by the new name."""
    return after["name"] if fortios.rename_plan(plan) else key


def move_undo(plan, key):
    """The undo of a policy move: (op, changes) that put the policy back to its place."""
    position = fortios.position_at(plan["policy_order"]["before"], key)
    return "move", dict([position])


def adc_snmp_undo_changes(plan, changes):
    """The FortiADC SNMPv3 undo carries the approved vault references of the original write."""
    if plan.get("fortiadc_snmp"):
        changes.update({field + "-ref": ref for field, ref in plan["fortiadc_snmp"]["refs"].items()})
    return changes


def create_undo_changes(profile, op, changes):
    """The undo of a delete of a firewall address or policy recreates the object with its recorded attributes."""
    if op == "create" and profile.table == fortios.ADDRESS_TABLE:
        if changes.get("type") == fortios.INTERFACE_SUBNET:
            changes.pop("subnet", None)
        elif changes.get("type", "ipmask") == "ipmask":
            changes.setdefault("subnet", profile.attributes["subnet"].default)
    if op == "create" and profile.table == fortios.POLICY_TABLE:
        fortios.require_policy_uuid(changes.get("uuid"))
        changes = fortios.policy_restore_attributes(profile, changes)
    return changes


# the Fortinet checks of undo -------------------------------------------------------------------------------------

def require_snmp_undo_hash(stored, expected_plan_sha256):
    """FortiADC SNMPv3 undo needs the hash of the approved undo preview."""
    if stored is not None and stored.get("fortiadc_snmp") and expected_plan_sha256 is None:
        raise Rejected(["FortiADC SNMPv3 undo requires the approved undo preview hash"],
                       reason_codes=["secret_undo_hash_required"])


def require_banned_ip_undo_hash(original, expected_plan_sha256):
    """FortiOS banned-IP undo needs the plan_sha256 of the approved undo preview."""
    if original.get("kind") == fortios_scoped_actions.QUARANTINE_KIND and expected_plan_sha256 is None:
        raise Rejected(["FortiOS banned-IP undo requires the approved undo preview's plan_sha256"],
                       reason_codes=["plan_changed"])
