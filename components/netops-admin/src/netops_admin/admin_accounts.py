"""FortiOS account and trusthost fingerprints across admission and recovery."""
from __future__ import annotations

from dataclasses import dataclass, replace

from netops_admin import audit, plugin_host
from netops_admin.errors import DEVICE_STATE_CHANGED, OPERATION_UNFINISHED, Rejected, STATE_UNREADABLE

fortios = plugin_host.exports("fortios")
fortios_tab_admin = plugin_host.exports("fortios_tab_admin")
_fortinet = plugin_host.family_layer("fortios", "adapter.readiness_fortinet")
_eos_accounts = plugin_host.family_layer("eos", "adapter.aacct")


def _cs():
    return plugin_host.cisco_layer("adapter.aacct")


def _switch_accounts():
    from netops_admin import switch_accounts

    return switch_accounts


@dataclass(frozen=True)
class Fingerprints:
    accounts: str
    trust: str
    legacy: str


def _accounts_check(adapter, access, device, text):
    # The Cisco adapters are the plugin modules themselves, so their refusal is an api error until it is converted.
    with plugin_host.converting():
        return adapter.accounts_check(access, device, text)


def observe(runtime, adapter, access, device, text):
    if device.platform in _fortinet.tagged_accounts:
        return Fingerprints(*_fortinet.account_fingerprints(adapter, access, device, text,
                                                            runtime.store.secret_tag_key()))
    if (_cs().admin_accounts__observe(runtime, adapter, access, device, text)
            or _eos_accounts.admin_accounts__observe(device)):
        baseline = runtime.store.baseline_document(device.name)
        switch_accounts = _switch_accounts()
        expected = switch_accounts.inventory(device, baseline)
        present = switch_accounts.names(switch_accounts.load(device.platform, text, device.firmware))
        if present != expected and baseline:
            fingerprint = _accounts_check(adapter, access, replace(device, accounts=tuple(present)), text)
            if switch_accounts.transition(runtime, device, baseline, fingerprint, present) is not None:
                return fingerprint
        return _accounts_check(adapter, access, replace(device, accounts=tuple(expected)), text)
    return _accounts_check(adapter, access, device, text)


def account_hash(observed):
    return observed.accounts if isinstance(observed, Fingerprints) else observed


def journal_fields(observed):
    if isinstance(observed, Fingerprints):
        return {"accounts": observed.accounts, "trust": observed.trust, "fp_version": 2}
    return {"accounts": observed}


def match(record, observed, *, side=None):
    if isinstance(observed, Fingerprints):
        if record.get("fp_version") != 2:
            return observed.legacy == record.get("accounts")
        trust = record["trust"] if side is None else record["plan"]["trust_" + side]
        return observed.accounts == record["accounts"] and observed.trust == trust
    return record.get("fp_version") is None and observed == record.get("accounts")


_ft = plugin_host.exports("privileges")
is_plan = _ft.is_plan


def verify(runtime, plan, snapshot, expect):
    from netops_admin import engine

    if is_plan(plan):
        return engine.verify(plan, snapshot, expect=expect, trusthost_key=runtime.store.secret_tag_key())
    verdict = engine.verify(plan, snapshot, expect=expect)
    difference = _cs().admin_accounts__verify(runtime, plan, snapshot, expect)
    if (difference is not None and verdict["object_matches"]
            and not _switch_accounts().verify_before(runtime, plan, snapshot)):
        return dict(verdict, result="mismatch", object_matches=False,
                    differences=[*verdict["differences"], difference])
    return verdict


def check_write_state(runtime, adapter, access, device, record, plan):
    text = access.snapshot()
    current = observe(runtime, adapter, access, device, text)
    validate_record(runtime, device, record, current, "before")
    if verify(runtime, plan, text.encode(), "before")["result"] != "match":
        raise Rejected(["the configuration changed before writing"], reason_codes=["plan_changed"])
    return current


def bind_plan(access, device, plan, observed, clock, monotonic):
    table, fields, untracked = _ft.bind_plan(access.query(fortios.QUERY_ADMINS), device, plan, observed)
    fortios_tab_admin.path_prechecks(plugin_host.as_api(access), device, plan, table, plugin_host._service(clock), monotonic)
    plan.update(fields)
    return untracked


require_device = _ft.require_device


def exact_undo(plan, original):
    return (is_plan(plan) and is_plan(original) and plan["key"] == original["key"]
            and plan["accounts_fp"] == original["accounts_fp"]
            and plan["trust_before"] == original["trust_after"] and plan["trust_after"] == original["trust_before"]
            and plan["predicted"]["after"] == original["predicted"]["before"])


audit_tolerance = _ft.audit_tolerance


class ForcedLoginFailure(Rejected):
    """The simulated failure of the new check login (acceptance runtime only); the step names this class."""


def verify_fresh(access, device, plan, side, clock, monotonic, *, fail_check=False):
    for check in (False, True):
        if check and fail_check:
            raise ForcedLoginFailure(["the new check account login failed (simulated by the acceptance runtime)"],
                                     reason_codes=[fortios_tab_admin.SOURCE])
        answer = access.fresh_fortios_query(fortios_tab_admin.readback_command(plan), check=check)
        _ft.verify_fresh(answer, plan, side)
    table = fortios._admin_table(access.query(fortios.QUERY_ADMINS))
    return fortios_tab_admin.path_prechecks(plugin_host.as_api(access), device, plan, table, plugin_host._service(clock), monotonic, side=side)


def _steps(record):
    return {item["step"] for item in record.get("steps", [])}


def may_confirm(record):
    steps = [item["step"] for item in record.get("steps", [])]
    expected = ("change_start", "postcheck_passed", "audit_passed", "check_identity_passed",
                "trust_fresh_logins", "confirm_start")
    if not set(expected) <= set(steps) or "confirm_unverified" in steps:
        return False
    positions = [steps.index(name) for name in expected]
    return positions == sorted(positions)


def save_baseline(runtime, device_name, observed, *, pending=None):
    if not isinstance(observed, Fingerprints):
        known = runtime.store.baseline_document(device_name)
        if (known and known.get(_cs().admin_accounts__save_baseline(runtime, device_name, observed, pending=pending))
                and match(known, observed)):
            return
    runtime.store.save_baseline(device_name, account_hash(observed),
                                observed.trust if isinstance(observed, Fingerprints) else None, pending=pending)


def _needs_finalization(record, device):
    return (record is not None and record["device"] == device and record["status"] == "finished"
            and record.get("result") == "confirmed" and is_plan(record.get("plan", {}))
            and may_confirm(record) and "trust_baseline_finalized" not in _steps(record))


def check_baseline(runtime, device, observed, *, preview=False, reconcile=True):
    known = runtime.store.baseline_document(device.name)
    if known is None:
        return
    pending = known.get("pending_trust_change")
    if match(known, observed):
        if isinstance(observed, Fingerprints) and known.get("fp_version") is None and not preview:
            runtime.audit.event("administrative", device=device.name, action="baseline_migrated",
                                reason_characters=0, change_id=None)
            save_baseline(runtime, device.name, observed)
        elif pending is not None and reconcile and not preview:
            record = runtime.store.operation(pending)
            if _needs_finalization(record, device.name):
                plan = record["plan"]
                if known["accounts"] == plan["accounts_fp"] and known["trust"] == plan["trust_after"]:
                    finalize(runtime, record)
        return
    if reconcile and (_cs().admin_accounts__check_baseline(runtime, device, observed, preview=preview, reconcile=reconcile)
                      or _eos_accounts.admin_accounts__check_baseline(device)):
        switch_accounts = _switch_accounts()
        changed = switch_accounts.transition(runtime, device, known, observed)
        if changed is not None:
            if not preview:
                switch_accounts.finalize(runtime, device, changed)
            return
    if reconcile and isinstance(observed, Fingerprints) and known.get("fp_version") == 2:
        if pending is not None:
            records = [runtime.store.operation(pending)]
        else:
            # Old journals did not link the baseline to the operation. Use only unambiguous transition evidence.
            records = runtime.store.records()
        matches = []
        for record in records:
            if not _needs_finalization(record, device.name):
                continue
            plan = record["plan"]
            if (known["accounts"] == observed.accounts == plan["accounts_fp"]
                    and known["trust"] == plan["trust_before"] and observed.trust == plan["trust_after"]):
                matches.append(record)
        if len(matches) == 1:
            if not preview:
                finalize(runtime, matches[0])
            return
    if isinstance(observed, Fingerprints) and known.get("accounts") == observed.accounts:
        raise Rejected(["the administrator trusthost slots changed since the last operation"],
                       reason_codes=[DEVICE_STATE_CHANGED])
    raise Rejected(["the administrator accounts changed since the last operation"],
                   reason_codes=[DEVICE_STATE_CHANGED])


def validate_record(runtime, device, record, observed, side):
    known = runtime.store.baseline_document(device.name)
    plan = record["plan"]
    if (known is None or known.get("fp_version") != 2
            or known["accounts"] != record.get("accounts") or known["accounts"] != plan.get("accounts_fp")
            or known["trust"] != record.get("trust") or known["trust"] != plan.get("trust_before")
            or not match(record, observed, side=side)):
        raise Rejected(["the administrator account and trusthost fingerprints could not be proved"],
                       reason_codes=[DEVICE_STATE_CHANGED])


def finalize(runtime, record):
    plan = record["plan"]
    if not may_confirm(record):
        raise Rejected(["the trusthost confirmation evidence could not be verified"],
                       reason_codes=[STATE_UNREADABLE])
    retry = "trust_baseline_finalize_start" in _steps(record)
    if not retry:
        record["steps"].append({"step": "trust_baseline_finalize_start", "at": audit.now_utc()})
        runtime.store.save(record)
    runtime.audit.event("administrative", device=record["device"], action="trust_baseline_finalized",
                        reason_characters=0, change_id=record["change_id"], once=retry)
    # Keep the operation linked until the journal records that its transition was consumed.
    runtime.store.save_baseline(record["device"], plan["accounts_fp"], plan["trust_after"], pending=record["change_id"])
    record["steps"].append({"step": "trust_baseline_finalized", "at": audit.now_utc()})
    runtime.store.save(record)
    runtime.store.save_baseline(record["device"], plan["accounts_fp"], plan["trust_after"])


def stop_before_write(runtime, adapter, access, record, plan, device):
    from netops_admin import execute

    try:
        if (not adapter.safeguard_absent(access, record)
                and not adapter.remove_safeguard(access, record, execute._spec(record))):
            return execute._finish(runtime, record, "unknown", "trusthost safeguard cleanup unverified")
        execute._step(runtime, record, "safeguard_removed")
        check_write_state(runtime, adapter, access, device, record, plan)
    except Exception:
        return execute._finish(runtime, record, "unknown", "trusthost starting state changed before the write")
    return execute._finish(runtime, record, "rejected", "trusthost operation stopped before the write",
                           reason_code="interrupted_before_mutation")


def recover(runtime, device, adapter, access, record, plan, *, monotonic):
    from netops_admin import audit_gate, execute, prediction

    steps = _steps(record)
    try:
        if "change_start" not in steps:
            return stop_before_write(runtime, adapter, access, record, plan, device)
        absent = adapter.safeguard_absent(access, record)
        if not absent and not adapter.safeguard_disarmed(access, record):
            return execute._settle_after_expiry(runtime, access, record, plan, "interrupted",
                                                runtime.monotonic() + device.safeguard_seconds)
        text = access.snapshot()
        current = observe(runtime, adapter, access, device, text)
        side = next((side for side in ("after", "before")
                     if verify(runtime, plan, text.encode(), side)["result"] == "match"), None)
        if side is None:
            raise Rejected(["trusthost state does not match either recorded side"],
                           reason_codes=[DEVICE_STATE_CHANGED])
        validate_record(runtime, device, record, current, side)
        if side == "after" and ("change_start" not in steps or not may_confirm(record)):
            raise Rejected(["trusthost confirmation was not proved before interruption"],
                           reason_codes=[OPERATION_UNFINISHED])
        verify_fresh(access, device, plan, side, adapter.clock, monotonic)
        if side == "after":
            policy = record.get("audit_policy")
            audited = prediction.audited(text, plan)
            audit_gate.evaluate(device.platform, audited, policy, audit_gate.plan_tables(plan), record["audit_before"])
            audit_gate.check_policy(plan, policy, audited, record["audit_before"])
            _fortinet.check_recovery_audit(device, record, plan, audited, policy,
                                           new_blocking=audit_gate.new_blocking, tolerance=audit_tolerance)
        if not absent:
            if not adapter.remove_remaining(access, record, execute._spec(record)):
                raise Rejected(["trusthost safeguard cleanup could not be verified"],
                               reason_codes=[OPERATION_UNFINISHED])
            execute._step(runtime, record, "safeguard_removed")
        if not adapter.safeguard_absent(access, record):
            raise Rejected(["trusthost safeguard absence could not be verified"],
                           reason_codes=[OPERATION_UNFINISHED])
        final = access.snapshot()
        if verify(runtime, plan, final.encode(), side)["result"] != "match":
            raise Rejected(["trusthost state changed during recovery"], reason_codes=[DEVICE_STATE_CHANGED])
        validate_record(runtime, device, record, observe(runtime, adapter, access, device, final), side)
    except Exception:
        return execute._finish(runtime, record, "unknown",
                               "Trusthost recovery could not verify the administrator slots and management access. "
                               "Check the slots and both management paths through the rescue administrator before "
                               "running admin unblock.")
    return execute._finish(runtime, record, "confirmed" if side == "after" else "reverted", "interrupted")
