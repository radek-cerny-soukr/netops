"""FortiOS account and trusthost fingerprints across admission and recovery."""
from __future__ import annotations

from dataclasses import dataclass, replace

from netops_admin import audit, cisco_accounts, fortios, fortios_tab_admin, fortios_write_scope
from netops_admin.errors import Rejected


@dataclass(frozen=True)
class Fingerprints:
    accounts: str
    trust: str
    legacy: str


def observe(runtime, adapter, access, device, text):
    if device.platform == "fortios":
        return Fingerprints(*adapter.accounts_check(access, device, text, tag_key=runtime.store.secret_tag_key()))
    if device.platform in ("ios", "iosxe", "nxos", "eos"):
        baseline = runtime.store.baseline_document(device.name)
        expected = cisco_accounts.inventory(device, baseline)
        present = cisco_accounts.names(cisco_accounts.load(device.platform, text, device.firmware))
        if present != expected and baseline:
            fingerprint = adapter.accounts_check(access, replace(device, accounts=tuple(present)), text)
            if cisco_accounts.transition(runtime, device, baseline, fingerprint, present) is not None:
                return fingerprint
        return adapter.accounts_check(access, replace(device, accounts=tuple(expected)), text)
    return adapter.accounts_check(access, device, text)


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


def is_plan(plan):
    return plan.get("platform") == "fortios" and plan.get("table") == fortios_tab_admin.TABLE


def verify(runtime, plan, snapshot, expect):
    from netops_admin import engine

    if is_plan(plan):
        return engine.verify(plan, snapshot, expect=expect, trusthost_key=runtime.store.secret_tag_key())
    verdict = engine.verify(plan, snapshot, expect=expect)
    if (expect == "before" and cisco_accounts.FIELD in plan and verdict["object_matches"]
            and not cisco_accounts.verify_before(runtime, plan, snapshot)):
        return dict(verdict, result="mismatch", object_matches=False,
                    differences=[*verdict["differences"], "the original Cisco identity credential or scope differs"])
    return verdict


def check_write_state(runtime, adapter, access, device, record, plan):
    text = access.snapshot()
    current = observe(runtime, adapter, access, device, text)
    validate_record(runtime, device, record, current, "before")
    if verify(runtime, plan, text.encode(), "before")["result"] != "match":
        raise Rejected(["the configuration changed before writing"], reason_codes=["plan_changed"])
    return current


def bind_plan(access, device, plan, observed, clock, monotonic):
    table = fortios._admin_table(access.query(fortios.QUERY_ADMINS))
    fortios_tab_admin.check_accounts_table(table)
    entry = table.entries.get(plan["key"])
    if (entry is None or fortios_tab_admin.trust_digest(table) != observed.trust
            or fortios_tab_admin.clean(fortios_tab_admin.state(entry)) != plan["predicted"]["before"]):
        raise Rejected(["the administrator slots differ between the inventory and configuration readback"],
                       reason_codes=["plan_changed"])
    fortios_tab_admin.path_prechecks(access, device, plan, table, clock, monotonic)
    plan.update(accounts_fp=observed.accounts, trust_before=observed.trust,
                trust_after=fortios_tab_admin.trust_digest(table, plan["key"], plan["predicted"]["after"]),
                host_key_fingerprint=device.host_key_fingerprint)
    return sorted(table.entries.keys() - {*device.accounts, device.rescue_admin["name"]})


def require_device(device, plan):
    fortios_write_scope.require_plan(device, plan)
    # Journals written before trusthost approvals bound the SSH pin have no such field.
    pin = plan.get("host_key_fingerprint")
    if pin is not None and pin != device.host_key_fingerprint:
        raise Rejected(["the configured SSH host key fingerprint differs from the approved trusthost plan"],
                       reason_codes=["plan_changed"])


def exact_undo(plan, original):
    return (is_plan(plan) and is_plan(original) and plan["key"] == original["key"]
            and plan["accounts_fp"] == original["accounts_fp"]
            and plan["trust_before"] == original["trust_after"] and plan["trust_after"] == original["trust_before"]
            and plan["predicted"]["after"] == original["predicted"]["before"])


def audit_tolerance(plan):
    """For a trusthost plan, accept a changed fortios.mgmt.admin-no-trusthost finding of the target account when the
    finding before is the one of the approved slots before and the set of unrestricted families does not grow: a
    change of one family or of the number of slots keeps the other family as it was. A family that becomes
    unrestricted (reset to the default slots) stays a new blocking finding; other accounts are compared as before."""
    if not is_plan(plan):
        return None
    from netops_admin import audit_gate

    key = plan["key"]
    expected = fortios_tab_admin.audit_evidence(key, plan["predicted"]["before"])

    def tolerated(before, after, evidence):
        return (after[0] == audit_gate.TRUSTHOST_RULE and evidence.get("admin") == key
                and before == (after[0], after[1], audit_gate.signature(expected))
                and set(evidence.get("unrestricted", "").split()) <= set(expected["unrestricted"].split()))

    return tolerated


class ForcedLoginFailure(Rejected):
    """The simulated failure of the new check login (acceptance runtime only); the step names this class."""


def verify_fresh(access, device, plan, side, clock, monotonic, *, fail_check=False):
    for check in (False, True):
        if check and fail_check:
            raise ForcedLoginFailure(["the new check account login failed (simulated by the acceptance runtime)"],
                                     reason_codes=[fortios_tab_admin.SOURCE])
        answer = access.fresh_fortios_query(fortios_tab_admin.readback_command(plan), check=check)
        if fortios_tab_admin.readback_parse(answer, plan) != plan["predicted"][side]:
            raise Rejected(["a new administrator SSH session did not see the expected slots"],
                           reason_codes=[fortios_tab_admin.SOURCE])
    table = fortios._admin_table(access.query(fortios.QUERY_ADMINS))
    return fortios_tab_admin.path_prechecks(access, device, plan, table, clock, monotonic, side=side)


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
        if known and known.get("cisco_inventory") and match(known, observed):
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
    if reconcile and device.platform in ("ios", "iosxe", "nxos", "eos"):
        changed = cisco_accounts.transition(runtime, device, known, observed)
        if changed is not None:
            if not preview:
                cisco_accounts.finalize(runtime, device, changed)
            return
    if device.platform == "eos" and "cisco_inventory" not in known:
        from netops_admin import enrollment

        if enrollment.eos_legacy_enrollment(runtime, device, known, observed, getattr(observed, "firmware", None)):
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
        raise Rejected(["the administrator trusthost slots changed since the last operation"])
    raise Rejected(["the administrator accounts changed since the last operation"])


def validate_record(runtime, device, record, observed, side):
    known = runtime.store.baseline_document(device.name)
    plan = record["plan"]
    if (known is None or known.get("fp_version") != 2
            or known["accounts"] != record.get("accounts") or known["accounts"] != plan.get("accounts_fp")
            or known["trust"] != record.get("trust") or known["trust"] != plan.get("trust_before")
            or not match(record, observed, side=side)):
        raise Rejected(["the administrator account and trusthost fingerprints could not be proved"])


def finalize(runtime, record):
    plan = record["plan"]
    if not may_confirm(record):
        raise Rejected(["the trusthost confirmation evidence could not be verified"])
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
            raise Rejected(["trusthost state does not match either recorded side"])
        validate_record(runtime, device, record, current, side)
        if side == "after" and ("change_start" not in steps or not may_confirm(record)):
            raise Rejected(["trusthost confirmation was not proved before interruption"])
        verify_fresh(access, device, plan, side, adapter.clock, monotonic)
        if side == "after":
            policy = record.get("audit_policy")
            audited = prediction.audited(text, plan)
            audit_gate.evaluate(device.platform, audited, policy, audit_gate.plan_tables(plan), record["audit_before"])
            audit_gate.check_policy(plan, policy, audited, record["audit_before"])
            if audit_gate.new_blocking(device.platform, record["audit_before"], audited, device.name, policy,
                                       fortios.SAFEGUARD_PREFIX + record["change_id"][:12] + "-",
                                       audit_tolerance(plan)):
                raise Rejected(["trusthost recovery audit found a blocking change"])
        if not absent:
            if not adapter.remove_remaining(access, record, execute._spec(record)):
                raise Rejected(["trusthost safeguard cleanup could not be verified"])
            execute._step(runtime, record, "safeguard_removed")
        if not adapter.safeguard_absent(access, record):
            raise Rejected(["trusthost safeguard absence could not be verified"])
        final = access.snapshot()
        if verify(runtime, plan, final.encode(), side)["result"] != "match":
            raise Rejected(["trusthost state changed during recovery"])
        validate_record(runtime, device, record, observe(runtime, adapter, access, device, final), side)
    except Exception:
        return execute._finish(runtime, record, "unknown",
                               "Trusthost recovery could not verify the administrator slots and management access. "
                               "Check the slots and both management paths through the rescue administrator before "
                               "running admin unblock.")
    return execute._finish(runtime, record, "confirmed" if side == "after" else "reverted", "interrupted")
