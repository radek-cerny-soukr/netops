from __future__ import annotations

from dataclasses import dataclass

from .engine import EVALUATED, RULE_STATES
from .platforms import PLATFORMS, is_snapshot_marker

STATE_NEW = "new"
STATE_OPEN_KNOWN = "open-known"
STATE_SUPPRESSED = "suppressed"
STATE_GONE = "gone"
STATE_NOT_EVALUATED = "not-evaluated"

STATES = (STATE_NEW, STATE_OPEN_KNOWN, STATE_SUPPRESSED, STATE_GONE)

AGE_FRESH = "fresh"
AGE_STALE = "stale"


@dataclass(frozen=True)
class GoneFinding:
    fingerprint: str
    rule_id: str
    object_key: str
    severity: str


@dataclass(frozen=True)
class Classification:
    states: tuple
    gone: tuple
    orphaned_suppressions: tuple
    expired_suppressions: tuple
    counts: dict
    not_evaluated: tuple = ()


SCOPE_MARKER = "fortios.scope.vdom-unsupported"
UNEVALUATED_RULES = frozenset({SCOPE_MARKER, *(key + ".snapshot.incomplete" for key in PLATFORMS)})


def suppressions_for_device(suppressions, device) -> tuple:
    return tuple(item for item in suppressions if getattr(item, "device", device) == device)


def is_not_applicable(reason) -> bool:
    return reason.partition(":")[0] == "not-applicable"


def coverage(findings, statuses=None) -> dict:
    # Classification is derived from persisted rule IDs and reasons, so old runs
    # and every caller use the same interpretation without changing stored data.
    from .checks_fortiadc import inherent_gap
    inherent, actionable = [], []
    failed = set()
    for item in findings:
        rule = item["rule_id"] if hasattr(item, "keys") else getattr(item, "rule_id", None)
        failed.add(rule)
        if rule == SCOPE_MARKER or is_snapshot_marker(rule):
            actionable.append({"rule_id": rule, "reason": "snapshot-incomplete"})
    for rule, item in sorted((statuses or {}).items()):
        if item["required"] and item["status"] != EVALUATED:
            reason = item.get("reason", "")
            gap = {"rule_id": rule, "reason": reason}
            (inherent if inherent_gap(rule, reason) and item["status"] == "not-evaluated" else actionable).append(gap)
    counts = None
    if statuses:
        counts = {name.replace("-", "_"): 0 for name in RULE_STATES}
        for item in statuses.values():
            counts[item["status"].replace("-", "_")] += 1
    result = {"complete": not inherent and not actionable, "inherent_gaps": inherent,
              "actionable_gaps": actionable, "counts": counts}
    if statuses:
        outcomes = dict.fromkeys(("pass", "fail", "not_evaluated", "not_applicable"), 0)
        rule_outcomes = {}
        not_applicable_reasons = {}
        for rule, item in sorted(statuses.items()):
            if not item["required"] and is_not_applicable(item["reason"]):
                outcome = "not_applicable"
                not_applicable_reasons[rule] = item["reason"]
            elif item["status"] == EVALUATED:
                outcome = "fail" if rule in failed else "pass"
            else:
                outcome = "not_evaluated"
            outcomes[outcome] += 1
            rule_outcomes[rule] = outcome
        result["rule_outcomes"] = rule_outcomes
        result["outcomes"] = outcomes
        result["not_applicable_reasons"] = not_applicable_reasons
        evaluated = outcomes["pass"] + outcomes["fail"]
        if evaluated:
            result["score"] = round(100 * outcomes["pass"] / evaluated, 2)
    return result


def evaluation_complete(findings, statuses=None) -> bool:
    return coverage(findings, statuses)["complete"]


def unevaluated_rules(statuses) -> frozenset:
    return frozenset(rule for rule, item in (statuses or {}).items() if item["status"] != EVALUATED)


def stored_statuses(store, tenant, run_id) -> dict:
    reader = getattr(store, "rule_status_for_run", None)
    return {} if reader is None else reader(tenant, run_id)


def age_state(age_hours, stale_after_hours) -> str:
    return AGE_FRESH if 0 <= age_hours <= stale_after_hours else AGE_STALE


def last_evaluated(store, tenant, runs) -> tuple:
    runs = tuple(runs)
    for index, run in enumerate(runs):
        findings = store.findings_for_run(tenant, run["id"])
        statuses = stored_statuses(store, tenant, run["id"])
        if evaluation_complete(findings, statuses):
            carried = _carried(store, tenant, runs[index + 1:], unevaluated_rules(statuses))
            return run, tuple(findings) + carried
    return None, ()


def _carried(store, tenant, runs, skipped) -> tuple:
    carried = []
    for run in runs:
        if not skipped:
            break
        findings = store.findings_for_run(tenant, run["id"])
        statuses = stored_statuses(store, tenant, run["id"])
        if not evaluation_complete(findings, statuses):
            continue
        carried.extend(dict(item, carried_from=run) for item in findings if item["rule_id"] in skipped)
        skipped = skipped & unevaluated_rules(statuses)
    return tuple(carried)


def _today(findings) -> frozenset:
    return frozenset(finding.fingerprint() for finding in findings)


def _gone(previous, today) -> tuple:
    items = {}
    for entry in previous:
        fingerprint = entry["fingerprint"]
        if fingerprint in today or fingerprint in items:
            continue
        items[fingerprint] = GoneFinding(
            fingerprint=fingerprint,
            rule_id=entry["rule_id"],
            object_key=entry["object_key"],
            severity=entry["severity"],
        )
    return tuple(sorted(items.values(), key=lambda item: (item.rule_id, item.object_key, item.fingerprint)))


def _suppression_key(suppression) -> tuple:
    return (
        suppression.fingerprint,
        str(suppression.expires),
        str(suppression.author),
        str(suppression.reason),
    )


def classify(findings, baseline_fingerprints, suppressions, previous, now, statuses=None) -> Classification:
    findings = tuple(findings)
    evaluated = evaluation_complete(findings, statuses)
    skipped = unevaluated_rules(statuses)
    today = _today(findings)
    baseline = frozenset(baseline_fingerprints)
    active = set()
    expired = []
    orphaned = []
    for suppression in suppressions:
        if suppression.is_active(now):
            active.add(suppression.fingerprint)
        else:
            expired.append(suppression)
        if evaluated and suppression.fingerprint not in today and getattr(suppression, "rule_id", None) not in skipped:
            orphaned.append(suppression)
    counts = {STATE_NEW: 0, STATE_OPEN_KNOWN: 0, STATE_SUPPRESSED: 0, STATE_GONE: 0}
    states = []
    for fingerprint in sorted(today):
        if fingerprint in active:
            state = STATE_SUPPRESSED
        elif fingerprint in baseline:
            state = STATE_OPEN_KNOWN
        else:
            state = STATE_NEW
        states.append((fingerprint, state))
        counts[state] += 1
    absent = _gone(previous, today)
    gone = tuple(item for item in absent if item.rule_id not in skipped) if evaluated else ()
    counts[STATE_GONE] = len(gone)
    return Classification(
        states=tuple(states),
        gone=gone,
        orphaned_suppressions=tuple(sorted(orphaned, key=_suppression_key)),
        expired_suppressions=tuple(sorted(expired, key=_suppression_key)),
        counts=counts,
        not_evaluated=tuple(item for item in absent if item.rule_id in skipped) if evaluated else absent,
    )
