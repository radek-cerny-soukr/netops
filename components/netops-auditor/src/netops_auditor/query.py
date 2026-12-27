from __future__ import annotations

import math
from datetime import datetime, timezone

from netops_core.utc import valid_seconds

from .engine import EVALUATED, NOT_EVALUATED, UNSUPPORTED, run_platform
from .platforms import PLATFORMS, is_snapshot_marker
from .findings import SEVERITIES
from .state import STATE_GONE, STATES, UNEVALUATED_RULES, classify, suppressions_for_device
from .state import STATE_NOT_EVALUATED, coverage, evaluation_complete, last_evaluated, stored_statuses, unevaluated_rules
from .state import AGE_FRESH, AGE_STALE, age_state
from .suppressions import MOMENT_FORMAT

STATUS_FRESH = AGE_FRESH
STATUS_STALE = AGE_STALE
STATUS_NEVER = "never"
STATUS_INCOMPLETE = "incomplete"
STATUSES = (STATUS_FRESH, STATUS_STALE, STATUS_NEVER, STATUS_INCOMPLETE)

DEFAULT_STALE_AFTER_HOURS = 26.0

RUN_PRESENT = "present"
RUN_NEVER = "never"
RUN_BEFORE_SINCE = "before-since"
RUN_STATES = (RUN_PRESENT, RUN_NEVER, RUN_BEFORE_SINCE)

GROUP_BY_OBJECT = "object"
GROUP_BY = (GROUP_BY_OBJECT,)

STATUS_KEYS = ("tenant", "stale_after_hours", "devices", "never_audited", "totals")

DEVICE_STATUS_KEYS = (
    "device",
    "state",
    "last_audit",
    "age_hours",
    "run_id",
    "findings_total",
    "severity_counts",
    "state_counts",
    "rule_status",
    "coverage",
)

TOTALS_KEYS = ("devices", STATUS_FRESH, STATUS_STALE, STATUS_NEVER)

RULE_KEYS = ("id", "version", "class", "severity", "title", "refs")

RULE_DETAIL_KEYS = RULE_KEYS + ("remediation", "known_false_positives", "evidence_fields")

FINDING_KEYS = (
    "rule_id",
    "rule_version",
    "severity",
    "class",
    "object_key",
    "section",
    "line",
    "fingerprint",
    "evidence",
    "state",
    "rule_status",
)

MARKER_STATES = {
    "fortios.scope.vdom-unsupported": (UNSUPPORTED, "fortios.scope.vdom-unsupported"),
}

GONE_KEYS = ("rule_id", "severity", "object_key", "fingerprint", "state")

GROUP_KEYS = ("object_key", "count", "severity", "rule_ids", "states", "fingerprints")

LISTING_KEYS = (
    "tenant",
    "device",
    "run_state",
    "run_id",
    "started_at",
    "total",
    "counts",
    "findings",
    "gone",
    "groups",
)

SUMMARY_STATES = STATES + (STATE_NOT_EVALUATED,)

SUMMARY_LIMIT_MIN = 1
SUMMARY_LIMIT_MAX = 200
SUMMARY_LIMIT_DEFAULT = 50

SUMMARY_ITEM_KEYS = ("device", "rule_id", "severity", "state", "object_key", "fingerprint")

SUMMARY_COUNT_KEYS = ("state", "severity")

SUMMARY_KEYS = (
    "tenant",
    "device",
    "items",
    "total_matching",
    "returned",
    "truncated",
    "counts_before_filter",
    "counts_after_filter",
    "suppressions_configured",
)

BASELINE_KEYS = ("accepted_at", "accepted_by", "note", "run_id")

SUPPRESSION_KEYS = ("author", "reason", "expires", "active")

DETAIL_KEYS = FINDING_KEYS + ("tenant", "device", "run_id", "started_at", "baseline", "suppression")

RUN_KEYS = ("run_id", "started_at", "rules_version", "snapshot_sha256", "findings_total")

COMPARE_ITEM_KEYS = ("rule_id", "severity", "object_key", "fingerprint")

COMPARE_COUNT_KEYS = ("added", "removed", "kept")

COMPARE_KEYS = ("tenant", "device", "first", "second", "added", "removed", "kept", "counts", "not_evaluated_rules")

_SELECT_TENANT_DEVICES = (
    "SELECT device FROM runs WHERE tenant = ?"
    " UNION SELECT device FROM channel_events WHERE tenant = ?"
    " ORDER BY device"
)


class QueryError(Exception):
    pass


class _Stored:
    __slots__ = ("_fingerprint", "rule_id")

    def __init__(self, fingerprint, rule_id=None):
        self._fingerprint = fingerprint
        self.rule_id = rule_id

    def fingerprint(self) -> str:
        return self._fingerprint


def _checked_text(name: str, value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise QueryError("%s must be a non-empty string, got %s" % (name, type(value).__name__))
    return value


def _checked_now(now, name: str = "now") -> datetime:
    if not isinstance(now, datetime):
        raise QueryError("%s must be a timezone aware datetime, got %r" % (name, now))
    if now.tzinfo is None or now.tzinfo.utcoffset(now) is None:
        raise QueryError("%s must be timezone aware, got %r" % (name, now))
    return now


def _checked_hours(value) -> float:
    message = "stale_after_hours must be a positive number with a finite value"
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise QueryError(message)
    try:
        hours = value if type(value) is float else float(value)
    except (OverflowError, TypeError, ValueError):
        raise QueryError(message) from None
    if not math.isfinite(hours) or hours <= 0:
        raise QueryError(message)
    return hours


def _checked_choice(name: str, value, allowed):
    if value is None:
        return None
    if not isinstance(value, str) or value not in allowed:
        raise QueryError("%s must be one of %s, got %r" % (name, ", ".join(allowed), value))
    return value


def _checked_severity(value) -> str:
    if not isinstance(value, str) or value not in SEVERITIES:
        raise QueryError("store holds an unknown severity: %r" % (value,))
    return value


def _moment(value) -> datetime:
    try:
        parsed = datetime.strptime(value, MOMENT_FORMAT)
    except (TypeError, ValueError):
        raise QueryError("store holds an unreadable timestamp: %r" % (value,)) from None
    return parsed.replace(tzinfo=timezone.utc)


def _checked_since(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return _checked_now(value, "since")
    # The shared Core seconds check (0-59) before the conversion, as for the Helper time arguments.
    if not isinstance(value, str) or not valid_seconds(value):
        raise QueryError("since must be ISO 8601 UTC %s, got %r" % (MOMENT_FORMAT, value))
    try:
        parsed = datetime.strptime(value, MOMENT_FORMAT)
    except ValueError:
        raise QueryError("since must be ISO 8601 UTC %s, got %r" % (MOMENT_FORMAT, value)) from None
    if parsed.isoformat(timespec="seconds") + "Z" != value:
        raise QueryError("since must be ISO 8601 UTC %s, got %r" % (MOMENT_FORMAT, value))
    return parsed.replace(tzinfo=timezone.utc)


def _expires_text(value) -> str:
    if not isinstance(value, datetime):
        raise QueryError("suppression expires must be a datetime, got %r" % (value,))
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        return value.strftime(MOMENT_FORMAT)
    return value.astimezone(timezone.utc).strftime(MOMENT_FORMAT)


def _tenant_devices(store, tenant) -> tuple:
    rows = store._connection.execute(_SELECT_TENANT_DEVICES, (tenant, tenant)).fetchall()
    return tuple(row[0] for row in rows)


def _runs(store, tenant, device) -> tuple:
    return tuple(store.runs_for_device(tenant, device))


def _history(store, tenant, runs) -> tuple:
    """Request-local: the last evaluated earlier run and its findings, looked up once."""
    return last_evaluated(store, tenant, runs[1:])


def _classified(store, tenant, device, stored, suppressions, now, statuses, history):
    return classify(
        tuple(_Stored(item["fingerprint"], item["rule_id"]) for item in stored),
        store.baseline_fingerprints(tenant, device),
        suppressions_for_device(suppressions, device),
        history[1],
        now,
        statuses,
    )


def _unevaluated_history(stored, statuses, history) -> tuple:
    complete = evaluation_complete(stored, statuses)
    skipped = unevaluated_rules(statuses)
    if complete and not skipped:
        return None, ()
    run, previous = history
    present = {item["fingerprint"] for item in stored}
    return run, tuple(item for item in previous if item["fingerprint"] not in present
                      and (not complete or item["rule_id"] in skipped))


def _severity_counts(findings) -> dict:
    counts = dict.fromkeys(SEVERITIES, 0)
    for item in findings:
        counts[_checked_severity(item["severity"])] += 1
    return counts


def _state_counts(stored, result) -> dict:
    # Each current evidence row inherits its fingerprint's single classification.
    states = dict(result.states)
    counts = dict.fromkeys(STATES, 0)
    for item in stored:
        counts[states[item["fingerprint"]]] += 1
    counts[STATE_GONE] = len(result.gone)
    return counts


def _rule_state(statuses, stored, rule_id) -> dict:
    item = statuses.get(rule_id)
    if item is not None:
        return {"status": item["status"], "reason": item["reason"]}
    marker = next((entry["rule_id"] for entry in stored if entry["rule_id"] in UNEVALUATED_RULES), None)
    if marker is None or marker == rule_id:
        return {"status": EVALUATED, "reason": ""}
    status, reason = ((NOT_EVALUATED, "snapshot-incomplete") if is_snapshot_marker(marker)
                      else MARKER_STATES[marker])
    return {"status": status, "reason": reason}


def _present_entry(item, state: str, rule_state: dict) -> dict:
    return {
        "rule_id": item["rule_id"],
        "rule_version": item["rule_version"],
        "severity": _checked_severity(item["severity"]),
        "class": item["class"],
        "object_key": item["object_key"],
        "section": item["section"],
        "line": item["line"],
        "fingerprint": item["fingerprint"],
        "evidence": dict(sorted(item["evidence"].items())),
        "state": state,
        "rule_status": rule_state,
    }


def _gone_entry(item) -> dict:
    return {
        "rule_id": item.rule_id,
        "severity": _checked_severity(item.severity),
        "object_key": item.object_key,
        "fingerprint": item.fingerprint,
        "state": STATE_GONE,
    }


def _compare_entry(item) -> dict:
    return {
        "rule_id": item["rule_id"],
        "severity": _checked_severity(item["severity"]),
        "object_key": item["object_key"],
        "fingerprint": item["fingerprint"],
    }


def _worst_severity(entries) -> str:
    present = frozenset(entry["severity"] for entry in entries)
    for name in SEVERITIES:
        if name in present:
            return name
    raise QueryError("group holds no severity")


def _groups(entries) -> tuple:
    buckets = {}
    for entry in entries:
        buckets.setdefault(entry["object_key"], []).append(entry)
    groups = []
    for object_key in sorted(buckets):
        items = buckets[object_key]
        states = frozenset(item["state"] for item in items)
        groups.append(
            {
                "object_key": object_key,
                "count": len(items),
                "severity": _worst_severity(items),
                "rule_ids": tuple(sorted(frozenset(item["rule_id"] for item in items))),
                "states": tuple(name for name in STATES + (STATE_NOT_EVALUATED,) if name in states),
                "fingerprints": tuple(sorted(frozenset(item["fingerprint"] for item in items))),
            }
        )
    return tuple(sorted(groups, key=lambda group: (-group["count"], group["object_key"])))


def _selected_runs(store, tenant, names, platform):
    if platform is not None and (not isinstance(platform, str) or platform not in PLATFORMS):
        raise QueryError("unknown Auditor platform")
    for name in sorted(set(names)):
        runs = _runs(store, tenant, name)
        if platform is None or runs and run_platform(runs[0]["rules_version"]) == platform:
            yield name, runs


def _device_status(store, tenant, device, now, stale_after_hours, runs, suppressions) -> dict:
    if not runs:
        return {
            "device": device,
            "state": STATUS_NEVER,
            "last_audit": None,
            "age_hours": None,
            "run_id": None,
            "findings_total": 0,
            "severity_counts": dict.fromkeys(SEVERITIES, 0),
            "state_counts": dict.fromkeys(STATES, 0),
            "rule_status": {},
            "coverage": None,
        }
    last = runs[0]
    stored = store.findings_for_run(tenant, last["id"])
    statuses = stored_statuses(store, tenant, last["id"])
    result = _classified(store, tenant, device, stored, suppressions, now, statuses, _history(store, tenant, runs))
    age = (now - _moment(last["started_at"])).total_seconds() / 3600.0
    complete = evaluation_complete(stored, statuses)
    return {
        "device": device,
        "state": age_state(age, stale_after_hours) if complete else STATUS_INCOMPLETE,
        "rule_status": statuses,
        "coverage": coverage(stored, statuses),
        "last_audit": last["started_at"],
        "age_hours": round(age, 2),
        "run_id": last["id"],
        "findings_total": len(stored),
        "severity_counts": _severity_counts(stored),
        "state_counts": _state_counts(stored, result),
    }


def audit_status(
    store,
    tenant,
    device=None,
    now=None,
    stale_after_hours=DEFAULT_STALE_AFTER_HOURS,
    suppressions_configured=None,
    platform=None,
    suppressions=(),
) -> dict:
    _checked_text("tenant", tenant)
    moment = _checked_now(now)
    hours = _checked_hours(stale_after_hours)
    if device is None:
        names = _tenant_devices(store, tenant)
    else:
        names = (_checked_text("device", device),)
    devices = tuple(
        _device_status(store, tenant, name, moment, hours, runs, suppressions)
        for name, runs in _selected_runs(store, tenant, names, platform)
    )
    totals = {"devices": len(devices), STATUS_FRESH: 0, STATUS_STALE: 0, STATUS_NEVER: 0}
    for item in devices:
        totals[item["state"]] = totals.get(item["state"], 0) + 1
    return _with_suppressions_flag(
        {
            "tenant": tenant,
            "stale_after_hours": hours,
            "devices": devices,
            "never_audited": tuple(item["device"] for item in devices if item["state"] == STATUS_NEVER),
            "totals": totals,
        },
        suppressions_configured,
    )


def _rule_entry(rule) -> dict:
    return {
        "id": rule.id,
        "version": rule.version,
        "class": rule.rule_class,
        "severity": rule.severity,
        "title": rule.title,
        "refs": tuple(rule.refs),
    }


def list_rules(rules) -> tuple:
    return tuple(sorted((_rule_entry(rule) for rule in rules), key=lambda item: item["id"]))


def rule_detail(rules, rule_id) -> dict:
    _checked_text("rule_id", rule_id)
    for rule in rules:
        if rule.id == rule_id:
            entry = _rule_entry(rule)
            entry["remediation"] = rule.remediation
            entry["known_false_positives"] = rule.known_false_positives
            entry["evidence_fields"] = tuple(rule.evidence_fields)
            return entry
    raise QueryError("the catalog holds no rule %r" % (rule_id,))


def _empty_listing(tenant, device, run_state) -> dict:
    return {
        "tenant": tenant,
        "device": device,
        "run_state": run_state,
        "run_id": None,
        "started_at": None,
        "total": 0,
        "counts": dict.fromkeys(STATES, 0),
        "findings": (),
        "gone": (),
        "groups": (),
    }


def _device_entries(store, tenant, device, suppressions, moment, boundary=None, *, runs=None):
    """Classify the last run of one device exactly as list_findings does.

    Returns (run_state, last_run, findings, gone); the entries are unfiltered.
    Shared by list_findings and findings_summary so that their filters mean the same.
    """
    if runs is None:
        runs = _runs(store, tenant, device)
    if not runs:
        return RUN_NEVER, None, (), ()
    last = runs[0]
    if boundary is not None and _moment(last["started_at"]) < boundary:
        return RUN_BEFORE_SINCE, last, (), ()
    stored = store.findings_for_run(tenant, last["id"])
    statuses = stored_statuses(store, tenant, last["id"])
    history = _history(store, tenant, runs)
    result = _classified(store, tenant, device, stored, suppressions, moment, statuses, history)
    states = dict(result.states)
    findings = tuple(
        _present_entry(item, states[item["fingerprint"]], _rule_state(statuses, stored, item["rule_id"]))
        for item in stored
    )
    historical = _unevaluated_history(stored, statuses, history)[1]
    findings += tuple(
        _present_entry(item, STATE_NOT_EVALUATED, _rule_state(statuses, stored, item["rule_id"]))
        for item in historical
    )
    gone = tuple(_gone_entry(item) for item in result.gone)
    return RUN_PRESENT, last, findings, gone


def _matches(item, severity=None, state=None, rule_id=None) -> bool:
    if severity is not None and item["severity"] != severity:
        return False
    if state is not None and item["state"] != state:
        return False
    if rule_id is not None and item["rule_id"] != rule_id:
        return False
    return True


def _filtered(entries, severity=None, state=None, rule_id=None) -> tuple:
    return tuple(item for item in entries if _matches(item, severity, state, rule_id))


def list_findings(
    store,
    tenant,
    device,
    suppressions=(),
    now=None,
    severity=None,
    state=None,
    since=None,
    group_by=None,
    suppressions_configured=None,
) -> dict:
    _checked_text("tenant", tenant)
    _checked_text("device", device)
    moment = _checked_now(now)
    wanted_severity = _checked_choice("severity", severity, SEVERITIES)
    wanted_state = _checked_choice("state", state, SUMMARY_STATES)
    boundary = _checked_since(since)
    grouping = _checked_choice("group_by", group_by, GROUP_BY)
    run_state, last, findings, gone = _device_entries(store, tenant, device, suppressions, moment, boundary)
    if run_state != RUN_PRESENT:
        return _with_suppressions_flag(_empty_listing(tenant, device, run_state), suppressions_configured)
    findings = _filtered(findings, wanted_severity, wanted_state)
    gone = _filtered(gone, wanted_severity, wanted_state)
    entries = findings + gone
    counts = dict.fromkeys(STATES, 0)
    for item in entries:
        counts[item["state"]] = counts.get(item["state"], 0) + 1
    return _with_suppressions_flag(
        {
            "tenant": tenant,
            "device": device,
            "run_state": RUN_PRESENT,
            "run_id": last["id"],
            "started_at": last["started_at"],
            "total": len(entries),
            "counts": counts,
            "findings": findings,
            "gone": gone,
            "groups": _groups(entries) if grouping is not None else (),
        },
        suppressions_configured,
    )


def _with_suppressions_flag(report: dict, suppressions_configured) -> dict:
    """Add the optional suppressions_configured key; None leaves the 1.0.8 shape untouched."""
    if suppressions_configured is not None:
        report["suppressions_configured"] = bool(suppressions_configured)
    return report


def _checked_limit(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not SUMMARY_LIMIT_MIN <= value <= SUMMARY_LIMIT_MAX:
        raise QueryError(
            "limit must be a whole number from %d to %d, got %r" % (SUMMARY_LIMIT_MIN, SUMMARY_LIMIT_MAX, value)
        )
    return value


def _checked_rule_id(rules, value):
    if value is None:
        return None
    _checked_text("rule_id", value)
    if value not in frozenset(rule.id for rule in rules):
        raise QueryError("the catalog holds no rule %r" % (value,))
    return value


def _summary_counts(entries) -> dict:
    states = dict.fromkeys(SUMMARY_STATES, 0)
    severities = dict.fromkeys(SEVERITIES, 0)
    for item in entries:
        states[item["state"]] += 1
        severities[_checked_severity(item["severity"])] += 1
    return {"state": states, "severity": severities}


def _summary_item(device, item) -> dict:
    return {
        "device": device,
        "rule_id": item["rule_id"],
        "severity": item["severity"],
        "state": item["state"],
        "object_key": item["object_key"],
        "fingerprint": item["fingerprint"],
    }


def _summary_order(item):
    return (
        item["device"],
        SEVERITIES.index(item["severity"]),
        item["rule_id"],
        item["object_key"],
        item["fingerprint"],
        item["state"],
    )


def findings_summary(
    store,
    tenant,
    rules,
    device=None,
    suppressions=(),
    now=None,
    severity=None,
    state=None,
    rule_id=None,
    limit=SUMMARY_LIMIT_DEFAULT,
    suppressions_configured=False,
    platform=None,
) -> dict:
    """Brief filtered findings of the last run of every device of the tenant (or one device).

    Items carry no evidence, section or line. Severity and state mean the same as in
    list_findings (including gone and not-evaluated entries); counts_before_filter covers
    every entry of the selected devices, counts_after_filter only the matching ones.
    """
    _checked_text("tenant", tenant)
    moment = _checked_now(now)
    wanted_severity = _checked_choice("severity", severity, SEVERITIES)
    wanted_state = _checked_choice("state", state, SUMMARY_STATES)
    wanted_rule = _checked_rule_id(rules, rule_id)
    bound = _checked_limit(limit)
    if device is None:
        names = _tenant_devices(store, tenant)
    else:
        names = (_checked_text("device", device),)
    everything = []
    for name, runs in _selected_runs(store, tenant, names, platform):
        findings, gone = _device_entries(store, tenant, name, suppressions, moment, runs=runs)[2:]
        everything.extend(_summary_item(name, item) for item in findings + gone)
    matching = sorted(_filtered(everything, wanted_severity, wanted_state, wanted_rule), key=_summary_order)
    items = tuple(matching[:bound])
    return {
        "tenant": tenant,
        "device": device,
        "items": items,
        "total_matching": len(matching),
        "returned": len(items),
        "truncated": len(matching) > len(items),
        "counts_before_filter": _summary_counts(everything),
        "counts_after_filter": _summary_counts(matching),
        "suppressions_configured": bool(suppressions_configured),
    }


def _baseline_entry(store, tenant, device, fingerprint):
    for item in store.baseline_entries(tenant, device):
        if item["fingerprint"] == fingerprint:
            return {
                "accepted_at": item["accepted_at"],
                "accepted_by": item["accepted_by"],
                "note": item["note"],
                "run_id": item["run_id"],
            }
    return None


def _suppression_entry(suppressions, fingerprint, now):
    for item in suppressions:
        if item.fingerprint == fingerprint:
            return {
                "author": item.author,
                "reason": item.reason,
                "expires": _expires_text(item.expires),
                "active": bool(item.is_active(now)),
            }
    return None


def finding_detail(store, tenant, device, fingerprint, suppressions=(), now=None):
    _checked_text("tenant", tenant)
    _checked_text("device", device)
    _checked_text("fingerprint", fingerprint)
    moment = _checked_now(now)
    runs = _runs(store, tenant, device)
    if not runs:
        return None
    last = runs[0]
    stored = store.findings_for_run(tenant, last["id"])
    statuses = stored_statuses(store, tenant, last["id"])
    history = _history(store, tenant, runs)
    historical_run, historical = _unevaluated_history(stored, statuses, history)
    historical_match = False
    match = None
    for item in stored:
        if item["fingerprint"] == fingerprint:
            match = item
            break
    if match is None:
        match = next((item for item in historical if item["fingerprint"] == fingerprint), None)
        historical_match = match is not None
    if match is None:
        return None
    result = _classified(store, tenant, device, stored, suppressions, moment, statuses, history)
    rule_state = _rule_state(statuses, stored, match["rule_id"])
    entry = _present_entry(
        match, STATE_NOT_EVALUATED if historical_match else dict(result.states)[fingerprint], rule_state
    )
    if historical_match:
        last = match.get("carried_from", historical_run)
    entry["tenant"] = tenant
    entry["device"] = device
    entry["run_id"] = last["id"]
    entry["started_at"] = last["started_at"]
    entry["baseline"] = _baseline_entry(store, tenant, device, fingerprint)
    entry["suppression"] = _suppression_entry(suppressions_for_device(suppressions, device), fingerprint, moment)
    return entry


def _checked_run(store, tenant, device, run_id) -> dict:
    run = store.run_for_device(tenant, device, run_id)
    if run is None:
        raise QueryError(
            "run %r does not belong to tenant %r and device %r" % (run_id, tenant, device)
        )
    return run


def _run_envelope(run, findings) -> dict:
    return {
        "run_id": run["id"],
        "started_at": run["started_at"],
        "rules_version": run["rules_version"],
        "snapshot_sha256": run["snapshot_sha256"],
        "findings_total": len(findings),
    }


def _by_fingerprint(findings) -> dict:
    items = {}
    for item in findings:
        items.setdefault(item["fingerprint"], item)
    return items


def _compare_items(items, fingerprints, present) -> tuple:
    entries = sorted((items[fingerprint] for fingerprint in fingerprints),
                     key=lambda item: (item["rule_id"], item["object_key"], item["fingerprint"]))
    return tuple(present(item, _compare_entry(item)) for item in entries)


def compare(store, tenant, device, first_run_id, second_run_id, *, present=lambda _finding, entry: entry) -> dict:
    _checked_text("tenant", tenant)
    _checked_text("device", device)
    first = _checked_run(store, tenant, device, first_run_id)
    second = _checked_run(store, tenant, device, second_run_id)
    first_findings = store.findings_for_run(tenant, first["id"])
    second_findings = store.findings_for_run(tenant, second["id"])
    first_statuses = stored_statuses(store, tenant, first["id"])
    second_statuses = stored_statuses(store, tenant, second["id"])
    if not evaluation_complete(first_findings, first_statuses) or not evaluation_complete(second_findings, second_statuses):
        raise QueryError("cannot compare an unevaluated audit; select two evaluated runs")
    skipped = unevaluated_rules(first_statuses) | unevaluated_rules(second_statuses)
    first_findings = tuple(item for item in first_findings if item["rule_id"] not in skipped)
    second_findings = tuple(item for item in second_findings if item["rule_id"] not in skipped)
    before = _by_fingerprint(first_findings)
    after = _by_fingerprint(second_findings)
    added = _compare_items(after, frozenset(after) - frozenset(before), present)
    removed = _compare_items(before, frozenset(before) - frozenset(after), present)
    kept = _compare_items(after, frozenset(after) & frozenset(before), present)
    return {
        "tenant": tenant,
        "device": device,
        "first": _run_envelope(first, first_findings),
        "second": _run_envelope(second, second_findings),
        "added": added,
        "removed": removed,
        "kept": kept,
        "counts": {"added": len(added), "removed": len(removed), "kept": len(kept)},
        "not_evaluated_rules": tuple(sorted(skipped)),
    }
