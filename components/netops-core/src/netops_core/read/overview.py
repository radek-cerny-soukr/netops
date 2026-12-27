"""Pure parts of the network overview frame (Helper overview 1.0.23 behaviour).

The overview runs one authorization-bound page of reads per target. This module holds what needs no state of the
role: the fixed collector choice, the read budget, the mapping of transport codes, the check of the plan the proxy
wrote, the validation of what a platform adapter returned, the assembly of one device row, the derived findings,
the size bound of the page and its summary. Nothing here holds a lock, a cache, a ContextVar or a connection, and
nothing imports a role or a plugin. The role keeps the transports, the per-alias lane, the worker threads, the
authorization decoding, the audit and the progress report, and calls these functions with their results.

Errors keep the 1.0.23 texts: `ValueError` for an invalid plan, step or adapter result; the role decides what a
`ValueError` means for the row or the page.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import datetime, timezone
import json
import time
from threading import Event
from types import MappingProxyType
from typing import Any

from netops_core.domain_schema import DeviceFacts, ReadResult, expiry_state, missing

MAX_TARGETS = 64
MAX_DETAILS = 64
MAX_OUTPUT = 256 * 1024
TARGET_SECONDS = 30
READ_SECONDS = 10

REASONS = frozenset({
    "not_applicable", "not_enrolled", "unknown_target", "group_unverified", "unsupported_platform",
    "policy_scope", "auth_failed", "host_key_failed", "identity_unverified", "timeout", "unreachable",
    "rate_limited", "read_limit", "source_limit", "permission_denied", "rest_unavailable", "unparsed",
    "truncated", "output_limit", "internal_error", "privileged_user_active",
})
FACT_FIELDS = (
    "version", "model", "uptime_seconds", "firmware_support", "cpu", "memory", "temperatures",
    "fans", "power", "poe", "interfaces", "redundancy", "licenses", "fortiguard", "managed",
)

_REFERENCE_KEYS = frozenset({"field", "read_id"})
# The only keys of a `missing` entry: the field, the reason and the metadata the frame itself writes. The page redacts
# the facts and findings by value, so a free key of an adapter's entry would reach the output unmasked.
_MISSING_KEYS = frozenset({"field", "reason", "read_id", "retry_after_seconds", "omitted_count"})
# Expiry of dated entries (field -> prefix of the finding code) that every family has; a family adds its own
# through the `EXPIRY_FINDINGS` mapping of its adapter module.
_EXPIRY_FIELDS = MappingProxyType({"licenses": "license"})
_ANSWERS = frozenset({"empty", "not_applicable"})


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def encoded_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode())


def blank_device(target: str, platform: str | None) -> dict[str, Any]:
    fields = dict.fromkeys(key for key in FACT_FIELDS if key != "firmware_support")
    fields["interfaces"] = {"scope": "device", "admin_up_down": None, "with_errors": None}
    return {"target": target, "platform": platform, "status": "partial", "reachability": "unknown",
            "duration_ms": None, **fields, "reads": [], "missing": [], "findings": []}


class Budget:
    def __init__(self, deadline: float, cancelled: Event):
        self.deadline = deadline
        self.end = deadline
        self.cancelled = cancelled
        self.sessions = 0
        # The planned step that ran last: its command counter and the number of sessions before it.
        self.step = None
        # Whether a client disconnect also stops a running SSH read or Fortinet session in Core. network_overview
        # keeps its reads running to the deadline; the planned reads of the history and backup tools stop them.
        self.cancel_io = False

    def remaining(self):
        seconds = self.end - time.monotonic()
        if seconds <= 0 or self.cancelled.is_set():
            raise TimeoutError("overview deadline elapsed")
        return seconds

    def begin_read(self):
        self.end = min(self.deadline, time.monotonic() + READ_SECONDS)
        self.remaining()


def skipped(spec, reason, retry=None):
    return ReadResult(spec, "not_run", reason=reason, retry_after_seconds=retry)


def transport_result(code):
    if code in {"auth", "name_invalid"}:
        return "auth_failed", "reachable"
    if code in {"host_key_mismatch", "host_key_unavailable", "negotiation"}:
        return "host_key_failed", "reachable"
    if code in {"connection_refused", "unreachable", "dns"}:
        return "unreachable", "unreachable"
    if code == "timeout":
        return "timeout", "unknown"
    if code == "output_limit":
        return "truncated", "unknown"
    if code in {"disconnected", "transport_failure", "ssh_unavailable"}:
        return "unreachable", "unknown"
    return "internal_error", "unknown"


def read_status(reason):
    return "incomplete" if reason in {"unparsed", "truncated", "source_limit"} else "failed"


def selected_steps(row, specs):
    payload = row["steps"]
    if len(payload) != len(specs):
        raise ValueError("internal overview plan does not match the enrolled platform")
    for step, spec in zip(payload, specs, strict=True):
        if not isinstance(step, dict) or set(step) - {"spec", "reason", "retry_after_seconds"}:
            raise ValueError("invalid internal overview step")
        encoded = dict(step["spec"])
        encoded["fields"] = tuple(encoded["fields"])
        encoded["requires"] = tuple(encoded["requires"])
        if encoded != spec.wire() or (step["reason"] is not None and step["reason"] not in REASONS):
            raise ValueError("invalid internal overview read")
        yield spec, step["reason"], step.get("retry_after_seconds")


def derive_findings(row, reads, family_expiry=None):
    """Derive common findings from evidence the parser actually reported.

    `family_expiry` maps further fields of dated entries to the prefix of their finding codes (the licence
    field is always checked); the adapter of the family supplies it, this module knows no family.
    """
    expiry_fields = {**_EXPIRY_FIELDS, **(family_expiry or {})}
    findings = []

    def add(code, severity, field, sources=None, subject=None):
        references = list(sources or [
            read.spec.id for read in reads.values()
            if read.status in {"ok", "empty", "incomplete"} and field in read.spec.fields
        ])
        if references:
            findings.append({"code": code, "severity": severity, "field": field, "read_ids": references,
                             **({"subject": subject} if subject is not None else {})})

    def evaluate(item, prefix=""):
        interfaces = item.get("interfaces") or {}
        for entry in interfaces.get("admin_up_down") or []:
            add("admin_up_link_down", "warning", prefix + "interfaces.admin_up_down", entry.get("read_ids"), entry.get("name"))
        for entry in interfaces.get("with_errors") or []:
            if any(type(value) is int and value > 0 for value in entry.get("counters", {}).values()):
                add("interface_errors_present", "warning", prefix + "interfaces.with_errors", entry.get("read_ids"), entry.get("name"))
        for field in ("temperatures", "fans", "power"):
            for entry in item.get(field) or []:
                state = entry.get("state")
                if state in {"warning", "failed"}:
                    add("hardware_degraded", "critical" if state == "failed" else "warning",
                        prefix + field, entry.get("read_ids"), entry.get("name"))
        for entry in item.get("redundancy") or []:
            if entry.get("state") == "degraded":
                add("redundancy_degraded", "critical", prefix + "redundancy", entry.get("read_ids"), entry.get("kind"))
        for field, code in expiry_fields.items():
            for entry in item.get(field) or []:
                state = entry.get("state")
                if state in {"valid", "expired", "expiring"} and entry.get("expires_on"):
                    state = expiry_state(entry["expires_on"])
                    entry["state"] = state
                if state in {"expired", "expiring"}:
                    add(code + "_" + state, "critical" if state == "expired" else "warning",
                        prefix + field, entry.get("read_ids"), entry.get("name"))

    evaluate(row)
    for index, child in enumerate(row["managed"] or []):
        evaluate(child, f"managed[{index}].")
    return findings


def plain(value, depth=0):
    """Return a JSON-shaped copy of adapter output or raise ValueError.

    Only the JSON types are accepted, so redaction, size bounds and the wire
    encoding of the whole page cannot fail on one adapter's value.
    """
    if depth > 32:
        raise ValueError("overview facts are nested too deeply")
    if value is None or type(value) in (bool, int, str):
        return value
    if type(value) is float:
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("overview facts contain a non-finite number")
        return value
    if isinstance(value, (list, tuple)):
        return [plain(item, depth + 1) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("overview facts contain a non-string key")
            if key in _REFERENCE_KEYS and type(item) is not str:
                raise ValueError("overview reference is not a string")
            if key == "read_ids" and (not isinstance(item, (list, tuple))
                                      or any(type(entry) is not str for entry in item)):
                raise ValueError("overview read references are not strings")
            result[key] = plain(item, depth + 1)
        return result
    raise ValueError("overview facts contain a value that cannot be encoded")


def _valid_missing(entry):
    """A `missing` entry carries only the metadata of the frame, each with its own type."""
    retry, omitted = entry.get("retry_after_seconds"), entry.get("omitted_count")
    return (not set(entry) - _MISSING_KEYS
            and type(entry["field"]) is str
            and type(entry.get("read_id", "")) is str
            and (retry is None or (type(retry) in (int, float) and retry >= 0))
            and (omitted is None or (type(omitted) is int and omitted >= 0)))


def validated(facts, reads):
    """Validate the adapter contract shape before any of it enters the row."""
    if not isinstance(facts, DeviceFacts):
        raise ValueError("adapter returned invalid overview facts")
    if not isinstance(facts.fields, dict) or set(facts.fields) - set(FACT_FIELDS):
        raise ValueError("adapter returned invalid overview facts")
    fields = plain(facts.fields)
    managed = fields.get("managed")
    if managed is not None and (not isinstance(managed, list)
                                or not all(isinstance(child, dict) for child in managed)):
        raise ValueError("adapter returned invalid managed facts")
    entries = []
    for name, value in (("missing", facts.missing), ("findings", facts.findings)):
        if not isinstance(value, (list, tuple)):
            raise ValueError(f"adapter returned invalid {name}")
        value = plain(value)
        if not all(isinstance(entry, dict) and "field" in entry for entry in value):
            raise ValueError(f"adapter returned invalid {name}")
        entries.append(value)
    if not all(_valid_missing(entry) for entry in entries[0]):
        raise ValueError("adapter returned invalid missing")
    if not all(type(entry.get("reason")) is str and entry["reason"] in REASONS for entry in entries[0]):
        raise ValueError("adapter returned an unknown missing reason")
    if not all(type(entry.get("code")) is str and type(entry.get("severity")) is str for entry in entries[1]):
        raise ValueError("adapter returned invalid findings")
    incomplete = facts.incomplete_reads
    if (not isinstance(incomplete, (list, tuple))
            or not all(type(key) is str and key in reads for key in incomplete)):
        raise ValueError("adapter returned invalid incomplete reads")
    answered = facts.answered_reads
    if (not isinstance(answered, Mapping)
            or not all(type(key) is str and key in reads and value in _ANSWERS for key, value in answered.items())):
        raise ValueError("adapter returned invalid answered reads")
    return fields, entries[0], entries[1], tuple(incomplete), dict(answered)


def prerequisites_not_applicable(read, reads):
    """Whether every prerequisite of a dependent read is known to be inapplicable."""
    return bool(read.spec.requires) and all(
        reads[required].reason == "not_applicable" for required in read.spec.requires)


def answered(reads, answered, incomplete):
    """Apply adapter-recognized device answers to reads the frame left unparsed."""
    for key, answer in answered.items():
        read = reads[key]
        # Only a captured answer that the frame could not classify; never a refusal, timeout or scope reason.
        if read.reason == "unparsed" and read.text is not None and key not in incomplete:
            reads[key] = replace(read, status="empty", reason=None if answer == "empty" else "not_applicable")
    for key, read in reads.items():
        # An inapplicable prerequisite makes a skipped dependent read inapplicable even under a tight budget.
        if (read.status == "not_run" and read.reason in {"unparsed", "read_limit", "rate_limited", "timeout"}
                and prerequisites_not_applicable(read, reads)):
            reads[key] = replace(read, reason="not_applicable")


def field_value(row, field):
    value = row
    for part in field.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def unexplained_nulls(row, reads):
    """A field a planned read declares stays null only with a stated cause.

    The frame records the reason of every read that did not answer; an adapter explains what it could not fill.
    A declared field that is still null after a read answered with data gets `unparsed`, so the row is not
    complete. A valid answer without data (`empty`) and optional values inside a field (for example
    `cpu.sample_seconds`, not declared by any read) keep their null.
    """
    covered = [entry["field"] for entry in row["missing"]]
    if "device" in covered:
        return
    for answer in reads.values():
        if answer.reason is not None or answer.status not in {"ok", "incomplete"}:
            continue
        for field in answer.spec.fields:
            if field.split(".", 1)[0] not in FACT_FIELDS or field_value(row, field) is not None:
                continue
            related = ("version",) if field == "firmware_support" else ()
            if any(entry == field or entry in related or entry.startswith(field + ".")
                   or field.startswith(entry + ".") for entry in covered):
                continue
            row["missing"].append(missing(field, "unparsed", read_id=answer.spec.id))
            covered.append(field)


def assemble_row(alias, scope, module, reads, attempt_start):
    """The row of one device from the reads the role executed (`attempt_start` = monotonic time before the first).

    `module.assemble(scope, reads)` is the platform adapter; its optional `EXPIRY_FINDINGS` mapping names the
    family fields whose expiry derives findings (see `derive_findings`). The role records its strict view of the
    reads before the call; a malformed adapter result stays in this row.
    """
    row = blank_device(alias, scope.platform)
    attempted = [item for item in reads.values() if item.observed_at is not None]
    if attempted:
        row["duration_ms"] = max(0, int(1000 * (time.monotonic() - attempt_start)))
        reach = {item.reachability for item in attempted}
        row["reachability"] = ("reachable" if "reachable" in reach else
                               "unreachable" if "unreachable" in reach else "unknown")
    try:
        facts = module.assemble(scope, MappingProxyType(reads))
    except Exception:
        facts = None
        row["missing"].append(missing("device", "internal_error"))
    if facts is not None:
        try:
            fields, facts_missing, facts_findings, incomplete, answered_reads = validated(facts, reads)
        except Exception:
            # Malformed adapter output stays in this row; the rest of the page is still built.
            row["missing"].append(missing("device", "unparsed"))
        else:
            try:
                candidate = {**row, **fields, "missing": facts_missing}
                derived = derive_findings(candidate, reads, getattr(module, "EXPIRY_FINDINGS", None))
                candidate["findings"] = [*facts_findings, *(item for item in derived if item not in facts_findings)]
            except Exception:
                row["missing"].append(missing("device", "internal_error"))
            else:
                row = candidate
                for key in incomplete:
                    if reads[key].status in {"ok", "empty"}:
                        reads[key] = replace(reads[key], status="incomplete", reason="unparsed")
                answered(reads, answered_reads, incomplete)
    row["reads"] = [answer.public(scope.platform) for answer in reads.values()]
    for answer in reads.values():
        if answer.reason:
            details = {"read_id": answer.spec.id}
            if answer.retry_after_seconds is not None:
                details["retry_after_seconds"] = answer.retry_after_seconds
            for field in answer.spec.fields:
                entry = missing(field, answer.reason, **details)
                if entry not in row["missing"]:
                    row["missing"].append(entry)
    unexplained_nulls(row, reads)
    if not (any(entry["reason"] != "not_applicable" for entry in row["missing"])
            or any(child.get("status") != "complete" for child in row["managed"] or [])):
        row["status"] = "complete"
    return row


def cut_marker(row, count):
    if not count:
        return
    row["status"] = "partial"
    for entry in row["missing"]:
        if entry["reason"] == "output_limit" and entry["field"] == "device":
            entry["omitted_count"] = entry.get("omitted_count", 0) + count
            return
    row["missing"].append(missing("device", "output_limit", omitted_count=count))


def clean_details(row, maximum=MAX_DETAILS):
    reads = {item["id"]: item["status"] for item in row["reads"][:maximum]}
    removed = len(row["reads"]) - len(reads)
    row["reads"] = row["reads"][:maximum]
    managed_count = min(len(row["managed"] or []), maximum)

    def clean(value, key=""):
        nonlocal removed
        if isinstance(value, dict):
            return {field: clean(item, field) for field, item in value.items()}
        if not isinstance(value, list):
            return value
        kept = []
        for item in value:
            if len(kept) == maximum:
                break
            if isinstance(item, dict):
                ids = item.get("read_ids")
                source = item.get("read_id")
                field = item.get("field", "")
                if field.startswith("managed[") and field.partition("]")[0][8:].isdigit():
                    if int(field.partition("]")[0][8:]) >= managed_count:
                        continue
                if source is not None and source not in reads:
                    continue
                if isinstance(ids, (tuple, list)):
                    ids = [key for key in ids if key in reads and reads[key] != "not_run"]
                    if not ids:
                        continue
                    item = {**item, "read_ids": ids}
            kept.append(clean(item))
        removed += len(value) - len(kept)
        return kept

    for key in FACT_FIELDS + ("findings", "missing"):
        if key in row:
            row[key] = clean(row[key], key)
    # Keep one of the bounded missing entries available for the limit marker.
    if removed and len(row["missing"]) == maximum:
        row["missing"].pop()
        removed += 1
    cut_marker(row, removed)


def size_bound(result):
    rows = result["devices"]
    for row in rows:
        clean_details(row)
    available = MAX_OUTPUT - 2048
    sizes = [encoded_size(row) for row in rows]
    if sum(sizes) <= available:
        return
    # Preserve the target row, reachability, duration, and a count if its
    # details cannot fit. Trimming a row as one unit preserves its references.
    for index in sorted(range(len(rows)), key=sizes.__getitem__, reverse=True):
        row = rows[index]
        replacement = blank_device(row["target"], row["platform"])
        replacement.update(reachability=row["reachability"], duration_ms=row["duration_ms"])
        omitted = sum(len(row[key]) if isinstance(row.get(key), list) else int(row.get(key) is not None)
                      for key in FACT_FIELDS + ("reads", "missing", "findings"))
        cut_marker(replacement, max(1, omitted))
        available += sizes[index] - encoded_size(replacement)
        rows[index] = replacement
        if sum(sizes) <= available:
            break


def summary(rows):
    result = dict.fromkeys(("complete", "partial", "reachable", "unreachable", "reachability_unknown"), 0)
    counts = result["findings_by_severity"] = dict.fromkeys(("info", "warning", "critical"), 0)
    for row in rows:
        result[row["status"]] += 1
        state = row["reachability"]
        result["reachability_unknown" if state == "unknown" else state] += 1
        for finding in row["findings"]:
            severity = finding.get("severity")
            if severity in counts:
                counts[severity] += 1
    return result


def check_plan(plan):
    """The rows and the selection of the plan the proxy wrote, or ValueError when the page is not valid."""
    rows = plan["rows"]
    selection = plan["selection"]
    if (not isinstance(rows, list) or len(rows) > MAX_TARGETS
            or selection["returned"] != len(rows)
            or list(row["target"] for row in rows) != sorted({row["target"] for row in rows})):
        raise ValueError("invalid internal overview page")
    return rows, selection


def build_output(plan, completed, secrets, redact: Callable, strict, strict_info: Callable):
    """The page from the finished rows. `redact(value, secrets=...)` is the role's output redaction.

    `strict` is the set of targets in strict disclosure mode; `strict_info()` (called only when there is one)
    returns `(strict_layer, strict_coverage)`.
    """
    rows = plan["rows"]
    selection = plan["selection"]
    output = {"status": "complete", "started_at": plan["started_at"], "finished_at": utc_now(),
              "device_output_trust": "untrusted", "selection": selection,
              "devices": [completed[row["target"]] for row in rows]}
    # Sanitize device-derived facts before measuring size and pruning references.
    for row in output["devices"]:
        for field in (*FACT_FIELDS, "findings"):
            if field in row:
                row[field] = redact(row[field], secrets=secrets)
    size_bound(output)
    if strict:
        # A strict row without a projection (not read, or cut to its count) carries no device value.
        layer, coverage = strict_info()
        output["strict_layer"] = layer
        for row in output["devices"]:
            if row["target"] in strict:
                row.setdefault("strict_coverage", coverage)
    output["summary"] = summary(output["devices"])
    if selection["remaining"] or selection["unverified"] or output["summary"]["partial"]:
        output["status"] = "partial"
    return output
