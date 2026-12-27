"""history_capture: store one snapshot per unit (target, kind[, managed switch]) from the authorized plan.

The proxy plans every unit with ``kinds.plan``, authorizes each step with its concrete sources (main read, joins,
identity and FortiOS scope proofs) and its command cost, and reserves at most 16 commands per target (a prefix of
the plan). This module runs exactly the steps the proxy left without a reason, each through
``engine.read_planned_step`` inside one ``engine.planned_reads`` per target (one held FortiOS/FortiADC session and
one deadline). The engine enforces the reserved cost on the commands as they leave (FortiOS context sequences
included): a step that would send more commands than its cost is stopped before the extra command
(``source_limit``), so the device never sees more than the reservation.

Every attempt is evidence for a later report:

* before a read starts, an *intent* record (status ``failed``, reason ``in_progress``) is stored; the completed
  record gets the derived ID ``completion_id(intent)``. An intent without its completion (the read or the final
  write failed, the process stopped) stays the last attempt of the unit, so the report says ``end_not_measured``;
* a planned unit that did not run (``read_limit``, ``rate_limited``, ``timeout``) is stored as a failed attempt;
* when not even the intent can be stored, the unit is not read at all (no unrecorded read).

The source scope of a stored snapshot is the list the engine recorded at the call boundary (every executed source
with its exact parameters and, for FortiOS, its proven output scope), never assembled afterwards.
"""

from __future__ import annotations

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack
from dataclasses import replace
import hashlib
import time
from typing import Any

from netops_core.firmware_warnings import firmware_context

from . import kinds, store

# The engine, the catalogue and the overview model are imported when a call runs: the registry imports this
# package, and the registry must stay importable without the device transport (release tooling counts tools).

# A unit is not started with less time left than this: its read could not finish inside the call.
MIN_READ_SECONDS = 2.0
COMPLETE_STATES = {"ok": "ok", "empty": "empty", "not_applicable": "empty"}
PARTIAL_STATES = frozenset({"unparsed", "incomplete", "truncated"})
# Reasons of a planned unit that did not run (or did not finish) in this call: it is pending and may run again.
PENDING_REASONS = frozenset({"read_limit", "rate_limited", "timeout"})
INTENT_REASON = "in_progress"


def completion_id(intent_id: str) -> str:
    """The snapshot ID of the record that completes the intent `intent_id` (derived, so a listing can pair them)."""
    return "hs_" + hashlib.sha256(("history-completion:" + intent_id).encode("ascii")).hexdigest()[:32]


_AUDITED: list[Any] = []


def history_capture(auth: TargetAuth, execute) -> dict[str, Any]:
    """One audited operation per target around the audited planned reads of its units."""
    if not _AUDITED:
        from .. import engine

        def history_capture(auth: TargetAuth, execute) -> dict[str, Any]:
            result = execute()
            return {**result, "ok": result["status"] == "complete"}
        _AUDITED.append(engine._audit_device_call(history_capture))
    return _AUDITED[0](auth, execute)


def _audit_skipped(target: str, reason: str, secrets: tuple[str, ...]) -> None:
    import secrets as _secrets
    from .. import engine
    alias = engine._overview_redact(target, secrets=secrets)
    operation_id = f"op_{_secrets.token_hex(16)}"
    engine.record("history_capture", operation_id=operation_id, device=alias, status="started")
    engine.record("history_capture", operation_id=operation_id, device=alias, status="failed", detail=reason)


def _scope(auth: TargetAuth, platform: str) -> model.Scope:
    from ..overview import model
    return model.Scope(platform, auth.enabled_queries, auth.read_inventory, auth.device_types, False)


def _planned_steps(row: dict[str, Any], scope: model.Scope, arguments: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The proxy's steps by ID, checked against this module's own plan: only planned reads ever run."""
    expected = {item["id"]: item for item in kinds.plan(scope, arguments)}
    found = {}
    for step in row["steps"]:
        if not isinstance(step, dict) or set(step) - {"spec", "reason", "retry_after_seconds"}:
            raise ValueError("invalid internal history step")
        spec = step["spec"]
        planned = expected.get(spec.get("id"))
        if planned is None or {name: spec.get(name) for name in ("id", "tool", "arguments")} != planned:
            raise ValueError("internal history plan does not match the enrolled platform")
        if step["reason"] is None and (not isinstance(spec.get("sources"), list) or not spec["sources"]
                                       or type(spec.get("cost")) is not int or spec["cost"] < 1):
            raise ValueError("an authorized history step has no concrete source plan")
        found[spec["id"]] = step
    if set(found) != set(expected):
        raise ValueError("internal history plan does not match the enrolled platform")
    return found


def _status(kind: kinds.Kind, result: dict[str, Any], rows: list[dict[str, Any]]) -> tuple[str, str | None]:
    state = result.get("status")
    if state in COMPLETE_STATES:
        reason = kinds.incomplete(kind, result, rows)
        return ("partial", reason) if reason else (COMPLETE_STATES[state], None)
    if state in PARTIAL_STATES and result.get("records"):
        return "partial", state
    reason = result.get("error_code") or state or "internal_error"
    return "failed", reason if isinstance(reason, str) else "internal_error"


def _planned_sources(spec: dict[str, Any]) -> list[dict[str, Any]]:
    """The concrete planned sources of a step (session scope form) for an attempt that recorded none."""
    from .. import sources
    return [sources.session_scope(item) for item in spec["sources"]]


def _read(auth: TargetAuth, spec: dict[str, Any], cancelled: Any,
          deadline: float) -> tuple[dict[str, Any], dict[str, Any], str | None]:
    """One planned step through the audited engine path: (result, measured read, failure cause or None).

    The engine charges every command line (FortiOS context sequences included) and HTTPS GET against the step's
    reserved cost before it leaves, and refuses the first one over it (PlannedCostExceeded): source_limit.
    """
    from .. import engine
    started = time.monotonic()
    cause = None
    sent = opened = 0
    try:
        result = engine.read_planned_step(auth, spec, cancelled, deadline)
        sent = result.get("commands", 0)
    except engine.PlannedCostExceeded as error:
        result, cause, sent = None, "source_limit", error.sent
        opened = getattr(error, "planned_sessions", 0)
    except TimeoutError as error:
        result, cause, sent = None, "timeout", getattr(error, "planned_commands", 0)
        opened = getattr(error, "planned_sessions", 0)
    except Exception as error:  # policy refusals and transport failures stay in this unit
        from ..auth import PolicyScopeError
        sent, opened = getattr(error, "planned_commands", 0), getattr(error, "planned_sessions", 0)
        if isinstance(error, PolicyScopeError) or type(error).__name__ == "PolicyScopeError":
            cause = "policy_scope"
        else:
            cause = engine._transport_cause(error) or "internal_error"
        result = None
    if result is None:
        result = {"status": "failed", "error_code": cause, "records": [], "source_scope": [], "sessions": opened}
    if cause is None and result.get("error_code") == "timeout":
        cause = "timeout"
    duration = max(0, int(1000 * (time.monotonic() - started)))
    sessions = result.get("sessions")
    measured = {"duration_ms": duration, "sessions": sessions if type(sessions) is int and sessions >= 0 else 0,
                "commands": sent if type(sent) is int and sent >= 0 else 0}
    return result, measured, cause


def _unit_output(kind: str, serial: str | None, **fields: Any) -> dict[str, Any]:
    return {"kind": kind, **({"managed_switch": serial} if serial is not None else {}), **fields}


def _store(auth: TargetAuth, platform: str, kind: kinds.Kind, serial: str | None, step: dict[str, Any],
           started_at: str, status: str, sources: list[dict[str, Any]], reads: list[dict[str, Any]],
           missing: list[dict[str, Any]], rows: list[dict[str, Any]], snapshot_id: str | None = None,
           ) -> dict[str, Any]:
    record = store.build_record(auth, platform, kind=kind.name, managed_switch=serial, started_at=started_at,
                                captured_at=store.utc_text(time.time()), status=status, step=step,
                                source_scope=sources, reads=reads, missing=missing, rows=rows,
                                snapshot_id=snapshot_id)
    return store.write_snapshot(auth, record)


def _unplanned_explicit(row: dict[str, Any], auth: TargetAuth | None,
                        arguments: dict[str, Any]) -> list[dict[str, Any]]:
    """The explicitly requested units of a target for which the proxy planned nothing (unsupported_platform)."""
    if row["reason"] != "unsupported_platform" or row["context"] is None or auth is None \
            or auth.ssh_platform != row["platform"]:
        return []
    try:
        planned = kinds.units(_scope(auth, row["platform"]), arguments)
    except Exception:
        return []
    explicit_kinds = kinds.explicit(arguments)
    explicit_serials = bool(arguments.get("managed_switches"))
    return [_unit_output(name, serial, reason=reason or "policy_scope", required=True)
            for name, serial, reason in planned
            if name in explicit_kinds or serial is not None and explicit_serials]


def _target(row: dict[str, Any], auth: TargetAuth | None, arguments: dict[str, Any], cancelled: Any,
            deadline: float, secrets: tuple[str, ...]) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict]]:
    target, platform = row["target"], row["platform"]
    device: dict[str, Any] = {"target": target, "platform": platform, "status": "failed", "units": [], "missing": []}
    pending: list[dict[str, Any]] = []
    receipts: list[dict[str, Any]] = []
    if row["reason"]:
        _audit_skipped(target, row["reason"], secrets)
        explicit = _unplanned_explicit(row, auth, arguments)
        if explicit:
            # The planner found no unit at all (kinds=[poe] alone): an explicitly requested kind is still reported
            # with its reason and makes the target incomplete, exactly as in a mixed selection.
            device.update(status="partial", missing=explicit)
        else:
            device["reason"] = row["reason"]
        return device, pending, receipts
    try:
        if auth is None or auth.ssh_platform != platform:
            raise ValueError("history plan has no matching authorization")
        scope = _scope(auth, platform)
        steps = _planned_steps(row, scope, arguments)
        planned = kinds.units(scope, arguments)
    except Exception:
        device["reason"] = "internal_error"
        _audit_skipped(target, "internal_error", secrets)
        return device, pending, receipts
    explicit_kinds = kinds.explicit(arguments)
    explicit_serials = bool(arguments.get("managed_switches"))
    from .. import engine, registry
    cap = registry.MULTI_TARGET["history_capture"]

    # Kinds of which at least one unit runs (or is pending) on this target in this call.
    available = {name for name, serial, reason in planned if reason is None
                 and steps[kinds.step_id(name, serial)]["reason"] in (None, *PENDING_REASONS)}

    def required(name: str, serial: str | None) -> bool:
        # An explicitly selected unit must be measured: an explicit serial, or an explicit kind of which this target
        # serves no unit at all (FortiGate counters are measured per FortiLink switch, not on the FortiGate itself).
        # A default unit that the platform or the policy lacks is neutral.
        if serial is not None and explicit_serials:
            return True
        return name in explicit_kinds and name not in available

    def missing(name: str, serial: str | None, reason: str, needed: bool) -> None:
        # `required` marks a unit that makes the target incomplete (the CLI counts exactly these).
        device["missing"].append(_unit_output(name, serial, reason=reason, **({"required": True} if needed else {})))
        if needed:
            device["incomplete"] = True

    def execute() -> dict[str, Any]:
        used = 0
        with ExitStack() as stack:
            try:
                stack.enter_context(engine.planned_reads(auth, cancelled, deadline))
                expired = False
            except TimeoutError:
                expired = True
            for name, serial, reason in planned:
                kind = kinds.for_platform(name, platform)
                if reason is not None:
                    # Not available on this platform or profile (no attempt is stored).
                    missing(name, serial, reason, required(name, serial))
                    continue
                item = steps[kinds.step_id(name, serial)]
                spec = item["spec"]
                step = {key: spec[key] for key in ("id", "tool", "arguments")}
                reason, retry = item["reason"], item.get("retry_after_seconds")
                if reason is None and (expired or cancelled.is_set()
                                       or deadline - time.monotonic() < MIN_READ_SECONDS):
                    reason = "timeout"
                if reason is None and used + spec["cost"] > cap:
                    reason = "read_limit"  # never reached with the proxy's prefix reservation; kept fail-closed
                if reason is not None and reason not in PENDING_REASONS:
                    # The current policy refuses this read (policy_scope), or the unit alone exceeds the per-target
                    # cap (source_limit): there is no attempt. Only a policy refusal of a default unit is neutral.
                    missing(name, serial, reason, required(name, serial) or reason != "policy_scope")
                    continue
                started_at = store.utc_text(time.time())
                output = _unit_output(name, serial, status="failed", row_count=0, truncated=False)
                planned_sources = _planned_sources(spec) if spec.get("sources") else []
                if reason is not None:
                    # Planned but not started: the failed attempt is the evidence that the unit was not measured.
                    read = {"id": step["id"], "status": reason, "duration_ms": 0, "sessions": 0, "commands": 0}
                    status, cause, rows, sources_used = "failed", reason, [], planned_sources
                    intent_id = None
                else:
                    try:
                        intent = _store(auth, platform, kind, serial, step, started_at, "failed", planned_sources,
                                        [], [{"id": step["id"], "reason": INTENT_REASON}], [])
                    except (store.StoreError, ValueError, OSError) as error:
                        # Without a recorded attempt the unit is not read: a read must never go unrecorded. The
                        # store still learns that this attempt happened, so no report calls the unit unchanged.
                        cause = error.reason if isinstance(error, store.StoreError) else "internal_error"
                        store.mark_unrecorded(auth, platform, kind.name, serial, started_at)
                        output.update(snapshot_id=None, reason=cause, reads=[])
                        device["units"].append(output)
                        continue
                    intent_id = intent["snapshot_id"]
                    receipts.append(intent)
                    result, measured, cause = _read(auth, spec, cancelled, deadline)
                    # The cap counts the reservation: the measured number leaves out attempts that did not get through.
                    used += spec["cost"]
                    rows = []
                    if cause is None:
                        status, cause = _status(kind, result, [])
                        if status != "failed":
                            projected = kinds.project(kind, result.get("records") or ())
                            rows = engine._overview_redact(projected, auth)
                            status, cause = _status(kind, result, projected)
                            if kinds.redacted_keys(kind, projected, rows):
                                status, cause = "partial", "redacted_key"
                    else:
                        status = "failed"
                    if cause in PENDING_REASONS and status == "failed":
                        reason = cause
                    sources_used = [dict(item) for item in result.get("source_scope") or ()] or planned_sources
                    read = {"id": step["id"], "status": status if cause is None else cause, **measured}
                diagnostics = [] if cause is None else [{"id": step["id"], "reason": cause}]
                output.update(reads=[read], row_count=len(rows))
                if cause is not None:
                    output["reason"] = cause
                # The store keeps protocol identifiers and counters only; its count field of commands is "reads".
                stored_read = {**{name: value for name, value in read.items() if name != "commands"},
                               "reads": read["commands"]}
                try:
                    receipt = _store(auth, platform, kind, serial, step, started_at, status, sources_used,
                                     [stored_read], diagnostics, rows,
                                     snapshot_id=completion_id(intent_id) if intent_id else None)
                except (store.StoreError, ValueError, OSError) as error:
                    # With an intent, the intent stays the unit's last attempt; without one (a unit that did not
                    # run) the marker records the attempt. Either way a report ends with end_not_measured.
                    if intent_id is None:
                        store.mark_unrecorded(auth, platform, kind.name, serial, started_at)
                    output.update(status="failed", snapshot_id=None,
                                  reason=error.reason if isinstance(error, store.StoreError) else "internal_error")
                else:
                    receipts.append(receipt)
                    output.update(snapshot_id=receipt["snapshot_id"], status=receipt["status"],
                                  row_count=receipt["row_count"], truncated=receipt["truncated"],
                                  captured_at=receipt["captured_at"])
                device["units"].append(output)
                if reason in PENDING_REASONS:
                    pending.append({"target": target, "kind": name, **({"managed_switch": serial} if serial else {}),
                                    "reason": reason, **({"retry_after_seconds": retry} if retry else {})})
        complete = all(unit["status"] in store.COMPLETE for unit in device["units"])
        status = "complete" if complete and not device.pop("incomplete", False) and device["units"] else "partial"
        if not device["units"] and not device["missing"]:
            status = "failed"
        return {"status": status}

    try:
        outcome = history_capture(auth, execute)
        device["status"] = outcome["status"]
    except Exception:
        device["status"] = "failed"
        device["reason"] = "internal_error"
    device.pop("incomplete", None)
    if not device["units"] and device["status"] != "failed":
        device["status"] = "partial" if device["missing"] else "failed"
    return device, pending, receipts


def _retention(receipts: list[dict[str, Any]]) -> dict[str, Any]:
    if not receipts:
        return {"expired": 0, "pruned": 0, "deleted": 0, "used_bytes": None, "budget_bytes": None}
    cleanups = [item["retention"] for item in receipts]
    counts = {key: sum(item[key] for item in cleanups) for key in ("expired", "pruned", "deleted")}
    # Receipts are in target order and report planned usage, even when cleanup failed.
    try:
        with store.global_lock(create=False, shared=True):
            usage = store.usage()
    except (OSError, ValueError):
        return {**counts, "ok": False, "used_bytes": None, "budget_bytes": None}
    return {**counts, "ok": all(item.get("ok", True) for item in cleanups),
            "used_bytes": usage["used_bytes"], "budget_bytes": usage["budget_bytes"]}


def run(plan: dict[str, Any], arguments: dict[str, Any], cancelled: Any, deadline: float) -> dict[str, Any]:
    """TOOLS['history_capture']."""
    from netops_core import disclosure_strict

    from .. import progress, strict_tools
    from ..auth import TargetAuth
    from ..overview import model
    rows = plan["rows"]
    selection = plan["selection"]
    if (not isinstance(rows, list) or len(rows) > model.MAX_TARGETS or selection["returned"] != len(rows)
            or [row["target"] for row in rows] != sorted({row["target"] for row in rows})):
        raise ValueError("invalid internal history page")
    arguments = {name: value for name, value in arguments.items() if value is not None}
    secrets = list(plan["secrets"])
    auths = []
    for row in rows:
        context = row["context"]
        try:
            auth = TargetAuth.decode(row["target"], context) if context is not None else None
        except ValueError:
            row["reason"] = "auth_failed"
            auth = None
        auths.append(auth)
        if context is not None:
            secrets.append(context)
        if auth is not None:
            secrets.extend(auth.secrets)
    secrets = tuple(dict.fromkeys(secrets))
    results: dict[str, tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]] = {}

    def execute(row, auth):
        return _target(row, replace(auth, output_secrets=secrets) if auth else None, arguments, cancelled,
                       deadline, secrets)

    def finish(row, result):
        results[row["target"]] = result
        if not cancelled.is_set():
            progress.report(len(results), len(rows), "History capture target processed")

    queue = iter(zip(rows, auths, strict=True))
    if rows:
        with ThreadPoolExecutor(max_workers=model.MAX_PARALLEL, thread_name_prefix="history") as executor:
            active = {}
            while True:
                while len(active) < model.MAX_PARALLEL and not cancelled.is_set() and time.monotonic() < deadline:
                    item = next(queue, None)
                    if item is None:
                        break
                    active[executor.submit(firmware_context().run, execute, *item)] = item[0]
                if not active:
                    break
                done, _ = wait(active, return_when=FIRST_COMPLETED)
                for future in done:
                    finish(active.pop(future), future.result())
        for row, auth in queue:
            # Targets that could not start before the deadline: their planned units are stored as unstarted.
            finish(row, execute(row, auth))
    devices = [results[row["target"]][0] for row in rows]
    pending = [item for row in rows for item in results[row["target"]][1]]
    receipts = [item for row in rows for item in results[row["target"]][2]]
    status = "complete"
    if selection["remaining"] or selection.get("unverified") or pending or any(
            device["status"] != "complete" for device in devices):
        status = "partial"
    response = {"status": status, "started_at": plan["started_at"], "finished_at": model.utc_now(),
                "device_output_trust": "untrusted", "selection": selection, "devices": devices, "pending": pending,
                "retention": _retention(receipts)}
    # The receipt never includes captured rows. Both modes store the standard rows.
    if strict_tools.strict({**arguments, "overview_plan": plan}):
        response["strict_layer"] = disclosure_strict.strict_layer()
    return response
