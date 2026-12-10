"""history_changes: what changed between stored snapshots in a window, without reading any device.

For every authorized unit (target, kind[, managed switch]) and the window (since_at, as_of]:

* B = the last complete snapshot captured at or before since_at, E = the last complete snapshot at or before as_of,
  Ls/L = the last attempt (any status) at or before since_at / as_of. An intent record of history_capture whose
  completion is stored (capture.completion_id) is part of that capture, not an attempt of its own; an intent without
  its completion is a failed attempt (the read or its write did not finish).
* No B: ``unknown: no_baseline``. A later failed attempt than B at the start (Ls after B) or a stale B:
  ``unknown: start_not_measured``. A later failed attempt than E (L after E), a stale E or a store that cannot
  record a capture now (history_capacity): ``unknown: end_not_measured`` (10:00 ok, 11:00 timeout is never
  "unchanged"). Stale = older than twice the median interval of the unit's complete snapshots, or 6 hours with a
  single snapshot.
* B, E and every intermediate complete snapshot must have the same step and the same executed sources (query,
  parameters, transport and FortiOS output scope; ``comparable``): otherwise ``unknown: scope_changed``.
* B == E: ``unchanged`` with its coverage. Otherwise the rows of B and E are compared by key; failed attempts in
  between are gaps, and each change carries the interval in which its final value was first observed.

Nothing that the store listing alone tells (time, status, snapshot ID, managed switch) is returned before the
snapshot that carries it has been read through ``store.read`` (bounded, redaction-checked and re-authorized against
the current concrete plan). A stored unit that the current policy does not authorize is reported only as
``policy_scope`` for its kind, without a historical managed switch serial, time or count.

Counter trend (kind counters only) is computed between adjacent complete snapshots for every port seen in either
sample: delta and rate per second of the error counters and of rx_octets/tx_octets, and, with the same link speed
(link_speed_bps) in both samples, utilization separately for receive and transmit. A counter that went down is
``counter_reset``; a port missing on either side, a failed attempt in between or a gap over twice the median
interval is ``sample_missing``; nothing is extrapolated.

Paging: the first page fixes since_at and as_of; selection_sha256 covers the bounds, the kinds, the selection, the
authorized targets and steps, every snapshot read (gaps included), the listing size of every unit and the complete
result. A continuation that does not reproduce the same token is refused (``page_selection_changed``) before any
data is returned. Every page carries the status and the output limits of the whole result.
"""

from __future__ import annotations

import json
import statistics
import time
from typing import Any

from netops_core import disclosure_strict
from netops_core.disclosure_strict.markers import OPAQUE_LINE

from .. import disclosure, read_visibility, strict_tools
from . import kinds, store

# The engine, the MCP error type and the model are imported when a call runs (see capture.py).

SINGLE_SNAPSHOT_GAP_SECONDS = 6 * 3600
MAX_TREND_SERIES = 64
MAX_TREND_POINTS = 96
# Same bound as registry.MAX_RECORDS (the registry imports this package, so its names are read at call time only).
MAX_UNKNOWN = 500
MAX_COVERAGE = 500
# Intermediate complete snapshots read per unit to date a change; beyond it the unit is marked as skipped coverage.
MAX_INTERMEDIATE = 96
# Failed attempts read per unit to list them as gaps; more are counted (omitted_gaps), never listed unread.
MAX_GAPS = 32
# The whole structured result stays well below the IPC message limit of the Helper (overview.MAX_MESSAGE).
MAX_RESULT_BYTES = 1024 * 1024
# Arguments of one page that the selection token does not bind (the window is bound as since_at/as_of).
PAGE_ARGUMENTS = frozenset({"offset", "limit", "max_bytes", "selection_sha256", "since", "until"})


def _window(arguments: dict[str, Any], now: float) -> tuple[float, float]:
    """The absolute window; the proxy's planner refuses an impossible one as an argument before this runs."""
    from fastmcp.exceptions import ToolError
    from .. import registry
    try:
        return kinds.window(arguments, now)
    except registry.PlanArgumentError as error:
        raise ToolError(error.hint or error.field) from None


def _time(entry: store.Entry) -> float:
    return store.parse_utc(entry.captured_at)


def _interval(entries: list[store.Entry]) -> float | None:
    times = [_time(entry) for entry in entries if entry.complete]
    gaps = [later - earlier for earlier, later in zip(times, times[1:]) if later > earlier]
    return statistics.median(gaps) if gaps else None


def _stale_after(median: float | None) -> float:
    return 2 * median if median else SINGLE_SNAPSHOT_GAP_SECONDS


def settled(entries: list[store.Entry]) -> list[store.Entry]:
    """The attempts of a unit: an intent whose completion is listed belongs to that capture and is dropped."""
    from .capture import completion_id
    listed = {entry.snapshot_id for entry in entries}
    return [entry for entry in entries if entry.complete or completion_id(entry.snapshot_id) not in listed]


def _data_scope(auth: TargetAuth):
    """The output scope a stored FortiOS source may still have: no-VDOM root, or a VDOM enrolled now."""
    enrolled = tuple(auth.read_inventory.get("diagnostic_vdoms", ()))

    def current(source: dict[str, Any]) -> object:
        stored = source.get("data_scope")
        if not isinstance(stored, dict):
            return None
        if stored.get("vdom_mode") == "disable" and stored.get("vdom") == "root":
            return stored
        if stored.get("vdom_mode") == "multiple" and stored.get("vdom") in enrolled:
            return stored
        return None
    return current


def _sources(record: dict[str, Any]) -> dict[str, Any]:
    found = {}
    for source in record["source_scope"]:
        handle = json.dumps({"profile": source["profile"], "query": source["query"],
                             "parameters": source["parameters"], "transport": source.get("transport", "ssh")},
                            sort_keys=True)
        found[handle] = source.get("data_scope")
    return found


def comparable(one: dict[str, Any], two: dict[str, Any]) -> bool:
    """Whether two snapshots of a unit measured the same thing: the same step and the same executed sources with
    the same parameters, transport and proven output scope. A different catalogue source, join, VLAN or VDOM
    coverage is not comparable. The only accepted difference: an empty table skips the joins of its rows, so a
    snapshot without rows may have a subset of the other's sources (with equal scopes where both have one)."""
    if one["step"] != two["step"]:
        return False
    first, second = _sources(one), _sources(two)
    if any(first[handle] != second[handle] for handle in first.keys() & second.keys()):
        return False
    if first.keys() == second.keys():
        return True
    if not one["rows"] and first.keys() < second.keys():
        return True
    return not two["rows"] and second.keys() < first.keys()


class _Reader:
    """Reads (and admits) stored snapshots of one target at most once per request, within the read budget.

    Every read is an audited operation (event ``history_read``): started before the file is opened, then ``ok``
    when the record was admitted under the current policy or ``failed`` with the store reason (policy_scope,
    redaction_changed, store_unreadable, output_limit, ...). A read without its audit record does not happen.
    """

    def __init__(self, auth: TargetAuth, platform: str, budget: store.ReadBudget, steps: dict[str, dict[str, Any]]):
        self.auth, self.platform, self.budget, self.steps = auth, platform, budget, steps
        self.data_scope = _data_scope(auth)
        self.cache: dict[str, dict[str, Any] | store.StoreError] = {}
        self.admitted: list[list[str]] = []

    def _audited(self, entry: store.Entry) -> dict[str, Any]:
        import secrets as _secrets
        from .. import engine
        operation_id = f"op_{_secrets.token_hex(16)}"
        fields = {"operation_id": operation_id, "device": self.auth.alias, "channel": "store",
                  "request": f"read {entry.unit.name} {entry.snapshot_id}"}
        try:
            engine.record("history_read", status="started", **fields)
        except Exception as exc:
            raise engine.AuditPreflightError(
                "mandatory audit preflight failed; the stored snapshot was not read") from exc
        outcome: dict[str, Any] = {"status": "failed", "detail": "internal_error"}
        try:
            record = store.read(self.auth, self.platform, entry, self.budget, self.steps, self.data_scope)
        except store.StoreError as error:
            outcome = {"status": "failed", "detail": error.reason}
            raise
        else:
            outcome = {"status": "ok", "item_count": record["row_count"]}
            return record
        finally:
            try:
                engine.record("history_read", **fields, **outcome)
            except Exception as exc:
                raise engine.AuditPostOperationError(
                    "mandatory audit completion failed after the stored snapshot was read") from exc

    def read(self, entry: store.Entry, *, rows: bool = True) -> dict[str, Any]:
        """The admitted record; with rows=False only its metadata and whether it has rows are kept in memory."""
        cached = self.cache.get(entry.snapshot_id)
        if cached is None or isinstance(cached, dict) and rows and cached.get("_rows_dropped"):
            try:
                record = self._audited(entry)
            except store.StoreError as error:
                self.cache[entry.snapshot_id] = error
            else:
                if cached is None:
                    self.admitted.append([record["captured_at"], record["snapshot_id"], record["status"]])
                self.cache[entry.snapshot_id] = record if rows else {
                    **record, "rows": record["rows"][:1], "_rows_dropped": True}
        found = self.cache[entry.snapshot_id]
        if isinstance(found, store.StoreError):
            raise found
        return found

    def attempt(self, entry: store.Entry) -> dict[str, Any] | None:
        """The public facts of an attempt once its record is admitted, else None."""
        try:
            record = self.read(entry, rows=False)
        except store.StoreError as error:
            if error.reason == "output_limit":
                raise
            return None
        return {"captured_at": record["captured_at"], "status": record["status"]}


def _unit_label(target: str, kind: str, serial: str | None) -> dict[str, Any]:
    return {"target": target, "kind": kind, "managed_switch": serial}


def _key_text(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _compared(kind: kinds.Kind, mapping: dict[tuple[Any, ...], dict[str, Any]], key: tuple[Any, ...]) -> Any:
    """The compared value of one key, or None when the key is absent. Counters compare the error counters only
    (traffic always moves; it belongs to the trend)."""
    if key not in mapping:
        return None
    value = kinds.comparable(kind, mapping[key])
    if kind.trend and isinstance(value, dict):
        return {name: value.get(name) for name in kinds.COUNTER_FIELDS}
    return value


def _first_observed(kind: kinds.Kind, key: tuple[Any, ...], final: Any, chain: list[tuple[store.Entry, dict]] | None,
                    base: store.Entry, end: store.Entry) -> dict[str, Any]:
    """The interval (after, at_or_before] in which the final value of `key` was observed for the first time after
    the base (A -> B -> A -> B dates the first B). Without the intermediate snapshots it is the whole window."""
    if chain is None:
        return {"after": base.captured_at, "at_or_before": end.captured_at, "precision": "window"}
    previous = base
    for entry, mapping in chain:
        if _compared(kind, mapping, key) == final:
            return {"after": previous.captured_at, "at_or_before": entry.captured_at, "precision": "snapshot"}
        previous = entry
    return {"after": previous.captured_at, "at_or_before": end.captured_at, "precision": "snapshot"}


def _facts(record: dict[str, Any]) -> bool:
    """Whether every executed source of these normalized rows is a catalogue facts query."""
    sources = record["source_scope"]
    return bool(sources) and all(read_visibility.visibility(source["profile"], source["query"])
                                 == read_visibility.FACTS for source in sources)


def _changes(kind: kinds.Kind, label: dict[str, Any], base: dict[str, Any], end: dict[str, Any],
             chain: list[tuple[store.Entry, dict]] | None, base_entry: store.Entry,
             end_entry: store.Entry, *, strict: bool = False) -> list[dict]:
    before, after = kinds.keyed(kind, base["rows"]), kinds.keyed(kind, end["rows"])
    hidden = strict and ((bool(before) and not _facts(base)) or (bool(after) and not _facts(end)))
    found = []
    for key in sorted(set(before) | set(after), key=lambda item: _key_text(list(item))):
        old, new = _compared(kind, before, key), _compared(kind, after, key)
        if key in before and key in after and old == new:
            continue
        change = "added" if key not in before else "removed" if key not in after else "changed"
        observed = _first_observed(kind, key, new, chain, base_entry, end_entry)
        # History stores normalized rows without the original configuration or log lines their grammars need.
        # Compare and date changes using the standard values, then hide both sides and the shared key.
        public_key = OPAQUE_LINE if hidden else kinds.public_key(kind, key)
        if hidden:
            old = OPAQUE_LINE if key in before else None
            new = OPAQUE_LINE if key in after else None
        found.append({**label, "key": public_key, "change": change, "before": old, "after": new,
                      "first_observed": observed, "base_snapshot_id": base_entry.snapshot_id,
                      "end_snapshot_id": end_entry.snapshot_id})
    return found


def _speed_bps(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


def _trend(label: dict[str, Any], samples: list[tuple[store.Entry, dict[str, Any]]],
           attempts: list[store.Entry | _Unrecorded], median: float | None) -> list[dict[str, Any]]:
    """Per-port counter series between adjacent complete snapshots.

    Every port seen in either sample of a pair gets a point; a series is reported when a counter or the traffic
    moved, a counter went down or the port is missing on one side (quiet ports with constant counters stay out).
    A pair of samples with a missing sample between them (a failed or unrecorded attempt, or a gap over the stale
    limit) is always visible: the unit's own series (port None) lists every such gap, so a quiet port never hides
    that its trend was not measured there.
    """
    series: dict[Any, list[dict[str, Any]]] = {}
    interesting: set[Any] = set()
    unit_gaps: list[dict[str, Any]] = []
    limit = _stale_after(median)
    fields = (*kinds.COUNTER_FIELDS, *kinds.BYTE_FIELDS)
    for (first, one), (second, two) in zip(samples, samples[1:]):
        seconds = _time(second) - _time(first)
        failed_between = any(first.captured_at < attempt.captured_at < second.captured_at and not attempt.complete
                             for attempt in attempts)
        if seconds <= 0 or failed_between or seconds > limit:
            unit_gaps.append({"from": first.captured_at, "to": second.captured_at, "status": "sample_missing",
                              "missing": "gap"})
        rows_one = {row.get("port"): row for row in one["rows"]}
        rows_two = {row.get("port"): row for row in two["rows"]}
        for port in sorted(set(rows_one) | set(rows_two), key=str):
            previous, row = rows_one.get(port), rows_two.get(port)
            point: dict[str, Any] = {"from": first.captured_at, "to": second.captured_at, "status": "ok",
                                     "delta": {}, "rate_per_second": {},
                                     "utilization_pct": {"rx": None, "tx": None}}
            if previous is None or row is None:
                point["status"] = "sample_missing"
                point["missing"] = "from" if previous is None else "to"
                interesting.add(port)
            elif seconds <= 0 or failed_between or seconds > limit:
                # A missing sample between them: no delta, but an error counter that moved across the gap is shown.
                point["status"] = "sample_missing"
                point["missing"] = "gap"
                point["changed"] = any(previous.get(name) != row.get(name) for name in kinds.COUNTER_FIELDS)
                if point["changed"]:
                    interesting.add(port)
            else:
                for name in fields:
                    c1, c2 = previous.get(name), row.get(name)
                    if type(c1) is not int or type(c2) is not int:
                        point["delta"][name] = point["rate_per_second"][name] = None
                        continue
                    if c2 < c1:
                        point["status"] = "not_comparable"
                        point["reason"] = "counter_reset"
                        point["delta"][name] = point["rate_per_second"][name] = None
                        interesting.add(port)
                        continue
                    point["delta"][name] = c2 - c1
                    point["rate_per_second"][name] = round((c2 - c1) / seconds, 6)
                    if c2 != c1:
                        interesting.add(port)
                speed = _speed_bps(row.get(kinds.SPEED_FIELD))
                if point["status"] == "ok" and speed is not None and speed == _speed_bps(
                        previous.get(kinds.SPEED_FIELD)):
                    for direction, name in (("rx", "rx_octets"), ("tx", "tx_octets")):
                        delta = point["delta"].get(name)
                        if type(delta) is int:
                            point["utilization_pct"][direction] = round(8 * delta / seconds / speed * 100, 3)
            series.setdefault(port, []).append(point)
    result = []
    if unit_gaps:
        result.append({**label, "port": None, "points": unit_gaps[-MAX_TREND_POINTS:],
                       "omitted_points": max(0, len(unit_gaps) - MAX_TREND_POINTS)})
    for port in sorted(series, key=str):
        if port not in interesting:
            continue
        points = series[port]
        result.append({**label, "port": port, "points": points[-MAX_TREND_POINTS:],
                       "omitted_points": max(0, len(points) - MAX_TREND_POINTS)})
    return result


def _unit(label: dict[str, Any], kind: kinds.Kind, entries: list[store.Entry], since_at: float, as_of: float,
          reader: _Reader, capacity: bool, unrecorded: store.UnrecordedAttempts | None, *,
          strict: bool = False) -> dict[str, Any]:
    """The result of one unit: changes, coverage, trend or an unknown reason (public facts only after reads).

    An unrecorded attempt after B makes the start, after E the end, unmeasured; one in between is a gap.
    """
    entries = settled([entry for entry in entries if _time(entry) <= as_of])
    since_text, as_of_text = store.utc_text(since_at), store.utc_text(as_of)
    lost = [moment for moment in unrecorded.times if moment <= as_of_text] if unrecorded is not None else []
    at_start = [entry for entry in entries if _time(entry) <= since_at]
    complete_start = [entry for entry in at_start if entry.complete]
    if not complete_start:
        return {"unknown": "no_baseline"}
    median = _interval(entries)
    stale = _stale_after(median)
    base = complete_start[-1]
    try:
        first = reader.read(base)
        lost_at_start = any(base.captured_at < moment <= since_text for moment in lost)
        if at_start[-1] is not base or since_at - _time(base) > stale or lost_at_start:
            return {"unknown": "start_not_measured", "base": first["captured_at"]}
        end = [entry for entry in entries if entry.complete][-1]
        last = first if end is base else reader.read(end)
        end_gap = as_of - _time(end)
        # An evicted marker may have been inside the window, even if the cutoff is after as_of.
        lost_at_end = (unrecorded is None or base.captured_at < (unrecorded.discarded_through or "")
                       or any(moment > end.captured_at for moment in lost))
        if entries[-1] is not end or end_gap > stale or not capacity or lost_at_end:
            found: dict[str, Any] = {"unknown": "end_not_measured", "end": last["captured_at"]}
            if entries[-1] is not end and (attempt := reader.attempt(entries[-1])) is not None:
                found.update(last_attempt=attempt["captured_at"], last_status=attempt["status"])
            if not capacity:
                found["store"] = "history_capacity"
            elif lost_at_end:
                found["store"] = "attempt_unrecorded"
            return found
        if not comparable(first, last):
            return {"unknown": "scope_changed", "base": first["captured_at"], "end": last["captured_at"]}
        window = [entry for entry in entries if base.captured_at <= entry.captured_at <= end.captured_at]
        # Every failed attempt in the window is read and re-admitted before it is listed or counted; a refused one
        # is only counted as withheld (and makes the result incomplete).
        attempts: list[store.Entry | _Unrecorded] = []
        listed: list[tuple[str, dict[str, Any]]] = []
        withheld = 0
        for entry in window:
            if entry.complete:
                continue
            # The time can invalidate a trend interval even when it cannot be published in coverage.
            attempts.append(entry)
            attempt = reader.attempt(entry)
            if attempt is None:
                withheld += 1
                continue
            listed.append((entry.captured_at, attempt))
        for moment in lost:
            if base.captured_at < moment < end.captured_at:
                attempts.append(_Unrecorded(moment))
                listed.append((moment, {"captured_at": moment, "status": "unrecorded"}))
        listed.sort(key=lambda item: item[0])
        coverage: dict[str, Any] = {"from": first["captured_at"], "to": last["captured_at"],
                                    "end_gap_seconds": int(round(end_gap)),
                                    "gaps": [fact for _, fact in listed[:MAX_GAPS]]}
        if len(listed) > MAX_GAPS:
            coverage["omitted_gaps"] = len(listed) - MAX_GAPS
        if withheld:
            coverage["withheld_gaps"] = withheld
        if base is end:
            return {"state": "unchanged", "coverage": coverage, "changes": [], "trend": []}
        intermediate = [entry for entry in window if entry.complete and entry is not base and entry is not end]
        # Every intermediate snapshot is read and must be comparable (a source that changed in between makes the
        # unit scope_changed). Up to MAX_INTERMEDIATE of them also date the changes and make the trend; beyond it
        # only their metadata is kept and the unit reports skipped_samples.
        dated = len(intermediate) <= MAX_INTERMEDIATE
        chain: list[tuple[store.Entry, dict]] | None = [] if dated else None
        samples = [(base, first)]
        for entry in intermediate:
            record = reader.read(entry, rows=dated)
            if not comparable(first, record) or not comparable(record, last):
                return {"unknown": "scope_changed", "base": first["captured_at"], "end": last["captured_at"]}
            if chain is not None:
                chain.append((entry, kinds.keyed(kind, record["rows"])))
                samples.append((entry, record))
        if chain is None:
            coverage["skipped_samples"] = len(intermediate)
        samples.append((end, last))
        changes = _changes(kind, label, first, last, chain, base, end, strict=strict)
        trend = _trend(label, samples, attempts, median) if kind.trend and chain is not None else []
        if strict and trend and any(record["rows"] and not _facts(record) for _, record in samples):
            trend = [{**series, "port": OPAQUE_LINE if series["port"] is not None else None, "points": OPAQUE_LINE}
                     for series in trend]
    except store.StoreError as error:
        return {"unknown": error.reason}
    return {"state": "changed" if changes else "unchanged", "coverage": coverage, "changes": changes,
            "trend": trend}


class _Unrecorded:
    """An attempt known only from the unrecorded marker: a failed sample between two snapshots."""

    complete = False

    def __init__(self, captured_at: str):
        self.captured_at = captured_at


def _units(auth: TargetAuth, platform: str, wanted: list[str], steps: dict[str, dict[str, Any]],
           explicit: frozenset[str]) -> tuple[list[tuple[str, str | None]], list[tuple[tuple[str, str | None], str]]]:
    """(units to evaluate, units with a public reason) of the selected kinds for this enrolled identity.

    Evaluated: every authorized unit that is stored, every authorized unit of a default kind, and with kinds every
    authorized unit of an explicitly named kind (no snapshot yet = no_baseline). Reasons: an explicitly named kind
    that the platform or the current policy does not serve on this target keeps its reason (unsupported_platform,
    source_limit, policy_scope), as does an available unit the policy refuses; a stored unit that is no longer authorized is policy_scope of its kind, with its managed switch
    only when that switch is enrolled now (else by kind only, next to any other reason of that kind).
    """
    from .capture import _scope
    scope = _scope(auth, platform)
    enrolled = set(scope.read_inventory.get("managed_switches", ())) if platform == "fortinet" else set()
    authorized = set(map(kinds.parse_step_id, steps))
    found = {item for item in authorized if item[0] in explicit or item[0] in kinds.DEFAULT_KINDS}
    reasons: dict[tuple[str, str | None], str] = {}
    if explicit:
        served = {name for name, _ in authorized}
        for name, serial, reason in kinds.units(scope, {"kinds": sorted(explicit)}):
            if (name, serial) in authorized:
                found.add((name, serial))
            elif name not in served or reason is None:
                # A kind this target serves through other units (FortiGate counters per FortiLink switch) does not
                # report its unavailable local unit; a kind it does not serve at all keeps the reason.
                reasons[(name, serial)] = reason or "policy_scope"
    withheld: set[str] = set()
    for unit in store.units(auth, platform):
        item = (unit.kind, unit.managed_switch)
        if unit.kind not in wanted:
            continue
        if item in authorized:
            found.add(item)
        elif item[1] is None or item[1] in enrolled:
            reasons.setdefault(item, "policy_scope")
        else:
            withheld.add(unit.kind)  # a serial that is not enrolled now: reported by kind only
    order = {name: index for index, name in enumerate(kinds.KINDS)}

    def position(item):
        return order[item[0]], item[1] or ""
    evaluated = sorted((item for item in found if item[0] in wanted), key=position)
    listed = [((item[0], item[1]), reasons[item]) for item in sorted(reasons, key=position)
              if item[0] in wanted and item not in found]
    listed += [((kind, None), "policy_scope") for kind in sorted(withheld, key=order.get)
               if reasons.get((kind, None)) != "policy_scope"]
    return evaluated, sorted(listed, key=lambda pair: position(pair[0]))


def _capacity() -> bool:
    """False when the store could not record a capture now (its filesystem is below the free-space reserve that
    every write keeps): the end of every window is then unverified. Only the filesystem is measured (no scan of
    the stored records); an unreadable store is reported by the reads themselves."""
    try:
        total, free = store._filesystem(store._root_path())
    except (store.StoreError, OSError, ValueError):
        return True
    return free - store.ALLOCATION_SLACK_BYTES >= max(int(total * store.FREE_SHARE), store.FREE_MINIMUM_BYTES)


def _bounded(items: list[dict[str, Any]], offset: int, limit: int, max_bytes: int) -> list[dict[str, Any]]:
    page = items[offset:offset + limit]
    while page and len(json.dumps(page, separators=(",", ":"), default=str).encode()) > max_bytes:
        page = page[:-1]
    return page


def _size(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":"), default=str).encode())


def _fit(result: dict[str, Any], output_limit: list[dict[str, Any]]) -> None:
    """Trim the side parts (trend, coverage, unknown) from the end until the whole result fits MAX_RESULT_BYTES;
    every trimmed part is counted in output_limit."""
    for field in ("trend", "coverage", "unknown"):
        items = result.get(field)
        if not isinstance(items, list):
            continue
        dropped = 0
        while items and _size(result) > MAX_RESULT_BYTES:
            cut = max(1, len(items) // 8)
            del items[-cut:]
            dropped += cut
        if dropped:
            output_limit.append({"field": field, "reason": "max_result_bytes", "omitted_count": dropped})
        if _size(result) <= MAX_RESULT_BYTES:
            return


def run(plan: dict[str, Any], arguments: dict[str, Any], cancelled: Any, deadline: float) -> dict[str, Any]:
    """TOOLS['history_changes']."""
    from .. import engine
    from ..auth import TargetAuth
    from ..overview import model
    rows = plan["rows"]
    selection = plan["selection"]
    if not isinstance(rows, list) or len(rows) > model.MAX_TARGETS:
        raise ValueError("invalid internal history page")
    arguments = {name: value for name, value in arguments.items() if value is not None}
    strict_targets = {row["target"] for row in rows if disclosure.mode(row["target"]) == disclosure.STRICT}
    strict_fields = ({"strict_layer": disclosure_strict.strict_layer()}
                     if strict_tools.strict({**arguments, "overview_plan": plan}) else {})
    since_at, as_of = _window(arguments, time.time())
    wanted = kinds.requested(arguments, every=True)
    explicit = kinds.explicit(arguments)
    offset = arguments.get("offset", 0)
    limit = arguments.get("limit", 100)
    max_bytes = arguments.get("max_bytes", 16_000)
    secrets = list(plan["secrets"])
    budget = store.ReadBudget()
    capacity = _capacity()
    changes: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []
    trend: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    withheld_units: list[dict[str, Any]] = []
    evidence: list[Any] = []
    for row in rows:
        target = row["target"]
        # The current concrete plan (with its sources) is what a stored snapshot must still fall into.
        steps = {step["spec"]["id"]: {name: step["spec"][name] for name in ("id", "tool", "arguments", "sources")
                                      if name in step["spec"]}
                 for step in row["steps"] if step["reason"] is None}
        evidence.append([target, row["reason"], sorted(store.step_key(step) for step in steps.values())])
        # A target whose current policy authorizes no read at all (the planner found no unit) is still examined
        # for stored units: they are withheld as policy_scope, never compared.
        nothing_authorized = row["reason"] == "unsupported_platform" and row["context"] is not None
        if row["reason"] and not nothing_authorized:
            unknown.append({"target": target, "kind": None, "managed_switch": None, "reason": row["reason"]})
            continue
        try:
            auth = TargetAuth.decode(target, row["context"])
        except (TypeError, ValueError):
            unknown.append({"target": target, "kind": None, "managed_switch": None, "reason": "auth_failed"})
            continue
        secrets.extend((row["context"], *auth.secrets))
        platform = row["platform"]
        try:
            selected, reasons = _units(auth, platform, wanted, steps, explicit)
        except store.StoreError as error:
            unknown.append({"target": target, "kind": None, "managed_switch": None, "reason": error.reason})
            continue
        if nothing_authorized and not selected and not reasons:
            unknown.append({"target": target, "kind": None, "managed_switch": None, "reason": row["reason"]})
            continue
        for (kind_name, serial), reason in reasons:
            unknown.append({**_unit_label(target, kind_name, serial), "reason": reason})
        reader = _Reader(auth, platform, budget, steps)
        for kind_name, serial in selected:
            label = _unit_label(target, kind_name, serial)
            if cancelled.is_set() or time.monotonic() >= deadline:
                unknown.append({**label, "reason": "timeout"})
                continue
            try:
                entries = store.entries(auth, platform, kind_name, serial)
            except store.StoreError as error:
                unknown.append({**label, "reason": error.reason})
                continue
            try:
                lost = store.unrecorded(auth, platform, kind_name, serial)
            except (store.StoreError, ValueError):
                lost = None
            result = _unit(label, kinds.KINDS[kind_name], entries, since_at, as_of, reader, capacity, lost,
                           strict=target in strict_targets)
            # The listing size up to as_of is part of the token (retention or a new attempt in the window changes
            # it; a capture after as_of does not).
            evidence.append([label, sum(1 for entry in entries if _time(entry) <= as_of)])
            if "unknown" in result:
                unknown.append({**label, "reason": result.pop("unknown"), **result})
                continue
            item = {**label, "state": result["state"], **result["coverage"]}
            coverage.append(item)
            if "skipped_samples" in item:
                skipped.append({**label, "skipped_samples": item["skipped_samples"]})
            if "withheld_gaps" in item:
                withheld_units.append(label)
            changes.extend(result["changes"])
            trend.extend(result.get("trend") or ())
        evidence.append([target, sorted(map(tuple, reader.admitted))])
    secrets_tuple = tuple(dict.fromkeys(secrets))
    changes = engine._overview_redact(changes, secrets=secrets_tuple)
    trend = engine._overview_redact(trend, secrets=secrets_tuple)
    since_text, as_of_text = store.utc_text(since_at), store.utc_text(as_of)
    # The token also binds the selection request itself (targets, groups, inventory groups): another filter that
    # happens to select the same targets is another request.
    request = {name: value for name, value in arguments.items() if name not in PAGE_ARGUMENTS}
    token_data = {"since_at": since_text, "as_of": as_of_text, "kinds": wanted, "explicit": sorted(explicit),
                  "request": request, "selection": selection, "evidence": evidence, "changes": changes,
                  "unknown": unknown, "trend": trend, "coverage": coverage}
    if strict_fields:
        token_data.update(strict_targets=sorted(strict_targets), **strict_fields)
    token = store.digest(token_data)
    if offset > 0 and arguments.get("selection_sha256") != token:
        return {**strict_fields, "ok": False, "status": "failed", "reason": "page_selection_changed",
                "detail": "The stored snapshots, the authorization or the result changed since the first page; "
                          "start again without offset."}
    output_limit: list[dict[str, Any]] = []
    incomplete: list[dict[str, Any]] = []
    if selection.get("remaining"):
        incomplete.append({"field": "selection", "reason": "target_limit", "omitted_count": selection["remaining"]})
    if selection.get("unverified"):
        incomplete.append({"field": "selection", "reason": "group_unverified",
                           "omitted_count": selection["unverified"]})
    if skipped:
        incomplete.append({"field": "coverage", "reason": "intermediate_limit", "units": len(skipped)})
    if withheld_units:
        incomplete.append({"field": "coverage", "reason": "gaps_withheld", "units": len(withheld_units)})
    if len(unknown) > MAX_UNKNOWN:
        output_limit.append({"field": "unknown", "omitted_count": len(unknown) - MAX_UNKNOWN})
    if len(trend) > MAX_TREND_SERIES:
        output_limit.append({"field": "trend", "omitted_count": len(trend) - MAX_TREND_SERIES})
    if len(coverage) > MAX_COVERAGE:
        output_limit.append({"field": "coverage", "omitted_count": len(coverage) - MAX_COVERAGE})
    page = _bounded(changes, offset, limit, max_bytes)
    if offset < len(changes) and not page:
        output_limit.append({"field": "changes", "reason": "max_bytes", "omitted_count": len(changes) - offset})
    status = "partial" if unknown or output_limit or incomplete else "complete"
    next_offset = offset + len(page) if offset + len(page) < len(changes) and page else None
    result: dict[str, Any] = {
        "ok": True, "status": status, "since_at": since_text, "as_of": as_of_text, "selection_sha256": token,
        "offset": offset, "next_offset": next_offset, "returned": len(page), "total": len(changes),
        "kinds": wanted, "device_output_trust": "untrusted", "changes": page, **strict_fields,
    }
    if incomplete:
        result["incomplete"] = incomplete
    if offset == 0:
        result.update(selection=selection, coverage=coverage[:MAX_COVERAGE], unknown=unknown[:MAX_UNKNOWN],
                      trend=trend[:MAX_TREND_SERIES],
                      summary={"changed_units": sum(1 for item in coverage if item["state"] == "changed"),
                               "unchanged_units": sum(1 for item in coverage if item["state"] == "unchanged"),
                               "unknown_units": len(unknown)})
        _fit(result, output_limit)
    if output_limit:
        result["output_limit"] = output_limit
        result["status"] = "partial"
    return result
