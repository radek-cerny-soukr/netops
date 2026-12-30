"""history_changes: what changed between stored snapshots in a window, without reading any device.

For every authorized unit (target, kind[, managed switch]) and the window (since_at, as_of]:

* B = the last complete snapshot captured at or before since_at, E = the last complete snapshot at or before as_of,
  Ls/L = the last attempt (any status) at or before since_at / as_of. An intent record of history_capture whose
  completion is stored (capture.completion_id) is part of that capture. A failed attempt is ordered no earlier
  than its intent; an intent without its completion is a failed attempt (the read or its write did not finish).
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

from netops_core import disclosure_strict, history_kinds
from netops_core.read import record_pages
from netops_core.registry import lag_members
from netops_core.utc import MICROS_PER_SECOND, parse_utc_us
from netops_core.disclosure_strict.markers import OPAQUE_LINE

from .. import disclosure, read_visibility, strict_tools
from . import kinds, store
from .lag_members import lacp_only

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


def _time_us(entry: store.Entry) -> int:
    return parse_utc_us(entry.captured_at)


def _interval(entries: list[store.Entry]) -> float | None:
    times = [_time_us(entry) for entry in entries if entry.complete]
    gaps = [later - earlier for earlier, later in zip(times, times[1:]) if later > earlier]
    return statistics.median(gaps) / MICROS_PER_SECOND if gaps else None


def _stale_after(median: float | None) -> float:
    return 2 * median if median else SINGLE_SNAPSHOT_GAP_SECONDS


def _attempts(entries: list[store.Entry]) -> dict[store.Entry, store.Entry]:
    """Map each unit's ordering entries to the actual records to read and authorize."""
    from .capture import completion_id
    intents = {completion_id(entry.snapshot_id): i for i, entry in enumerate(entries) if not entry.complete}
    ordered = {entry: entry for entry in entries}
    for i, done in enumerate(entries):
        start = intents.pop(done.snapshot_id, None)
        if start is None:
            continue
        intent = entries[start]
        if done.complete or i >= start:
            ordered.pop(intent, None)
        else:
            # As in snapshot topology, a clock rollback must not move a failure before an older success.
            ordered[intent] = done
            ordered.pop(done, None)
    return ordered


def settled(entries: list[store.Entry]) -> list[store.Entry]:
    """One stored record per attempt, in attempt order."""
    return list(_attempts(entries).values())


def _plugin(name: str, request: dict[str, Any]) -> Any:
    """A rule of the history that the Fortinet plugin holds once for every profile (the same code as of 1.0.23)."""
    from .. import plugin_host
    return plugin_host.plugin_call("history." + name, "fortinet", request)


def _data_scope(auth: TargetAuth):
    """The output scope a stored FortiOS source may still have: no-VDOM root, or a VDOM enrolled now."""
    return _plugin("data_scope", dict(read_inventory=auth.read_inventory))


def comparable(one: dict[str, Any], two: dict[str, Any]) -> bool:
    """Compare the executed sources and the fields retained by the snapshot format."""
    if not _plugin("comparable", dict(one=one, two=two)):
        return False
    arguments = one["step"]["arguments"]
    if arguments.get("table") == "port_vlan" and arguments.get("managed_switch"):
        # Older FortiLink snapshots dropped the entire untagged list. An explicit [] is measured.
        measured = {isinstance(row.get("untagged_vlans"), list) for record in (one, two) for row in record["rows"]}
        return len(measured) <= 1
    return True


def _route_format(kind: kinds.Kind, rows: list[dict[str, Any]]) -> str:
    """Only uniformly absent fields identify old rows. An empty table loses no path information."""
    from .. import plugin_host
    validate = plugin_host.lx_layer("read.history_rules").route_validator(kind)
    pair = kinds.KINDS[kind.name].multi
    current = set(kind.key + kind.multi)
    shape = rows[0].keys() if rows else current
    legacy = shape == set(kind.key + pair)
    if not legacy and shape != current:
        return "invalid"
    for row in rows:
        if (row.keys() != shape or any(not isinstance(row[name], str) for name in kind.key)
                or any(row[name] is not None and not isinstance(row[name], str) for name in pair)):
            return "invalid"
        if legacy:
            continue
        for field in ("metric", "preference"):
            value = row.get(field)
            if value is not None and (type(value) is not int or value < 0):
                return "invalid"
        if validate is not None:
            if not validate(row):
                return "invalid"
        elif any(row[name] is not None and not isinstance(row[name], bool) for name in ("best", "selected")):
            return "invalid"
    return "legacy" if legacy else "current"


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
        self.route_formats: dict[str, str] = {}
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
                # Classify all admitted rows before the metadata cache drops any of them.
                kind = kinds.for_platform(entry.unit.kind, self.platform)
                if entry.complete and kind.table == "route" and kind is not kinds.KINDS[kind.name]:
                    self.route_formats[entry.snapshot_id] = _route_format(kind, record["rows"])
            except store.StoreError as error:
                self.cache[entry.snapshot_id] = error
            else:
                if cached is None:
                    self.admitted.append([record["captured_at"], record["snapshot_id"], record["status"]])
                self.cache[entry.snapshot_id] = record if rows else {
                    **record, "rows": record["rows"][:1], "_rows_dropped": True}
                # Check the scope of every row before retaining only metadata for undated samples.
                return record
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


def _comparison_rows(kind: kinds.Kind, record: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Keep the original rows for disclosure, but compare compact aggregate members by port membership."""
    selectors = lag_members(record["platform"]) if kind.name == "lag" else None
    if selectors is None:
        return record["rows"]
    rows = []
    for row in record["rows"]:
        intervals = history_kinds.member_intervals(row.get("members"), selectors.bounds)
        if intervals is None:
            return None
        rows.append({**row, "members": intervals})
    return rows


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
             base_rows: list[dict[str, Any]], end_rows: list[dict[str, Any]],
             chain: list[tuple[store.Entry, dict]] | None, base_entry: store.Entry,
             end_entry: store.Entry, *, strict: bool = False) -> list[dict]:
    before, after = kinds.keyed(kind, base_rows), kinds.keyed(kind, end_rows)
    hidden = strict and ((bool(before) and not _facts(base)) or (bool(after) and not _facts(end)))
    original = base_rows is not base["rows"] and not hidden
    if original:
        raw_before, raw_after = kinds.keyed(kind, base["rows"]), kinds.keyed(kind, end["rows"])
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
        elif original:
            old, new = _compared(kind, raw_before, key), _compared(kind, raw_after, key)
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
        seconds = (_time_us(second) - _time_us(first)) / MICROS_PER_SECOND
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


def _unit(label: dict[str, Any], kind: kinds.Kind, entries: list[store.Entry], since_us: int, as_of_us: int,
          reader: _Reader, capacity: bool, unrecorded: store.UnrecordedAttempts | None, *,
          strict: bool = False) -> dict[str, Any]:
    """The result of one unit: changes, coverage, trend or an unknown reason (public facts only after reads).

    An unrecorded attempt after B makes the start, after E the end, unmeasured; one in between is a gap.
    """
    records = _attempts(entries)
    entries = list(records)
    lost = [t for t in unrecorded.times if parse_utc_us(t) <= as_of_us] if unrecorded is not None else []
    at_start = [entry for entry in entries if _time_us(entry) <= since_us]
    complete_start = [entry for entry in at_start if entry.complete]
    if not complete_start:
        return {"unknown": "no_baseline"}
    median = _interval(entries)
    stale = _stale_after(median)
    base = complete_start[-1]
    try:
        first = reader.read(base)
        lost_at_start = any(base.captured_at < t and parse_utc_us(t) <= since_us for t in lost)
        start_gap = (since_us - _time_us(base)) / MICROS_PER_SECOND
        if at_start[-1] is not base or start_gap > stale or lost_at_start:
            return {"unknown": "start_not_measured", "base": first["captured_at"]}
        end = [entry for entry in entries if entry.complete][-1]
        last = first if end is base else reader.read(end)
        end_gap = (as_of_us - _time_us(end)) / MICROS_PER_SECOND
        # An evicted marker may have been inside the window, even if the cutoff is after as_of.
        lost_at_end = (unrecorded is None or base.captured_at < (unrecorded.discarded_through or "")
                       or any(moment > end.captured_at for moment in lost))
        if entries[-1] is not end or end_gap > stale or not capacity or lost_at_end:
            found: dict[str, Any] = {"unknown": "end_not_measured", "end": last["captured_at"]}
            if entries[-1] is not end and (attempt := reader.attempt(records[entries[-1]])) is not None:
                found.update(last_attempt=attempt["captured_at"], last_status=attempt["status"])
            if not capacity:
                found["store"] = "history_capacity"
            elif lost_at_end:
                found["store"] = "attempt_unrecorded"
            return found
        scope_changed = {"unknown": "scope_changed", "base": first["captured_at"], "end": last["captured_at"]}
        base_rows = _comparison_rows(kind, first)
        end_rows = base_rows if base is end else _comparison_rows(kind, last)
        if base_rows is None or end_rows is None or not comparable(first, last):
            return scope_changed
        kind = kinds.for_platform(kind.name, reader.platform)
        omitted = ()
        formats = {reader.route_formats.get(entry.snapshot_id) for entry in (base, end)}
        if "invalid" in formats:
            return scope_changed
        if "legacy" in formats:
            # Use the same pair projection for both ends and every intermediate sample.
            pair_kind = kinds.KINDS[kind.name]
            omitted = kind.multi[len(pair_kind.multi):]
            kind = pair_kind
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
            attempt = reader.attempt(records[entry])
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
        if omitted:
            coverage["not_compared"] = list(omitted)
        if kind.name == "lag" and lacp_only(reader.platform):
            # Neither an empty table nor a removed row says that the aggregate itself is gone.
            coverage["not_compared"] = ["static_aggregates"]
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
            rows = _comparison_rows(kind, record)
            route_format = reader.route_formats.get(entry.snapshot_id)
            if (rows is None or route_format == "invalid" or not comparable(first, record)
                    or not comparable(record, last)):
                return scope_changed
            if route_format == "legacy" and not omitted:
                # Both ends have full paths, but this sample cannot date a change to them.
                chain = None
            if chain is not None:
                chain.append((entry, kinds.keyed(kind, rows)))
                samples.append((entry, record))
        if not dated:
            coverage["skipped_samples"] = len(intermediate)
        samples.append((end, last))
        changes = _changes(kind, label, first, last, base_rows, end_rows, chain, base, end, strict=strict)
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

    The decision is `history.window_units` of the plugin; the role supplies what it holds: the units of the
    authorized steps, the capture plan of the explicitly named kinds, the stored units and the enrolled switches."""
    from .. import plugin_host
    from .capture import _scope
    scope = _scope(auth, platform)
    history = plugin_host.family_layer(kinds.FORTINET, "read.history")
    enrolled = history.enrolled_switches(platform, scope.read_inventory)
    requested = kinds.units(scope, {"kinds": sorted(explicit)}) if explicit else []
    stored = [(unit.kind, unit.managed_switch) for unit in store.units(auth, platform)]
    return _plugin("window_units", dict(
        authorized=set(map(kinds.parse_step_id, steps)), explicit=explicit, wanted=wanted,
        default_kinds=kinds.DEFAULT_KINDS, kind_order=kinds.KINDS, requested=requested, stored=stored,
        enrolled_switches=enrolled))


def _capacity() -> bool:
    """False when the store could not record a capture now (its filesystem is below the free-space reserve that
    every write keeps): the end of every window is then unverified. Only the filesystem is measured (no scan of
    the stored records); an unreadable store is reported by the reads themselves."""
    try:
        total, free = store._filesystem(store._root_path())
    except (store.StoreError, OSError, ValueError):
        return True
    return free - store.ALLOCATION_SLACK_BYTES >= max(int(total * store.FREE_SHARE), store.FREE_MINIMUM_BYTES)


def _size(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":"), default=str).encode())


def _bounded(items: list[dict[str, Any]], offset: int, limit: int, max_bytes: int) -> list[dict[str, Any]]:
    size = _size([])
    page = []
    for item in items[offset:offset + limit]:
        size += _size(item) + (1 if page else 0)  # comma between adjacent items
        if size > max_bytes:
            break
        page.append(item)
    return page


def _fit(result: dict[str, Any], budget: int) -> None:
    """Drop trailing details in priority order, measuring the updated reasons as part of the result."""
    size = _size(result)
    for field in ("trend", "coverage", "unknown"):
        if size <= budget:
            return
        items = result.get(field)
        if not items:
            continue
        result["status"] = "partial"
        limits = result.setdefault("output_limit", [])
        reason = next((item for item in limits if item["field"] == field
                       and item.get("reason") == "max_result_bytes"), None)
        if reason is None:
            reason = {"field": field, "reason": "max_result_bytes", "omitted_count": 0}
            limits.append(reason)
        while items and size > budget:
            removed = items.pop()
            reason["omitted_count"] += 1
            size -= _size(removed) + (1 if items else 0)
            # Recheck the envelope at each candidate cutoff, including any extra count digits.
            if size <= budget or not items:
                size = _size(result)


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
    # Select against the exact bounds a continuation will replay, even after a queue delay or clock rollback.
    since_at, as_of = _window(arguments, store.parse_utc(plan["started_at"]))
    since_text, as_of_text = store.utc_text(since_at), store.utc_text(as_of)
    since_us, as_of_us = parse_utc_us(since_text), parse_utc_us(as_of_text)
    wanted = kinds.requested(arguments, every=True)
    explicit = kinds.explicit(arguments)
    offset = arguments.get("offset", 0)
    limit = arguments.get("limit", record_pages.DEFAULT_LIMIT)
    max_bytes = arguments.get("max_bytes", record_pages.DEFAULT_BYTES)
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
            # Bind the same listing used for selection, including intents before settling the attempts.
            entries = [entry for entry in entries if _time_us(entry) <= as_of_us]
            evidence.append([label, len(entries)])
            result = _unit(label, kinds.KINDS[kind_name], entries, since_us, as_of_us, reader, capacity, lost,
                           strict=target in strict_targets)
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
    omitted_points = sum(series["omitted_points"] for series in trend)
    if omitted_points:
        output_limit.append({"field": "trend", "reason": "omitted_points", "omitted_count": omitted_points})
    if len(coverage) > MAX_COVERAGE:
        output_limit.append({"field": "coverage", "omitted_count": len(coverage) - MAX_COVERAGE})
    # Fit the same first-page details on every request. Reserve a full changes array and the widest page
    # counters. A local max_bytes refusal replaces the array with [] and easily fits in that reservation.
    details = {
        "selection": selection, "coverage": coverage[:MAX_COVERAGE], "unknown": unknown[:MAX_UNKNOWN],
        "trend": trend[:MAX_TREND_SERIES],
        "summary": {"changed_units": sum(1 for item in coverage if item["state"] == "changed"),
                    "unchanged_units": sum(1 for item in coverage if item["state"] == "unchanged"),
                    "unknown_units": len(unknown)},
    }
    result: dict[str, Any] = {
        "ok": True, "status": "partial" if unknown or output_limit or incomplete else "complete",
        "since_at": since_text, "as_of": as_of_text, "selection_sha256": token,
        "offset": record_pages.MAX_OFFSET, "next_offset": max(record_pages.MAX_OFFSET, len(changes)),
        "returned": record_pages.MAX_LIMIT, "total": len(changes),
        "kinds": wanted, "device_output_trust": "untrusted", "changes": [], **strict_fields, **details,
    }
    if incomplete:
        result["incomplete"] = incomplete
    if output_limit:
        result["output_limit"] = output_limit
    _fit(result, MAX_RESULT_BYTES - record_pages.MAX_BYTES + _size([]))

    if offset:
        for field in details:
            del result[field]
    page = _bounded(changes, offset, limit, max_bytes)
    end = offset + len(page)
    result.update(offset=offset, next_offset=end if page and end < len(changes) else None,
                  returned=len(page), changes=page)
    if offset < len(changes) and not page:
        result.setdefault("output_limit", []).append(
            {"field": "changes", "reason": "max_bytes", "omitted_count": len(changes) - offset})
        result["status"] = "partial"
    _fit(result, MAX_RESULT_BYTES)
    return result
