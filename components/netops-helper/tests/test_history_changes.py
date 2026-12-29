"""history_changes: window bounds, changes, gaps, trend and paging over stored snapshots.

Snapshots are stored by real history_capture calls (bridge, proxy, server, engine, store) over real captured
EXOS-VM output; derived variants of that output (history_support.rx_errors, fdb_with_learned_mac) change one
counter or one MAC between captures. The report itself reads no device.
"""

import pytest

import gzip
import json
import math
import shutil
from threading import Event
from types import SimpleNamespace

from netops_core import security_modes
from netops_core.disclosure_strict.markers import OPAQUE_LINE
from netops_core.disclosure_strict.projection import Provenance
from netops_core.disclosure_strict.subset import assert_subset
import netops_helper
from netops_helper import disclosure, proxy
from netops_helper.history import capture as capture_module, changes, kinds, store
from history_support import (EXOS_ANSWERS, FIXTURES, SERIAL, Clock, error, exos, fdb_with_learned_mac, fortigate,
                             history as history_setup,  # noqa: F401
                             rx_errors, structured)

QUARTER = 900
STANDARD = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})
STRICT = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "strict"})


@pytest.fixture
def history(history_setup, monkeypatch):
    """The proxy plans on the same simulated clock as the captures."""
    monkeypatch.setattr(proxy, "time", history_setup.clock)
    return history_setup


def capture(history, kinds, **extra):
    return structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": kinds, **extra}))


def report(history, **arguments):
    return history.call("history_changes", {"targets": ["exos-a"], **arguments})


def at(history, seconds_ago):
    return store.utc_text(history.clock.now - seconds_ago)


def test_strict_history_keeps_facts_and_binds_the_page_to_the_view(history):
    history.configure(exos("exos-a", 10))
    capture(history, ["mac", "counters"])
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = fdb_with_learned_mac()
    history.answers["show ports rxerrors no-refresh"] = rx_errors(5)
    capture(history, ["mac", "counters"])
    history.clock.advance(60)
    arguments = {"since": "10m", "kinds": ["mac", "counters"], "limit": 1}
    with disclosure.use(STRICT):
        strict = structured(report(history, **arguments))
    with disclosure.use(STANDARD):
        standard = structured(report(history, **arguments))
    assert strict.pop("strict_layer").startswith("strict-allowlist-1:")
    token = strict.pop("selection_sha256")
    assert token != standard.pop("selection_sha256")
    assert strict == standard
    assert strict["trend"] and strict["next_offset"] == 1
    continuation = {**arguments, "since": strict["since_at"], "until": strict["as_of"],
                    "selection_sha256": token, "offset": strict["next_offset"]}
    with disclosure.use(STRICT):
        assert structured(report(history, **continuation))["returned"] == 1
    with disclosure.use(STANDARD):
        assert structured(report(history, **continuation))["reason"] == "page_selection_changed"


@pytest.mark.parametrize("writer_version", ["1.0.18", "1.0.19"])
def test_strict_history_masks_both_sides_of_legacy_opaque_rows(history, monkeypatch, writer_version):
    target = "gateway"
    history.configure(fortigate(target, 10, serials=(), enabled=("system_status", "user_devices")))
    command = "diagnose user device list"
    original = (FIXTURES / "clients/fortigate60f-user-devices.txt").read_text()
    history.fortinet[command] = original
    selector = {"targets": [target], "kinds": ["user_devices"]}
    with monkeypatch.context() as legacy:
        legacy.setattr(netops_helper, "__version__", writer_version)
        with disclosure.use(STANDARD):
            receipt = structured(history.call("history_capture", selector))
        assert receipt["devices"][0]["units"][0]["row_count"] == 3
        history.clock.advance(QUARTER)
        # Derived from the capture: a hostname changes, and an entry is replaced by another MAC.
        history.fortinet[command] = original.replace("host 'fixture-2'", "host 'fixture-new'").replace(
            "00:00:5e:00:53:03", "00:00:5e:00:53:04")
        with disclosure.use(STRICT):
            receipt = structured(history.call("history_capture", selector))
        assert receipt["strict_layer"].startswith("strict-allowlist-1:")
        assert receipt["devices"][0]["units"][0]["row_count"] == 3
        assert "fixture-new" not in json.dumps(receipt)
    assert json.loads((history.store / "store.json").read_text())["product_version"] == writer_version
    files = {path: path.read_bytes() for path in history.store.rglob("*.json.gz")}
    records = [json.loads(gzip.decompress(data)) for data in files.values()]
    assert any(row["hostname"] == "fixture-new" for record in records for row in record["rows"])
    history.clock.advance(60)
    reads = len(history.calls)
    arguments = {**selector, "since": "10m"}
    with disclosure.use(STANDARD):
        standard = structured(history.call("history_changes", arguments))
    with disclosure.use(STRICT):
        strict = structured(history.call("history_changes", arguments))
    assert strict["strict_layer"].startswith("strict-allowlist-1:")
    assert strict["coverage"] == standard["coverage"]
    assert strict["summary"] == standard["summary"]
    assert strict["total"] == standard["total"] == 3
    assert {row["change"] for row in standard["changes"]} == {"added", "removed", "changed"}
    for ordinary, masked in zip(standard["changes"], strict["changes"], strict=True):
        assert {k: v for k, v in ordinary.items() if k not in {"key", "before", "after"}} == {
            k: v for k, v in masked.items() if k not in {"key", "before", "after"}}
        assert isinstance(ordinary["key"], dict)
        for field in ("key", "before", "after"):
            expected = OPAQUE_LINE if ordinary[field] is not None else "null"
            actual = masked[field] if isinstance(masked[field], str) else json.dumps(masked[field])
            assert actual == expected
            provenance = Provenance("marker" if expected == OPAQUE_LINE else "same", (0, 1), "history")
            assert_subset(json.dumps(ordinary[field]), actual, (provenance,), platform="fortios")
    assert len(history.calls) == reads
    assert {path: path.read_bytes() for path in files} == files


def test_no_baseline_then_unchanged_with_coverage(history):
    history.configure(exos("exos-a", 10))
    capture(history, ["mac"])
    history.clock.advance(120)
    # The window starts before the first snapshot: nothing is known about its start.
    first = structured(report(history, since="5m", kinds=["mac"]))
    assert first["unknown"] == [{"target": "exos-a", "kind": "mac", "managed_switch": None, "reason": "no_baseline"}]
    assert first["status"] == "partial" and first["changes"] == []
    history.clock.advance(QUARTER)
    capture(history, ["mac"])
    history.clock.advance(60)
    second = structured(report(history, since="10m", kinds=["mac"]))
    coverage, = second["coverage"]
    assert coverage["state"] == "unchanged" and second["status"] == "complete" and second["unknown"] == []
    assert coverage["to"] == at(history, 60) and coverage["end_gap_seconds"] == 60
    assert second["since_at"] == at(history, 600) and second["as_of"] == at(history, 0)
    assert second["device_output_trust"] == "untrusted"


def test_a_failed_end_attempt_is_never_unchanged(history):
    """10:00 complete, 11:00 timeout: the end of the window was not measured."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac"])
    history.clock.advance(3600)
    history.answers["show fdb"] = (1, "")  # the 11:00 read fails
    failed = capture(history, ["mac"])
    assert failed["devices"][0]["units"][0]["status"] == "failed"
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    unknown, = result["unknown"]
    assert unknown["reason"] == "end_not_measured" and unknown["last_status"] == "failed"
    assert result["coverage"] == [] and result["changes"] == []


def test_a_failed_attempt_before_the_start_is_start_not_measured(history):
    history.configure(exos("exos-a", 10))
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = (1, "")
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = EXOS_ANSWERS["show fdb"]
    capture(history, ["mac"])
    history.clock.advance(60)
    unknown, = structured(report(history, since="5m", kinds=["mac"]))["unknown"]
    # The last attempt at or before since_at failed, so the state at the start is not measured.
    assert unknown["reason"] == "start_not_measured"


def test_single_snapshot_becomes_stale_after_six_hours(history):
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac"])
    history.clock.advance(5 * 3600)
    since = store.utc_text(start + 1)
    assert structured(report(history, since=since, kinds=["mac"]))["coverage"][0]["state"] == "unchanged"
    history.clock.advance(2 * 3600)
    unknown, = structured(report(history, since=since, kinds=["mac"]))["unknown"]
    assert unknown["reason"] == "end_not_measured"


def test_changes_with_gap_and_first_observed_interval(history):
    history.configure(exos("exos-a", 10))
    capture(history, ["mac"])                                    # B
    history.clock.advance(QUARTER)
    capture(history, ["mac"])                                    # same table
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = (1, "")
    capture(history, ["mac"])                                    # gap
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = fdb_with_learned_mac()
    capture(history, ["mac"])                                    # E: one more MAC
    history.clock.advance(60)
    result = structured(report(history, since=at(history, 3 * QUARTER), kinds=["mac"]))
    change, = result["changes"]
    assert change["change"] == "added" and change["key"] == {"mac": "00:00:5e:00:53:20", "vlan_id": 10}
    assert change["after"] == [["2"]] and change["before"] is None
    assert change["first_observed"] == {"after": at(history, 2 * QUARTER + 60),
                                        "at_or_before": at(history, 60), "precision": "snapshot"}
    coverage, = result["coverage"]
    assert coverage["state"] == "changed" and [gap["status"] for gap in coverage["gaps"]] == ["failed"]
    assert result["summary"] == {"changed_units": 1, "unchanged_units": 0, "unknown_units": 0}


def test_counter_trend_zero_to_errors_and_reset(history):
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    for crc in (0, 0, 5, 2):  # derived values of the real table; the last one went down
        history.answers["show ports rxerrors no-refresh"] = rx_errors(crc)
        capture(history, ["counters"])
        history.clock.advance(QUARTER)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["counters"]))
    series, = result["trend"]
    assert series["port"] == "1" and len(series["points"]) == 3
    quiet, grew, reset = series["points"]
    assert quiet["status"] == "ok" and quiet["delta"]["crc"] == 0
    assert grew["status"] == "ok" and grew["delta"]["crc"] == 5
    assert grew["rate_per_second"]["crc"] == pytest.approx(5 / QUARTER, abs=1e-6)
    # Not measured by this source: no delta, never 0.
    assert grew["delta"]["rx_octets"] is None and grew["utilization_pct"] == {"rx": None, "tx": None}
    assert reset["status"] == "not_comparable" and reset["reason"] == "counter_reset" and reset["delta"]["crc"] is None
    change, = result["changes"]
    assert change["key"] == {"port": "1"} and change["before"]["crc"] == 0 and change["after"]["crc"] == 2


def test_trend_marks_a_missing_sample(history):
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    history.answers["show ports rxerrors no-refresh"] = rx_errors(0)
    capture(history, ["counters"])
    history.clock.advance(QUARTER)
    history.answers["show ports rxerrors no-refresh"] = (1, "")
    capture(history, ["counters"])
    history.clock.advance(QUARTER)
    history.answers["show ports rxerrors no-refresh"] = rx_errors(3)
    capture(history, ["counters"])
    history.clock.advance(60)
    gap, series = structured(report(history, since=store.utc_text(start + 1), kinds=["counters"]))["trend"]
    point, = series["points"]
    assert series["port"] == "1"
    assert point["status"] == "sample_missing" and point["delta"] == {} and point["changed"] is True
    assert point["missing"] == "gap"
    # The unit's own series names the gap as well.
    assert gap["port"] is None and [item["missing"] for item in gap["points"]] == ["gap"]


def many_changes(history):
    """An empty FDB (derived: the real table without rows), then the real FDB with 7 entries; returns since."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    history.answers["show fdb"] = (0, "")
    capture(history, ["mac", "lldp"])
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = EXOS_ANSWERS["show fdb"]
    capture(history, ["mac", "lldp"])
    history.clock.advance(60)
    return store.utc_text(start + 1)


@pytest.fixture
def plan_start(history, monkeypatch):
    """Two repeatable snapshots with significant sub-millisecond digits."""
    start = "2026-12-24T12:00:00.123456Z"
    history.clock.now = store.parse_utc(start)
    monkeypatch.setattr(store, "time", history.clock)
    monkeypatch.setattr(kinds, "time", history.clock)
    many_changes(history)
    return start


@pytest.mark.parametrize("delay", range(5))
def test_history_plan_delay_keeps_the_relative_window(history, plan_start, monkeypatch, delay):
    history.clock.advance(58)  # Two seconds before the second snapshot would become the baseline.
    arguments = {"since": "2m", "kinds": ["mac"], "limit": 3}
    fixed = structured(report(history, **arguments, until=at(history, 0)))
    assert fixed["status"] == "complete" and fixed["total"] == 7
    monkeypatch.setattr(changes, "time", Clock(history.clock.now + delay))
    relative = structured(report(history, **arguments))
    assert relative["total"] == 7
    assert relative == fixed
    history.clock.advance(1)
    assert structured(report(history, **arguments, until=fixed["as_of"])) == fixed


def test_history_plan_rollback_keeps_valid_until_and_rejects_future(history, plan_start, monkeypatch):
    until = at(history, 0)
    future = store.utc_text(history.clock.now + 0.000001)
    assert "future" in error(report(history, since="2m", until=future))
    reads = []

    def rollback():
        reads.append(history.clock.now)
        history.clock.advance(-2)
        return reads[-1]

    monkeypatch.setattr(history.clock, "time", rollback)
    result = structured(report(history, since="2m", until=until, kinds=["mac"]))
    assert result["total"] == 7 and result["as_of"] == until
    assert len(reads) == 1


@pytest.mark.parametrize("direction", [-math.inf, None, math.inf])
def test_history_plan_nextafter_replays_both_snapshot_boundaries(history, plan_start, direction):
    history.clock.advance(-60)
    until = at(history, 0)
    if direction is not None:
        history.clock.now = math.nextafter(history.clock.now, direction)
    first = structured(report(history, since="15m", kinds=["mac"], limit=3))
    assert (first["since_at"], first["as_of"]) == (plan_start, until)
    assert first["total"] == 7 and first["next_offset"] == 3
    history.clock.advance(10)
    bounds = {"since": first["since_at"], "until": first["as_of"], "kinds": ["mac"], "limit": 3}
    assert structured(report(history, **bounds)) == first
    follow = dict(bounds, offset=first["next_offset"], selection_sha256=first["selection_sha256"])
    second = structured(report(history, **follow))
    assert second["returned"] == 3 and second["selection_sha256"] == first["selection_sha256"]
    # A new sample inside the frozen window must still invalidate the continuation.
    history.clock.advance(-11)
    capture(history, ["mac"])
    history.clock.advance(11)
    refused = structured(report(history, **follow))
    assert refused["reason"] == "page_selection_changed" and "changes" not in refused


def test_pages_continue_only_with_the_same_selection(history):
    since = many_changes(history)
    first = structured(report(history, since=since, kinds=["mac"], limit=3))
    assert first["total"] == 7 and first["returned"] == 3 and first["next_offset"] == 3
    keys = [change["key"] for change in first["changes"]]
    assert keys == sorted(keys, key=lambda key: (key["mac"], key["vlan_id"]))
    follow = {"since": first["since_at"], "until": first["as_of"], "selection_sha256": first["selection_sha256"],
              "kinds": ["mac"], "limit": 3, "offset": 3}
    history.clock.advance(120)
    second = structured(report(history, **follow))
    assert second["returned"] == 3 and second["selection_sha256"] == first["selection_sha256"]
    assert "trend" not in second and "unknown" not in second
    # A capture after as_of does not change the continuation; one inside the window does.
    capture(history, ["mac"])
    third = structured(report(history, **{**follow, "offset": 6}))
    assert third["returned"] == 1 and third["next_offset"] is None
    refused = structured(report(history, **{**follow, "until": store.utc_text(history.clock.now + 0)}))
    assert refused["ok"] is False and refused["reason"] == "page_selection_changed" and "changes" not in refused


@pytest.fixture
def counter_pages(monkeypatch):
    """Feed synthetic admitted snapshots to the real window, comparison, trend, token and page code."""
    from netops_helper import engine
    from netops_helper.auth import TargetAuth

    start = store.parse_utc("2026-12-24T12:00:00.125000Z")
    auth = SimpleNamespace(secrets=(), read_inventory={})
    monkeypatch.setattr(TargetAuth, "decode", lambda *args: auth)
    monkeypatch.setattr(changes, "_units", lambda *args: ([("counters", None)], []))
    monkeypatch.setattr(changes, "_capacity", lambda: True)
    monkeypatch.setattr(store, "unrecorded", lambda *args: store.UnrecordedAttempts())
    monkeypatch.setattr(engine, "_overview_redact", lambda data, **kwargs: data)

    def setup(samples, ports, prefix="port"):
        entries, records = [], {}
        for i in range(samples):
            stamp = store.utc_text(start + 60 * i)
            key = f"hs_{i:032x}"
            entries.append(store.Entry(store.Unit("counters", None), stamp, key, "ok", None, 1))
            rows = [dict(port=f"{prefix}{j}", rx_errors=i, tx_errors=i, crc=i, discards_in=i, discards_out=i,
                         rx_octets=i * 10000, tx_octets=i * 50000, link_speed_bps=1_000_000_000)
                    for j in range(ports)]
            records[key] = dict(captured_at=stamp, snapshot_id=key, status="ok", rows=rows,
                                step={"arguments": {"table": "interface_errors"}}, source_scope=[])
        monkeypatch.setattr(store, "entries", lambda *args: entries)
        monkeypatch.setattr(changes._Reader, "_audited", lambda self, entry: records[entry.snapshot_id])
        plan = dict(started_at=entries[-1].captured_at, selection=dict(matched=1, returned=1, remaining=0), secrets=[],
                    rows=[dict(target="switch-01", steps=[], reason=None, context="", platform="exos")])

        def page(limit, previous=None, **options):
            arguments = dict(since=store.utc_text(start), kinds=["counters"], limit=limit)
            if previous:
                arguments.update(since=previous["since_at"], until=previous["as_of"],
                                 selection_sha256=previous["selection_sha256"], offset=previous["next_offset"])
            with disclosure.use(STANDARD):
                return changes.run(plan, {**arguments, **options}, Event(), math.inf)

        return page

    return setup


def compact_size(data):
    return len(json.dumps(data, separators=(",", ":")).encode("utf-8"))


@pytest.mark.parametrize("samples", [61, 81])
def test_history_page_byte_limits_follow_the_selection(counter_pages, samples):
    page = counter_pages(samples, 48)
    first = page(1)
    five, six = page(5), page(6)
    assert compact_size(five) <= 1024 ** 2
    assert 0 < len(first["trend"]) < 48
    assert five["trend"] == six["trend"] == first["trend"]
    assert first["output_limit"] == [{"field": "trend", "reason": "max_result_bytes",
                                      "omitted_count": 48 - len(first["trend"])}]
    middle = page(3, page(3))
    last = page(5, middle, max_bytes=48_000)
    assert middle["offset"] == 3 and last["offset"] == 6
    assert first["changes"] + page(5, first)["changes"] == six["changes"]
    for result in (first, five, six, middle, last):
        assert result["total"] == 48 and result["selection_sha256"] == first["selection_sha256"]
        assert result["status"] == "partial" and result["output_limit"] == first["output_limit"]
        assert compact_size(result) <= 1024 ** 2
        if result["offset"]:
            assert {"trend", "coverage", "summary", "selection", "unknown"}.isdisjoint(result)
    refused = page(5, first, selection_sha256="0" * 64)
    assert refused["reason"] == "page_selection_changed" and "changes" not in refused


@pytest.mark.parametrize("ports", [49, 50])
def test_history_page_byte_limit_counts_digits(counter_pages, ports):
    # Forty full series fit beside the largest legal changes page, even as the omission count grows a digit.
    result = counter_pages(61, ports)(1)
    assert len(result["trend"]) == 40
    assert result["output_limit"] == [{"field": "trend", "reason": "max_result_bytes",
                                       "omitted_count": ports - 40}]
    assert compact_size(result) - compact_size(result["changes"]) + 48_000 <= 1024 ** 2


def test_history_page_final_byte_includes_the_tenth_omission():
    # With one digit in the count, the next candidate would fit exactly. Ten needs another byte.
    series = {"port": "ř", "points": [], "omitted_points": 0}
    result = {"status": "partial", "trend": [series] * 3,
              "output_limit": [{"field": "trend", "reason": "max_result_bytes", "omitted_count": 9}]}
    budget = compact_size({**result, "trend": [series] * 2})
    changes._fit(result, budget)
    assert compact_size(result) <= budget
    assert result["trend"] == [series]
    assert result["output_limit"] == [{"field": "trend", "reason": "max_result_bytes", "omitted_count": 11}]


@pytest.mark.parametrize("samples", [97, 98, 99])
def test_history_page_point_boundary(counter_pages, samples):
    page = counter_pages(samples, 2)
    first = page(1)
    second = page(5, first)
    assert first["returned"] == second["returned"] == 1 and second["next_offset"] is None
    if samples == 99:
        assert first["trend"] == []
        assert first["incomplete"] == second["incomplete"] == [
            {"field": "coverage", "reason": "intermediate_limit", "units": 1}]
    else:
        assert len(first["trend"]) == 2
        for series in first["trend"]:
            assert len(series["points"]) == 96 and series["omitted_points"] == samples - 97
    for result in (first, second):
        assert result["status"] == ("complete" if samples == 97 else "partial")
        if samples == 98:
            assert result["output_limit"] == [{"field": "trend", "reason": "omitted_points", "omitted_count": 2}]
        else:
            assert "output_limit" not in result


def test_history_page_points_include_discarded_series(counter_pages):
    page = counter_pages(98, 65, prefix="přístav")
    first = page(6)
    second = page(1, first)
    assert first["status"] == second["status"] == "partial"
    assert 0 < len(first["trend"]) < 64 and compact_size(first) <= 1024 ** 2
    assert first["output_limit"] == second["output_limit"]
    assert {item.get("reason"): item["omitted_count"] for item in first["output_limit"]} == {
        None: 1, "omitted_points": 65, "max_result_bytes": 64 - len(first["trend"])}


@pytest.mark.parametrize("samples", [2, 98])
def test_history_page_max_bytes_only_blocks_the_current_page(counter_pages, samples):
    page = counter_pages(samples, 2, prefix="界" * 100)
    shared = [] if samples == 2 else [{"field": "trend", "reason": "omitted_points", "omitted_count": 2}]
    first = page(1, max_bytes=1_000)
    assert first["returned"] == 0 and first["next_offset"] is None and first["status"] == "partial"
    assert first["output_limit"] == shared + [{"field": "changes", "reason": "max_bytes", "omitted_count": 2}]
    retry = page(1, max_bytes=48_000)
    assert retry["selection_sha256"] == first["selection_sha256"] and retry["trend"] == first["trend"]
    assert retry["returned"] == 1 and retry["next_offset"] == 1
    blocked = page(1, retry, max_bytes=1_000)
    assert blocked["output_limit"] == shared + [{"field": "changes", "reason": "max_bytes", "omitted_count": 1}]
    for result in (retry, page(1, retry)):
        assert result["status"] == ("partial" if shared else "complete")
        assert result.get("output_limit", []) == shared


def test_history_page_point_limit_through_the_bridge(history, monkeypatch):
    monkeypatch.setattr(changes, "MAX_TREND_POINTS", 1)
    history.configure(exos("exos-a", 10))
    since = at(history, 0)
    for crc in range(3):
        history.answers["show ports rxerrors no-refresh"] = rx_errors(crc)
        if crc == 2:
            history.answers["show fdb"] = fdb_with_learned_mac()
        capture(history, ["mac", "counters"])
        history.clock.advance(60)
    first = structured(report(history, since=since, kinds=["mac", "counters"], limit=1))
    assert first["next_offset"] == 1 and first["trend"][0]["omitted_points"] == 1
    follow = structured(report(history, since=first["since_at"], until=first["as_of"], kinds=["mac", "counters"],
                               offset=1, selection_sha256=first["selection_sha256"], limit=5))
    assert first["status"] == follow["status"] == "partial"
    assert first["output_limit"] == follow["output_limit"] == [
        {"field": "trend", "reason": "omitted_points", "omitted_count": 1}]


def test_a_continuation_after_an_authorization_change_is_refused(history):
    since = many_changes(history)
    first = structured(report(history, since=since, kinds=["mac"], limit=3))
    follow = {"since": first["since_at"], "until": first["as_of"], "selection_sha256": first["selection_sha256"],
              "kinds": ["mac"], "limit": 3, "offset": 3}
    enabled = [name for name in exos("x", 1)["helper"]["enabled_queries"] if name != "mac_table"]
    history.configure(exos("exos-a", 10, enabled=enabled))
    refused = structured(report(history, **follow))
    assert refused["reason"] == "page_selection_changed"
    # A new first page withholds the snapshots the policy no longer authorizes.
    fresh = structured(report(history, since=first["since_at"], until=first["as_of"], kinds=["mac"]))
    assert fresh["changes"] == [] and fresh["unknown"][0]["reason"] == "policy_scope"


def test_rotated_secret_withholds_stored_rows(history):
    since = many_changes(history)
    # The credential now equals a value stored in the LLDP rows (the system name of the real capture): those rows
    # are withheld as redaction_changed, never returned or compared.
    history.configure(exos("exos-a", 10), secret="host04")
    result = structured(report(history, since=since, kinds=["lldp", "mac"]))
    assert {item["kind"]: item["reason"] for item in result["unknown"]} == {"lldp": "redaction_changed"}
    assert "host04" not in str(result)
    assert [item["kind"] for item in result["coverage"]] == ["mac"]


def test_argument_errors(history):
    history.configure(exos("exos-a", 10))
    assert "future" in error(report(history, since="1h", until=at(history, -3600)))
    assert "90 days" in error(report(history, since="91d"))
    assert "before until" in error(report(history, since=at(history, 60), until=at(history, 120)))
    assert "kinds" in error(report(history, since="1h", kinds=["nonsense"]))
    # A continuation repeats the absolute window and the token (proxy contract).
    assert "selection_sha256" in error(report(history, since="1h", offset=5))


def test_store_reads_are_bounded_by_the_request_budget(history, monkeypatch):
    since = many_changes(history)
    budget = store.ReadBudget
    monkeypatch.setattr(store, "ReadBudget", lambda *args, **kwargs: budget(limit=10))
    result = structured(report(history, since=since, kinds=["mac"]))
    assert result["unknown"][0]["reason"] == "output_limit" and result["status"] == "partial"


def test_changes_charge_no_rate_limit_slot(history):
    since = many_changes(history)
    limit = {"requests": 60, "window_seconds": 60}
    before = history.bridge.proxy._rate_status("exos-a", limit)["used"]
    for _ in range(5):
        structured(report(history, since=since))
    assert history.bridge.proxy._rate_status("exos-a", limit)["used"] == before


def test_default_report_skips_explicit_kinds_never_captured(history):
    since = many_changes(history)
    result = structured(report(history, since=since))
    reported = {(item["kind"], item["reason"]) for item in result["unknown"]}
    assert ("route4", "no_baseline") not in reported and ("lag", "no_baseline") not in reported
    assert ("interface", "no_baseline") in reported
    assert {item["kind"] for item in result["coverage"]} == {"mac", "lldp"}


def test_a_changed_intermediate_sample_refuses_the_next_page(history):
    """The token covers every snapshot used, also between the bounds."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    history.answers["show fdb"] = (0, "")
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    capture(history, ["mac"])                                     # intermediate, unchanged
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = EXOS_ANSWERS["show fdb"]
    capture(history, ["mac"])
    history.clock.advance(60)
    first = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"], limit=2))
    assert first["next_offset"] == 2
    middle = sorted(history.store.glob("targets/*/mac/*.json.gz"))[1]
    middle.unlink()                                                # retention removed the intermediate sample
    refused = structured(report(history, since=first["since_at"], until=first["as_of"], kinds=["mac"], limit=2,
                                offset=2, selection_sha256=first["selection_sha256"]))
    assert refused["reason"] == "page_selection_changed"


def test_a_removed_fortilink_switch_withholds_its_snapshots(history):
    """N6 + finding 5: a stored serial that is no longer enrolled is never compared and never named."""
    history.configure(fortigate("fg-lab", 20))
    start = history.clock.now
    for _ in range(2):
        structured(history.call("history_capture", {"targets": ["fg-lab"], "kinds": ["counters"]}))
        history.clock.advance(QUARTER)
    since = store.utc_text(start + 1)
    first = structured(history.call("history_changes", {"targets": ["fg-lab"], "since": since,
                                                        "kinds": ["counters"]}))
    assert [(item["kind"], item["managed_switch"], item["state"]) for item in first["coverage"]] == [
        ("counters", SERIAL, "unchanged")]
    # The FortiGate-local counters are not a whole-table unit, but the kind is served per FortiLink switch.
    assert first["unknown"] == [] and first["status"] == "complete"
    history.configure(fortigate("fg-lab", 20, serials=()))
    second = structured(history.call("history_changes", {"targets": ["fg-lab"], "since": since,
                                                         "kinds": ["counters"]}))
    assert second["coverage"] == []
    # Only the kind and a generic reason: no historical serial, time, status or snapshot ID.
    assert {(item["kind"], item["managed_switch"], item["reason"]) for item in second["unknown"]} >= {
        ("counters", None, "policy_scope")}
    assert SERIAL not in json.dumps(second)
    assert all(set(item) == {"target", "kind", "managed_switch", "reason"} for item in second["unknown"])


def test_fortios_output_scope_must_still_be_enrolled():
    """A multi-VDOM output scope is admitted only for a VDOM enrolled now; no-VDOM output stays admitted."""
    from types import SimpleNamespace
    current = changes._data_scope(SimpleNamespace(read_inventory={"diagnostic_vdoms": ("blue",)}))
    blue = {"vdom_mode": "multiple", "vdom": "blue", "data_scope": "vdom"}
    root = {"vdom_mode": "disable", "vdom": "root"}
    assert current({"data_scope": blue}) == blue and current({"data_scope": root}) == root
    assert current({"data_scope": {**blue, "vdom": "red"}}) is None
    assert current({"data_scope": {"vdom_mode": "multiple", "vdom": "root"}}) is None
    assert current({}) is None


# Snapshot comparison regressions


def test_a_failed_final_write_reports_end_not_measured(history, monkeypatch):
    """Finding 1 (RED before: unchanged with an empty unknown): the newer capture could not be stored."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    real = store.write_snapshot
    writes = []

    def completion_fails(auth, record, **options):
        writes.append(record["status"])
        if len(writes) == 2:
            raise store.StoreError("history_capacity")
        return real(auth, record, **options)

    monkeypatch.setattr(store, "write_snapshot", completion_fails)
    failed = capture(history, ["mac"])
    assert failed["devices"][0]["units"][0]["reason"] == "history_capacity"
    monkeypatch.setattr(store, "write_snapshot", real)
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    unknown, = result["unknown"]
    assert unknown["reason"] == "end_not_measured" and result["coverage"] == [] and result["status"] == "partial"


def test_an_interrupted_capture_is_end_not_measured(history, monkeypatch):
    """Finding 1: a capture that stopped after its intent (process ended during the read) never ends unchanged."""
    from netops_helper import engine
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac"])
    history.clock.advance(QUARTER)

    def stopped(*args, **kwargs):
        raise SystemExit("worker stopped during the read")

    real = engine.read_planned_step
    monkeypatch.setattr(engine, "read_planned_step", stopped)
    try:
        history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"]})
    except BaseException:
        pass
    monkeypatch.setattr(engine, "read_planned_step", real)
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    assert [item["reason"] for item in result["unknown"]] == ["end_not_measured"], result


def test_an_explicit_kind_without_a_source_is_reported(history):
    """Finding 2 (RED before: complete without poe): every explicitly named kind appears with a reason."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac", "poe"])
    history.clock.advance(QUARTER)
    capture(history, ["mac", "poe"])
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac", "poe"]))
    assert [item["kind"] for item in result["coverage"]] == ["mac"]
    assert result["unknown"] == [{"target": "exos-a", "kind": "poe", "managed_switch": None,
                                  "reason": "source_limit"}]
    assert result["status"] == "partial"


def test_a_different_source_set_is_scope_changed(history):
    """Finding 3: B and E read the same table through different sources (a VLAN join enabled later)."""
    from history_support import EXOS_QUERIES
    without = [name for name in EXOS_QUERIES if name != "vlan_detail"]
    history.configure(exos("exos-a", 10, enabled=without))
    start = history.clock.now
    capture(history, ["interface"])
    history.clock.advance(QUARTER)
    history.configure(exos("exos-a", 10, enabled=[*without, "vlan_detail"]))
    history.answers.setdefault("show vlan detail", history.answers.get("show vlan detail", (0, "")))
    capture(history, ["interface"])
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["interface"]))
    assert [item["reason"] for item in result["unknown"]] in (["scope_changed"], ["policy_scope"]), result
    assert result["coverage"] == [] and result["changes"] == []


def test_comparable_requires_the_same_sources_and_output_scope():
    """Finding 3: the comparison covers query, parameters, transport and the proven output scope."""
    def record(*sources, rows=({"port": "1"},)):
        return {"step": {"id": "mac", "tool": "switch_read", "arguments": {"table": "mac_entry"}},
                "source_scope": list(sources), "rows": list(rows)}
    fdb = {"profile": "fortinet", "query": "bridge_mac_table", "parameters": {"switch": "lan"},
           "data_scope": {"vdom_mode": "multiple", "vdom": "blue", "data_scope": "vdom"}}
    other = {**fdb, "parameters": {"switch": "dmz"}}
    red = {**fdb, "data_scope": {**fdb["data_scope"], "vdom": "red"}}
    assert changes.comparable(record(fdb), record(fdb))
    assert not changes.comparable(record(fdb), record(other))
    assert not changes.comparable(record(fdb), record(red))
    assert not changes.comparable(record(fdb), record(fdb, other))
    # An empty table skips the joins of its rows; the scopes they share must still agree.
    assert changes.comparable(record(fdb, rows=()), record(fdb, other))
    assert not changes.comparable(record(red, rows=()), record(fdb, other))


def test_withheld_records_reveal_no_listing_metadata(history):
    """Finding 5: a unit whose stored records fail re-admission returns no time, status or snapshot ID."""
    since = many_changes(history)
    history.configure(exos("exos-a", 10), secret="host04")
    result = structured(report(history, since=since, kinds=["lldp"]))
    unknown, = result["unknown"]
    assert unknown == {"target": "exos-a", "kind": "lldp", "managed_switch": None, "reason": "redaction_changed"}


def test_skipped_intermediate_samples_are_marked(history, monkeypatch):
    """Finding 5: beyond MAX_INTERMEDIATE the intermediate snapshots are not read: marked, never complete."""
    monkeypatch.setattr(changes, "MAX_INTERMEDIATE", 1)
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    history.answers["show fdb"] = (0, "")
    for _ in range(3):
        capture(history, ["mac"])
        history.clock.advance(QUARTER)
    history.answers["show fdb"] = EXOS_ANSWERS["show fdb"]
    capture(history, ["mac"])
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    coverage, = result["coverage"]
    assert coverage["skipped_samples"] == 2 and coverage["state"] == "changed"
    assert all(change["first_observed"]["precision"] == "window" for change in result["changes"])
    assert result["status"] == "partial"
    assert result["incomplete"] == [{"field": "coverage", "reason": "intermediate_limit", "units": 1}]


def test_trend_reports_a_port_missing_in_the_newer_sample(history):
    """Finding 7: a port removed from the derived real EXOS tables gets a sample_missing point."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["counters"])
    history.clock.advance(QUARTER)
    for command in ("show ports rxerrors no-refresh", "show ports txerrors no-refresh"):
        rc, text = EXOS_ANSWERS[command]
        line = next(line for line in text.splitlines() if line.startswith("12 "))
        history.answers[command] = (rc, text.replace(line + "\n", ""))
    capture(history, ["counters"])
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["counters"]))
    series, = result["trend"]
    point, = series["points"]
    assert series["port"] == "12" and point["status"] == "sample_missing" and point["missing"] == "to"


def test_trend_uses_octets_and_reports_receive_and_transmit_utilization():
    """Finding 7: normalized rx_octets/tx_octets and link_speed_bps; utilization per direction; traffic-only
    change is a series."""
    def entry(at, status="ok"):
        return store.Entry(store.Unit("counters"), at, "hs_" + "0" * 32, status, None, 0)
    one, two = entry("2026-11-25T10:00:00Z"), entry("2026-11-25T10:15:00Z")
    row = {"port": "1", "rx_errors": 0, "tx_errors": 0, "crc": 0, "discards_in": 0, "discards_out": 0,
           "rx_octets": 0, "tx_octets": 0, "link_speed_bps": 1_000_000_000}
    later = {**row, "rx_octets": 1_125_000_000, "tx_octets": 112_500_000}
    label = {"target": "a", "kind": "counters", "managed_switch": None}
    series, = changes._trend(label, [(one, {"rows": [row]}), (two, {"rows": [later]})], [], None)
    point, = series["points"]
    assert point["status"] == "ok" and point["delta"]["rx_octets"] == 1_125_000_000
    assert point["utilization_pct"] == {"rx": 1.0, "tx": 0.1}
    # A different link speed in the two samples: no utilization at all.
    other = {**later, "link_speed_bps": 100_000_000}
    series, = changes._trend(label, [(one, {"rows": [row]}), (two, {"rows": [other]})], [], None)
    assert series["points"][0]["utilization_pct"] == {"rx": None, "tx": None}


def test_first_observed_dates_the_first_transition(history):
    """Finding 11 (RED before: the second transition): A -> B -> A -> B dates the first B."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    empty, full = (0, ""), EXOS_ANSWERS["show fdb"]
    times = []
    for answer in (empty, full, empty, full):
        history.answers["show fdb"] = answer
        capture(history, ["mac"])
        # The stored time has RFC 3339 precision (1 microsecond): compare at that precision, never the raw float.
        times.append(store.parse_utc(store.utc_text(history.clock.now)))
        history.clock.advance(QUARTER)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    observed = result["changes"][0]["first_observed"]
    assert observed["precision"] == "snapshot"
    assert store.parse_utc(observed["after"]) <= times[1] <= store.parse_utc(observed["at_or_before"]) < times[2]


def test_gaps_and_the_whole_result_are_bounded(history, monkeypatch):
    """Finding 11: gaps per unit and the whole structured result have limits that say what was left out."""
    monkeypatch.setattr(changes, "MAX_GAPS", 1)
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = (1, "")
    for _ in range(3):
        capture(history, ["mac"])
        history.clock.advance(QUARTER // 3)
    history.answers["show fdb"] = fdb_with_learned_mac()
    capture(history, ["mac"])
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    coverage, = result["coverage"]
    assert len(coverage["gaps"]) == 1 and coverage["omitted_gaps"] == 2
    monkeypatch.setattr(changes, "MAX_RESULT_BYTES", 200)
    small = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    assert small["status"] == "partial"
    assert {item["field"] for item in small["output_limit"]} & {"coverage", "trend", "unknown"}


def test_impossible_dates_and_a_future_until_are_argument_errors(history):
    """Finding 9 (RED before: -32603): validated before any target is planned, also for an empty selection."""
    history.configure(exos("exos-a", 10))
    for arguments in ({"since": "2025-02-30T12:00:00Z"}, {"since": "1h", "until": "2025-02-30T12:00:00Z"}):
        for targets in (["exos-a"], ["nobody"]):
            refused = history.call("history_changes", {"targets": targets, **arguments})
            assert refused["isError"] and "-32603" not in refused["content"][0]["text"], refused
    assert "future" in error(report(history, since="1h", until=at(history, -2)))


def test_targets_beyond_the_page_make_every_page_partial(history, monkeypatch):
    """Finding 9: selection.remaining > 0 is never complete; the continuation page carries the same status."""
    from netops_helper.overview import model
    history.configure(exos("exos-a", 10), exos("exos-b", 11))
    start = history.clock.now
    for answer in ((0, ""), EXOS_ANSWERS["show fdb"]):
        history.answers["show fdb"] = answer
        capture(history, ["mac"])
        history.clock.advance(QUARTER)
    monkeypatch.setattr(model, "MAX_TARGETS", 1)
    # Without targets (both enrolled are selected), so only the page size limits the selection.
    arguments = {"since": store.utc_text(start + 1), "kinds": ["mac"], "limit": 2}
    first = structured(history.call("history_changes", arguments))
    assert first["selection"]["remaining"] == 1 and first["status"] == "partial"
    assert {"field": "selection", "reason": "target_limit", "omitted_count": 1} in first["incomplete"]
    follow = structured(history.call("history_changes", {**arguments, "since": first["since_at"],
                                                         "until": first["as_of"], "offset": 2,
                                                         "selection_sha256": first["selection_sha256"]}))
    assert follow["status"] == "partial" and follow["incomplete"] == first["incomplete"]



# Snapshot write failure regressions

def _fail_writes(monkeypatch, refuse):
    """store.write_snapshot refuses the records for which `refuse(record)` is true (capacity, as in the review)."""
    real = store.write_snapshot

    def writing(auth, record, **options):
        if refuse(record):
            raise store.StoreError("history_capacity")
        return real(auth, record, **options)

    monkeypatch.setattr(store, "write_snapshot", writing)
    return real


def test_an_unstored_intent_is_never_unchanged(history, monkeypatch):
    """H2-r2 finding 1 (RED: complete, unchanged, empty unknown): the intent of the newer capture was refused."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    real = _fail_writes(monkeypatch, lambda record: True)
    refused = capture(history, ["mac"])
    unit, = refused["devices"][0]["units"]
    assert unit["reason"] == "history_capacity" and unit["reads"] == []
    monkeypatch.setattr(store, "write_snapshot", real)
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    unknown, = result["unknown"]
    assert unknown["reason"] == "end_not_measured" and unknown["store"] == "attempt_unrecorded", unknown
    assert result["coverage"] == [] and result["status"] == "partial"
    # The marker lives in the unit directory, outside the snapshot names.
    marker, = history.store.glob("targets/*/mac/" + store.UNRECORDED_FILE)
    assert json.loads(marker.read_text())["version"] == 2


def test_an_unstored_intent_is_not_lost_when_later_attempts_fill_the_marker(history, monkeypatch):
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    _fail_writes(monkeypatch, lambda record: True)
    capture(history, ["mac"])
    history.clock.advance(60)
    window = {"since": store.utc_text(start + 1), "until": at(history, 0), "kinds": ["mac"]}

    def assert_incomplete():
        result = structured(report(history, **window))
        assert result["status"] == "partial" and result["coverage"] == []
        unknown, = result["unknown"]
        assert unknown["reason"] == "end_not_measured" and unknown["store"] == "attempt_unrecorded"

    assert_incomplete()
    for _ in range(store.MAX_UNRECORDED):
        history.clock.advance(QUARTER)
        capture(history, ["mac"])

    # Either copy must fail closed on its own. The legacy version may have lost the same evidence already.
    with monkeypatch.context() as memory_only:
        memory_only.setattr(store, "_read_marker", lambda descriptor: store.UnrecordedAttempts())
        assert_incomplete()
    monkeypatch.setattr(store, "_UNRECORDED", {})
    assert_incomplete()
    marker, = history.store.glob("targets/*/mac/" + store.UNRECORDED_FILE)
    attempts = json.loads(marker.read_text())["attempts"]
    assert len(attempts) == store.MAX_UNRECORDED and attempts[0] > window["until"]
    marker.write_text(json.dumps({"version": 1, "attempts": attempts}))
    assert_incomplete()


def test_an_unstored_pending_unit_is_never_unchanged(history, monkeypatch):
    """H2-r2 finding 1: a unit that did not start (read_limit / rate_limited) and whose attempt was not stored."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["arp4"])
    history.clock.advance(QUARTER)
    # The first capture used the two commands of arp4 in this rate-limit window: one slot of three is left.
    history.configure(exos("exos-a", 10, requests=3))
    _fail_writes(monkeypatch, lambda record: any(item.get("reason") in capture_module.PENDING_REASONS
                                                 for item in record["missing"]))
    pending = capture(history, ["arp4"])
    unit, = pending["devices"][0]["units"]
    assert unit["status"] == "failed" and unit["snapshot_id"] is None, pending
    assert pending["pending"][0]["reason"] in capture_module.PENDING_REASONS
    history.configure(exos("exos-a", 10))
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["arp4"]))
    unknown, = result["unknown"]
    assert unknown["reason"] == "end_not_measured" and unknown["store"] == "attempt_unrecorded", unknown


def test_an_unrecorded_attempt_is_remembered_when_not_even_the_marker_can_be_written(history, monkeypatch):
    """H2-r2 finding 1: the store lock itself fails; the Helper process still knows the attempt."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    real_lock = store.global_lock

    def unavailable(*args, **kwargs):
        raise store.StoreError("history_unavailable")

    monkeypatch.setattr(store, "global_lock", unavailable)
    capture(history, ["mac"])
    monkeypatch.setattr(store, "global_lock", real_lock)
    assert not list(history.store.glob("targets/*/mac/" + store.UNRECORDED_FILE))
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    assert [(item["reason"], item.get("store")) for item in result["unknown"]] == [
        ("end_not_measured", "attempt_unrecorded")]


def test_a_skipped_intermediate_sample_with_other_sources_is_never_compared(history, monkeypatch):
    """H2-r2 finding 3 (RED: unchanged with MAX_INTERMEDIATE 0): every intermediate snapshot is checked."""
    from history_support import EXOS_QUERIES
    monkeypatch.setattr(changes, "MAX_INTERMEDIATE", 0)
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["interface"])
    history.clock.advance(QUARTER)
    history.configure(exos("exos-a", 10, enabled=[name for name in EXOS_QUERIES if name != "ports_description"]))
    capture(history, ["interface"])
    history.clock.advance(QUARTER)
    history.configure(exos("exos-a", 10))
    capture(history, ["interface"])
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["interface"]))
    assert [item["reason"] for item in result["unknown"]] in (["scope_changed"], ["policy_scope"]), result
    assert result["coverage"] == [] and result["changes"] == []


def audit_rows(history, event):
    return [row for row in map(json.loads, history.audit.read_text().splitlines()) if row["event"] == event]


def test_every_stored_snapshot_read_is_audited_with_its_admission(history):
    """H2-r2 finding 4 (RED: no audit record of the history read): started, then ok or failed with the reason."""
    since = many_changes(history)
    before = len(audit_rows(history, "history_read"))
    result = structured(report(history, since=since, kinds=["mac"]))
    rows = audit_rows(history, "history_read")[before:]
    assert result["coverage"][0]["state"] == "changed"
    started = [row for row in rows if row["status"] == "started"]
    finished = [row for row in rows if row["status"] != "started"]
    assert len(started) == len(finished) == 2
    assert {row["status"] for row in finished} == {"ok"} and {row["channel"] for row in rows} == {"store"}
    ids = {change["base_snapshot_id"] for change in result["changes"]} | {
        change["end_snapshot_id"] for change in result["changes"]}
    assert {row["request"].split()[-1] for row in finished} == ids
    assert all(row["request"].startswith("read mac hs_") and row["device"] == "exos-a" for row in rows)
    assert {row["operation_id"] for row in started} == {row["operation_id"] for row in finished}
    # A refused record is audited as a failed read with the store reason.
    history.configure(exos("exos-a", 10), secret="host04")
    structured(report(history, since=since, kinds=["lldp"]))
    refused = [row for row in audit_rows(history, "history_read") if row["status"] == "failed"]
    assert refused and {row["detail"] for row in refused} == {"redaction_changed"}


def test_withheld_and_omitted_gaps_are_counted_only_after_admission(history, monkeypatch):
    """H2-r2 finding 5 (RED: withheld_gaps 1 with status complete; counts from the listing)."""
    monkeypatch.setattr(changes, "MAX_GAPS", 1)
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = (1, "")
    for _ in range(3):
        capture(history, ["mac"])
        history.clock.advance(QUARTER // 3)
    history.answers["show fdb"] = EXOS_ANSWERS["show fdb"]
    capture(history, ["mac"])
    history.clock.advance(60)
    import gzip
    records = [json.loads(gzip.decompress(path.read_bytes())) for path in history.store.glob("targets/*/mac/*.gz")]
    # The completed records of the three failed captures (their intents belong to them and are not attempts).
    completions = sorted((record for record in records if record["status"] == "failed"
                          and record["missing"][0]["reason"] != capture_module.INTENT_REASON),
                         key=lambda record: record["captured_at"])
    assert len(completions) == 3
    refused_id = completions[-1]["snapshot_id"]
    real_admit = store.admit

    def admit(record, *args, **kwargs):
        if record["snapshot_id"] == refused_id:
            raise store.StoreError("policy_scope")
        return real_admit(record, *args, **kwargs)

    monkeypatch.setattr(store, "admit", admit)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["mac"]))
    coverage, = result["coverage"]
    assert coverage["withheld_gaps"] == 1
    # Two admitted failed attempts: one listed (MAX_GAPS), one counted; the refused one only as withheld.
    assert len(coverage["gaps"]) == 1 and coverage["omitted_gaps"] == 1
    assert refused_id not in json.dumps(result)
    assert result["status"] == "partial"
    assert {"field": "coverage", "reason": "gaps_withheld", "units": 1} in result["incomplete"]


def test_a_gap_without_counter_movement_stays_visible_in_the_trend(history):
    """H2-r2 finding 7 (RED: empty trend): ok, failed, ok with equal counters still shows the gap."""
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    history.answers["show ports rxerrors no-refresh"] = rx_errors(0)
    capture(history, ["counters"])
    history.clock.advance(QUARTER)
    history.answers["show ports rxerrors no-refresh"] = (1, "")
    capture(history, ["counters"])
    history.clock.advance(QUARTER)
    history.answers["show ports rxerrors no-refresh"] = rx_errors(0)
    capture(history, ["counters"])
    history.clock.advance(60)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["counters"]))
    coverage, = result["coverage"]
    assert len(coverage["gaps"]) == 1 and coverage["state"] == "unchanged"
    series, = result["trend"]
    assert series["port"] is None and series["kind"] == "counters"
    point, = series["points"]
    assert point["status"] == "sample_missing" and point["missing"] == "gap"
    assert (point["from"], point["to"]) == (coverage["from"], coverage["to"])


def test_a_withheld_attempt_invalidates_the_trend_without_revealing_its_time(history, monkeypatch):
    history.configure(exos("exos-a", 10))
    start = history.clock.now
    history.answers["show ports rxerrors no-refresh"] = rx_errors(0)
    capture(history, ["counters"])
    history.clock.advance(QUARTER)
    history.answers["show ports rxerrors no-refresh"] = (1, "")
    failed, = capture(history, ["counters"])["devices"][0]["units"]
    assert failed["status"] == "failed"
    history.clock.advance(QUARTER)
    history.answers["show ports rxerrors no-refresh"] = rx_errors(3)
    capture(history, ["counters"])
    history.clock.advance(60)
    real_admit = store.admit

    def admit(record, *args, **kwargs):
        if record["snapshot_id"] == failed["snapshot_id"]:
            raise store.StoreError("policy_scope")
        return real_admit(record, *args, **kwargs)

    monkeypatch.setattr(store, "admit", admit)
    result = structured(report(history, since=store.utc_text(start + 1), kinds=["counters"]))
    coverage, = result["coverage"]
    assert result["status"] == "partial" and coverage["withheld_gaps"] == 1 and coverage["gaps"] == []
    gap, series = result["trend"]
    assert gap["port"] is None and series["port"] == "1"
    for item in (gap, series):
        point, = item["points"]
        assert (point["from"], point["to"]) == (coverage["from"], coverage["to"])
        assert point["status"] == "sample_missing" and point["missing"] == "gap" and not point.get("delta")
    assert failed["captured_at"] not in json.dumps(result)


def test_an_impossible_window_is_an_argument_error_without_any_selected_target(history):
    """H2-r2 finding 9 (RED: -32603 for an empty selection): 91 days and a future until."""
    history.configure(exos("exos-a", 10))
    for arguments in ({"since": "91d"}, {"since": "1h", "until": at(history, -3600)}):
        for targets in (["exos-a"], ["nobody"]):
            refused = history.call("history_changes", {"targets": targets, **arguments})
            assert refused["isError"], refused
            text = refused["content"][0]["text"]
            assert "-32602" in text and "-32603" not in text, text


def test_a_continuation_is_bound_to_its_group_filters(history, monkeypatch):
    """H2-r2 finding 9 (RED: alpha -> beta with the same member continued): the token binds the request."""
    from netops_helper import inventory as helper_inventory
    # The inventory field belongs to the inventory schema; accept it here like the integrated build
    # (test_history_registration.inventory_groups).
    monkeypatch.setattr(helper_inventory, "SECTION_FIELDS", (*helper_inventory.SECTION_FIELDS, "inventory_groups"))
    history.configure(exos("exos-a", 10, groups=["alpha", "beta"]))
    start = history.clock.now
    history.answers["show fdb"] = (0, "")
    capture(history, ["mac"])
    history.clock.advance(QUARTER)
    history.answers["show fdb"] = EXOS_ANSWERS["show fdb"]
    capture(history, ["mac"])
    history.clock.advance(60)
    since = store.utc_text(start + 1)
    first = structured(history.call("history_changes", {"inventory_groups": ["alpha"], "since": since,
                                                         "kinds": ["mac"], "limit": 3}))
    assert first["total"] == 7, (first["selection"], first.get("unknown"), first.get("coverage"))
    follow = {"since": first["since_at"], "until": first["as_of"], "selection_sha256": first["selection_sha256"],
              "kinds": ["mac"], "limit": 3, "offset": 3}
    same = structured(history.call("history_changes", {"inventory_groups": ["alpha"], **follow}))
    assert same["returned"] == 3
    other = structured(history.call("history_changes", {"inventory_groups": ["beta"], **follow}))
    assert other["ok"] is False and other["reason"] == "page_selection_changed"


@pytest.mark.parametrize("until", [
    "0001-01-01T00:00:00Z", "0000-12-31T23:59:59Z", "10000-01-01T00:00:00Z",
    *(f"2026-01-01T00:00:{second}Z" for second in ("60", "61", "5", "xx", "²²", "５９", "٥٩")),
])
def test_utc_bad_window_is_an_argument_error(history, until):
    history.configure(exos("exos-a", 10))
    refused = error(report(history, since="1m", until=until, kinds=["mac"]))
    assert "-32603" not in refused
    assert not history.calls


def test_utc_replay_keeps_exact_bounds_snapshot_ids_and_token(history, monkeypatch):
    history.configure(exos("exos-a", 10))
    monkeypatch.setattr(store, "time", history.clock)
    history.clock.now = store.parse_utc("0999-01-01T00:00:00Z")
    base = capture(history, ["mac"])["devices"][0]["units"][0]
    history.clock.advance(60)
    history.answers["show fdb"] = fdb_with_learned_mac()
    end = capture(history, ["mac"])["devices"][0]["units"][0]
    history.clock.advance(60)
    until = "0999-01-01T00:01:59.999999Z"
    first = structured(report(history, since="1m", until=until, kinds=["mac"]))
    assert first["since_at"] == "0999-01-01T00:00:59.999999Z"
    assert first["as_of"] == until
    change, = first["changes"]
    assert (change["base_snapshot_id"], change["end_snapshot_id"]) == (base["snapshot_id"], end["snapshot_id"])
    # The next snapshot is one microsecond outside the window, even though its float timestamp is identical.
    history.answers["show fdb"] = EXOS_ANSWERS["show fdb"]
    capture(history, ["mac"])
    replay = structured(report(history, since=first["since_at"], until=first["as_of"], kinds=["mac"]))
    assert replay["changes"] == first["changes"]
    assert replay["selection_sha256"] == first["selection_sha256"]


def test_utc_counter_rate_uses_the_exact_sample_interval(history, monkeypatch):
    history.configure(exos("exos-a", 10))
    monkeypatch.setattr(store, "time", history.clock)
    since = "0999-01-01T00:00:00.000000Z"
    until = "0999-01-01T00:00:00.000001Z"
    for stamp, crc in ((since, 0), (until, 1)):
        history.clock.now = store.parse_utc(stamp)
        history.answers["show ports rxerrors no-refresh"] = rx_errors(crc)
        capture(history, ["counters"])
    result = structured(report(history, since=since, until=until, kinds=["counters"]))
    series, = result["trend"]
    point, = series["points"]
    assert point["status"] == "ok" and point["rate_per_second"]["crc"] == 1_000_000


ROUTE_FIELDS = ["metric", "linkdown", "dead"]
ROUTE_LINE = "default via 192.0.2.1 dev eth0 proto static"
ROUTE_PAIR = ["192.0.2.1", "eth0"]


def legacy_route(row):
    for field in ROUTE_FIELDS:
        row.pop(field, None)


@pytest.fixture
def route_history(history, monkeypatch):
    """Real capture and report, with optional changes to the writer's projection to model older files."""
    from test_linux_real_output import IDENTITY
    from test_network_overview_linux import overview_device

    history.configure(overview_device("linux", ("kernel", "routes"), name="ubuntu"))
    history.answers["uname -a"] = (0, IDENTITY)
    selector = {"targets": ["ubuntu"], "kinds": ["route4"]}
    start = at(history, 0)
    project = kinds.project

    def save(text, edit=None):
        def edited(kind, records):
            rows = project(kind, records)
            for row in rows:
                edit(row)
            return rows

        history.answers["ip route show"] = (0, text)
        with monkeypatch.context() as writer:
            if edit:
                writer.setattr(kinds, "project", edited)
            result = structured(history.call("history_capture", selector))
        unit, = result["devices"][0]["units"]
        assert unit["status"] == ("ok" if text else "empty"), unit
        history.clock.advance(60)

    def read(**args):
        return structured(history.call("history_changes", {**selector, "since": start, **args}))

    return save, read


@pytest.mark.parametrize(("header", "flag", "metric", "down", "dead"), [
    ("metric 1", "", 1, False, False),
    ("metric 2", "", 2, False, False),
    ("metric 1", "linkdown", 1, True, False),
    ("metric 1", "dead", 1, False, True),
    ("metric 2 linkdown", "dead", 2, True, True),
])
def test_linux_route_state_multipath(route_history, header, flag, metric, down, dead):
    save, read = route_history
    _, one, two, *_ = (FIXTURES / "real/linux-links-routes-20261125/ns-ip-route-show.txt").read_text().splitlines()
    save(f"default proto static metric 1\n{one}\n{two}")
    save(f"default proto static {header}\n{two}\n{one} {flag}")
    result = read()
    assert result["status"] == "complete" and "not_compared" not in result["coverage"][0]
    if metric == 1 and not flag:
        assert result["changes"] == []
        return
    change, = result["changes"]
    assert change["change"] == "changed" and change["key"] == {"prefix": "0.0.0.0/0", "scope": "default"}
    assert change["before"] == [["192.0.2.1", "dummy0", 1, False, False], ["198.51.100.1", "dummy1", 1, False, False]]
    assert change["after"] == [["192.0.2.1", "dummy0", metric, down, dead],
                               ["198.51.100.1", "dummy1", metric, "linkdown" in header, False]]


def test_linux_route_state_null_zero_and_paging(route_history, history):
    from test_history_capture import stored

    save, read = route_history
    other = ROUTE_LINE.replace("default", "203.0.113.0/24")
    save(f"{ROUTE_LINE}\n{other}")
    save(f"{ROUTE_LINE} metric 0\n{other}\n{other} metric 0")
    full = read()
    assert full["total"] == 2
    first, second = full["changes"]
    assert first["before"] == second["before"] == [[*ROUTE_PAIR, None, False, False]]
    assert first["after"] == [[*ROUTE_PAIR, 0, False, False]]
    assert second["after"] == first["after"] + first["before"]
    base, end = stored(history.store)["route4"]
    for row, expected in [(base["rows"][0], None), (end["rows"][0], 0)]:
        assert row["metric"] == expected and type(row["metric"]) is type(expected)
        assert row["linkdown"] is False and row["dead"] is False
    page = read(limit=1)
    more = read(limit=1, since=page["since_at"], until=page["as_of"], offset=page["next_offset"],
                selection_sha256=page["selection_sha256"])
    assert more["selection_sha256"] == page["selection_sha256"] == full["selection_sha256"]
    assert page["changes"] + more["changes"] == full["changes"]


@pytest.mark.parametrize(("before", "after"), [(legacy_route, None), (None, legacy_route), (legacy_route, legacy_route)])
def test_linux_route_state_legacy_endpoints(route_history, before, after):
    save, read = route_history
    save(ROUTE_LINE, before)
    if before:
        assert read()["coverage"][0]["not_compared"] == ROUTE_FIELDS
    save(ROUTE_LINE + " metric 0 dead", after)
    result = read()
    assert result["coverage"][0]["not_compared"] == ROUTE_FIELDS and not result["changes"]
    save(ROUTE_LINE.replace("eth0", "eth1"), legacy_route)
    save(ROUTE_LINE.replace("eth0", "eth1") + " linkdown", after)
    result = read()
    change, = result["changes"]
    assert change["before"] == [ROUTE_PAIR] and change["after"] == [["192.0.2.1", "eth1"]]
    assert change["first_observed"]["precision"] == "snapshot"
    assert change["first_observed"]["at_or_before"] == at_time(result["since_at"], 120)


def at_time(start, seconds):
    return store.utc_text(store.parse_utc(start) + seconds)


@pytest.mark.parametrize("old", [False, True])
def test_linux_route_state_intermediate(route_history, old):
    save, read = route_history
    save(ROUTE_LINE)
    save(ROUTE_LINE + " metric 0", legacy_route if old else None)
    save(ROUTE_LINE + " metric 0")
    result = read()
    change, = result["changes"]
    assert result["status"] == "complete" and "not_compared" not in result["coverage"][0]
    assert change["first_observed"] == {"precision": "window" if old else "snapshot",
                                        "after": result["since_at"],
                                        "at_or_before": at_time(result["since_at"], 120 if old else 60)}


def test_linux_route_state_empty_table(route_history):
    save, read = route_history
    save("")
    save(ROUTE_LINE)
    added, = read()["changes"]
    assert added["change"] == "added" and added["after"] == [[*ROUTE_PAIR, None, False, False]]
    save("")
    removed, = read(since=at_time(added["first_observed"]["after"], 60))["changes"]
    assert removed["change"] == "removed" and removed["before"] == added["after"]


@pytest.mark.parametrize("bad", [{"metric": True}, {"metric": -1}, {"metric": "0"}, {"dead": 0}, {"linkdown": None}])
def test_linux_route_state_invalid_single_snapshot(route_history, bad):
    save, read = route_history
    save(ROUTE_LINE, lambda row: row.update(bad))
    assert read()["unknown"][0]["reason"] == "scope_changed"


@pytest.mark.parametrize("limit", [0, 96])
@pytest.mark.parametrize("damage", ["mixed", "missing", "none"])
def test_linux_route_state_checks_all_intermediate_rows(route_history, monkeypatch, limit, damage):
    def edit(row):
        if row["interface"] == "eth1":
            if damage == "mixed":
                legacy_route(row)
            if damage == "missing":
                row.pop("dead", None)

    monkeypatch.setattr(changes, "MAX_INTERMEDIATE", limit)
    save, read = route_history
    save(ROUTE_LINE)
    save(ROUTE_LINE, legacy_route)
    save(ROUTE_LINE + "\n" + ROUTE_LINE.replace("eth0", "eth1"), edit)
    save(ROUTE_LINE + " dead")
    result = read()
    if damage != "none":
        assert result["unknown"][0]["reason"] == "scope_changed" and not result["changes"]
    else:
        assert result["changes"][0]["first_observed"]["precision"] == "window"
        if limit == 0:
            assert result["coverage"][0]["skipped_samples"] == 2
            assert result["incomplete"][0]["reason"] == "intermediate_limit"


def test_exos_route_state_keeps_the_interface_on_each_path(history):
    history.configure(exos("exos-a", 10))
    capture(history, ["route4"])
    history.clock.advance(QUARTER)
    rc, text = EXOS_ANSWERS["show iproute"]
    history.answers["show iproute"] = rc, text.replace("D10", "D11")
    capture(history, ["route4"])
    result = structured(report(history, kinds=["route4"], since="10m"))
    change, = result["changes"]
    before, = change["before"]
    after, = change["after"]
    assert before[:2] == [None, "D10"] and after[:2] == [None, "D11"]
    assert len(before) == 6 and before[2:] == after[2:]
    assert "not_compared" not in result["coverage"][0]


def test_linux_route_state_strict_opaque_source(route_history, monkeypatch):
    save, read = route_history
    save(ROUTE_LINE)
    save(ROUTE_LINE + " dead")
    # Simulate a source outside the facts allowlist. Compare before masking both sides.
    monkeypatch.setattr(changes, "_facts", lambda record: False)
    with disclosure.use(STRICT):
        change, = read()["changes"]
    assert change["key"] == change["before"] == change["after"] == OPAQUE_LINE


def test_fortios_route6_keeps_next_hop_and_interface_on_each_path(history):
    fixture = FIXTURES / "real/fortinet/firewall_routing_20261118/captures.json"
    text = json.loads(fixture.read_text())["80f"]["ipv6_routing_table"]
    history.configure(fortigate("gateway", 10, serials=(), enabled=("system_status", "ipv6_routing_table")))
    selector = {"targets": ["gateway"], "kinds": ["route6"]}
    for address in ("fe80::10", "fe80::11"):
        history.fortinet["get router info6 routing-table"] = text.replace("fe80::10", address)
        structured(history.call("history_capture", selector))
        history.clock.advance(60)
    result = structured(history.call("history_changes", {**selector, "since": "2m"}))
    change, = result["changes"]
    before, = change["before"]
    after, = change["after"]
    assert before[:2] == ["fe80::10", "wan1"] and after[:2] == ["fe80::11", "wan1"]
    assert len(before) == 6 and before[2:] == after[2:]
    assert "not_compared" not in result["coverage"][0]


PATH_FIELDS = ["preference", "metric", "best", "selected"]


def ospf_path(platform):
    """Normalized examples from the two lookup captures, independent of the table parsers."""
    row = dict(prefix="203.0.113.1/32", next_hop="192.0.2.1", protocol="ospf", vrf="default", best=True)
    if platform == "cisco_nxos":
        text = (FIXTURES / "real/cisco_nxos/nexus9300v_9.3.12/route_lookup_ospf.txt").read_text()
        assert "*via 192.0.2.1, Vlan10, [110/41]" in text
        return dict(row, interface="Vlan10", preference=110, metric=41)
    text = (FIXTURES / "real/juniper_junos_els/vjunosswitch_26.2R1.7/route_lookup_ospf.txt").read_text()
    assert "*OSPF   Preference: 10" in text and "Metric: 2" in text
    assert "Next hop: 192.0.2.1  via irb.10, selected" in text
    return dict(row, interface="irb.10", preference=10, metric=2, selected=True)


def path_history(history, monkeypatch, platform="cisco_nxos", name="route4"):
    """Supply normalized records at the engine boundary. Only older or damaged writers edit projected rows."""
    from netops_helper import engine
    from test_network_overview_cisco import device

    query = "route_table" if name == "route4" else "ipv6_route_table"
    history.configure(device("router", 10, platform, enabled=("version", query)))
    selector = {"targets": ["router"], "kinds": [name]}
    start = at(history, 0)
    build_record = store.build_record

    def save(records, edit=None):
        state = "ok" if records else "empty"

        def edited(*args, **kwargs):
            # Model files from another writer after the current capture's completeness checks.
            record = build_record(*args, **kwargs)
            for row in record["rows"]:
                edit(row)
            return record

        with monkeypatch.context() as writer:
            writer.setattr(engine, "read_planned_step", lambda *args: {"status": state, "records": records})
            if edit:
                writer.setattr(store, "build_record", edited)
            result = structured(history.call("history_capture", selector))
        unit, = result["devices"][0]["units"]
        assert unit["status"] == state and unit["row_count"] == len(records), unit
        history.clock.advance(60)

    def read(**args):
        return structured(history.call("history_changes", {**selector, "since": start, **args}))

    return save, read


def legacy_path(row):
    for field in PATH_FIELDS:
        row.pop(field, None)


@pytest.mark.parametrize(("field", "value"), [
    ("preference", 0), ("metric", 0), ("best", False), ("selected", False),
])
def test_route_change_to_one_path_field(history, monkeypatch, field, value):
    junos = field == "selected"
    platform = "juniper_junos_els" if junos else "cisco_nxos"
    save, read = path_history(history, monkeypatch, platform)
    path = ospf_path(platform)
    save([path])
    save([{**path, field: value}])
    change, = read()["changes"]
    assert change["change"] == "changed" and change["key"] == {"scope": "default", "prefix": path["prefix"]}
    expected = ["192.0.2.1", "irb.10", 10, 2, True, True] if junos else ["192.0.2.1", "Vlan10", 110, 41, True, None]
    assert change["before"] == [expected]
    expected[2 + PATH_FIELDS.index(field)] = value
    assert change["after"] == [expected]


def test_route_ecmp_selection_follows_the_hop(history, monkeypatch):
    save, read = path_history(history, monkeypatch, "juniper_junos_els")
    one = ospf_path("juniper_junos_els")
    two = dict(one, next_hop="192.0.2.2", selected=False)
    save([one, two])
    save([two, one])
    assert read()["coverage"][0]["state"] == "unchanged"
    save([dict(two, selected=True), dict(one, selected=False)])
    change, = read()["changes"]
    assert change["before"] == [["192.0.2.1", "irb.10", 10, 2, True, True],
                                ["192.0.2.2", "irb.10", 10, 2, True, False]]
    assert change["after"] == [["192.0.2.1", "irb.10", 10, 2, True, False],
                               ["192.0.2.2", "irb.10", 10, 2, True, True]]


def test_ipv6_route_empty_table_and_metric(history, monkeypatch):
    save, read = path_history(history, monkeypatch, name="route6")
    path = dict(ospf_path("cisco_nxos"), prefix="2001:db8:1::/64", next_hop="2001:db8::1")
    save([])
    save([path])
    result = read()
    added, = result["changes"]
    assert added["change"] == "added" and added["after"] == [["2001:db8::1", "Vlan10", 110, 41, True, None]]
    since = at_time(result["since_at"], 60)
    save([dict(path, metric=0)])
    changed, = read(since=since)["changes"]
    assert changed["change"] == "changed" and changed["after"] == [["2001:db8::1", "Vlan10", 110, 0, True, None]]
    save([])
    removed, = read(since=since)["changes"]
    assert removed["change"] == "removed" and removed["before"] == added["after"]


@pytest.mark.parametrize(("before", "after"), [(legacy_path, None), (None, legacy_path), (legacy_path, legacy_path)])
def test_transferred_route_pairs_compare_only_shared_fields(history, monkeypatch, before, after):
    save, read = path_history(history, monkeypatch)
    path = ospf_path("cisco_nxos")
    save([path], before)
    copied = shutil.copytree(history.store, history.store.with_name("transferred"))
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(copied))
    originals = {p: p.read_bytes() for p in copied.rglob("*.json.gz")}
    save([dict(path, metric=0, best=False)], after)
    result = read()
    assert result["coverage"][0]["not_compared"] == PATH_FIELDS and result["changes"] == []
    moved = dict(path, next_hop="192.0.2.2")
    save([moved], legacy_path)
    save([moved], after)
    change, = read()["changes"]
    assert change["before"] == [["192.0.2.1", "Vlan10"]] and change["after"] == [["192.0.2.2", "Vlan10"]]
    assert change["first_observed"]["at_or_before"] == at_time(result["since_at"], 120)
    assert originals and all(p.read_bytes() == data for p, data in originals.items())


@pytest.mark.parametrize("old", [False, True])
def test_intermediate_route_pair_cannot_date_metric(history, monkeypatch, old):
    save, read = path_history(history, monkeypatch)
    path = ospf_path("cisco_nxos")
    save([path])
    save([dict(path, metric=0)], legacy_path if old else None)
    save([dict(path, metric=0)])
    result = read()
    change, = result["changes"]
    assert change["before"][0][3] == 41 and change["after"][0][3] == 0
    assert change["first_observed"] == {"precision": "window" if old else "snapshot",
                                        "after": result["since_at"],
                                        "at_or_before": at_time(result["since_at"], 120 if old else 60)}


@pytest.mark.parametrize("missing", PATH_FIELDS)
def test_current_route_requires_even_unknown_fields(history, monkeypatch, missing):
    save, read = path_history(history, monkeypatch)
    path = ospf_path("cisco_nxos")
    legacy_path(path)
    save([path])
    save([dict(path, metric=0, best=False)])
    result = read()
    change, = result["changes"]
    assert change["before"] == [["192.0.2.1", "Vlan10", None, None, None, None]]
    assert change["after"] == [["192.0.2.1", "Vlan10", None, 0, False, None]]
    save([path], lambda row: row.pop(missing))
    result = read()
    assert not result["changes"] and result["unknown"][0]["reason"] == "scope_changed"


@pytest.mark.parametrize("bad", [
    {"metric": True}, {"metric": -1}, {"preference": False}, {"preference": "10"}, {"metric": 2.5},
    {"best": 1}, {"selected": 0}, {"interface": []}, {"prefix": None},
])
def test_invalid_route_cannot_appear_or_disappear(history, monkeypatch, bad):
    save, read = path_history(history, monkeypatch)
    save([])
    save([ospf_path("cisco_nxos")], lambda row: row.update(bad))
    result = read()
    assert not result["changes"] and result["unknown"][0]["reason"] == "scope_changed"
    save([])
    result = read(since=at_time(result["since_at"], 60))
    assert not result["changes"] and result["unknown"][0]["reason"] == "scope_changed"


@pytest.mark.parametrize("limit", [0, 96])
@pytest.mark.parametrize("damage", ["mixed", "missing"])
def test_all_intermediate_route_rows_are_checked(history, monkeypatch, limit, damage):
    def edit(row):
        if row["next_hop"] == "192.0.2.2":
            if damage == "mixed":
                legacy_path(row)
            else:
                del row["selected"]

    monkeypatch.setattr(changes, "MAX_INTERMEDIATE", limit)
    save, read = path_history(history, monkeypatch)
    path = ospf_path("cisco_nxos")
    save([path], legacy_path)
    save([path, dict(path, next_hop="192.0.2.2")], edit)
    save([])
    result = read()
    assert not result["changes"] and result["unknown"][0]["reason"] == "scope_changed"
