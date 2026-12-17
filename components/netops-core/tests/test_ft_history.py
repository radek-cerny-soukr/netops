"""Pinned expectations of the Fortinet history rules (plugins/ft/read/history.py).

Inputs and outputs were taken once from the 1.0.23 role functions H/history/kinds.py, H/topology/plan.py and
H/topology/collect.py (tests/fixtures/history_zaznam_pins.json). The table dispatcher and the source planner of the
role are replayed from the calls that the originals made, so the plugin sees exactly the answers of the real ones.
"""
import calendar
import json
import re
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import api
from netops_core import history_kinds as kinds
from netops_core.plugins.ft.read import history as ft

PINS = json.loads((Path(__file__).parent / "fixtures" / "history_zaznam_pins.json").read_text(encoding="utf-8"))
SCOPES = sorted(PINS["scopes"])


def parse_utc(value):
    if not isinstance(value, str) or re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", value) is None:
        raise ValueError("invalid UTC time")
    whole, _, fraction = value[:-1].partition(".")
    base = time.strptime(whole, "%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(base) + (int(fraction.ljust(6, "0")) / 1_000_000 if fraction else 0.0)


def utc_text(moment):
    seconds = int(moment)
    micros = int(round((moment - seconds) * 1_000_000))
    if micros == 1_000_000:
        seconds, micros = seconds + 1, 0
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + ".%06dZ" % micros


def scope_of(name):
    pinned = PINS["scopes"][name]["scope"]
    return SimpleNamespace(platform="fortinet", read_inventory=pinned["read_inventory"],
                           enabled_queries=tuple(pinned["enabled_queries"]), device_types=(), https_enrolled=False)


def dispatcher(name):
    """tables.request as it answered the original: the recorded answer of every call, a ValueError where it raised."""
    recorded = PINS["scopes"][name]["dispatcher"]

    def request(*args, **kwargs):
        outcome = recorded[json.dumps([list(args), kwargs], sort_keys=True)]  # an unrecorded call is a test failure
        if "error" in outcome:
            raise ValueError(outcome["error"])
        return outcome["value"], {}, {}
    return request


def refusal(error):
    return {"error": {"field": error.field, "hint": error.hint}}


@pytest.mark.parametrize("name", SCOPES)
def test_availability_of_every_kind_matches_the_pinned_reason(name):
    request = dispatcher(name)
    scope = scope_of(name)
    reasons = set()
    for kind_name, serial, expected in PINS["scopes"][name]["availability"]:
        reason = ft.availability(kinds.KINDS[kind_name], scope, serial, request=request)
        assert reason == expected, (name, kind_name, serial)
        reasons.add(reason)
    assert reasons <= {None, "source_limit", "unsupported_platform", "policy_scope"}


def test_availability_reasons_cover_the_main_branch_and_every_refusal():
    reasons = {expected for name in SCOPES for _, _, expected in PINS["scopes"][name]["availability"]}
    assert reasons == {None, "source_limit", "unsupported_platform", "policy_scope"}


@pytest.mark.parametrize("name", SCOPES)
def test_units_match_the_pinned_plan_of_units(name):
    request = dispatcher(name)
    scope = scope_of(name)
    planned = 0
    for case in PINS["scopes"][name]["units"]:
        try:
            value = [list(item) for item in ft.units(scope, case["arguments"], request=request, every=case["every"])]
        except Exception as error:
            value = refusal(error)
        assert value == case["result"], (name, case)
        if isinstance(value, list):
            planned += sum(1 for item in value if item[2] is None)
    if name in {"local", "managed"}:
        assert planned > 20


@pytest.mark.parametrize("name", SCOPES)
def test_plan_matches_the_pinned_steps(name):
    request = dispatcher(name)
    scope = scope_of(name)
    for case in PINS["scopes"][name]["plan"]:
        try:
            value = ft.plan(scope, case["arguments"], request=request, parse_utc=parse_utc, utc_text=utc_text)
        except Exception as error:
            value = refusal(error)
        assert value == case["result"], (name, case)


@pytest.mark.parametrize("name", SCOPES)
def test_step_of_every_kind(name):
    for kind_name, serial, expected in PINS["scopes"][name]["step"]:
        assert ft.step(kinds.KINDS[kind_name], serial) == expected


@pytest.mark.parametrize("case", PINS["rows"], ids=lambda case: case["kind"])
def test_project_matches_the_pinned_rows(case):
    assert ft.project(kinds.KINDS[case["kind"]], case["records"]) == case["project"]


def test_project_keeps_the_ifname_subtype_only_for_lldp():
    lldp = [item for item in PINS["rows"] if item["kind"] == "lldp"][0]
    records = lldp["records"]
    kept = ft.project(kinds.KINDS["lldp"], records)
    assert [row.get("neighbor_port_subtype") for row in kept].count("ifName") == sum(
        1 for record in records if record.get("neighbor_port_subtype") == "ifName") >= 1
    # The same records projected as another kind never carry the subtype.
    assert all("neighbor_port_subtype" not in row for row in ft.project(kinds.KINDS["arp4"], records))
    assert all("neighbor_port_subtype" not in row for row in ft.project(kinds.KINDS["interface"], records))
    # Another subtype is dropped even for lldp.
    other = [dict(record, neighbor_port_subtype="macAddress") for record in records]
    assert all("neighbor_port_subtype" not in row for row in ft.project(kinds.KINDS["lldp"], other))


def test_incomplete_matches_the_pinned_verdict_of_every_kind_and_read():
    verdicts = set()
    for case in PINS["incomplete"]:
        value = ft.incomplete(kinds.KINDS[case["kind"]], case["result"], case["rows"])
        assert value == case["value"], case
        verdicts.add(value)
    assert verdicts == {None, "unparsed", "incomplete", "unmeasured_key"}


def test_fortinet_unmeasured_values_are_the_pinned_ones():
    assert {key: sorted(value) for key, value in ft.SOURCE_UNMEASURED.items()} == {
        tuple(key): value for key, value in PINS["incomplete_fortinet_table"]}
    assert ft.REDUNDANCY_READ == (PINS["redundancy_read"][0], PINS["redundancy_read"][1],
                                  tuple(PINS["redundancy_read"][2]))


@pytest.mark.parametrize("name", SCOPES)
def test_topology_reads_coverage_and_snapshot_kinds_match_the_pins(name):
    pinned = PINS["topology"][name]
    scope = scope_of(name)

    def switch_sources(_scope, arguments):
        outcome = pinned["sources"][json.dumps([[arguments], {}], sort_keys=True)]
        if "error" in outcome:
            raise ValueError(outcome["error"])
        return [True] if outcome["value"] else []

    specs = ft.topology_plan(scope, switch_sources=switch_sources,
                             redundancy_queries=[tuple(pair) for pair in pinned["redundancy"]],
                             ssh_step=kinds.ssh_step)
    assert specs == pinned["specs"]
    assert [list(ft.snapshot_kind(spec)) for spec in specs] == pinned["snapshot_kinds"]
    assert [list(item) for item in ft.unavailable(scope, specs)] == pinned["unavailable"]
    assert [list(item) for item in ft.unavailable(scope, specs[:3])] == pinned["unavailable_less"]
    assert [list(item) for item in ft.unavailable(scope, [])] == pinned["unavailable_none"]


def test_snapshot_kind_of_a_redundancy_read_and_of_a_managed_table():
    for spec, expected in PINS["snapshot_kind"]:
        assert list(ft.snapshot_kind(spec)) == expected


def test_expected_disk_scope_matches_the_pinned_binding():
    values = set()
    for case in PINS["disk_scope"]:
        auth = SimpleNamespace(read_inventory={"diagnostic_vdoms": case["vdoms"]})
        value = ft.expected_disk_scope(auth, {"query": case["query"]},
                                       {"arguments": {"table": case["table"]}})
        assert value == case["value"], case
        values.add(json.dumps(value, sort_keys=True))
    assert len(values) == 4  # device scope, vdom scope, membership projection and the withheld (None) binding


def test_output_scope_matches_the_pinned_proof_or_refusal():
    kinds_seen = set()
    for case in PINS["scope"]:
        auth = SimpleNamespace(ssh_platform=case["platform"], read_inventory={"diagnostic_vdoms": case["vdoms"]})
        try:
            value = {"scope": list(ft.output_scope(auth, case["items"]))}
        except api.PolicyScopeError as error:
            value = {"error": str(error)}
        assert value == case["value"], case
        kinds_seen.add("error" if "error" in value else tuple(value["scope"]))
    assert () in kinds_seen and ("disable", "root") in kinds_seen and ("multiple", "root") in kinds_seen
    assert "error" in kinds_seen


def test_result_reason_matches_the_pinned_code():
    reasons = PINS["model_reasons"]
    codes = set()
    for case in PINS["result_reason"]:
        value = ft.result_reason(case["result"], reasons)
        assert value == case["value"], case
        codes.add(value)
    assert {"policy_scope", "source_limit", "unparsed", "timeout"} <= codes
    assert sorted(ft.FORTI_REASONS) == PINS["forti_reasons"]
