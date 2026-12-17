"""The history and topology of the role after its rewiring on the Core and the Fortinet plugin.

The pins are the outputs of the 1.0.23 role functions (`H/history/kinds.py`, `H/topology/plan.py`,
`H/topology/collect.py`), stored once by the Core tests (`netops-core/tests/fixtures/history_zaznam_pins.json`). They are
replayed through the names of the role: the table dispatcher and the source planner of the role are replaced by the
recorded answers of the originals (they are not what is tested), the dispatch by profile, the plugin and the Core run
for real. The refusals keep the type and text of the role.
"""
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import history_kinds as core
from netops_core import tools
from netops_helper import auth, plugin_host, registry, sources, tables
from netops_helper.history import kinds

PINS = json.loads((Path(__file__).parents[2] / "netops-core" / "tests" / "fixtures"
                   / "history_zaznam_pins.json").read_text(encoding="utf-8"))
SCOPES = sorted(PINS["scopes"])
topology = importlib.import_module("netops_helper.topology.plan")  # the package re-exports a function `plan`
collect = importlib.import_module("netops_helper.topology.collect")


@pytest.fixture(autouse=True)
def fresh_host():
    """The host binds the helper modules once; a replaced dispatcher must reach it, and must not stay in it."""
    plugin_host.host.cache_clear()
    yield
    plugin_host.host.cache_clear()


def scope_of(name):
    pinned = PINS["scopes"][name]["scope"]
    return SimpleNamespace(platform="fortinet", read_inventory=pinned["read_inventory"],
                           enabled_queries=tuple(pinned["enabled_queries"]), device_types=(), https_enrolled=False)


def replay_tables(monkeypatch, name):
    recorded = PINS["scopes"][name]["dispatcher"]

    def request(*args, **keywords):
        outcome = recorded[json.dumps([list(args), keywords], sort_keys=True)]  # an unrecorded call fails the test
        if "error" in outcome:
            raise ValueError(outcome["error"])
        return outcome["value"], {}, {}
    monkeypatch.setattr(tables, "request", request)


def refusal(error):
    return {"error": {"field": error.field, "hint": error.hint}}


def test_the_kinds_of_the_role_are_the_cores():
    assert kinds.KINDS is core.KINDS and kinds.Kind is core.Kind and kinds.DEFAULT_KINDS is core.DEFAULT_KINDS
    assert kinds.requested is core.requested and kinds.explicit is core.explicit
    assert kinds.step_id is core.step_id and kinds.parse_step_id is core.parse_step_id
    assert kinds.keyed is core.keyed and kinds.comparable is core.comparable and kinds.public_key is core.public_key
    assert kinds.redacted_keys is core.redacted_keys
    assert topology.table_step is core.table_step and topology.ssh_step is core.ssh_step


def test_an_unknown_kind_is_the_argument_error_of_the_role():
    # The class of the Core is the class of the role: the proxy catches `registry.PlanArgumentError` unchanged.
    assert registry.PlanArgumentError is tools.PlanArgumentError
    with pytest.raises(registry.PlanArgumentError) as refused:
        kinds.requested({"kinds": ["errors"]})
    assert (refused.value.field, "errors" in refused.value.hint) == ("kinds", True)
    with pytest.raises(registry.PlanArgumentError) as refused:
        kinds.window({"since": "1h", "until": "2999-01-01T00:00:00Z"}, PINS["now"])
    assert refused.value.field == "until"


def test_a_window_is_bounded_by_the_clock_of_the_store():
    for case in PINS["window"]:
        try:
            value = list(kinds.window(case["arguments"], PINS["now"], latest=case["latest"]))
        except registry.PlanArgumentError as error:
            value = refusal(error)
        assert value == case["result"], case


@pytest.mark.parametrize("name", SCOPES)
def test_the_availability_of_a_fortigate_is_the_pinned_reason(name, monkeypatch):
    replay_tables(monkeypatch, name)
    scope = scope_of(name)
    for kind_name, serial, expected in PINS["scopes"][name]["availability"]:
        assert kinds.availability(kinds.KINDS[kind_name], scope, serial) == expected, (name, kind_name, serial)


@pytest.mark.parametrize("name", SCOPES)
def test_the_units_and_the_plan_of_a_fortigate_are_the_pinned_ones(name, monkeypatch):
    replay_tables(monkeypatch, name)
    scope = scope_of(name)
    for case in PINS["scopes"][name]["units"]:
        try:
            value = [list(item) for item in kinds.units(scope, case["arguments"], every=case["every"])]
        except kinds.PlanArgumentError as error:
            value = refusal(error)
        assert value == case["result"], (name, case)
    for case in PINS["scopes"][name]["plan"]:
        try:
            value = kinds.plan(scope, case["arguments"])
        except kinds.PlanArgumentError as error:
            value = refusal(error)
        assert value == case["result"], (name, case)
    for kind_name, serial, expected in PINS["scopes"][name]["step"]:
        assert kinds.step(kinds.KINDS[kind_name], serial, profile="fortinet") == expected


def test_the_other_families_keep_their_own_rules():
    # No plugin is asked for a family that is not a FortiGate: the unit and the step follow the role.
    exos = SimpleNamespace(platform="extreme_exos", read_inventory={}, enabled_queries=(), device_types=("switch",))
    found = {(kind, serial): reason for kind, serial, reason in kinds.units(exos, {"kinds": [*kinds.KINDS]})}
    assert found[("interface", None)] is None and found[("route6", None)] == "unsupported_platform"
    assert found[("poe", None)] == found[("redundancy", None)] == "source_limit"
    assert all(serial is None for _, serial in found)
    assert kinds.step(kinds.KINDS["mac"], profile="extreme_exos") == {
        "id": "mac", "tool": "switch_read", "arguments": {"table": "mac_entry"}}
    assert kinds.step(kinds.KINDS["wifi_clients"], profile="ruckus_unleashed")["tool"] == "ssh_read"


@pytest.mark.parametrize("case", PINS["rows"], ids=lambda case: case["kind"])
def test_the_projection_of_the_rows_is_the_pinned_one(case):
    assert kinds.project(kinds.KINDS[case["kind"]], case["records"]) == case["project"]


def test_the_completeness_of_a_read_is_the_pinned_verdict():
    verdicts = set()
    for case in PINS["incomplete"]:
        value = kinds.incomplete(kinds.KINDS[case["kind"]], case["result"], case["rows"])
        assert value == case["value"], case
        verdicts.add(value)
    assert verdicts == {None, "unparsed", "incomplete", "unmeasured_key"}


def test_the_unmeasured_sources_are_the_plugin_ones_and_the_other_families_ones():
    table = kinds.source_unmeasured()
    assert {key: sorted(value) for key, value in table.items() if key[0] == "fortinet"} == {
        tuple(key): value for key, value in PINS["incomplete_fortinet_table"]}
    assert table[("extreme_exos", "dhcp_server")] == {"vlan_id", "hostname", "expiry"}
    assert table[("cisco_xe", "dhcp_snooping_binding")] == {"hostname", "expiry"}
    # The 1.0.23 table, entry by entry.
    assert {key: sorted(value) for key, value in table.items()} == {
        tuple(key): value for key, value in PINS["source_unmeasured_full"]}


@pytest.mark.parametrize("name", SCOPES)
def test_the_topology_of_a_fortigate_is_the_pinned_one(name, monkeypatch):
    pinned = PINS["topology"][name]
    scope = scope_of(name)

    def switch_sources(_scope, arguments):
        outcome = pinned["sources"][json.dumps([[arguments], {}], sort_keys=True)]
        if "error" in outcome:
            raise ValueError(outcome["error"])
        return [True] if outcome["value"] else []

    monkeypatch.setattr(sources, "switch_sources", switch_sources)
    # The redundancy reads of the overview adapters are the pinned ones.
    monkeypatch.setattr(topology, "redundancy_specs", lambda _: {
        pair[0]: SimpleNamespace(query=pair[1]) for pair in pinned["redundancy"]})
    specs = topology.plan(scope, {})
    assert specs == pinned["specs"]
    assert [list(topology.snapshot_kind(spec)) for spec in specs] == pinned["snapshot_kinds"]
    assert [list(item) for item in topology.unavailable(scope, specs)] == pinned["unavailable"]
    assert [list(item) for item in topology.unavailable(scope, specs[:3])] == pinned["unavailable_less"]
    assert [list(item) for item in topology.unavailable(scope, [])] == pinned["unavailable_none"]


def test_the_redundancy_read_of_a_fortigate_is_the_pinned_one(monkeypatch):
    scope = SimpleNamespace(platform="fortinet", read_inventory={}, enabled_queries=(), device_types=())
    monkeypatch.setattr(topology, "adapter", lambda platform: SimpleNamespace(plan=lambda _: []))
    monkeypatch.setattr(sources, "identity_query", lambda platform: None)
    found = topology.redundancy_specs(scope)
    assert list(found) == [PINS["redundancy_read"][0]]
    spec = found[PINS["redundancy_read"][0]]
    assert (spec.id, spec.query, spec.fields) == (PINS["redundancy_read"][0], PINS["redundancy_read"][1],
                                                  tuple(PINS["redundancy_read"][2]))


def test_the_other_families_have_no_fortilink_reads():
    exos = SimpleNamespace(platform="extreme_exos", read_inventory={}, enabled_queries=(), device_types=("switch",))
    specs = topology.plan(exos, {})
    assert all(spec["arguments"].get("managed_switch") is None for spec in specs)
    assert [topology.snapshot_kind(spec) for spec in specs][:2] == [("lldp", None), ("interface", None)]
    assert ("lldp", None) not in topology.unavailable(exos, specs)


def test_the_disk_scope_of_a_stored_read_is_the_pinned_binding():
    for case in PINS["disk_scope"]:
        value = collect.expected_disk_scope(SimpleNamespace(read_inventory={"diagnostic_vdoms": case["vdoms"]}),
                                            {"query": case["query"]}, {"arguments": {"table": case["table"]}})
        assert value == case["value"], case


def test_the_output_scope_of_a_read_is_the_pinned_proof_or_the_refusal_of_the_role():
    refused = 0
    for case in PINS["scope"]:
        proof = SimpleNamespace(ssh_platform=case["platform"], read_inventory={"diagnostic_vdoms": case["vdoms"]})
        try:
            value = {"scope": list(collect._scope(proof, case["items"]))}
        except auth.PolicyScopeError as error:
            # The error of the plugin is the error of the role: `collect` catches `auth.PolicyScopeError`.
            value = {"error": str(error)}
            refused += 1
        assert value == case["value"], case
    assert refused >= 3


def test_the_reason_of_a_failed_read_is_the_pinned_code():
    for case in PINS["result_reason"]:
        assert collect._result_reason(case["result"]) == case["value"], case
