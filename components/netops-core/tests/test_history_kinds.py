"""Pinned expectations of netops_core.history_kinds (inputs and outputs taken once from the 1.0.23 role functions
H/history/kinds.py and H/topology/plan.py; see tests/fixtures/history_zaznam_pins.json).

The tests compare the output straight with the pinned value; nothing is recomputed by the algorithm under test.
"""
import ast
import calendar
import json
import time
from pathlib import Path

import pytest

from netops_core import history_kinds as kinds
from netops_core.tools import PlanArgumentError

PINS = json.loads((Path(__file__).parent / "fixtures" / "history_zaznam_pins.json").read_text(encoding="utf-8"))


def parse_utc(value):
    """The RFC 3339 reader of the store records, as the role passes it to window()."""
    import re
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


def refusal(error):
    return {"error": {"field": error.field, "hint": error.hint}}


@pytest.mark.parametrize(("name", "prefix"), [("route4", "203.0.113.1/32"), ("route6", "2001:db8::1/128")])
def test_route_path_members_keep_attributes_on_the_same_hop(name, prefix):
    kind = kinds.ROUTE_PATH_KINDS[name]
    assert kind.key == ("scope", "prefix") and not kind.values
    assert kind.arguments == kinds.KINDS[name].arguments
    assert not kind.default and name not in kinds.DEFAULT_KINDS
    assert kind.multi == ("next_hop", "interface", "preference", "metric", "best", "selected")
    row = dict(scope="blue", prefix=prefix, interface="irb.10", preference=10, metric=2, best=True, selected=True)
    other = dict(row, selected=False)
    entry = kinds.keyed(kind, [row, other, row])[("blue", prefix)]
    assert kinds.comparable(kind, entry) == [[None, "irb.10", 10, 2, True, False],
                                             [None, "irb.10", 10, 2, True, True]]


def test_kind_table_is_the_pinned_one():
    pinned = PINS["kinds"]
    assert list(kinds.KINDS) == pinned["names"]
    assert list(kinds.DEFAULT_KINDS) == pinned["defaults"]
    for name, kind in kinds.KINDS.items():
        assert {"table": kind.table, "key": list(kind.key), "values": list(kind.values),
                "arguments": kind.arguments, "default": kind.default, "managed": kind.managed,
                "on_target": kind.on_target, "multi": list(kind.multi), "trend": kind.trend} == pinned["kinds"][name]
    assert sorted(kinds.OVERVIEW_FACTS) == pinned["overview_facts"]
    assert kinds.DEFAULT_ALIAS == pinned["alias"]
    assert kinds.UNITS == pinned["units"]
    assert kinds.MAX_WINDOW_SECONDS == pinned["max_window"]
    assert list(kinds.COUNTER_FIELDS) == pinned["counter_fields"]
    assert list(kinds.BYTE_FIELDS) == pinned["byte_fields"]
    assert kinds.SPEED_FIELD == pinned["speed_field"]
    assert {key: sorted(value) for key, value in kinds.INCOMPLETE_WARNINGS.items()} == pinned["incomplete_warnings"]


def test_kind_is_immutable():
    with pytest.raises(AttributeError):
        kinds.KINDS["mac"].name = "other"


def test_requested_and_explicit_match_the_pinned_outputs():
    assert len(PINS["requested"]) == 2 * len([case for case in PINS["requested"] if not case["every"]])
    accepted = refused = 0
    for case in PINS["requested"]:
        try:
            value = kinds.requested(case["arguments"], every=case["every"])
        except PlanArgumentError as error:
            value = refusal(error)
            refused += 1
        else:
            accepted += 1
        assert value == case["requested"], case
        if "explicit" in case:
            assert sorted(kinds.explicit(case["arguments"])) == case["explicit"], case
    assert accepted > 20 and refused >= 4  # the main branch and the refusals are both pinned


def test_requested_default_alias_expands_to_the_default_kinds():
    assert kinds.requested({"kinds": ["default", "lag"]}) == [
        name for name in kinds.KINDS if name in {*kinds.DEFAULT_KINDS, "lag"}]


def test_unknown_kind_is_refused_with_the_pinned_hint():
    with pytest.raises(PlanArgumentError) as caught:
        kinds.requested({"kinds": ["interface", "bogus"]})
    assert caught.value.field == "kinds"
    assert caught.value.hint == "Unknown snapshot kind bogus; use %s or default" % ", ".join(PINS["kinds"]["names"])


def test_window_matches_the_pinned_bounds_and_refusals():
    ok = bad = 0
    for case in PINS["window"]:
        try:
            value = list(kinds.window(case["arguments"], PINS["now"], parse_utc=parse_utc, utc_text=utc_text,
                                      latest=case["latest"]))
            ok += 1
        except PlanArgumentError as error:
            value = refusal(error)
            bad += 1
        assert value == case["result"], case
    assert ok >= 8 and bad >= 8


def test_step_identifiers():
    for kind, serial, expected in PINS["step_ids"]:
        assert kinds.step_id(kind, serial) == expected
    for value, expected in PINS["parse_step_id"]:
        assert list(kinds.parse_step_id(value)) == expected


def test_topology_steps():
    for kind, table, serial, expected in PINS["table_step"]:
        assert kinds.table_step(kind, table, serial) == expected
    for kind, profile, query, expected in PINS["ssh_step"]:
        assert kinds.ssh_step(kind, profile, query) == expected


def test_row_value_and_sort_key():
    for row, name, expected in PINS["row_value"]:
        assert kinds.row_value(row, name, ("vrf", "vdom")) == expected, (row, name)
    # The core knows no label of a family: without the family's fields the VDOM is not a scope.
    assert kinds.row_value({"vdom": "root"}, "scope") == "default"
    assert kinds.row_value({"vrf": "mgmt", "vdom": "root"}, "scope") == "mgmt"
    assert kinds.row_value({"vdom": "root"}, "scope", ("vrf", "vdom")) == "root"
    for values, expected in PINS["sort_key"]:
        assert [list(item) for item in kinds.sort_key(tuple(values))] == expected


@pytest.mark.parametrize("case", PINS["rows"], ids=lambda case: case["kind"])
def test_keys_and_comparison_of_every_kind(case):
    kind = kinds.KINDS[case["kind"]]
    found = kinds.keyed(kind, case["keyed_input"])
    assert [[list(key), {"values": entry["values"],
                         "members": sorted(map(list, entry["members"]), key=str),
                         "variants": entry["variants"]}] for key, entry in found.items()] == case["keyed"]
    assert [[list(key), kinds.comparable(kind, entry)] for key, entry in found.items()] == case["comparable"]
    assert [[list(key), kinds.public_key(kind, key)] for key in found] == case["public_key"]
    assert list(kinds.compared(kind)) == case["compared"]
    assert list(kinds.required(kind)) == case["required"]


def test_redacted_keys_detects_a_changed_key_or_a_changed_row_count():
    flags = set()
    for case in PINS["redacted_keys"]:
        value = kinds.redacted_keys(kinds.KINDS[case["kind"]], case["before"], case["after"])
        assert value is case["result"], case
        flags.add(value)
    assert flags == {True, False}


def test_unmeasured_by_source_uses_the_table_of_the_caller():
    table = {tuple(key): frozenset(value) for key, value in PINS["source_unmeasured_full"]}
    seen = set()
    for case in PINS["unmeasured"]:
        value = kinds.unmeasured_by_source(case["result"], table)
        assert sorted(value) == case["value"], case
        seen.add(tuple(case["value"]))
    assert () in seen and ("management_ip",) in seen and ("lease_seconds", "vlan_id") in seen
    assert kinds.unmeasured_by_source({"profile": "fortinet", "sources": [{"query": "lldp_summary"}]}, {}) == frozenset()


def imported_modules(source):
    """Every module an import statement of the source names (absolute names; a relative import is kept with its dots)."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            found.append(module)
            found.extend(f"{module}.{alias.name}" for alias in node.names)
    return found


def test_module_imports_no_role_and_no_plugin():
    names = imported_modules(Path(kinds.__file__).read_text(encoding="utf-8"))
    assert ".tools" in names  # the check does see the one import the module has
    for name in names:
        parts = name.lstrip(".").split(".")
        assert parts[0] not in {"netops_helper", "netops_auditor", "netops_admin", "netops", "plugins"}, name
        assert "plugins" not in parts, name


def test_the_import_check_sees_qualified_and_relative_imports():
    for line in ("from netops_core.plugins.ft.read import history", "import netops_helper.engine",
                 "from .plugins import ft", "from . import plugins", "from netops import __version__"):
        names = imported_modules(line)
        assert any({part for part in name.lstrip(".").split(".")} & {"plugins", "netops_helper", "netops"}
                   for name in names), line
