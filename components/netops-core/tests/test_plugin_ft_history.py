"""P/ft history: output scope of a stored source, comparability of two snapshots, units of a window, stored sources.

Expectations are pinned from the 1.0.23 helper (`data/ft_history_pins_1_0_23.json`: inputs and the answers of
`changes._data_scope`, `changes.comparable`, `changes._units`, `store._check_sources` and of `store.admit` on the
same inputs); nothing imports the helper. The membership answers below come from the helper's `fortios_vdom`.
"""

import importlib
import json
from pathlib import Path

import pytest

ft = importlib.import_module("netops_core.plugins.ft.read.history")
PINS = json.loads((Path(__file__).parent / "data" / "ft_history_pins_1_0_23.json").read_text())


def _ids(cases):
    return [case["name"] for case in cases]


@pytest.mark.parametrize("case", PINS["data_scope"])
def test_data_scope_pinned(case):
    current = ft.data_scope(case["inventory"])
    assert current(case["source"]) == case["expected"]


def test_data_scope_enrolled_vdom_is_decided_now():
    blue = {"vdom_mode": "multiple", "vdom": "blue", "data_scope": "vdom"}
    assert ft.data_scope({"diagnostic_vdoms": ("blue",)})({"data_scope": blue}) == blue
    assert ft.data_scope({"diagnostic_vdoms": ()})({"data_scope": blue}) is None


@pytest.mark.parametrize("case", PINS["comparable"], ids=_ids(PINS["comparable"]))
def test_comparable_pinned(case):
    assert ft.comparable(case["one"], case["two"]) is case["expected"]


@pytest.mark.parametrize("case", PINS["units"]["cases"], ids=_ids(PINS["units"]["cases"]))
def test_units_pinned(case):
    enrolled = set(case["enrolled_inventory"].get("managed_switches", ())) if case["platform"] == "fortinet" else set()
    evaluated, listed = ft.window_units(
        authorized={tuple(item) for item in case["authorized"]}, explicit=frozenset(case["explicit"]),
        wanted=case["wanted"], default_kinds=PINS["units"]["default_kinds"], kind_order=PINS["units"]["kind_order"],
        requested=[tuple(item) for item in case["requested"]], stored=[tuple(item) for item in case["stored"]],
        enrolled_switches=enrolled)
    assert [list(item) for item in evaluated] == case["expected"][0]
    assert [[list(unit), reason] for unit, reason in listed] == case["expected"][1]


@pytest.mark.parametrize("case", PINS["check_sources"], ids=_ids(PINS["check_sources"]))
def test_check_sources_pinned(case):
    expected, value = case["expected"], case["value"]
    if case["name"] == "param_key_int":  # JSON turns the integer key of the pinned input into a string
        value = [{**value[0], "parameters": {1: "a"}}]
    if "error" in expected:
        with pytest.raises(ValueError) as refused:
            ft.check_sources(value)
        assert str(refused.value) == expected["error"]
    else:
        assert ft.check_sources(value) == expected["returned"]


@pytest.mark.parametrize("case", PINS["admit"], ids=_ids(PINS["admit"]))
def test_output_scope_agrees_with_the_helper_admission(case):
    """The helper admitted (`ok`) or refused (`policy_scope`) a stored FortiOS source on these inputs."""
    source = case["source"]
    current = None if case["fn"] == "none-fn" else (
        (lambda item: source.get("data_scope")) if case["fn"] == "proof" else (lambda item: case["fn"]))
    arguments = dict(standard_verified=case["verified"], current_scope=current,
                     read_inventory=case["inventory"])
    if case["outcome"] == "ok":
        assert ft.check_output_scope(source, source, **arguments) is False
    else:
        with pytest.raises(ValueError, match="^FortiOS output scope (is absent|changed)$"):
            ft.check_output_scope(source, source, **arguments)


@pytest.mark.parametrize("scope, message", [
    (None, "FortiOS output scope is absent"), ({}, "FortiOS output scope is absent"),
    ({"vdom_mode": "disable", "vdom": "root", "data_scope": "vdom"}, "FortiOS output scope changed")])
def test_output_scope_texts(scope, message):
    source = {"profile": "fortinet", "query": "managed_switch_mac", "parameters": {}, "data_scope": scope}
    with pytest.raises(ValueError) as refused:
        ft.check_output_scope(source, source, standard_verified=True, current_scope=lambda item: scope,
                              read_inventory={})
    assert str(refused.value) == message


def test_output_scope_asks_for_the_membership_read_of_multi_vdom_reads():
    proof = {"vdom_mode": "multiple", "vdom": "blue", "data_scope": "vdom"}
    arguments = dict(standard_verified=True, current_scope=lambda item: proof,
                     read_inventory={"diagnostic_vdoms": ["blue"]})
    for query, wanted in (("lldp_summary", True), ("system_interfaces", True), ("managed_switch_mac", False)):
        source = {"profile": "fortinet", "query": query, "parameters": {}, "data_scope": proof}
        assert ft.check_output_scope(source, source, **arguments) is wanted
    membership = {"profile": "fortinet", "query": "interface_vlan_ids", "parameters": {},
                  "data_scope": {"vdom_mode": "multiple", "vdom": "blue", "data_scope": "all_vdoms",
                                 "projection": "interface_membership"}}
    assert ft.check_output_scope(membership, membership, standard_verified=True,
                                 current_scope=lambda item: membership["data_scope"],
                                 read_inventory={"diagnostic_vdoms": ["blue"]}) is False


def test_rest_source_needs_the_credential_and_the_root_vdom_scope():
    proven = {"transport": "https", "data_scope": {"vdom": "root", "data_scope": "vdom"}}
    ft.check_rest_source(proven, True)
    for supplied, enrolled in ((proven, False), ({"transport": "https"}, True),
                               ({"data_scope": {"vdom": "root", "data_scope": "device"}}, True)):
        with pytest.raises(ValueError) as refused:
            ft.check_rest_source(supplied, enrolled)
        assert str(refused.value) == "FortiOS REST scope is not proven"


def test_current_scope_uses_the_planned_item():
    proof = {"vdom_mode": "disable", "vdom": "root", "data_scope": "device"}
    source = {"query": "system_status", "data_scope": proof}
    item = {"query": "system_status", "parameters": {}}
    seen = []

    def current_scope(planned):
        seen.append(planned)
        return dict(proof)

    assert ft.check_output_scope(source, item, standard_verified=True, current_scope=current_scope,
                                 read_inventory={}) is False
    assert len(seen) == 1 and seen[0] is item
