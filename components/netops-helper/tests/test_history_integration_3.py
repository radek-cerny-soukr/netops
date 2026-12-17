"""The history of the role after the rewiring of `changes` and `store` onto the Fortinet plugin.

The pins are the outputs of the 1.0.23 role functions (`changes._data_scope`, `changes.comparable`, `changes._units`,
`store._check_sources`, `store.admit`) stored once by the Core tests (`netops-core/tests/data/ft_history_pins_1_0_23.json`).
They are replayed through the names of the role: the plugin and the Core run for real; only what the role itself
holds (the scope of the target, the stored units, the capture plan of the kinds) is supplied. The spy only records
which capability was asked for, the call goes through.
"""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_helper import plugin_host
from netops_helper.history import capture, changes, kinds, store

PINS = json.loads((Path(__file__).parents[2] / "netops-core" / "tests" / "data"
                   / "ft_history_pins_1_0_23.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def fresh_host():
    plugin_host.host.cache_clear()
    yield
    plugin_host.host.cache_clear()


@pytest.fixture
def asked(monkeypatch):
    """The capabilities that the role asks the plugin for (the call itself is not replaced). The first call of a
    process also builds the host, which reads further capabilities: a name is asserted with `in`."""
    names = []
    real = plugin_host.plugin_call

    def spy(name, platform, request=None, **context):
        names.append(name)
        return real(name, platform, request, **context)
    monkeypatch.setattr(plugin_host, "plugin_call", spy)
    return names


def ids(cases):
    return [case["name"] for case in cases]


@pytest.mark.parametrize("case", PINS["data_scope"])
def test_the_data_scope_of_the_role_is_the_pinned_one(case, asked):
    current = changes._data_scope(SimpleNamespace(read_inventory=case["inventory"]))
    assert current(case["source"]) == case["expected"]
    assert "history.data_scope" in asked


@pytest.mark.parametrize("case", PINS["comparable"], ids=ids(PINS["comparable"]))
def test_the_comparability_of_two_snapshots_is_the_pinned_one(case, asked):
    assert changes.comparable(case["one"], case["two"]) is case["expected"]
    assert "history.comparable" in asked


@pytest.mark.parametrize("case", PINS["check_sources"], ids=ids(PINS["check_sources"]))
def test_the_stored_source_list_is_the_pinned_one_or_the_refusal_of_the_role(case, asked):
    expected, value = case["expected"], case["value"]
    if case["name"] == "param_key_int":  # JSON turns the integer key of the pinned input into a string
        value = [{**value[0], "parameters": {1: "a"}}]
    if "error" in expected:
        with pytest.raises(ValueError) as refused:
            store._check_sources(value)
        assert str(refused.value) == expected["error"]
    else:
        assert store._check_sources(value) == expected["returned"]
    assert "history.check_sources" in asked


@pytest.mark.parametrize("case", PINS["units"]["cases"], ids=ids(PINS["units"]["cases"]))
def test_the_units_of_a_window_are_the_pinned_ones(case, monkeypatch, asked):
    assert list(kinds.DEFAULT_KINDS) == PINS["units"]["default_kinds"]
    assert list(kinds.KINDS) == PINS["units"]["kind_order"]
    scope = SimpleNamespace(read_inventory=case["enrolled_inventory"])
    monkeypatch.setattr(capture, "_scope", lambda auth, platform: scope)
    monkeypatch.setattr(kinds, "units", lambda given, arguments, **_: (
        [tuple(item) for item in case["requested"]] if given is scope and arguments == {"kinds": sorted(case["explicit"])}
        else pytest.fail("the role asked for other kinds than the explicit ones")))
    monkeypatch.setattr(store, "units", lambda auth, platform: [
        SimpleNamespace(kind=kind, managed_switch=serial) for kind, serial in case["stored"]])
    steps = {kinds.step_id(kind, serial): {} for kind, serial in case["authorized"]}
    evaluated, listed = changes._units(object(), case["platform"], case["wanted"], steps, frozenset(case["explicit"]))
    assert [list(item) for item in evaluated] == case["expected"][0]
    assert [[list(unit), reason] for unit, reason in listed] == case["expected"][1]
    assert "history.window_units" in asked


def test_the_role_holds_none_of_the_rules_it_has_moved():
    assert not hasattr(store, "SOURCE_KEYS") and not hasattr(store, "SOURCE_OPTIONAL_KEYS")
    assert not hasattr(changes, "_sources")


@pytest.mark.parametrize("case", PINS["admit"], ids=ids(PINS["admit"]))
def test_saved_source_admission(case, asked):
    from test_history_store import auth, STEP
    source = case["source"]
    target = auth(read_inventory=case["inventory"], fortios_output_standard_verified=case["verified"])
    record = dict(step=STEP, rows=[], status="ok", source_scope=[source])
    current = None if case["fn"] == "none-fn" else (
        (lambda item: source.get("data_scope")) if case["fn"] == "proof" else (lambda item: case["fn"]))
    if case["outcome"] == "ok":
        store.admit(record, target, {STEP["id"]: STEP}, current)
    else:
        with pytest.raises(store.StoreError) as refusal:
            store.admit(record, target, {STEP["id"]: STEP}, current)
        assert refusal.value.reason == case["outcome"]
    assert "history.check_output_scope" in asked


@pytest.mark.parametrize("valid", [False, True])
def test_rest_sources_require_a_proven_root(valid, asked):
    from netops_helper import sources
    from netops_helper.auth import EgressPolicy
    from test_history_store import auth

    target = auth(egress=EgressPolicy(tcp_ports=(22, 443)), fortios_rest_token="x"*32,
                  fortios_rest_certificate_sha256="a"*64)
    step = {"id": "clients", "tool": "wifi_clients", "arguments": {}}
    expected = sources.step_sources(sources.scope_for(target), step["tool"], step["arguments"])
    assert [s["query"] for s in expected] == ["client", "managed_ap", "device_identity"]
    supplied = [dict(s, data_scope={"vdom": "root", "data_scope": "vdom"}) for s in expected]
    record = dict(step=step, rows=[], status="ok", source_scope=supplied)
    if valid:
        store.admit(record, target, {"clients": step})
        assert asked.count("history.check_rest_source") == len(supplied)
    else:
        supplied[0].pop("data_scope")
        with pytest.raises(store.StoreError) as error:
            store.admit(record, target, {"clients": step})
        assert error.value.reason == "policy_scope"
        assert "history.check_rest_source" in asked


@pytest.mark.parametrize("membership", [False, True])
def test_membership_is_required_for_multi_vdom_lldp(membership, asked):
    from netops_helper import sources
    from test_history_store import auth

    target = auth(enabled_queries=("lldp_summary", "interface_vlan_ids"),
                  read_inventory={"diagnostic_vdoms": ["blue"]})
    step = {"id": "lldp", "tool": "switch_read", "arguments": {"table": "lldp_neighbor"}}
    main = sources.source("fortinet", "lldp_summary")
    extra = sources.source("fortinet", "interface_vlan_ids", required=False)
    plan = {"lldp": dict(step, sources=[main, extra])}
    supplied = [dict(main, data_scope={"vdom_mode": "multiple", "vdom": "blue", "data_scope": "vdom"})]
    record = dict(step=step, rows=[], status="ok", source_scope=supplied)

    def proof(item):
        return item["data_scope"]

    if membership:
        supplied.append(dict(extra, data_scope={"vdom_mode": "multiple", "vdom": "blue", "data_scope": "all_vdoms",
                                              "projection": "interface_membership"}))
        store.admit(record, target, plan, proof)
    else:
        with pytest.raises(store.StoreError) as error:
            store.admit(record, target, plan, proof)
        assert error.value.reason == "policy_scope"
    assert "history.check_output_scope" in asked
