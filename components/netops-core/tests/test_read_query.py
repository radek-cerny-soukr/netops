"""Contracts for shared declarations and planned reads."""

from dataclasses import FrozenInstanceError
from types import SimpleNamespace

import pytest

from netops_core.read import sources
from netops_core.read.query import (
    INTERFACE, NO_SLOTS, Query, SequenceQuery, Slot, compose, is_private_table_query,
    proxy_read_tables, slot_contract,
)


def test_sequence_freezes_inputs_and_preserves_flags():
    slots = {"address": Slot("addresses", "address", lookup_only=True)}
    commands = ["first", "second"]
    names = {"address"}
    query = SequenceQuery("display", slots, "description", optional_slots=names, filter_slots=names,
                          commands=commands, visibility="facts", empty_allowed=True)
    slots.clear()
    commands.clear()
    names.clear()
    assert query.commands == ("first", "second")
    assert query.empty_allowed and query.visibility == "facts"
    assert query.filter_slots == query.optional_slots == frozenset({"address"})
    assert query.slots["address"].lookup_only
    assert slot_contract(query) == {"address": {"inventory": "addresses", "kind": "address", "optional": True}}
    with pytest.raises(TypeError):
        query.slots["other"] = None
    with pytest.raises(FrozenInstanceError):
        query.command = "other"


def test_proxy_exclusions_and_private_candidates():
    query = Query("detail", INTERFACE, "")
    candidates = {"a": {"private": query}}
    assert is_private_table_query("a", "private", candidates)
    assert not is_private_table_query("b", "private", candidates)
    catalog = {"a": {"detail": query, "fixed": query, "list": Query("list", NO_SLOTS, "")},
               "b": {"fixed": query}}
    names, slots = proxy_read_tables(catalog, frozenset({("a", "fixed")}))
    assert names == {"a": {"detail", "list"}, "b": {"fixed"}}
    contract = {"interface": {"inventory": "interfaces", "kind": "interface"}}
    assert slots == {"a": {"detail": contract}, "b": {"fixed": contract}}


def test_compose_keeps_order_and_adapter_lookup():
    class Hidden(dict):
        def __missing__(self, key):
            if key == "alias":
                return self["base"]
            raise KeyError(key)

    query = Query("status", NO_SLOTS, "")
    base = {"a": {"base": query}, "b": {}}
    options = dict(catalog=base, approved={"a": "one", "b": "two"},
                   reserved={"a": frozenset({"alias"})}, wrappers={"a": Hidden})
    result = compose({"b": {"new": query}, "a": {"extra": query}}, **options)
    assert list(result) == ["a", "b"]
    assert list(result["a"]) == ["base", "extra"]
    assert result["a"]["alias"] is query
    assert "extra" not in base["a"]
    with pytest.raises(TypeError):
        result["b"]["extra"] = query
    with pytest.raises(TypeError):
        result["a"] = {}
    for key in ("base", "alias"):
        with pytest.raises(ValueError, match="duplicate"):
            compose({"a": {key: query}}, **options)
    with pytest.raises(ValueError, match="unapproved"):
        compose({"other": {}}, **options)
    with pytest.raises(ValueError, match="invalid"):
        compose({"a": {"bad": None}}, **options)


def test_source_selection_and_session():
    result = []
    params = {"interface": "one"}
    for name in (None, "disabled", "detail"):
        sources.add_source(result, "a", {"detail"}, name, params, required=False, optional_query=True)
    params.clear()
    assert result == [{"profile": "a", "query": "detail", "parameters": {"interface": "one"},
                       "transport": "ssh", "required": False}]
    options = dict(switch_sources=sources.switch_sources, rest_clients="clients", rest_profile="a",
                   rest_queries=("first", "second"))
    args = {"platform": "a", "query": "detail", "parameters": {"interface": "one"}}
    assert sources.step_sources(None, "ssh_read", args, **options) == [{**result[0], "required": True}]
    assert sources.session_scope(result[0]) == {k: v for k, v in result[0].items() if k != "required"}
    assert sources.step_sources(None, "clients", {"target": "one"}, **options) == [
        sources.source("a", name, transport="https") for name in ("first", "second")]
    with pytest.raises(ValueError, match="unsupported"):
        sources.step_sources(None, "clients", {"extra": True}, **options)
    assert sources.identity_query("a", {"a"}, {"a": "id"}) == "id"
    assert sources.identity_query("b", {"a"}, {"b": "id"}) is None


def test_switch_request_and_selectors():
    scope = SimpleNamespace(platform="a", device_types=("switch",), enabled_queries={"detail"})
    args = {"table": "ports", "interface": "one", "vrf": "blue"}

    def request(*pos, **kw):
        assert pos == ("a", "ports", None, None, None, ("switch",), "one", None)
        assert kw == dict(vr=None, vrf="blue", address_family=None, enabled_queries={"detail"})
        return "detail", {"interface": pos[6]}, None

    def selectors(scope, args, query, parameters):
        return [sources.source(scope.platform, query, parameters)]

    assert sources.switch_sources(scope, args, request=request, selectors=selectors) == [
        sources.source("a", "detail", {"interface": "one"})]


def test_command_count_validates_before_charging():
    def render(profile, query, parameters, inventory):
        return query, inventory[query]

    policy = SimpleNamespace(is_read_sequence=lambda profile, query: query == "sequence",
                             render_read_query=render, render_read_sequence=render)
    inventory = {"single": ("one",), "sequence": ("one", "two")}
    item = sources.source("a", "single")
    assert sources.commands(item, inventory, policy=policy) == 1
    assert sources.commands(item, inventory, policy=policy, single_cost=lambda p, q: 6) == 6
    assert sources.commands(sources.source("a", "sequence"), inventory, policy=policy) == 2
    with pytest.raises(KeyError):
        sources.commands(item, {}, policy=policy)
