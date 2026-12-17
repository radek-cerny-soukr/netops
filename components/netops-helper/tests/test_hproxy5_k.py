"""The permission and cost units in Core and the Fortinet plugin answer as the Helper proxy did (1.0.23).

The reference results were recorded once from the Helper (`fixtures/k_parity/hproxy5.json`, inputs and results); this
unit test is complemented by a replay through the Helper proxy. The services that stay in the role (the classifier of a probe target, the
FortiADC validator, the FortiLink table services and the dispatcher) are test doubles in `support/hproxy5_cases.py`.
"""
from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import api, tools
from netops_core.plugins.ft.read import costs
from netops_core.read import authorize
from support import hproxy5_cases as cases

PINNED = cases.pinned()
FILES = [(name, index) for name, rows in sorted(PINNED.items()) for index in range(len(rows))]
CORE = Path(authorize.__file__).resolve().parents[1]


def test_every_unit_has_inputs_and_results():
    assert set(PINNED) == set(cases.CASES)
    for name, rows in cases.CASES.items():
        assert [args for args, _ in PINNED[name]] == [tuple(args) for args in rows], name
    assert sum(len(rows) for rows in PINNED.values()) >= 1000


@pytest.mark.parametrize("name,index", FILES)
def test_unit_matches_the_pinned_result(name, index):
    args, expected = PINNED[name][index]
    assert cases.call_k(name, args) == expected


def test_the_pins_cover_the_accepted_branch_and_each_kind_of_refusal():
    """Not only refusals are pinned: every unit has accepted results, and the authorization has each refusal kind."""
    for name, rows in PINNED.items():
        values = [out for _, out in rows if not (isinstance(out, list) and out and out[0] in ("scope", "argument", "error"))]
        assert values, name
    kinds = {out[0] for _, out in PINNED["authorize"]}
    assert {"value", "scope", "argument", "error"} <= kinds
    fields = {out[1].get("field") for _, out in PINNED["authorize"] if out[0] == "scope"}
    assert {"platform", "config_access", "egress", "enabled_queries", "diagnostic_recipes", "addresses",
            "interfaces", "adc_virtual_servers", "schema_paths", "lookup_prefixes", "diagnostic_vdoms"} <= fields
    assert {out[1]["field"] for _, out in PINNED["authorize"] if out[0] == "argument"} >= {"timeout", "interface", "recipe"}
    costs_seen = {out[1] for _, out in PINNED["rate_cost"] if out[0] == "value"}
    assert {1, 2, 4, 5, 6, 7, 8, 21} <= costs_seen
    assert any(out[1] > 1 for _, out in PINNED["switch_cost"] if out[0] == "value")
    assert any(out[0] == "error" for _, out in PINNED["switch_cost"])


def test_scope_refusal_carries_the_field_and_is_a_core_policy_error():
    with pytest.raises(authorize.ScopeRefused) as caught:
        authorize.refuse("egress")
    assert caught.value.data == {"field": "egress"}
    assert isinstance(caught.value, api.PolicyScopeError) and isinstance(caught.value, ValueError)
    authorize.require(True, "egress")
    with pytest.raises(authorize.ScopeRefused) as caught:
        authorize.require(False, "platform")
    assert caught.value.data == {"field": "platform"}
    assert authorize.ScopeRefused().data is None


def test_recipe_limits_refuse_with_the_plan_argument_error_of_core():
    with pytest.raises(tools.PlanArgumentError) as caught:
        costs.recipe_limits({"recipe": "ping", "count": 11}, (("count", 3, 1, 10),))
    assert (caught.value.field, caught.value.hint) == ("count", "count is a whole number from 1 to 10 for recipe ping")
    with pytest.raises(tools.PlanArgumentError) as caught:
        costs.recipe_limits({"recipe": "ping", "count": 4}, (("count", 3, 3, 3),))
    assert caught.value.hint == "count is 3 for recipe ping"


def test_the_default_cost_is_the_reserved_reads_of_the_tool_and_the_surcharge_of_its_family():
    assert authorize.default_cost("wifi_triage", {"wifi_triage": 7}) == 7
    assert authorize.default_cost("wifi_triage", {"wifi_triage": 7}, 8) == 15
    assert authorize.default_cost("ssh_read", {}) == 1
    assert authorize.default_cost("ssh_read", {}, 2) == 3
    assert authorize.default_cost("triage_slb", {"triage_slb": 21}) == 21


def test_the_rest_surcharge_belongs_to_wifi_triage_with_a_token_only():
    assert costs.rest_surcharge("wifi_triage", "token") == 8
    assert costs.rest_surcharge("wifi_triage", None) == 0
    assert costs.rest_surcharge("wifi_triage", "") == 0
    assert costs.rest_surcharge("ssh_read", "token") == 0
    assert authorize.default_cost("wifi_triage", {"wifi_triage": 7}, costs.rest_surcharge("wifi_triage", "token")) == 15


def test_switch_read_cost_tells_an_explicit_price_from_leaving_it_to_the_role():
    section = SimpleNamespace(read_inventory={})
    kwargs = dict(managed_readers={}, managed_costs={}, managed_sources=lambda *a: [], lease_selectors=lambda *a: ())
    # the FortiGate prices these tables itself (1 is a price, not "ask the role")
    assert costs.switch_read_cost("fortinet", "interface_errors", {}, section, **kwargs) == 1
    assert costs.switch_read_cost("fortinet", "port_vlan", {}, section, **kwargs) == 2
    assert costs.switch_read_cost("fortinet", "dhcp_binding", {}, section, **kwargs) == 0
    # any other table or profile is the role's to price
    assert costs.switch_read_cost("fortinet", "mac_entry", {}, section, **kwargs) is None
    assert costs.switch_read_cost("cisco_ios", "interface_errors", {}, section, **kwargs) is None
    assert costs.switch_read_cost("cisco_ios", "port_vlan", {}, section, **kwargs) is None


def _imports(path):
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add(("." * node.level) + (node.module or ""))
    return found


def test_the_new_modules_import_no_role_and_core_no_plugin():
    for path in (Path(authorize.__file__), Path(costs.__file__)):
        for name in _imports(path):
            assert not name.startswith(("netops_helper", "netops_auditor", "netops_admin", "netops_gateway", "netops.")), (path, name)
    assert not any(name.startswith(("netops_core.plugins", ".plugins")) for name in _imports(Path(authorize.__file__)))
    assert not any("plugins" in name for name in _imports(Path(authorize.__file__)))


@pytest.mark.parametrize("name", ["rate_cost", "locate_cost", "switch_cost"])
def test_pinned_costs_through_proxy(name, monkeypatch):
    from netops_helper import proxy, tables

    for index, (args, expected) in enumerate(PINNED[name]):
        if name == "rate_cost":
            tool, token, spec, arguments = args
            section = cases.section(spec) if spec is not None else None
        elif name == "locate_cost":
            spec, token = args
            tool, section = "locate_endpoint", cases.section(spec)
            arguments = {"endpoint": "198.51.100.145"}
        else:
            platform, table, options, kind = args
            tool, token = "switch_read", None
            section = cases.section({"platform": platform, "queries": ["system_status"]})
            arguments = {"table": table, **options}
            monkeypatch.setattr(tables, "MANAGED_COSTS", cases._costs(kind))
        actual = cases._result(lambda: proxy.Proxy._rate_cost(tool, token, section, arguments))
        assert actual == expected, (name, index)


def test_pinned_authorization_through_proxy():
    from netops_helper.proxy import Proxy

    for index, ((tool, arguments, spec), expected) in enumerate(PINNED["authorize"]):
        actual = cases._result(lambda: Proxy._authorize_tool(tool, arguments, cases.entry(spec), cases.section(spec)))
        assert actual == expected, index
