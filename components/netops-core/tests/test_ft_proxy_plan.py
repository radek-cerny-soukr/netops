"""FortiOS proxy planning: the pinned results of the original role code for the same stubbed inputs.

`fixtures/ft_proxy_plan.json` holds the output of Helper 1.0.23 (`Proxy._overview_cost`, `_planned_rest_token`,
`_planned_target`, `_target_scope_payload`) for every case of `ft_proxy_plan_cases`; nothing is recomputed here.
"""
import json
from pathlib import Path

import pytest

import ft_proxy_plan_cases as cases
from netops_core import api
from netops_core.plugins.ft.read import proxy_plan

PINNED = json.loads((Path(__file__).parent / "fixtures/ft_proxy_plan.json").read_text(encoding="utf-8"))


def pinned(result):
    return json.loads(json.dumps(result))


def ids(group):
    return [case["name"] for case in group]


@pytest.mark.parametrize("case", cases.OVERVIEW_CASES, ids=ids(cases.OVERVIEW_CASES))
def test_overview_cost(case):
    assert pinned(cases.run_overview(case)) == PINNED["overview"][case["name"]]


@pytest.mark.parametrize("case", cases.TOKEN_CASES, ids=ids(cases.TOKEN_CASES))
def test_planned_rest_token(case):
    assert pinned(cases.run_token(case)) == PINNED["token"][case["name"]]


@pytest.mark.parametrize("case", cases.PAYLOAD_CASES, ids=ids(cases.PAYLOAD_CASES))
def test_target_scope_payload(case):
    assert pinned(cases.run_payload(case)) == PINNED["payload"][case["name"]]


@pytest.mark.parametrize("case", cases.TARGET_CASES, ids=ids(cases.TARGET_CASES))
def test_planned_target(case):
    assert pinned(cases.run_target(case)) == PINNED["target"][case["name"]]


@pytest.mark.parametrize("case", cases.SELECTOR_CASES, ids=ids(cases.SELECTOR_CASES))
def test_wifi_endpoint(case):
    assert proxy_plan.wifi_endpoint(case["kind"], case["value"]) == PINNED["selector"][case["name"]]


def test_the_legacy_ssh_flag_of_the_payload_is_the_one_of_the_enrolled_entry():
    legacy = pinned(cases.run_payload(next(case for case in cases.PAYLOAD_CASES if case["name"] == "legacy-ssh-entry")))
    assert legacy["value"]["legacy_ssh"] is True
    assert PINNED["payload"]["plain"]["value"]["legacy_ssh"] is False


def test_a_refusal_class_of_the_role_that_is_no_value_error_still_means_policy_scope():
    assert not issubclass(cases.RoleRefusal, (ValueError, KeyError, TypeError, api.PolicyScopeError))
    refused = [case for case in cases.TARGET_CASES if case.get("refuse")]
    assert refused
    for case in refused:
        assert pinned(cases.run_target(case)) == PINNED["target"][case["name"]]
    assert any(item["steps"] and item["steps"][-1]["reason"] == "policy_scope"
               for item in (pinned(cases.run_target(case))["item"] for case in refused))


def test_pinned_cases_are_complete_and_cover_the_main_branches():
    for group, name in ((cases.OVERVIEW_CASES, "overview"), (cases.TOKEN_CASES, "token"),
                        (cases.PAYLOAD_CASES, "payload"), (cases.TARGET_CASES, "target"),
                        (cases.SELECTOR_CASES, "selector")):
        assert sorted(PINNED[name]) == sorted(ids(group))
    assert sum("value" in result for result in PINNED["overview"].values()) >= 8
    assert sum(bool(result["value"][0]) for result in PINNED["target"].values() if "value" in result) >= 8
    assert {result.get("error") for result in PINNED["overview"].values()} >= {"policy_scope", "rest_unavailable"}


@pytest.mark.parametrize("tool,credential,expected", [
    ("wifi_clients", "rest", True), ("wifi_triage", "rest", True), ("fortiswitch_overview", "rest", True),
    ("ssh_read", "rest", False), ("wifi_rogue", None, False), ("firewall_policy_hits", "", False),
    ("wifi_rogue", "rest", True), ("firewall_policy_hits", "rest", True), ("wifi_aps_live", "rest", True),
    ("wifi_aps_live", None, False), ("fortiswitch_overview", None, False), ("triage_vpn", "rest", False),
])
def test_tool_rest_token_wanted(tool, credential, expected):
    section = cases.Section(fortios_rest_credential=credential)
    assert proxy_plan.tool_rest_token_wanted(tool, section) is expected


@pytest.mark.parametrize("platform,credential,wifi,expected", [
    ("fortinet", "rest", True, True), ("fortinet", None, True, False),
    ("fortinet", "rest", False, False), ("cisco_xe", "rest", True, False),
])
def test_locate_rest_token_wanted(platform, credential, wifi, expected):
    section = cases.Section(fortios_rest_credential=credential)
    assert proxy_plan.locate_rest_token_wanted(platform, section, wifi) is expected


def test_the_rest_token_is_checked_and_its_value_withheld():
    assert proxy_plan.check_rest_token(cases.TOKEN, checked_token=cases.wifi_rest.checked_token) == cases.TOKEN
    with pytest.raises(proxy_plan.RestTokenInvalid) as raised:
        proxy_plan.check_rest_token("bad token!", checked_token=cases.wifi_rest.checked_token)
    assert "bad token" not in repr(raised.value) and "bad token" not in str(raised.value)
    assert raised.value.hint.startswith("Replace the referenced api-token credential")
    assert raised.value.__cause__ is None and raised.value.__suppress_context__


@pytest.mark.parametrize("tool,recipe,expected", [
    ("fortios_diagnostics", "log_event", True), ("fortios_diagnostics", "arp", False),
    ("ssh_read", "log_event", False),
])
def test_log_recipe_request(tool, recipe, expected):
    assert proxy_plan.log_recipe_request(tool, recipe, is_log_recipe=lambda r: r == "log_event") is expected
