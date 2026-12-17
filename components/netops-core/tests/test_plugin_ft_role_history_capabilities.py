"""The Fortinet history and topology rules that the Helper asks for through its plugin host."""

from contextlib import nullcontext

import pytest

from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.plugins.ft.read import history
from netops_core.registry import Registry

FUNCTIONS = ("step", "topology_plan", "unavailable", "expected_disk_scope", "output_scope", "result_reason",
             "data_scope", "comparable", "window_units", "check_sources", "check_rest_source", "check_output_scope")
VALUES = ("SOURCE_UNMEASURED", "LINK_KINDS", "REDUNDANCY_READ", "FORTI_REASONS")


def call(name, request=None):
    resources = PluginResources("edge", services=None)
    with Registry(Role.HELPER).pin(Operation(Role.HELPER, "fortios", name), nullcontext(resources)) as invoke:
        return invoke(request)


@pytest.mark.parametrize("name", VALUES)
def test_the_helper_reads_the_data_of_the_history_itself(name):
    assert call("history." + name) is getattr(history, name)


@pytest.mark.parametrize("name", FUNCTIONS)
def test_the_helper_selects_every_function_of_the_history_it_calls(name):
    operations = {operation.name for operation in Registry(Role.HELPER).operations if operation.os == "fortios"}
    assert "history." + name in operations


def test_a_step_is_built_from_the_keywords_of_the_role():
    from netops_core.history_kinds import KINDS

    assert call("history.step", dict(kind=KINDS["mac"], managed_switch="S108E")) == history.step(
        KINDS["mac"], "S108E")
    assert call("history.result_reason", dict(result={"status": "unsupported"}, reasons=())) == "source_limit"


def test_the_stored_source_rules_are_called_with_the_keywords_of_the_role():
    assert call("history.check_sources", dict(source_scope=[{"profile": "fortinet", "query": "q", "parameters": {}}])) == [
        {"profile": "fortinet", "query": "q", "parameters": {}}]
    current = call("history.data_scope", dict(read_inventory={"diagnostic_vdoms": ["blue"]}))
    assert current({}) is None
    one = {"step": {}, "rows": [], "source_scope": []}
    assert call("history.comparable", dict(one=one, two=one)) is True
    with pytest.raises(ValueError, match="^FortiOS REST scope is not proven$"):
        call("history.check_rest_source", dict(supplied={}, https_enrolled=True))
    assert call("history.window_units", dict(
        authorized={("mac", None)}, explicit=frozenset(), wanted=["mac"], default_kinds=["mac"], kind_order=["mac"],
        requested=[], stored=[], enrolled_switches=set())) == ([("mac", None)], [])


MOVED = (("fortios", "fortios_vdom"), ("fortios", "switch_mclag"), ("fortios", "fortios_bgp_paths"),
         ("fortiadc", "triage_slb"))


# Definitions of the 1.0.23 role modules, excluding imported helpers.
EXPORTS = {
    "fortios_vdom": (
        "ADVICE DATA_SCOPES GLOBAL_CONTEXT GLOBAL_QUERIES LOGIN_CONTEXT_PROBE MEMBERSHIP_COMMAND "
        "MEMBERSHIP_QUERY MEMBERSHIP_READS MEMBERSHIP_TABLES OWNER_SCOPES OWNER_UNVERIFIED_READS "
        "VDOM_ADMIN_GLOBAL VDOM_ADMIN_REFUSED_QUERIES VDOM_NAME VdomRefused assign context_index contextual "
        "diagnose_refused global_prompt label login_context login_probe_answered login_status memberships "
        "only_session_vdom require scope sessions_in_vdom "
    ).split(),
    "fortios_bgp_paths": (
        "QUERIES summarize "
    ).split(),
    "switch_mclag": (
        "MCLAG_QUERIES not_supported summarize "
    ).split(),
    "triage_slb": (
        "CONTENT_ROUTING_FIELDS CONTENT_ROUTING_PLAN CONTENT_ROUTING_TYPES FAULT_RULES MATCH_CONDITION_FIELDS "
        "MAX_CONTENT_ROUTES MAX_HEALTH_CHECKS MAX_REAL_SERVERS MAX_SCHEDULE_ENTRIES MISSING_REASONS RATE_COST "
        "REQUIRED_STEPS SCHEDULE_MEMBER_FIELDS SCHEDULE_PLAN SCHEDULE_TYPES STATE STATIC_PLAN "
        "TriageParseError content_routing_config evaluate health_check_config parse_config_object parse_dos "
        "parse_key_values parse_slb_load parse_tls_stats parse_vs_overview parse_vs_stat pool_config "
        "pool_runtime_members real_server_address schedule_group_config schedule_pool_config verdict "
        "virtual_server_config "
    ).split(),
}


@pytest.mark.parametrize(("os", "prefix"), MOVED)
def test_every_public_name_of_a_moved_module_is_a_capability_with_the_same_object(os, prefix):
    import importlib
    module = importlib.import_module("netops_core.plugins.ft.read." + prefix)
    names = EXPORTS[prefix]
    assert names
    registry = Registry(Role.HELPER)
    for name in names:
        resources = PluginResources("edge", services=None)
        with registry.pin(Operation(Role.HELPER, os, f"{prefix}.{name}"), nullcontext(resources)) as invoke:
            assert invoke(None) is getattr(module, name), (prefix, name)


@pytest.mark.parametrize("key", ["misspelled", "_private", "annotations"])
def test_public_rejects_unused_services(key):
    from netops_core.plugins.ft.read import bindings
    with pytest.raises(ValueError, match=key):
        list(bindings._public("history", history, **{key: (None, None)}))
