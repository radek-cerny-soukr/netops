"""Argument validation of the proxy tools: the common part (K) composed with the Fortinet options (P/ft).

The expectations in `fixtures/argument_checks/expected.json` are pinned: they were taken once from the Helper proxy
1.0.23 over the inputs of `cases.py`, with the invalid as_of refusal updated in 1.0.24. This test never imports the
role. The role-owned facts (alias syntax, typed slots, inventory item checks, the time windows) are small stand-ins
here; the cases keep to inputs on which the stand-ins and the role agree.
"""
import dataclasses
import ipaddress
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace

import pytest

from netops_core import tools
from netops_core.plugins.ft.disclosure import config_fortiadc
from netops_core.plugins.ft.read import fortios_diagnostics as fortios, proxy_tools, slots, tool_options
from netops_core.read import argument_checks as checks, proxy_contract

FIXTURES = Path(__file__).parent / "fixtures" / "argument_checks"
sys.path.insert(0, str(FIXTURES))
from cases import CASES  # noqa: E402

EXPECTED = json.loads((FIXTURES / "expected.json").read_text())
SAFE_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}")
DNS = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
HTTP = re.compile(r"http://([0-9.]{7,15})(?::([1-9][0-9]{0,4}))?((?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,63})+|/)")
ADC_OBJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
# The hint of `interface` belongs to the role (interface_errors of the other families); the Fortinet triage_flow
# refusal of an interface has no hint of its own and uses it.
ROLE_HINTS = {"interface": "interface is one interface name of 1 to 64 letters, digits and _.:/- characters; it selects one port of interface_errors (on Junos an enrolled interface) or filters port_vlan and ip_interface"}
HINTS = {**proxy_contract.compose_tools(frozenset({"targets", "groups", "inventory_groups", "kinds", "limit", "after",
                                                   "timeout_seconds"}), proxy_tools.FAMILY).ARGUMENT_HINTS, **ROLE_HINTS}
SCHEMAS = proxy_contract.compose_tools(frozenset({"targets", "groups", "inventory_groups", "kinds", "limit", "after",
                                                 "timeout_seconds"}), proxy_tools.FAMILY).TOOL_ARGUMENT_SCHEMAS
PLATFORM_MAP = {"fortinet": "fortinet", "fortios": "fortinet", "fortiadc": "fortiadc"}


def _alias(value):
    return isinstance(value, str) and 0 < len(value) <= 128 and not any(ord(c) < 33 or ord(c) == 127 for c in value)


def _slot(value, kind, *, lookup_only=False):
    if kind == "mac_literal" and isinstance(value, str) and SAFE_MAC.fullmatch(value):
        return value
    if kind == "managed_switch_serial" and isinstance(value, str) and slots.SLOT_KIND_PATTERNS[kind].fullmatch(value):
        return value
    raise ValueError(kind)


def _item(category, value):
    if not isinstance(value, str):
        raise ValueError("inventory value must be a string")
    if category == "diagnostic_names" and len(value) <= 253 and DNS.fullmatch(value):
        return value
    if category == "diagnostic_http_endpoints" and len(value) <= 128:
        match = HTTP.fullmatch(value)
        if match is not None:
            host, port = match.groups()[:2]
            try:
                ip = ipaddress.IPv4Address(host)
            except ValueError:
                ip = None
            if (ip is not None and str(ip) == host and not ip.is_multicast and not ip.is_unspecified
                    and int(ip) != 4294967295 and (port is None or (port != "80" and int(port) <= 65535))):
                return value
    if category in ("adc_health_checks",) and slots.SAFE_FORTIADC_OBJECT_VALUE.fullmatch(value):
        return value
    if category in ("adc_vdoms", "adc_virtual_servers") and ADC_OBJECT.fullmatch(value):
        return value
    if category == "interfaces" and proxy_contract.SAFE_INTERFACE_VALUE.fullmatch(value):
        return value
    raise ValueError("invalid inventory item")


SLOT_RULES = proxy_contract.SlotRules(
    validate_slot=_slot, validate_item=_item, patterns=slots.SLOT_KIND_PATTERNS,
    canonicalizers=slots.INTERFACE_CANONICALIZERS, validators=slots.VALIDATORS, refuse=slots.refused)


def _valid(value, kind):
    return proxy_contract.valid_typed_inventory_value(value, kind, SLOT_RULES)


def _read_command(platform, section, include_all, defaults):
    if platform == "fortiadc":
        return config_fortiadc.read_command(section, include_all, defaults)
    if section == "all" and include_all is True and type(defaults) is bool:
        return "show"
    if section == "switch-controller managed-switch" and include_all is False and type(defaults) is bool:
        return "show " + section
    raise ValueError("invalid configuration section")


def _filter_arguments(contains=None, context=0, content_sha256=None, filter_sha256=None):
    if contains is not None and (not isinstance(contains, str) or not 1 <= len(contains) <= 64
                                 or any(not 32 <= ord(char) <= 126 for char in contains)):
        raise ValueError("invalid configuration filter")
    if type(context) is not int or not 0 <= context <= 10 or (contains is None and context):
        raise ValueError("invalid configuration filter context")
    for value in (content_sha256, filter_sha256):
        if value is not None and (not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value)):
            raise ValueError("invalid configuration filter fingerprint")


OPTIONS = tool_options.OptionRules(
    valid=_valid, inventory_item=_item, canonical_interface=slots.canonical_fortios_interface,
    fortiadc_interface=slots.INTERFACE_CANONICALIZERS["fortiadc_interface"],
    probe_target_kind=lambda value: slots.probe_target_kind(value, SLOT_RULES),
    diagnostic_filter_valid=lambda value, recipe: slots.diagnostic_filter_valid(value, recipe, SLOT_RULES),
    validate_speedtest=lambda *args: fortios.Diagnostics.validate_speedtest(
        SimpleNamespace(canonical_interface=slots.canonical_fortios_interface), *args),
    read_command=_read_command, filter_arguments=_filter_arguments)


OTHER_FAMILIES = {"extreme_exos", "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "juniper_junos",
                  "juniper_junos_els", "ruckus_unleashed"}


def _config_branch(tool, arguments):
    # The role takes the platforms of the other families first; config_diff of them has no branch checks.
    if tool == "config_diff" and arguments.get("platform") in OTHER_FAMILIES:
        return
    tool_options.config_branch(tool, arguments, OPTIONS)


def _diff_mode(arguments):
    if (arguments.get("platform") in ("arista_eos", "cisco_nxos", "cisco_ios", "cisco_xe")
            and (arguments.get("base_snapshot"), arguments.get("other_snapshot")) == ("startup", "running")):
        return "startup_running"
    return "snapshots"


RULES = checks.ArgumentRules(
    selection=checks.SelectionRules(valid_alias=_alias, valid_slot=lambda value, kind: _valid_selection(value, kind),
                                    history_window=lambda arguments, now: None,
                                    client_window=lambda arguments, now: None),
    configuration_platforms=frozenset({"fortios", "fortinet", "fortiadc"}),
    catalog_platform=re.compile(r"[a-z0-9_]{0,64}"), valid_alias=_alias, platform_map=PLATFORM_MAP,
    config_branch=_config_branch, config_diff_mode=_diff_mode,
    snapshot_aliases=lambda name, arguments: (name == "base_snapshot" and arguments.get(name) == "baseline"
                                              and arguments.get("platform") != "ruckus_unleashed"),
    family_checks=(lambda tool, arguments: tool_options.validate(tool, arguments, OPTIONS),),
    custom_limit_tools=tool_options.CUSTOM_LIMIT_TOOLS)


def _valid_selection(value, kind):
    try:
        _slot(value, kind)
    except ValueError:
        return False
    return True


def run(tool, arguments):
    try:
        return {"ok": checks.validate_tool_arguments(tool, arguments, SCHEMAS, frozenset(), RULES)}
    except tools.PlanArgumentError as error:
        kind = "RedactionProfileRemovedError" if isinstance(error, tool_options.RedactionProfileRemoved) else "ToolArgumentsError"
        return {"error": kind, "data": checks.refusal_data(error, HINTS)}


def test_every_case_is_pinned():
    assert {name for name, _, _ in CASES} == set(EXPECTED)


@pytest.mark.parametrize("name,tool,arguments", CASES, ids=[name for name, _, _ in CASES])
def test_outcome_equals_the_pinned_original(name, tool, arguments):
    assert run(tool, dict(arguments)) == json.loads(json.dumps(EXPECTED[name], allow_nan=True))


def test_the_pinned_set_covers_acceptance_and_refusal():
    accepted = [name for name, value in EXPECTED.items() if "ok" in value]
    refused = [name for name, value in EXPECTED.items() if "error" in value]
    assert len(accepted) >= 150 and len(refused) >= 300
    assert len(accepted) + len(refused) == len(EXPECTED)
    assert any(value.get("error") == "RedactionProfileRemovedError" for value in EXPECTED.values())


def test_ssh_read_maps_the_platform_in_place():
    arguments = {"target": "fg-1", "platform": "fortios", "query": "system_status"}
    result = checks.validate_tool_arguments("ssh_read", arguments, SCHEMAS, frozenset(), RULES)
    assert result["platform"] == "fortinet" and arguments["platform"] == "fortios"


def test_an_unpublished_tool_is_refused_like_an_unknown_one():
    with pytest.raises(tools.PlanArgumentError) as refused:
        checks.validate_tool_arguments("dns_probe", {"target": "fg-1"}, SCHEMAS, frozenset({"dns_probe"}), RULES)
    assert (refused.value.field, refused.value.hint) == ("tool", "Use a tool listed by tools/list")


def test_a_missing_hint_falls_back_to_the_common_hint_of_the_field():
    assert checks.refusal_data(tools.PlanArgumentError("target"), HINTS)["hint"] == HINTS["target"]
    assert checks.refusal_data(tools.PlanArgumentError("target", "own"), HINTS)["hint"] == "own"


def test_a_family_check_result_is_returned_at_once():
    rules = RULES.__class__(**{**RULES.__dict__, "family_checks": (lambda tool, arguments: {"early": True},)})
    assert checks.validate_tool_arguments("dns_probe", {"target": "fg-1"}, SCHEMAS, frozenset(), rules) == {"early": True}


@pytest.mark.parametrize("arguments,field", [
    ({}, None),
    ({"limit": 0}, "limit"), ({"limit": 501}, "limit"), ({"limit": True}, "limit"), ({"limit": "5"}, "limit"),
    ({"offset": -1}, "offset"), ({"offset": 8_000_001}, "offset"),
    ({"max_bytes": 999}, "max_bytes"), ({"max_bytes": 48_001}, "max_bytes"),
    ({"limit": 500, "offset": 8_000_000, "max_bytes": 48_000}, None),
])
def test_page_limits_of_the_role_tools(arguments, field):
    specs = (("limit", 100, 1, 500), ("offset", 0, 0, 8_000_000), ("max_bytes", 16_000, 1_000, 48_000))
    if field is None:
        checks.check_limits(arguments, specs)
        return
    with pytest.raises(tools.PlanArgumentError) as refused:
        checks.check_limits(arguments, specs)
    assert refused.value.field == field
    assert refused.value.hint == "%s must be an integer from %d to %d" % next(
        (name, low, high) for name, _, low, high in specs if name == field)


# --- the hooks of the role that the pinned cases leave neutral -----------------------------------------------------

def with_rules(**changes):
    return dataclasses.replace(RULES, **changes)


def refusing(field, hint):
    def window(arguments, now):
        raise tools.PlanArgumentError(field, hint)
    return window


def refused_by(tool, arguments, rules):
    with pytest.raises(tools.PlanArgumentError) as refused:
        checks.validate_tool_arguments(tool, arguments, SCHEMAS, frozenset(), rules)
    return refused.value.field, refused.value.hint


def test_the_history_window_of_the_role_refuses_with_its_own_field_and_hint():
    selection = dataclasses.replace(RULES.selection, history_window=refusing("until", "window hint"))
    assert refused_by("history_changes", {"since": "24h"}, with_rules(selection=selection)) == ("until", "window hint")


def test_the_client_window_of_the_role_refuses_with_its_own_field_and_hint():
    selection = dataclasses.replace(RULES.selection, client_window=refusing("new_since", "client hint"))
    assert refused_by("client_inventory", {}, with_rules(selection=selection)) == ("new_since", "client hint")
    # a tool that selects targets without the client window is not asked
    assert checks.validate_tool_arguments("history_changes", {"since": "24h"}, SCHEMAS, frozenset(),
                                          with_rules(selection=selection)) == {"since": "24h"}


SNAPSHOT_A, SNAPSHOT_B = "cfg_" + "0123456789abcdef" * 2, "cfg_" + "fedcba9876543210" * 2


@pytest.mark.parametrize("extra,field", [({}, None), ({"offset": 5}, "offset"), ({"secret_offset": 5}, "secret_offset"),
                                         ({"offset": 5, "secret_offset": 5}, "offset")])
def test_a_live_comparison_has_no_continuation_pages(extra, field):
    arguments = {"target": "fg-1", "platform": "fortios", "base_snapshot": SNAPSHOT_A, "other_snapshot": SNAPSHOT_B,
                 **extra}
    rules = with_rules(config_diff_mode=lambda args: "live")
    if field is None:
        assert checks.validate_tool_arguments("config_diff", dict(arguments), SCHEMAS, frozenset(), rules)
        return
    assert refused_by("config_diff", arguments, rules) == (
        field, "A live configuration comparison does not have continuation pages")


def test_a_live_comparison_needs_no_stored_snapshot_ids():
    arguments = {"target": "fg-1", "platform": "fortios", "base_snapshot": "running", "other_snapshot": "startup"}
    assert refused_by("config_diff", dict(arguments), RULES)[0] == "base_snapshot"
    rules = with_rules(config_diff_mode=lambda args: "live")
    assert checks.validate_tool_arguments("config_diff", dict(arguments), SCHEMAS, frozenset(), rules)


def test_the_timeout_count_and_page_of_a_custom_limit_tool_are_left_to_the_family():
    # the bounds of the recipe (a traceroute may take 60 s, a session list 50 entries) pass only for the tool of the set
    traceroute = {"target": "fg-1", "recipe": "traceroute", "address": "192.0.2.183", "interface": "port2", "count": 3,
                  "timeout": 60}
    sessions = {"target": "fg-1", "recipe": "session_list", "address": "vs-1", "interface": "", "count": 50,
                "max_bytes": 16384}
    assert tool_options.CUSTOM_LIMIT_TOOLS == frozenset({"fortios_diagnostics"})
    for arguments in (traceroute, sessions):
        assert checks.validate_tool_arguments("fortios_diagnostics", dict(arguments), SCHEMAS, frozenset(), RULES)
    unlisted = with_rules(custom_limit_tools=frozenset())
    assert refused_by("fortios_diagnostics", dict(traceroute), unlisted)[0] == "timeout"
    assert refused_by("fortios_diagnostics", dict(sessions), unlisted)[0] == "count"
    # for another tool the common bounds apply
    assert refused_by("tcp_probe", {"target": "fg-1", "port": 443, "timeout": 99}, RULES)[0] == "timeout"
