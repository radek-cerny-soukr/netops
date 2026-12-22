"""`netops_core.read.policy` and the Fortinet branches in `netops_core.plugins.ft.read.policy` answer as the Helper read
policy did (1.0.23).

The reference results were recorded once from the original (`fixtures/k_parity/read_policy.json`); this test does not
import the Helper read policy. The catalogue is a small synthetic one (the spec is part of the fixture), so the test
does not depend on the catalogue data of the role.
"""
from __future__ import annotations

import ipaddress
import re

import pytest

from netops_core.plugins.ft.read import policy as ft
from netops_core.read import policy
from netops_core.read.query import Query, SequenceQuery, Slot
from support.k_parity import enc, load, outcome

REF = load("read_policy")


def _catalog():
    catalog = {}
    for platform, queries in REF["catalog_spec"].items():
        catalog[platform] = {}
        for name, item in queries.items():
            slots = {slot: Slot(*spec) for slot, spec in item["slots"].items()}
            kwargs = dict(high_volume=item.get("high_volume", False), optional_slots=frozenset(item.get("optional", ())),
                          requires_device_permission=item.get("requires_device_permission"),
                          read_only_account=item.get("read_only_account"))
            if "seq" in item:
                catalog[platform][name] = SequenceQuery(item["command"], slots, item["description"],
                                                        commands=tuple(item["seq"]),
                                                        filter_slots=frozenset(item.get("filter", ())), **kwargs)
            else:
                catalog[platform][name] = Query(item["command"], slots, item["description"], **kwargs)
    return catalog


CATALOG = _catalog()
CANDIDATES = {platform: {name: object() for name in names} for platform, names in REF["candidates"].items()}


def _shown(definition):
    return definition.command if hasattr(definition, "command") else definition


def _private(platform, name):
    return ["private", platform, name]


def _same(expected, function, *args, **kwargs):
    assert outcome(function, *args, **kwargs) == expected


def test_reference_covers_main_branches():
    assert any(item[1][0] == "value" for item in REF["normalize"])
    assert any(item[1][0] == "error" for item in REF["normalize"])
    assert any(item[3][0] == "value" for item in REF["render_sequence"])
    assert any(item[3][0] == "value" for item in REF["cost"])
    assert any(item[3][0] == "error" for item in REF["cost"])


@pytest.mark.parametrize("item", REF["normalize"], ids=lambda item: repr(item[0])[:30])
def test_normalize_platform(item):
    from support.k_parity import current_profile, dec
    expected = ["value", current_profile(item[1][1])] if item[1][0] == "value" else item[1]
    _same(expected, policy.normalize_platform, dec(item[0]))


@pytest.mark.parametrize("value,kind,expected", REF["address"])
def test_canonical_address(value, kind, expected):
    _same(expected, policy.canonical_address, value, kind)


@pytest.mark.parametrize("item", REF["log_range"], ids=lambda item: str(item[0]))
def test_check_log_range(item):
    values = item[0]
    parameters = {"begin_date": "2026-01-01"} if values is None else dict(zip(("begin_date", "begin_time", "end_date", "end_time"), values))
    _same(item[1], policy.check_log_range, parameters)


@pytest.mark.parametrize("platform,name,expected", REF["is_read_sequence"])
def test_is_read_sequence(platform, name, expected):
    _same(expected, policy.is_read_sequence, CATALOG, platform, name)


@pytest.mark.parametrize("platform,name,expected", REF["is_private"])
def test_is_private_table_query_of_core(platform, name, expected):
    from netops_core.read.query import is_private_table_query
    _same(expected, is_private_table_query, platform, name, CANDIDATES)


@pytest.mark.parametrize("platform,name,expected", REF["definition"])
def test_read_query_definition(platform, name, expected):
    _same(expected, lambda: _shown(policy.read_query_definition(CATALOG, CANDIDATES, _private, platform, name)))


@pytest.mark.parametrize("platform,name,expected", REF["definition_other"])
def test_read_query_definition_other_catalogue(platform, name, expected):
    other = {"fortinet": {"only_here": CATALOG["fortinet"]["interface_status"]}}
    _same(expected, lambda: _shown(policy.read_query_definition(other, CANDIDATES, _private, platform, name)))


def test_public_views():
    _same(REF["public_catalog"], policy.public_query_catalog, CATALOG, CANDIDATES)
    _same(REF["public_metadata"], policy.public_query_metadata, CATALOG, CANDIDATES)
    metadata = policy.public_query_metadata(CATALOG, CANDIDATES)
    assert "private_table" not in metadata["fortinet"]
    assert metadata["fortinet"]["permission_read"]["requires_device_permission"] == "wifi read-write"


def _sequence_stub(platform, query, parameters, inventory):
    return ("n", ("c1", "c2", "c3"), {})


def _query_stub(platform, query, parameters, inventory):
    if parameters.get("interface") == "refused":
        raise ValueError("stand-in refusal")
    return ("n", "cmd")


@pytest.mark.parametrize("platform,query,parameters,expected", REF["cost"], ids=lambda value: str(value)[:25])
def test_overview_read_cost(platform, query, parameters, expected):
    _same(expected, policy.overview_read_cost, CATALOG, platform, query, parameters, {},
          render_sequence=_sequence_stub, render_query=_query_stub)


# ---- Fortinet ---------------------------------------------------------------------------------------

def _slot(kind, value):
    try:
        result = ft.validate_slot(value, kind, fortiadc_log_recipes=REF["fortiadc_log_recipes"])
    except ValueError as error:
        return ["error", "ValueError", str(error)]
    return ["value", result]


# The kinds of the pinned slot cases that the role decides itself (the plugin answers None for them).
ROLE_KINDS = frozenset({"address", "eos_interface", "interface", "ip_literal", "mac_literal", "nxos_acl_name", "service",
                        "vlan_id"})
FORTINET_KINDS = frozenset({
    "certificate_name", "diagnostic_http_url", "flow_port", "fortiadc_health_check", "fortiadc_interface",
    "fortiadc_member_id", "fortiadc_vdom", "fortiadc_virtual_server", "fortios_address_object", "fortios_config_path",
    "fortios_diagnostic_recipe", "fortios_diagnostic_vdom", "fortios_extender_modem", "fortios_extender_serial",
    "fortios_interface", "fortios_ipsec_tunnel", "fortios_link_monitor", "fortios_nat_pool", "fortios_physical_interface",
    "fortios_policy_type", "fortios_sdwan_health_check", "fortios_sdwan_member", "fortios_sdwan_rule",
    "fortios_station_mac", "fortios_wtp_id", "ip_protocol", "managed_switch_port", "managed_switch_serial",
    "managed_switch_trunk", "managed_switch_trunk_binding", "wifi_log_lines",
})


def test_slot_kinds_cover_the_named_ones():
    assert set(REF["ft_named_kinds"]) <= ft.SLOT_KINDS


SLOT_RECIPES = ("ping", "traceroute", "sniffer", "sessions", "flow", "speedtest", "nslookup", "http_probe",
                "health_check_verify", "logs", "session_list", "persistence_list", "disk_usage", "ntp_status",
                "admin_sessions", "packet_capture")


@pytest.mark.parametrize("recipe", SLOT_RECIPES)
def test_a_diagnostic_recipe_slot_takes_the_recipes_of_both_products(recipe):
    assert ft.validate_slot(recipe, "fortios_diagnostic_recipe", fortiadc_log_recipes=()) == recipe


@pytest.mark.parametrize("recipe", ["", "reboot", "Ping", "ping ", "fortiadc_log"])
def test_a_diagnostic_recipe_slot_refuses_any_other_name(recipe):
    with pytest.raises(ValueError, match="^invalid diagnostic recipe$"):
        ft.validate_slot(recipe, "fortios_diagnostic_recipe", fortiadc_log_recipes=("adc_log",))
    assert ft.validate_slot("adc_log", "fortios_diagnostic_recipe", fortiadc_log_recipes=("adc_log",)) == "adc_log"


def test_the_pinned_fortinet_kinds_are_the_kinds_of_the_plugin():
    assert FORTINET_KINDS == ft.SLOT_KINDS
    assert ROLE_KINDS.isdisjoint(ft.SLOT_KINDS)
    assert set(REF["ft_named_kinds"]) <= FORTINET_KINDS


@pytest.mark.parametrize("kind,value,expected", REF["slot"], ids=lambda value: str(value)[:20])
def test_validate_slot(kind, value, expected):
    result = _slot(kind, value)
    if kind in ROLE_KINDS:
        assert result == ["value", None]
    else:
        assert kind in FORTINET_KINDS
        assert result == expected


@pytest.mark.parametrize("platform,inventory,expected", REF["inventory"], ids=lambda value: str(value)[:30])
def test_inventory_checks(platform, inventory, expected):
    normalized = policy.normalize_platform(platform)
    inventory = {key: tuple(items) for key, items in inventory.items()}

    def run():
        ft.validate_recipes(normalized, inventory, REF["fortiadc_log_recipes"])
        ft.validate_fortiadc_only(normalized, inventory)
    _same(expected, run)


@pytest.mark.parametrize("platform,command,expected", REF["command"], ids=lambda value: str(value)[:30])
def test_validate_command(platform, command, expected):
    top = REF["top"]

    def run():
        assert ft.validate_command(platform, command, fortinet_commands=frozenset(REF["fortinet_commands"]),
                                   fortiadc_commands=frozenset(REF["fortiadc_commands"]), top_prefix=top[0],
                                   top_snapshot=top[1])
    assert outcome(run) == expected


def test_validate_command_other_platform():
    assert ft.validate_command("cisco_ios", "show version", fortinet_commands=(), fortiadc_commands=(), top_prefix="x",
                               top_snapshot="y") is False


@pytest.mark.parametrize("platform,commands,display,slots,expected", REF["sequence"], ids=lambda value: str(value)[:25])
def test_validate_query_sequence(platform, commands, display, slots, expected):
    query = SequenceQuery(display, {name: Slot(*spec) for name, spec in slots.items()}, "d", commands=tuple(commands))
    _same(expected, ft.validate_query_sequence, platform, query, fortiadc_summary=tuple(REF["fortiadc_summary"]),
          fortinet_sequences=frozenset(tuple(item) for item in REF["fortinet_sequences"]))


_SHAPES = (r"execute log filter category event", r"execute log filter field subtype wireless",
           r"execute log filter view-lines (?:[1-9][0-9]?|1[0-9]{2}|200)", r"execute log display")


def _require(commands):
    """Stand-in for the reviewed shape check of the role (`require_fortinet_sequence`), which the role passes in."""
    if (not isinstance(commands, tuple) or len(commands) != len(_SHAPES)
            or not all(isinstance(command, str) and re.fullmatch(pattern, command) for pattern, command in zip(_SHAPES, commands))):
        raise ValueError("FortiOS command sequence is outside the reviewed shapes")
    return commands


def _stand_in_slots(query, parameters, inventory):
    return dict(parameters or {})


@pytest.mark.parametrize("platform,query,parameters,expected", [(item[0], item[1], item[2], item[3]) for item in REF["render_sequence"]],
                         ids=lambda value: str(value)[:25])
def test_render_read_sequence(platform, query, parameters, expected):
    from support.k_parity import dec
    result = outcome(lambda: ft.render_read_sequence(CATALOG, dec(platform), dec(query), dec(parameters), {},
                                                     render_slots=_stand_in_slots,
                                                     fortiadc_summary=tuple(REF["fortiadc_summary"]), require_sequence=_require))
    assert result == expected


def test_render_read_sequence_refuses_a_deviating_fortiadc_sequence():
    bad = dict(CATALOG)
    bad["fortiadc"] = {"interface_summary": SequenceQuery("get system status; get system interface", {}, "Bad.",
                                                          commands=("get system status", "get system interface"))}
    result = outcome(ft.render_read_sequence, bad, "fortiadc", "interface_summary", {}, {}, render_slots=_stand_in_slots,
                     fortiadc_summary=tuple(REF["fortiadc_summary"]), require_sequence=_require)
    assert result == REF["render_sequence_bad"]


BGP = {"bgp_prefix_paths": "get router info bgp network ", "ipv6_bgp_prefix_paths": "get router info6 bgp network "}
BGP_RENDERED = {(name, prefix): BGP[name] + prefix for name, prefix in (
    ("bgp_prefix_paths", "198.51.100.0/24"), ("bgp_prefix_paths", "198.51.100.0/25"), ("bgp_prefix_paths", "198.51.100.1"),
    ("bgp_prefix_paths", "198.51.100.2"), ("bgp_prefix_paths", "192.0.2.0/24"),
    ("ipv6_bgp_prefix_paths", "2001:db8::/32"), ("ipv6_bgp_prefix_paths", "2001:db8:1::/48"),
    ("ipv6_bgp_prefix_paths", "2001:db8::1"), ("ipv6_bgp_prefix_paths", "2001:db8::2"))}


def test_the_rendered_bgp_texts_cover_the_pinned_cases():
    assert set(BGP_RENDERED) == {(name, prefix) for name, prefix, _ in REF["bgp"]}
    assert {name: text.replace("{prefix}", "") for name, text in REF["bgp_templates"].items()} == BGP


@pytest.mark.parametrize("name,prefix,expected", REF["bgp"], ids=lambda value: str(value)[:25])
def test_bgp_prefix_rendering(name, prefix, expected):
    assert name in ft.BGP_PREFIX_QUERIES

    def run():
        value = ft.render_bgp_prefix(prefix, lambda text: ipaddress.ip_network(text, strict=True))
        return REF["bgp_templates"][name].format_map({"prefix": value})
    got = outcome(run)
    # The plugin renders the text for every prefix, enrolled or not (the enrolment and the slot kind are checked by
    # the role's dispatcher, which pins the refusals); the rendered text is pinned here for each of them.
    assert got == ["value", BGP_RENDERED[(name, prefix)]]
    if expected[0] == "value":
        assert expected[1][1] == BGP_RENDERED[(name, prefix)]
    else:
        assert expected[1:] == ["ValueError", "prefix is not enrolled in target inventory"]
