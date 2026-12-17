"""`netops_core.read.proxy_contract` and the Fortinet slot facts answer as the Helper proxy did (1.0.23 with the 1.0.24 as_of hint).

The reference results were recorded once from the proxy (`fixtures/k_parity/proxy_contract.json`). The role supplies the other families and composes the production slot rules.
"""
from __future__ import annotations

import ast
import inspect
from dataclasses import replace

import pytest

from netops_core.read import proxy_contract as contract
from netops_helper import proxy
from support.k_parity import dec, load

REFERENCE = load("proxy_contract")
VALUES = [dec(value) for value in REFERENCE["values"]]
STRINGS = [value for value in VALUES if isinstance(value, str)]


proxy_tools, slots = proxy._family.proxy_tools, proxy._family.slots
RULES = proxy._SLOT_RULES
RULES_LISTED = replace(RULES, template_kinds=RULES.template_kinds | slots.TEMPLATE_KINDS)
ASSEMBLIES = pytest.mark.parametrize("rules", [RULES, RULES_LISTED], ids=["plugin-validators", "kinds-also-listed-as-template"])


def test_composed_tables_equal_the_reference():
    tables = contract.compose_tools(frozenset(REFERENCE["overview_arguments"]), proxy_tools.FAMILY, proxy._ROLE_TOOLS)
    expected = REFERENCE["tables"]
    for name in ("SSH_TOOLS", "WIFI_REST_TOOLS", "LONG_TOOLS", "DEVICE_TOOLS", "REMOTE_SERVER_TOOLS"):
        assert sorted(getattr(tables, name)) == expected[name], name
    assert tables.TRIAGE_READS == expected["TRIAGE_READS"]
    assert tables.ARGUMENT_HINTS == expected["ARGUMENT_HINTS"]
    assert {tool: [sorted(required), sorted(optional)]
            for tool, (required, optional) in tables.TOOL_ARGUMENT_SCHEMAS.items()} == expected["TOOL_ARGUMENT_SCHEMAS"]


def test_constants_equal_the_reference():
    expected = REFERENCE["constants"]
    for name in ("WIFI_REST_READS", "LOCATE_MAX_READS", "LONG_CALL_SECONDS", "TRIAGE_HEALTH_READS", "TRIAGE_ROUTING_READS",
                 "TRIAGE_WIFI_READS", "MULTI_TARGET", "GENERIC_INVENTORY_KINDS", "LOOKUP_SLOT_KINDS"):
        assert getattr(contract, name) == expected[name], name
    for name in ("CONTROL_TOOLS", "DISK_TOOLS", "STRICT_SCHEMA_TOOLS"):
        assert sorted(getattr(contract, name)) == expected[name], name
    for name in ("SAFE_QUERY_NAME", "SAFE_INTERFACE_VALUE", "SAFE_SERVICE_VALUE", "SAFE_SWITCH_VALUE"):
        assert getattr(contract, name).pattern == expected[name], name
    # the Fortinet constants live in the plugin
    assert list(proxy_tools.TRIAGE_SLB_REQUIRED_QUERIES) == expected["TRIAGE_SLB_REQUIRED_QUERIES"]
    for name in ("TRIAGE_VPN_READS", "TRIAGE_SLB_RATE_COST", "TRIAGE_FLOW_READS"):
        assert getattr(proxy_tools, name) == expected[name], name
    assert slots.SAFE_FORTIADC_OBJECT_VALUE.pattern == expected["SAFE_FORTIADC_OBJECT_VALUE"]


def test_the_common_tables_hold_no_tool_of_a_family():
    family_tools = proxy_tools.FAMILY.ssh_tools | proxy_tools.FAMILY.wifi_rest_tools | proxy._ROLE_TOOLS.ssh_tools
    for table in (contract.SSH_TOOLS, contract.LONG_TOOLS, contract.DEVICE_TOOLS):
        assert not family_tools & set(table), set(table) & family_tools
    # Unfinished boundary, outside this point: `netops_core.tools.TRIAGE_READS` (and `progress_tools`) still carry the
    # two Fortinet triage tools that the progress plans need; the contract takes that table over. Remove the exception
    # when the point that owns `tools.py` moves them.
    assert family_tools & set(contract.TRIAGE_READS) == {"triage_vpn", "triage_slb"}
    schemas = contract.tool_argument_schemas(frozenset())
    assert not family_tools & set(schemas)
    assert "managed_switch" not in schemas["switch_read"][1] and "vrf" not in schemas["switch_read"][1]
    assert "managed_switches" not in schemas["history_capture"][1]
    for hint in ("vrf", "address_family", "interface", "filter", "managed_switch", "managed_switches"):
        assert hint not in contract.ARGUMENT_HINTS, hint
    # a tool of a family is served only where its family is composed in
    ft_only = contract.compose_tools(frozenset(), proxy_tools.FAMILY)
    assert "fortios_diagnostics" in ft_only.SSH_TOOLS and "triage_nxos_path" not in ft_only.SSH_TOOLS
    assert "managed_switch" in ft_only.TOOL_ARGUMENT_SCHEMAS["switch_read"][1]
    assert "vrf" not in ft_only.TOOL_ARGUMENT_SCHEMAS["switch_read"][1]


def test_module_source_names_no_fortinet_and_no_other_family_tool():
    source = inspect.getsource(contract)
    tree = ast.parse(source)
    strings = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    banned = ("fortios", "fortiadc", "fortigate", "fortiswitch", "fortilink", "nxos", "triage_slb", "triage_vpn", "triage_flow",
              "wifi_clients", "wifi_rogue", "firewall_policy_hits", "schema_read", "vpc_compare", "triage_port", "sdwan",
              "junos", "exos", "cisco")
    literals = [text.lower() for text in strings if len(text) < 200]   # tool names, kinds, patterns, short texts
    for word in banned:
        assert not any(word in text for text in literals), word


def test_patterns_partition_the_reference_patterns():
    merged = RULES.all_patterns()
    assert merged.keys() == REFERENCE["patterns"].keys()
    for kind, pattern in merged.items():
        assert pattern.pattern == REFERENCE["patterns"][kind], kind
    assert not set(contract.COMMON_SLOT_KIND_PATTERNS) & set(slots.SLOT_KIND_PATTERNS)
    assert sorted(RULES.all_canonicalizers()) == REFERENCE["canonicalizer_kinds"]


def test_canonical_decimal_and_fortios_interface_match_the_reference():
    for value, decimals, interface in zip(STRINGS, REFERENCE["canonical_decimal"], REFERENCE["fortios_interface"]):
        for (low, high), expected in zip(REFERENCE["canonical_decimal_ranges"], decimals):
            assert contract.canonical_decimal(value, low, high) == expected, (value, low, high)
        assert slots.canonical_fortios_interface(value) == interface, value


@ASSEMBLIES
@pytest.mark.parametrize("kind", REFERENCE["kinds"])
def test_valid_typed_inventory_value_matches_the_reference(kind, rules):
    expected = REFERENCE["slot_results"][kind]
    got = "".join("1" if contract.valid_typed_inventory_value(value, kind, rules, lookup_only=lookup_only) is True else "0"
                  for value in VALUES for lookup_only in (False, True))
    assert got == expected, kind
    assert all(contract.valid_typed_inventory_value(value, kind, rules, lookup_only=False) in (True, False) for value in VALUES)


@ASSEMBLIES
def test_boundary_values_of_the_five_fortinet_template_kinds(rules):
    """N2: the validators of all five kinds are called whichever way the kinds are listed; the edges are pinned."""
    assert set(REFERENCE["boundary"]) == set(slots.TEMPLATE_KINDS) == set(slots.VALIDATORS) - {"flow_port", "ip_protocol"}
    for kind, cases in REFERENCE["boundary"].items():
        accepted = rejected = 0
        for value, expected in cases:
            assert contract.valid_typed_inventory_value(value, kind, rules) is expected, (kind, value)
            assert slots.VALIDATORS[kind](value) is expected if isinstance(value, str) else True
            accepted += expected
            rejected += not expected
        assert accepted >= 2 and rejected >= 3, kind
    assert contract.valid_typed_inventory_value("512", "fortios_sdwan_member", rules) is True
    assert contract.valid_typed_inventory_value("513", "fortios_sdwan_member", rules) is False
    assert contract.valid_typed_inventory_value("4000", "fortios_sdwan_rule", rules) is True
    assert contract.valid_typed_inventory_value("4001", "fortios_sdwan_rule", rules) is False
    assert contract.valid_typed_inventory_value("all", "fortios_link_monitor", rules) is False
    assert contract.valid_typed_inventory_value("all", "fortios_sdwan_health_check", rules) is True


def test_a_kind_with_its_own_check_is_never_decided_by_the_template_validator():
    calls = []
    rules = contract.SlotRules(
        validate_slot=lambda value, kind, **_: calls.append(kind) or value, validate_item=lambda category, value: value,
        template_kinds=frozenset({"fortios_sdwan_member"}) | frozenset({"vlan_id"}),
        validators={"fortios_sdwan_member": lambda value: value == "7"})
    assert contract.valid_typed_inventory_value("7", "fortios_sdwan_member", rules) is True
    assert contract.valid_typed_inventory_value("8", "fortios_sdwan_member", rules) is False
    assert calls == []
    assert contract.valid_typed_inventory_value("5", "vlan_id", rules) is True and calls == ["vlan_id"]


def test_lookup_helpers_match_the_reference():
    inventory = REFERENCE["lookup_inventory"]
    for version in (4, 6):
        networks = REFERENCE["lookup_network"][str(version)]
        enrolled = REFERENCE["lookup_enrolled"][str(version)]
        for number, value in enumerate(VALUES):
            network = contract.lookup_network(value, version)
            assert (None if network is None else str(network)) == networks[number], (value, version)
            assert contract.lookup_enrolled(value, version, inventory) is (enrolled[number] == "1"), (value, version)


def test_probe_and_diagnostic_filter_match_the_reference():
    for value, kind in zip(VALUES, REFERENCE["probe_kind"]):
        assert slots.probe_target_kind(value, RULES) == kind, value
    for recipe in REFERENCE["diagnostic_recipes"]:
        bits = REFERENCE["diagnostic_filter"][str(recipe)]
        for value, expected in zip(VALUES, bits):
            assert slots.diagnostic_filter_valid(value, recipe, RULES) is (expected == "1"), (value, recipe)
    assert not hasattr(contract, "diagnostic_filter_valid")


def test_enrolled_interface_matches_the_reference():
    canonical_kinds = frozenset(REFERENCE["canonical_membership_kinds"])
    expected = iter(REFERENCE["enrolled_interface"])
    for kind in REFERENCE["enrolled_kinds"]:
        for value in REFERENCE["enrolled_values"]:
            for listed in REFERENCE["enrolled_listed_sets"]:
                assert contract.enrolled_interface(value, kind, listed, RULES, canonical_kinds) is (next(expected) == "1"), (
                    kind, value, listed)


def test_module_imports_no_role_and_no_plugin():
    tree = ast.parse(inspect.getsource(contract))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert not imported & {"netops_helper", "netops_admin", "netops_auditor", "netops_gateway"}
    assert not any(isinstance(node, (ast.Import, ast.ImportFrom)) and "plugins" in ast.unparse(node)
                   for node in ast.walk(tree))


def test_contract_holds_no_fortinet_facts_the_plugin_supplies_them():
    for name in ("FORTINET_SLOT_KIND_PATTERNS", "FORTINET_INTERFACE_CANONICALIZERS", "FORTINET_TEMPLATE_KINDS",
                 "canonical_fortios_interface", "SAFE_FORTIADC_OBJECT_VALUE", "probe_target_kind",
                 "_FORTIOS_INTERFACE_PATTERN", "_FORTIOS_INTERFACE_RESERVED", "WIFI_REST_TOOLS", "TRIAGE_FLOW_READS",
                 "TRIAGE_VPN_READS", "TRIAGE_SLB_RATE_COST", "TRIAGE_SLB_REQUIRED_QUERIES"):
        assert not hasattr(contract, name), name
    bare = contract.SlotRules(validate_slot=RULES.validate_slot, validate_item=RULES.validate_item)
    for kind, value in (("fortios_sdwan_member", "5"), ("fortios_interface", "wan1"), ("managed_switch_serial", "S" + "1" * 12),
                        ("certificate_name", "cert1"), ("flow_port", "80")):
        assert contract.valid_typed_inventory_value(value, kind, bare) is False, kind
        assert contract.valid_typed_inventory_value(value, kind, RULES) is True, kind
    assert contract.valid_typed_inventory_value("all", "certificate_name", RULES) is False
