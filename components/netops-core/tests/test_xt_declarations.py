"""Compare the native Extreme declarations with the frozen Helper and Auditor catalogues.

Check query entries, rule results on real snapshots and disclosure through the role registries.
Importing one binding module must not load another layer of the plugin.
"""

import ast
import json
from pathlib import Path
import subprocess
import sys
import types

import pytest

from netops_core import rules
from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.host import operation_context
from netops_core.platforms import MANIFEST
from netops_core.plugins.xt.audit import bindings as audit_bindings
from netops_core.plugins.xt.read import bindings as read_bindings

SYSTEMS = ("exos", "fabric_engine")
COUNTS = {(Role.HELPER, "exos"): 120, (Role.HELPER, "fabric_engine"): 106,
          (Role.AUDITOR, "exos"): 28, (Role.AUDITOR, "fabric_engine"): 25}
# Queries declared after the export of the legacy catalogue, in declaration order; none has a parameter.
ADDED = {"exos": (), "fabric_engine": (
         "khi_performance_cpu", "khi_performance_memory", "khi_resource_scaling", "sys_info_power", "sys_info_fan",
         "port_errors_all", "poe_main", "poe_power_measurement")}
COMPONENTS = Path(__file__).resolve().parents[2]
# Real snapshots: the Switch Engine 33.7.1.6-patch1-32 configuration of the 5320 (its show answers are in
# netops-helper/tests/fixtures/real/exos/switch-engine_33.7.1.6-patch1-32) and a Fabric Engine 9.3.1.0 running
# configuration.
SNAPSHOTS = {
    "exos": COMPONENTS / "netops-auditor/tests/fixtures/exos-switch-engine/5320-48T-8XE__show-configuration.conf",
    "fabric_engine": COMPONENTS / "netops-core/tests/fixtures/fabric-engine-9.3.1.0/snapshot-01-running.txt",
}
POLICIES = ({}, {"vlan_tags": [[2, 99]], "port_vlans": {"1": {"tagged": [], "untagged": ["Default"]}},
                 "description_glob": "uplink-*", "protected_ports": ["1/1"], "management_vlans": [10]})
RESOURCES = PluginResources("edge")


def secret():
    """A synthetic secret, joined at run time from parts."""
    return "".join(("Qz", "7v", "Lk", "Mo", "-", "syn", "th", "9"))


def rows(capabilities, os):
    return [(cap.role.value, os, cap.operation, cap.kind.value,
             (cap.variant.name, cap.variant.model, cap.variant.version, cap.variant.build)) for cap in capabilities]


@pytest.fixture(scope="module")
def legacy_catalogue():
    """Pre-registration registry in declaration order, with full variants and ordered slots.

    fixtures/xt-declarations.json was exported from the registries of the roles on commit 9df2833b7, before the
    native Extreme registration, and is not regenerated from the current tree.
    """
    path = Path(__file__).parent / "fixtures" / "xt-declarations.json"
    catalogue = {}
    for role, os, operation, kind, variant, slots in json.loads(path.read_text(encoding="utf-8")):
        row = (role, os, operation, kind, tuple(variant))
        catalogue.setdefault((Role(role), os), []).append((row, tuple(slots)))
    return catalogue


@pytest.fixture(scope="module")
def helper_view():
    from netops_helper import legacy

    return legacy.build_registry()


@pytest.fixture(scope="module")
def auditor_view():
    from netops_auditor import legacy

    return legacy.start()


@pytest.mark.parametrize("os", SYSTEMS)
def test_helper_declaration_equals_legacy(legacy_catalogue, os):
    declared = list(read_bindings.helper(os))
    assert len(declared) == COUNTS[Role.HELPER, os]
    kind, variant = legacy_catalogue[Role.HELPER, os][-1][0][3:]
    added = [((Role.HELPER.value, os, name, kind, variant), ()) for name in ADDED[os]]
    expected, slots = zip(*legacy_catalogue[Role.HELPER, os], *added)
    assert rows(declared, os) == list(expected)
    assert sorted(rows(declared, os)) == sorted(expected)
    assert [cap.slots for cap in declared] == list(slots)
    assert all(cap.handler is not None and not cap.requires_host for cap in declared)


@pytest.mark.parametrize("os", SYSTEMS)
def test_auditor_declaration_equals_legacy_without_engine_entries(legacy_catalogue, os):
    declared = list(audit_bindings.auditor(os))
    assert len(declared) == COUNTS[Role.AUDITOR, os]
    expected, _ = zip(*legacy_catalogue[Role.AUDITOR, os])
    assert rows(declared, os) == list(expected)
    assert sorted(rows(declared, os)) == sorted(expected)
    assert all(cap.handler is not None and not cap.requires_host for cap in declared)
    names = {cap.operation for cap in declared}
    assert not names & {"rule_engine", "planning", "execution", "profile_files", "audit.engine", "ssh_steps"}


@pytest.mark.parametrize("os", SYSTEMS)
def test_query_handlers_return_the_catalogue_entry_of_the_legacy_binding(helper_view, os):
    from netops_core.read.query import slot_contract
    from netops_helper import legacy
    from netops_helper.query_catalog import READ_QUERIES

    queries = READ_QUERIES[MANIFEST[os].helper]
    declared = [cap for cap in read_bindings.helper(os) if cap.operation != "disclosure"]
    assert [cap.operation for cap in declared] == list(queries)
    for cap in declared:
        entry = cap.handler(RESOURCES, None)
        assert entry is queries[cap.operation]
        bound = helper_view.select(Operation(Role.HELPER, os, cap.operation)).handler
        assert slot_contract(entry) == bound(RESOURCES, legacy.Slots())


def outcome(call):
    try:
        result = call()
        if isinstance(result, types.GeneratorType):
            result = list(result)
    except Exception as error:  # the same refusal on both sides counts as the same result
        return "error", type(error).__name__, str(error)
    return "result", result


@pytest.mark.parametrize("os", SYSTEMS)
def test_rule_handlers_give_the_auditor_result_on_a_real_snapshot(auditor_view, os):
    from netops_auditor import engine, legacy, platforms

    key = MANIFEST[os].auditor
    tree = platforms.PLATFORMS[key].parser.parse(SNAPSHOTS[os].read_text(encoding="utf-8"))
    declared = {cap.operation: cap for cap in audit_bindings.auditor(os) if cap.operation != "disclosure"}
    catalog = engine.load_catalog(key)
    assert list(declared) == [rule.id for rule in catalog]
    hits = 0
    for rule in catalog:
        check = engine.rule_engine().checks[rule.check]
        for policy in POLICIES:
            argument = (rules.AuditContext(management_policy=policy) if check.audit_context
                        else policy if check.contextual else None)
            request = legacy.RuleRequest(tree, argument)
            bound = auditor_view.select(Operation(Role.AUDITOR, os, rule.id)).handler
            expected = outcome(lambda: bound(RESOURCES, request))
            assert outcome(lambda: declared[rule.id].handler(RESOURCES, request)) == expected, rule.id
            hits += expected[0] == "result" and bool(expected[1])
    assert hits, "no rule found anything on the snapshot: the comparison would not see a difference"


def test_management_exos_checks_are_the_engine_checks():
    from netops_auditor import engine

    checks = engine.rule_engine().checks
    names = [f"management_exos_{name.replace('-', '_')}" for name in
             ("vlan-empty", "vlan-policy", "port-policy", "port-native", "port-description")]
    module = audit_bindings._engine("exos").checks
    for name in names:
        assert checks[name].contextual and checks[name].status is not None
        assert checks[name] is module[name]
        assert checks[name].function.__module__ == "netops_core.plugins.xt.audit.management_exos"


HELPER_TEXT = {
    "exos": "configure snmpv3 add community {0} name {0} user v1v2c_ro\nconfigure account admin encrypted {0}\n",
    "fabric_engine": "snmp-server community {0} index first secname readview\nusername admin rwa password {0}\n",
}


@pytest.mark.parametrize("os", SYSTEMS)
def test_helper_disclosure_projects_like_legacy(helper_view, os):
    from netops_helper import legacy, plugin_host

    value = secret()
    operation = Operation(Role.HELPER, os, "disclosure")
    resources = PluginResources("edge", services=operation_context(operation, plugin_host.host()))
    declared = next(cap for cap in read_bindings.helper(os) if cap.operation == "disclosure")
    bound = helper_view.select(operation).handler
    for query in list(read_bindings._catalogue(os)) + ["unknown"]:
        request = legacy.Disclosure(query, HELPER_TEXT[os].format(value))
        projected = declared.handler(resources, request)
        assert projected == bound(RESOURCES, request), query
        assert value not in projected.text, query


@pytest.mark.parametrize("os", SYSTEMS)
def test_auditor_disclosure_projects_like_legacy(auditor_view, os):
    from netops_auditor import collect, engine, legacy, plugin_host

    assert collect.bind_collection  # the collection binds the Auditor host
    value = secret()
    key = MANIFEST[os].auditor
    operation = Operation(Role.AUDITOR, os, "disclosure")
    resources = PluginResources("edge", services=operation_context(operation, plugin_host.host()))
    declared = next(cap for cap in audit_bindings.auditor(os) if cap.operation == "disclosure")
    bound = auditor_view.select(operation).handler
    for rule in engine.load_catalog(key):
        for field in (*rule.evidence_fields, "unknown-field"):
            request = legacy.DisclosureRequest({"rule_id": rule.id}, field, f"password {value} community {value}")
            projected = declared.handler(resources, request)
            assert projected == bound(RESOURCES, request), (rule.id, field)
            # A field the catalogue does not classify is hidden (facts fields keep their value on both sides).
            assert field != "unknown-field" or value not in projected.text, rule.id


@pytest.mark.parametrize(("module", "absent"), [
    ("read.bindings", ("audit", "adapter", "plan")),
    ("audit.bindings", ("read", "adapter", "plan")),
])
def test_binding_module_loads_no_other_layer_in_a_clean_process(module, absent):
    script = (
        "import importlib, sys\n"
        f"importlib.import_module('netops_core.plugins.xt.{module}')\n"
        "print(sorted(name for name in sys.modules if name.startswith('netops_core.plugins.xt.')))\n"
    )
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    loaded = ast.literal_eval(result.stdout.strip())
    assert f"netops_core.plugins.xt.{module}" in loaded
    assert not [name for name in loaded if name.split(".")[3] in absent]
