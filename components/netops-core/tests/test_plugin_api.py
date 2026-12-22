"""Contract tests for declarations, before a registry or role is involved."""

import ast
import sys
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest

from netops_core import api, domain
from netops_core.api import (
    AmbiguousOperation, Capability, CapabilityKind, Family, MissingOperation,
    OperatingSystem, PluginResources, PluginV1, require_one,
)
from netops_core.domain import Operation, Role, RoleKeys, Variant


def parse(resources, text):
    return resources.target, text.splitlines()


PARSER = Capability(Role.HELPER, CapabilityKind.PARSER, "parse_status", handler=parse)
OS = OperatingSystem("fortios", RoleKeys(helper="fortinet"), (PARSER,), aliases=("fortinet",))
PLUGIN = PluginV1(Family.FORTINET, "1.0", "Fortinet", (OS,))
OPERATION = Operation(Role.HELPER, "fortios", "parse_status")


def test_declaration_preserves_os_scope_and_order():
    rule = Capability(Role.AUDITOR, CapabilityKind.RULE, "check_ports", handler=parse)
    switch = OperatingSystem("fortiswitch", RoleKeys(auditor="fortiswitch"), (rule,), controller_os="fortios")
    plugin = replace(PLUGIN, systems=(OS, switch))
    assert plugin.api == 1
    assert plugin.id == "ft"
    assert [system.name for system in plugin.systems] == ["fortios", "fortiswitch"]
    assert plugin.systems[0].aliases == ("fortinet",)
    assert switch.controller_os == OS.name
    assert switch.role_keys.helper is switch.role_keys.admin is None
    with pytest.raises(ValueError):
        replace(switch, capabilities=(PARSER,))


def test_adapter_declarations_need_no_role_import_or_implicit_admin_profile():
    assert {family.value for family in Family if family.adapted} == {"cs", "ar", "ju", "ru", "lx"}
    rule = Capability(Role.AUDITOR, CapabilityKind.RULE, "check_ports")
    keys = RoleKeys(helper="juniper_junos_els", auditor="juniper-junos")
    els = OperatingSystem("juniper_junos_els", keys, (rule,))
    plugin = PluginV1(Family.JUNIPER, "1.0", "Juniper", (els,))
    assert plugin.systems[0].capabilities[0].handler is None
    with pytest.raises(ValueError):
        replace(els, capabilities=(replace(rule, role=Role.ADMIN),))


def test_native_capability_cannot_fall_back_to_a_role_binding():
    unbound = replace(OS, capabilities=(replace(PARSER, handler=None),))
    with pytest.raises(ValueError, match="handler"):
        replace(PLUGIN, systems=(unbound,))


def test_capability_kinds_and_variant_preserve_declared_values():
    assert {kind.value for kind in CapabilityKind} == {
        "identity", "dialog", "query", "parser", "disclosure", "rule", "profile", "step_adapter",
    }
    variant = Variant("specific", model="model", version="1.2", build="0012")
    query = replace(PARSER, kind=CapabilityKind.QUERY, variant=variant, slots=("interface", "vlan"))
    assert query.variant.build == "0012"
    assert query.slots == ("interface", "vlan")


@pytest.mark.parametrize(("value", "name"), [
    (PLUGIN, "api"), (OS, "aliases"), (OS.role_keys, "helper"), (PARSER, "handler"),
    (PARSER.variant, "build"), (OPERATION, "role"), (PluginResources(target="edge"), "target"),
])
def test_contract_is_frozen(value, name):
    with pytest.raises(FrozenInstanceError):
        setattr(value, name, None)


@pytest.mark.parametrize(("value", "changes"), [
    (PLUGIN, {"id": ""}), (PLUGIN, {"version": " "}), (PLUGIN, {"vendor": None}),
    (PLUGIN, {"api": True}), (PLUGIN, {"api": 2}), (PLUGIN, {"api": 1.0}),
    (PLUGIN, {"systems": ()}), (PLUGIN, {"systems": [OS]}), (PLUGIN, {"systems": (None,)}),
    (OS, {"name": ""}), (OS, {"aliases": (" ",)}), (OS, {"aliases": ["alias"]}),
    (OS, {"role_keys": None}), (OS, {"capabilities": ()}), (OS, {"capabilities": [PARSER]}),
    (OS, {"capabilities": (None,)}), (OS, {"controller_os": ""}),
    (OS.role_keys, {"helper": None}), (OS.role_keys, {"admin": ""}),
    (PARSER, {"role": "unknown"}), (PARSER, {"kind": "other"}), (PARSER, {"operation": ""}),
    (PARSER, {"handler": 1}), (PARSER, {"slots": ["port"]}), (PARSER, {"slots": ("",)}),
    (PARSER, {"variant": None}), (PARSER.variant, {"name": ""}), (PARSER.variant, {"build": 12}),
    (OPERATION, {"os": " "}), (OPERATION, {"name": None}), (PluginResources(target="edge"), {"target": ""}),
])
def test_invalid_or_mutable_fields_are_rejected(value, changes):
    with pytest.raises((TypeError, ValueError)):
        replace(value, **changes)


def test_missing_operation_reports_only_the_requested_key():
    with pytest.raises(MissingOperation) as error:
        require_one(OPERATION, ())
    assert error.value.operation == OPERATION


def test_ambiguous_operation_does_not_pick_the_first_variant():
    other = replace(PARSER, variant=Variant("alternate"))
    with pytest.raises(AmbiguousOperation) as error:
        require_one(OPERATION, (PARSER, other))
    assert error.value.operation == OPERATION


def test_one_match_passes_bound_resources_and_typed_argument():
    match = require_one(OPERATION, (PARSER,))
    assert match is PARSER
    assert match.handler is not None
    assert match.handler(PluginResources(target="edge"), "one\ntwo") == ("edge", ["one", "two"])


def test_host_resources_keep_identity_and_service_references_private():
    device, session = object(), object()
    resources = PluginResources("edge", device=device, session=session, services=str.splitlines)
    assert resources.device is device and resources.session is session
    assert resources.services("one\ntwo") == ["one", "two"]
    assert repr(resources) == "PluginResources(target='edge')"


@pytest.mark.parametrize("module", [api, domain])
def test_contract_imports_only_core_and_stdlib(module):
    package = Path(__file__).resolve().parents[1] / "src" / "netops_core"
    source = package / (module.__name__.split(".")[-1] + ".py")
    assert Path(module.__file__).resolve() == source
    tree = ast.parse(source.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level <= 1
            if node.level:
                modules = ["netops_core." + (node.module or alias.name) for alias in node.names]
            else:
                modules = [node.module]
        else:
            continue
        for name in modules:
            # Family.adapted reads the registry data through a lazy import.
            assert name.split(".")[0] in sys.stdlib_module_names or name in {
                "netops_core.domain", "netops_core.api", "netops_core.registry",
            }, (source, node.lineno, name)


def test_plugin_identity_scope_and_validation():
    from netops_core import tested

    row = api.TestedIdentity("fortios", "build1", "device", "parse_status")
    connection = api.TestedIdentity("fortios", "build2")
    plugin = replace(PLUGIN, identities=(row, connection))
    with pytest.raises(FrozenInstanceError):
        row.build = "other"
    with pytest.raises(ValueError):
        replace(PLUGIN, identities=(replace(row, os="exos"),))
    with pytest.raises(TypeError):
        replace(PLUGIN, identities=[row])
    assert tested.identities("fortios", plugin=plugin) == (connection,)
    assert tested.identities("fortios", "parse_status", plugin=plugin) == (row,)
    assert tested.identities("fortiadc", "parse_status", plugin=plugin) == ()
    assert tested.identity_support("fortios", "build1", "device", "parse_status", plugin=plugin)["status"] == "tested"
    assert tested.identity_support("fortios", "build1", None, "parse_status", plugin=plugin)["status"] == "untested"
    assert tested.identity_support("fortios", "build1", "device", "other", plugin=plugin) is None
    assert tested.identity_support("fortios", "7.6.8 build3744", plugin=PLUGIN)["status"] == "tested"


def test_adapted_plugin_keeps_core_evidence():
    from netops_core import tested

    # Juniper is adapted and Core holds its connection evidence (26.2R1.7); Extreme is native since 1.0.25.
    assert Family.JUNIPER.adapted
    system = OperatingSystem("juniper_junos", RoleKeys(helper="juniper_junos"),
                             (replace(PARSER, handler=None),))
    plugin = PluginV1(Family.JUNIPER, "1", "Juniper", (system,),
                      identities=(api.TestedIdentity("juniper_junos", "other"),))
    assert tested.identity_support("juniper_junos", "26.2R1.7", plugin=plugin)["status"] == "tested"
    assert tested.identity_support("juniper_junos", "other", plugin=plugin)["status"] == "untested"
