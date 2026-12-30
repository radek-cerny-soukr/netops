"""Native Cisco layers and their role-specific declarations."""

from dataclasses import replace
from pathlib import Path
import sys

import pytest

from netops_core import api, formats, plugins, registry, rules
from netops_core.domain import Role, RoleKeys
from netops_core.platforms import MANIFEST
from netops_core.plugins import cs
from netops_core.read.query import slot_contract

SYSTEMS = ("cisco_ios", "cisco_xe", "cisco_nxos")
RESOURCES = api.PluginResources("target")


def test_registered_layer_contract():
    assert cs.FAMILY.value in plugins.PACKAGE_NAMES
    prefix = cs.__name__ + "."
    root = Path(cs.__file__).parent
    selected = sorted(".".join(path.relative_to(root).with_suffix("").parts)
                      for path in root.rglob("*.py") if path.name != "__init__.py"
                      and path.relative_to(root).parts[0] not in ("adapter", "plan"))
    assert len(set(selected)) == len(selected) == 61
    for name in selected:
        module = cs.module(name)
        assert module.__name__ == prefix + name
        if name != "bindings":
            assert registry.layer(cs.FAMILY, name) is module
    with pytest.raises(KeyError) as error:
        cs.module("read.unknown")
    assert error.value.args == ((cs.FAMILY, "read.unknown"),)
    assert cs.login_patterns() is cs.module("identity.ksys").LOGIN_PATTERNS
    assert cs.firmware_records() is cs.module("identity.ksys").FIRMWARE_RECORDS
    assert cs.strict_grammars() == () and cs.snapshot_parsers() == {}
    assert all(registry.role_family(os, role) is cs.FAMILY for os in SYSTEMS for role in Role)


def test_role_selection():
    select = cs.module("bindings").capabilities
    for args in ((), ("helper",), (Role.ADMIN, None)):
        with pytest.raises(ValueError):
            cs.declaration(*args)
    with pytest.raises(ValueError):
        select("helper", SYSTEMS[0])
    for role in Role:
        with pytest.raises(KeyError):
            select(role, "arista_eos")
    _check_systems(cs.declaration(Role.ADMIN), Role.ADMIN, (146, 161, 146))


def _operations(system, role):
    return tuple(cap for cap in system.capabilities if cap.role is role)


def _check_systems(plugin, role, counts):
    assert plugin.id is cs.FAMILY and plugin.identities == cs.identities()
    assert tuple(system.name for system in plugin.systems) == SYSTEMS
    for system, count in zip(plugin.systems, counts, strict=True):
        spec = MANIFEST[system.name]
        assert system.aliases == spec.aliases
        assert system.role_keys == RoleKeys(spec.helper, spec.auditor, spec.admin)
        caps = _operations(system, role)
        assert len(caps) == len({(cap.operation, cap.variant) for cap in caps}) == count
        assert all(callable(cap.handler) for cap in system.capabilities)
        for other in set(Role) - {role}:
            lazy, = _operations(system, other)
            assert lazy.kind is api.CapabilityKind.DISCLOSURE and lazy.operation == "disclosure"
            assert lazy.requires_host == (other is Role.ADMIN)


def _native(role, counts):
    plugin, = (p for p in plugins.declarations(role) if p.id is cs.FAMILY)
    _check_systems(plugin, role, counts)
    return plugin.systems


def test_native_declarations_match_role_catalogues():
    from netops_auditor import disclosure, engine
    from netops_helper.query_catalog import READ_QUERIES

    for system in _native(Role.HELPER, (153, 180, 173)):
        queries = READ_QUERIES[system.role_keys.helper]
        project, *reads = _operations(system, Role.HELPER)
        assert replace(project, handler=None) == api.Capability(Role.HELPER, api.CapabilityKind.DISCLOSURE, "disclosure")
        assert [cap.operation for cap in reads] == list(queries)
        for cap in reads:
            entry = queries[cap.operation]
            assert replace(cap, handler=None) == api.Capability(
                Role.HELPER, api.CapabilityKind.QUERY, cap.operation, slots=tuple(entry.slots))
            assert cap.handler(RESOURCES, None) is entry
            assert cap.handler(RESOURCES, api.Slots()) == slot_contract(entry)

    catalogs = {key: engine.load_catalog(key) for key in ("cisco-ios", "cisco-nxos")}
    tree = formats.parse("line vty 0 0\n transport input telnet\n")
    context = rules.AuditContext(intent=dict(management_prefixes=(), trusted_dhcp_ports=(),
                                             dhcp_snooping_vlans=(), syslog_severity="info"))
    systems = _native(Role.AUDITOR, (23, 23, 20))
    for system in systems:
        key = system.role_keys.auditor
        project, *checks = _operations(system, Role.AUDITOR)
        assert replace(project, handler=None) == api.Capability(Role.AUDITOR, api.CapabilityKind.DISCLOSURE, "disclosure")
        for field in (*disclosure.EVIDENCE_CLASSES[key], "unknown"):
            for value in ("", "sample"):
                request = api.AuditDisclosure({}, field, value)
                assert project.handler(RESOURCES, request) == disclosure.project_value(key, {}, field, value)
        for cap, rule in zip(checks, catalogs[key], strict=True):
            assert replace(cap, handler=None) == api.Capability(Role.AUDITOR, api.CapabilityKind.RULE, rule.id)
            check = engine.rule_engine().checks[rule.check]
            assert cap.handler.args[0] is check
            assert list(cap.handler(RESOURCES, api.RuleRequest(tree, context))) == list(check.function(tree, context))
    ios, xe, _ = systems
    assert ios.role_keys.auditor == xe.role_keys.auditor
    assert _operations(ios, Role.AUDITOR)[1] is not _operations(xe, Role.AUDITOR)[1]


def test_auditor_uses_plugin_collection_and_checks():
    from netops_auditor import collect, engine, l1_cli, plugin_host

    audit = cs.module("audit.uaudit")
    family = cs.module("audit.family_cisco")
    assert plugin_host.cisco_audit() is audit
    assert collect.family_cisco.frame is family.frame
    assert collect.family_cisco.visibility.func is family.visibility
    assert collect.SSH_STEPS["cisco-ios"][3] is collect.SSH_STEPS["cisco-nxos"][1] is l1_cli.SNMP_USERS
    for key in audit.EVIDENCE_CLASSES:
        name = "checks_" + key.replace("-", "_")
        assert plugin_host.cisco_audit()._check_module(cs.FAMILY, "audit." + name) is cs.module("audit." + name)
        assert engine.catalog_path(key).parent == audit.CATALOG_DIR
        assert all(engine.rule_engine().checks[r.check] is audit._ADAPTED[r.check] for r in engine.load_catalog(key))
        assert "netops_auditor." + name not in sys.modules
    assert "netops_auditor.family_cisco" not in sys.modules


def test_unavailable_catalogue_keeps_strict_lookup(monkeypatch):
    bindings = cs.module("audit.bindings")
    engine = bindings._engine()
    original = engine.load_catalog

    def missing(key):
        if key == "cisco-ios":
            raise rules.CatalogError("unavailable")
        return original(key)

    monkeypatch.setattr(engine, "load_catalog", missing)
    monkeypatch.setattr(bindings, "_rules", bindings._rules.__wrapped__)
    for os in SYSTEMS[:2]:
        disclosure, load = bindings.auditor(os)
        assert disclosure.operation == "disclosure"
        assert load.kind is api.CapabilityKind.QUERY and load.operation == "load_catalog"
        with pytest.raises(rules.CatalogError, match="unavailable"):
            load.handler(RESOURCES, None)
    assert len(tuple(bindings.auditor(SYSTEMS[2]))) == 20
