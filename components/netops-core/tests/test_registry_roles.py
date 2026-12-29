"""Reading the union preserves each role's declarations and callable operations."""

from dataclasses import replace

import pytest

from netops_core import plugins, registry
from netops_core.api import CapabilityKind, Family
from netops_core.domain import Role
from netops_core.registry import Registry


def _shape(view):
    # Handlers are fresh objects per declaration; compare everything else and keep the handler's presence.
    return {op: tuple((replace(cap, handler=None), callable(cap.handler)) for cap in caps)
            for op, caps in view.operations.items()}


@pytest.fixture
def role_lists(monkeypatch):
    """Start without an override or a previously built role."""
    monkeypatch.delitem(vars(registry), "PLUGINS", raising=False)
    monkeypatch.setattr(plugins, "_ROLES", {})
    yield
    vars(registry).pop("PLUGINS", None)


@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("union_first", [True, False])
def test_reading_plugins_preserves_role_declarations(role_lists, role, union_first):
    first = None if union_first else Registry(role)
    union = registry.PLUGINS
    assert union is plugins.union() is registry.PLUGINS
    view = Registry(role)
    expected = plugins.declarations(role)
    for plugin in expected:
        for system in plugin.systems:
            actual = view.systems[system.name]
            assert actual.role_keys == system.role_keys
            assert len(actual.capabilities) == len(system.capabilities)
            assert actual.capabilities == system.capabilities
    assert view.plugins == expected
    assert all(op.role is role and all(callable(cap.handler) for cap in caps)
               for op, caps in view.operations.items())
    if first is not None:
        assert first.plugins == expected
        assert first.systems == view.systems and first.operations == view.operations
    assert "PLUGINS" not in vars(registry)


@pytest.mark.parametrize("role", list(Role))
def test_role_registry_matches_the_union(role_lists, monkeypatch, role):
    own = Registry(role)
    assert own.plugins == plugins.declarations(role)
    original = _shape(own)
    monkeypatch.setitem(vars(registry), "PLUGINS", plugins.union())
    full = Registry(role)
    assert full.plugins == plugins.union()
    assert own.plugins == plugins.declarations(role)
    assert tuple(own.operations) == tuple(full.operations)
    assert _shape(own) == original == _shape(full)
    assert own.systems.keys() == full.systems.keys() and dict(own.aliases) == dict(full.aliases)
    for name, system in own.systems.items():
        other = full.systems[name]
        assert (system.role_keys, system.aliases, system.controller_os) == (
            other.role_keys, other.aliases, other.controller_os)


IDENTITY = {"has_hostname", "dialog", "https.management", "https.login", "certificate_date",
            "fortios.parse", "CONFIG_HEADER", "SWITCH_PORT_HEADER"}


# The families whose declaration keeps one disclosure entry per other role, with their systems.
SYSTEMS = {Family.EXTREME: ["exos", "fabric_engine"], Family.LINUX: ["linux"],
           Family.RUCKUS: ["ruckus_unleashed", "ruckus_zoneflex"],
           Family.CISCO: ["cisco_ios", "cisco_xe", "cisco_nxos"]}


def test_role_declaration_holds_only_identity_entries_of_other_roles():
    for role in Role:
        for plugin in plugins.declarations(role):
            if plugin.id in SYSTEMS:
                continue  # their own test below: one disclosure entry per other role
            for system in plugin.systems:
                if plugin.id in (Family.ARISTA, Family.JUNIPER):
                    # ELS has no Admin role, even when building the Admin registry.
                    roles = [Role.HELPER, Role.AUDITOR] if system.name == "juniper_junos_els" else list(Role)
                    foreign = [cap for cap in system.capabilities if cap.role is not role]
                    assert [cap.role for cap in foreign] == [other for other in roles if other is not role]
                    assert all(cap.kind is CapabilityKind.DISCLOSURE and cap.operation == "disclosure"
                               and callable(cap.handler) and cap.requires_host == (cap.role is Role.ADMIN)
                               for cap in foreign)
                    own = [cap for cap in system.capabilities if cap.role is role]
                    assert bool(own) == (role in roles)
                    if own:
                        assert own[0].kind is CapabilityKind.DISCLOSURE
                    continue
                foreign = {cap.operation for cap in system.capabilities if cap.role is not role}
                assert foreign <= IDENTITY, (role, system.name)


@pytest.mark.parametrize("family", SYSTEMS)
def test_declaration_gives_other_roles_exactly_their_disclosure(family):
    # netops_core.plugins.{xt,lx,ru,cs}.declaration: a role not asked for keeps only its disclosure entry.
    for role in Role:
        (plugin,) = [plugin for plugin in plugins.declarations(role) if plugin.id is family]
        assert [system.name for system in plugin.systems] == SYSTEMS[family]
        for system in plugin.systems:
            foreign = [cap for cap in system.capabilities if cap.role is not role]
            assert [cap.role for cap in foreign] == [other for other in Role if other is not role], (role, system.name)
            assert {(cap.kind, cap.operation) for cap in foreign} == {
                (CapabilityKind.DISCLOSURE, "disclosure")}, (role, system.name)
            assert {cap.operation for cap in foreign} <= IDENTITY | {"disclosure"}, (role, system.name)
            assert all(callable(cap.handler) for cap in foreign), (role, system.name)
            own = [cap for cap in system.capabilities if cap.role is role]
            assert own and own[0].kind is CapabilityKind.DISCLOSURE, (role, system.name)
