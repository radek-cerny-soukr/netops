"""Per-role declarations of the fixed list give the same registry as the union of all roles."""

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
def role_lists():
    """Build registries from the per-role lists even if an earlier test bound the union to PLUGINS."""
    bound = registry.__dict__.pop("PLUGINS", None)
    yield
    if bound is not None:
        registry.PLUGINS = bound


@pytest.mark.parametrize("role", list(Role))
def test_role_registry_matches_the_union(role_lists, monkeypatch, role):
    own = Registry(role)
    assert own.plugins == plugins.declarations(role)
    monkeypatch.setattr(registry, "PLUGINS", plugins.union())
    full = Registry(role)
    assert _shape(own) == _shape(full)
    assert own.systems.keys() == full.systems.keys() and dict(own.aliases) == dict(full.aliases)
    for name, system in own.systems.items():
        other = full.systems[name]
        assert (system.role_keys, system.aliases, system.controller_os) == (
            other.role_keys, other.aliases, other.controller_os)


IDENTITY = {"has_hostname", "dialog", "https.management", "https.login", "certificate_date",
            "fortios.parse", "CONFIG_HEADER", "SWITCH_PORT_HEADER"}


# The families whose declaration keeps one disclosure entry per other role, with their systems.
SYSTEMS = {Family.EXTREME: ["exos", "fabric_engine"], Family.LINUX: ["linux"],
           Family.RUCKUS: ["ruckus_unleashed", "ruckus_zoneflex"]}


def test_role_declaration_holds_only_identity_entries_of_other_roles():
    for role in Role:
        for plugin in plugins.declarations(role):
            if plugin.id in SYSTEMS:
                continue  # their own test below: one disclosure entry per other role
            for system in plugin.systems:
                foreign = {cap.operation for cap in system.capabilities if cap.role is not role}
                assert foreign <= IDENTITY, (role, system.name)


@pytest.mark.parametrize("family", SYSTEMS)
def test_declaration_gives_other_roles_exactly_their_disclosure(family):
    # netops_core.plugins.{xt,lx,ru}.declaration: a role not asked for keeps only its disclosure entry.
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
