"""Role catalogues are owned by the registered plugins."""

from netops_core import plugins, registry
from netops_core.api import CapabilityKind, Family
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.plugins import cs


def test_auditor_declares_only_rules_and_disclosure():
    plugin = cs.declaration(Role.AUDITOR)
    assert plugin.systems
    for system in plugin.systems:
        disclosure, *rules = (cap for cap in system.capabilities if cap.role is Role.AUDITOR)
        assert (disclosure.kind, disclosure.operation) == (CapabilityKind.DISCLOSURE, "disclosure")
        assert rules and all(cap.kind is CapabilityKind.RULE and callable(cap.handler) for cap in rules)


def test_catalogue_filter_follows_registration_for_all_roles(monkeypatch):
    for role in Role:
        assert {registry.role_family(key, role) for key in ("arista_eos", "juniper_junos")} == {
            Family.ARISTA, Family.JUNIPER}
    monkeypatch.setitem(vars(plugins), "PACKAGES", ())
    monkeypatch.setattr(plugins, "_ROLES", {})
    for role in Role:
        assert registry.role_family("arista_eos", role) is None
        assert registry.role_family("juniper_junos", role) is None
        assert not registry.Registry(role).operations


def test_shared_auditor_key_and_exact_catalogue_set():
    systems = [s for plugin in plugins.declarations(Role.AUDITOR) for s in plugin.systems]
    assert {s.role_keys.auditor for s in systems if s.role_keys.auditor} == {
        spec.auditor for spec in MANIFEST.values() if spec.auditor}
    ios = [s for s in systems if s.role_keys.auditor == "cisco-ios"]
    assert [s.name for s in ios] == ["cisco_ios", "cisco_xe"]
    assert [c.operation for c in ios[0].capabilities if c.role is Role.AUDITOR] == [
        c.operation for c in ios[1].capabilities if c.role is Role.AUDITOR]
    junos = [s for s in systems if s.role_keys.auditor == "juniper-junos"]
    assert [s.name for s in junos] == ["juniper_junos", "juniper_junos_els"]
    assert junos[1].role_keys.admin is None
