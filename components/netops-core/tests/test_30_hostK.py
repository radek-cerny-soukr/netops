"""Core registry contracts for native Cisco registration."""

import pytest

from netops_core import failed_login, firmware_warnings, plugins, registry, tested
from netops_core.api import Family
from netops_core.disclosure_strict import projection
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.plugins import cs

SYSTEMS = ("cisco_ios", "cisco_xe", "cisco_nxos")


@pytest.mark.parametrize(("role", "counts"), [
    (Role.HELPER, (153, 180, 173)),
    (Role.AUDITOR, (23, 23, 20)),
    (Role.ADMIN, (146, 161, 146)),
])
def test_roles_use_native_cisco_operations(role, counts):
    from netops_admin import plugin_host as admin
    from netops_auditor import plugin_host as auditor
    from netops_helper import plugin_host as helper

    assert Family.CISCO in registry.native_families()
    view = {Role.HELPER: helper, Role.AUDITOR: auditor, Role.ADMIN: admin}[role].registry()
    assert view.role is role
    plugin, = (p for p in view.plugins if p.id is Family.CISCO)
    assert tuple(s.name for s in plugin.systems) == SYSTEMS
    for system, count in zip(plugin.systems, counts, strict=True):
        key = getattr(system.role_keys, role.value)
        assert registry.role_family(key, role) is Family.CISCO
        declared = tuple(cap for cap in system.capabilities if cap.role is role)
        bound = tuple(cap for op, caps in view.operations.items() if op.os == system.name for cap in caps)
        assert len(bound) == count and all(callable(cap.handler) for cap in bound)
        assert bound == declared


def _check_grammars():
    cisco = registry.layer(Family.CISCO, "disclosure.kmask").grammars()
    default = projection.default_grammars()
    assert cs.strict_grammars() == ()
    assert tuple(default[i] for i in (0, 1, 7, 8)) == cisco
    names = [grammar.name for grammar in default]
    assert all(names.count(grammar.name) == 1 for grammar in cisco)
    return registry.strict_grammars(), default, projection.strict_layer()


def test_registry_only_exposes_registered_package_data(monkeypatch):
    assert cs in plugins.PACKAGES and Family.CISCO in registry.native_families()
    assert registry.tested_identities() == tuple(row for package in plugins.PACKAGES for row in package.identities())
    assert tuple(row for row in registry.tested_identities() if row.os in SYSTEMS) == cs.identities()
    with monkeypatch.context() as patch:
        patch.setattr(plugins, "PACKAGES", tuple(p for p in plugins.PACKAGES if p is not cs))
        with pytest.raises(KeyError):
            registry.layer(Family.CISCO, "identity.ksys")
        for os in SYSTEMS:
            assert registry.login_patterns(os) is None
            assert registry.firmware_records(os) is None
            assert failed_login.patterns(os) == ()
            assert failed_login.account_names(os, "username example") == frozenset()
            with firmware_warnings.firmware_result() as finish:
                firmware_warnings.observe_cli("device", os, "show version", 0, "unreadable")
                assert finish({}) == {}
    strict, _, _ = _check_grammars()
    assert strict == tuple(grammar for package in plugins.PACKAGES for grammar in package.strict_grammars())


def test_cisco_registration_preserves_order_and_uses_package_data(monkeypatch):
    identities = registry.tested_identities()
    builds = tuple(tested.VERIFIED_FIRMWARE.items())
    cisco = tuple(row for os in SYSTEMS for row in tested.identities(os))
    logins = {os: registry.login_patterns(os) for os in SYSTEMS}
    records = registry.layer(Family.CISCO, "identity.ksys").FIRMWARE_RECORDS
    other = {os: (registry.login_patterns(os), registry.firmware_records(os)) for os in MANIFEST if os not in SYSTEMS}
    grammars = _check_grammars()

    with monkeypatch.context() as patch:
        # Exercise the literal import before the fixed list has been cached.
        patch.delitem(vars(plugins), "PACKAGES")
        assert registry._package(Family.CISCO) is cs
        assert Family.CISCO in registry.native_families()
        assert identities[-len(cisco):] == cisco == cs.identities()
        assert tuple(tested.VERIFIED_FIRMWARE.items()) == builds
        assert tuple(cs.login_patterns()) == ("cisco_nxos", "cisco_ios", "cisco_xe")
        assert tuple(cs.firmware_records()) == SYSTEMS
        for os in SYSTEMS:
            assert tested.identities(os) == tuple(row for row in cisco if row.os == os)
            assert registry.login_patterns(os) is cs.login_patterns()[os] is logins[os]
            assert registry.firmware_records(os) is cs.firmware_records()[os] is records[os]
            for role in Role:
                assert registry.role_family(getattr(MANIFEST[os], role.value), role) is Family.CISCO
        for os, expected in other.items():
            assert (registry.login_patterns(os), registry.firmware_records(os)) == expected
        assert _check_grammars() == grammars

    assert registry.tested_identities() is identities
