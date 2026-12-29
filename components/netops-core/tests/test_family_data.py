"""The packages of the fixed list declare all registered families."""

import subprocess
import sys
import types
from pathlib import Path

import pytest

from netops_core import plugins, registry
from netops_core.api import Capability, CapabilityKind, Family, OperatingSystem, PluginV1
from netops_core.domain import Role, RoleKeys

HERE = Path(__file__).resolve()
PATHS = [str(HERE.parents[1] / "src"), str(HERE.parents[3] / "src")]


def parse(resources, text):
    return text


def _cisco(handler):
    cap = Capability(Role.HELPER, CapabilityKind.PARSER, "parse_status", handler=handler)
    return OperatingSystem("cisco_ios", RoleKeys(helper="cisco_ios"), (cap,))


EXPECTED = (Family.FORTINET, Family.EXTREME, Family.LINUX, Family.RUCKUS, Family.ARISTA, Family.JUNIPER, Family.CISCO)


# Keep the released case IDs when the expected registration changes.
@pytest.mark.parametrize("family", Family, ids=["ft-False", "xt-False", "cs-True", "ar-True",
                                               "ju-True", "ru-False", "lx-False"])
def test_adapted_matches_the_released_values(family):
    assert len(Family) == 7
    assert family in registry.native_families()
    assert [p.id for p in plugins.PLUGINS].count(family) == 1


def test_native_families_come_from_the_fixed_plugin_list():
    assert registry.native_families() == {package.FAMILY for package in plugins.PACKAGES} == set(EXPECTED)
    assert tuple(package.FAMILY for package in plugins.PACKAGES) == EXPECTED
    assert {plugin.id for plugin in plugins.PLUGINS} == registry.native_families()


def test_a_native_test_declaration_changes_adapted_without_code_changes(monkeypatch):
    package = types.ModuleType("native_cisco_test_plugin")
    package.FAMILY = Family.CISCO
    package.declaration = lambda: PluginV1(Family.CISCO, "1.0", "cisco", (_cisco(parse),))
    others = tuple(p for p in plugins.PACKAGES if p.FAMILY is not Family.CISCO)
    monkeypatch.setattr(plugins, "PACKAGES", (*others, package))

    assert registry.native_families() == set(EXPECTED)
    assert registry.role_family("cisco_ios", Role.HELPER) is Family.CISCO
    assert package.declaration().id is Family.CISCO
    with pytest.raises(ValueError, match="native capabilities require a handler"):
        PluginV1(Family.CISCO, "1.0", "cisco", (_cisco(None),))

    monkeypatch.setattr(plugins, "PACKAGES", others)
    assert registry.native_families() == set(EXPECTED) - {Family.CISCO}
    assert registry.role_family("cisco_ios", Role.HELPER) is None
    with pytest.raises(ValueError, match="native capabilities require a handler"):
        PluginV1(Family.CISCO, "1.0", "cisco", (_cisco(None),))


def test_adapted_names_no_family():
    assert not hasattr(Family, "adapted")
    assert set(Family) == registry.native_families()


@pytest.mark.parametrize("first", ["netops_core.api", "netops_core.plugins", "netops_core.registry",
                                   "netops_core.plugins.ft", "netops_core.plugins.cs"])
def test_any_import_order_resolves_without_a_cycle(first):
    code = (f"import sys; sys.path[:0] = {PATHS!r}; import importlib; importlib.import_module({first!r}); "
            "from netops_core.registry import native_families; from netops_core.api import Family; "
            "registered = native_families(); print(''.join(f.value for f in Family if f in registered))")
    result = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ftxtcsarjurulx"
