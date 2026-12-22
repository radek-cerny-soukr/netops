"""Family.adapted is registry data: the plugin packages of the fixed list declare native families."""

import ast
import inspect
import subprocess
import sys
import textwrap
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


def _linux(handler):
    cap = Capability(Role.HELPER, CapabilityKind.PARSER, "parse_status", handler=handler)
    return OperatingSystem("linux", RoleKeys(helper="linux"), (cap,))


# Extreme is native since 1.0.25 (netops_core.plugins.xt in the fixed list); 1.0.24 released it as adapted.
@pytest.mark.parametrize("family, adapted", [
    (Family.FORTINET, False),
    (Family.EXTREME, False),
    (Family.CISCO, True),
    (Family.ARISTA, True),
    (Family.JUNIPER, True),
    (Family.RUCKUS, True),
    (Family.LINUX, True),
])
def test_adapted_matches_the_released_values(family, adapted):
    assert len(Family) == 7
    assert family.adapted is adapted


def test_native_families_come_from_the_fixed_plugin_list():
    assert registry.native_families() == {package.FAMILY for package in plugins.PACKAGES} == {
        Family.FORTINET, Family.EXTREME}
    assert tuple(package.FAMILY for package in plugins.PACKAGES) == (Family.FORTINET, Family.EXTREME)
    assert {plugin.id for plugin in plugins.PLUGINS} == registry.native_families()


def test_a_native_test_declaration_changes_adapted_without_code_changes(monkeypatch):
    package = types.ModuleType("native_linux_test_plugin")
    package.FAMILY = Family.LINUX
    package.declaration = lambda: PluginV1(Family.LINUX, "1.0", "linux", (_linux(parse),))
    monkeypatch.setattr(plugins, "PACKAGES", plugins.PACKAGES + (package,))

    assert Family.LINUX.adapted is False
    assert {family for family in Family if not family.adapted} == {Family.FORTINET, Family.EXTREME, Family.LINUX}
    assert package.declaration().id is Family.LINUX
    # The native contract now applies to the declared family: no role binding may fill a gap.
    with pytest.raises(ValueError, match="native capabilities require a handler"):
        PluginV1(Family.LINUX, "1.0", "linux", (_linux(None),))

    monkeypatch.undo()
    assert Family.LINUX.adapted is True
    assert {family for family in Family if not family.adapted} == {Family.FORTINET, Family.EXTREME}
    assert PluginV1(Family.LINUX, "1.0", "linux", (_linux(None),)).id is Family.LINUX


def test_adapted_names_no_family():
    source = textwrap.dedent(inspect.getsource(Family.adapted.fget))
    names = {node.attr for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Attribute)}
    names |= {node.id for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Name)}
    literals = {node.value for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Constant)}
    assert not names & {family.name for family in Family}
    assert not literals & {family.value for family in Family}


@pytest.mark.parametrize("first", ["netops_core.api", "netops_core.plugins", "netops_core.registry",
                                   "netops_core.plugins.ft", "netops_core.legacy"])
def test_any_import_order_resolves_without_a_cycle(first):
    code = (f"import sys; sys.path[:0] = {PATHS!r}; import importlib; importlib.import_module({first!r}); "
            "from netops_core.api import Family; print(''.join(f.value for f in Family if not f.adapted))")
    result = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ftxt"
