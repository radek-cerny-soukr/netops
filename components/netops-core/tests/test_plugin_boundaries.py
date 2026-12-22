"""Exercise both the source rules and fresh interpreter imports on temporary packages."""

import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "core_check_gates", Path(__file__).with_name("support") / "check_gates.py",
)
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)


def write(path, source=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


@pytest.fixture
def core(tmp_path):
    root = tmp_path / "components/netops-core"
    write(tmp_path / "src/netops/__init__.py", "__version__ = '1'")
    write(root / "src/netops_core/__init__.py", "from netops import __version__")
    write(root / "src/netops_core/plugins/__init__.py")
    write(root / "src/netops_core/plugins/one/__init__.py")
    write(root / "src/netops_core/plugins/two.py")
    return root


@pytest.mark.parametrize("source", [
    "from ..two import parse",
    "from .. import two as parser",
    "from netops_core.plugins import two",
    "import netops_core.plugins.two as parser",
    "from importlib import import_module\nimport_module('..two', __package__)",
    "__import__('two', globals(), locals(), ['parse'], 2)",
    "from importlib import import_module\nimport_module(platform)",
    "from netops import __version__",
    "def load():\n    import netops_admin",
])
def test_plugin_may_not_import_siblings_or_roles(core, source):
    write(core / "src/netops_core/plugins/one/parser.py", source)
    assert any("parser.py:" in error for error in gates.gate_core_stdlib(core))


@pytest.mark.parametrize("role", ["helper", "auditor", "admin"])
@pytest.mark.parametrize("source", [
    "from netops_core import plugins as family",
    "import netops_core.plugins.one",
    "__import__('netops_core', fromlist=['plugins'])",
    "from netops_core.registry import PLUGINS",
    "from netops_core import registry\nfamily = registry.PLUGINS[0]",
    "def select():\n    from netops_core.plugins import one",
    "from importlib import import_module as load\nload('netops_core.plugins.one')",
    "import importlib\nimportlib.import_module(inventory['os'])",
    "__import__(platform)",
])
def test_roles_must_use_the_registry(core, role, source):
    path = core.parent / f"netops-{role}/src/netops_{role}/adapter.py"
    write(path, source)
    assert any("adapter.py:" in error for error in gates.gate_roles(core))


def test_existing_adapter_name_cannot_hide_inventory_import(core):
    write(core.parent / "netops-helper/src/netops_helper/overview/__init__.py",
          "from importlib import import_module\n"
          "def adapter(platform):\n    name = platform\n    return import_module(name)")
    assert gates.gate_roles(core)


def test_qualified_reference_to_own_plugin_is_allowed(core):
    write(core / "src/netops_core/plugins/one/parser.py",
          "import netops_core.plugins.one\nfamily = netops_core.plugins.one")
    assert gates.gate_core_stdlib(core) == []


@pytest.mark.parametrize("initializer", ["", "from . import one, two"])
def test_implicit_sibling_import_at_startup_fails(core, initializer):
    write(core / "src/netops_core/plugins/__init__.py", initializer)
    write(core / "src/netops_core/plugins/one/__init__.py",
          "import builtins\ngetattr(builtins, '__import__')('netops_core.plugins.two')")
    assert gates.gate_core_stdlib(core) == []
    assert any("plugins.two" in error for error in gates.gate_runtime(core))


def test_an_earlier_target_cannot_supply_a_missing_dependency(core):
    plugins = core / "src/netops_core/plugins"
    write(plugins / "one/__init__.py", "import sys\nsys.modules['netops_core.adapter'] = sys.modules[__name__]")
    write(plugins / "two.py", "import netops_core.adapter")
    assert gates.gate_core_stdlib(core) == []
    assert any("plugins.two failed to import" in error and "netops_core.adapter" in error
               for error in gates.gate_runtime(core))


def test_fixed_list_own_modules_and_registry_are_allowed(core):
    package = core / "src/netops_core"
    write(package / "plugins/__init__.py", "from . import one, two")
    write(package / "plugins/one/__init__.py", "from . import parser")
    write(package / "plugins/one/parser.py", "from ... import __version__\nimport json")
    write(core.parent / "netops-admin/src/netops_admin/main.py", "from netops_core.registry import Registry")
    assert not any(gates.check(core, exceptions=()).values())


@pytest.mark.parametrize("filename", ["__init__.py", "plugins/one/__init__.py", "plugins/two.py"])
def test_clean_process_checks_actual_imports_even_outside_the_fixed_list(core, filename):
    # The static import nodes only mention builtins. The role really loads at startup.
    write(core / "src/netops_helper/__init__.py")
    write(core / "src/netops_core" / filename, "import builtins\ngetattr(builtins, '__import__')('netops_helper')")
    assert gates.gate_core_stdlib(core) == []
    assert any("netops_helper" in error for errors in gates.check(core).values() for error in errors)


def test_missing_dependency_cannot_be_supplied_by_pythonpath(core, tmp_path, monkeypatch):
    write(tmp_path / "old/stale_adapter.py")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "old"))
    write(core / "src/netops_core/plugins/two.py", "import stale_adapter")
    assert any("stale_adapter" in error for error in gates.gate_runtime(core))
