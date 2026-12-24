import importlib.util
import os
from pathlib import Path
from types import ModuleType

import pytest

GATE_SPEC = importlib.util.spec_from_file_location(
    "core_check_gates", Path(__file__).with_name("support") / "check_gates.py",
)
gates = importlib.util.module_from_spec(GATE_SPEC)
GATE_SPEC.loader.exec_module(gates)


@pytest.mark.parametrize(("filename", "source", "allowed"), [
    ("__init__.py", "from netops import __version__", True),
    ("__init__.py", "from netops import __version__, gateway", False),
    ("__init__.py", "from netops.gateway import __version__", False),
    ("transport.py", "from netops import __version__", False),
])
def test_only_the_package_initializer_can_import_the_shared_version(tmp_path, filename, source, allowed):
    package = tmp_path / "src" / "netops_core"
    package.mkdir(parents=True)
    (package / filename).write_text(source, encoding="utf-8")
    errors = gates.gate_core_stdlib(tmp_path)
    if allowed:
        assert errors == []
    else:
        assert errors == [f"src/netops_core/{filename}:1 imports a module outside the standard library: netops"]


@pytest.mark.parametrize("source", [
    "def load():\n    import os, netops_helper.tables",
    "if False:\n    from netops_auditor import engine",
    "from ..netops_admin import changeset",
    "from importlib import import_module as load\nload(inventory.os)",
    "import importlib as lib\nlib.import_module(name=platform)",
    "def select(name):\n    return __import__(name)",
    "from builtins import __import__ as load\nload('netops_helper')",
    "import importlib\nimportlib.import_module('netops.gateway')",
    "import importlib\nimportlib.import_module('.plugins.one', __package__)",
])
def test_core_rejects_nested_relative_and_dynamic_dependencies(tmp_path, source):
    package = tmp_path / "src/netops_core"
    package.mkdir(parents=True)
    (package / "transport.py").write_text(source)
    assert any("transport.py:" in error for error in gates.gate_core_stdlib(tmp_path))


def test_registry_can_import_the_fixed_plugin_list(tmp_path):
    package = tmp_path / "src/netops_core"
    package.mkdir(parents=True)
    (package / "registry.py").write_text("from .plugins import PLUGINS")
    assert gates.gate_core_stdlib(tmp_path) == []


def _runtime_tree(tmp_path, plugin):
    root = tmp_path / "components/netops-core"
    package = root / "src/netops_core/plugins/example"
    package.mkdir(parents=True)
    (root / "src/netops_core/__init__.py").write_text("")
    (root / "src/netops_core/plugins/__init__.py").write_text("")
    (package / "__init__.py").write_text(plugin)
    return root


def test_runtime_accepts_internal_modules_of_the_standard_library(tmp_path):
    # traceback of Python 3.15.3 loads _missing_stdlib_info, which sys.stdlib_module_names does not list.
    assert gates.gate_runtime(_runtime_tree(tmp_path, "import traceback\n")) == []


def test_runtime_rejects_a_module_outside_the_standard_library(tmp_path):
    root = _runtime_tree(tmp_path, "import traceback\nimport _foreign_module\n")
    (root / "src/_foreign_module.py").write_text("")
    assert gates.gate_runtime(root) == [
        "netops_core.plugins.example loaded forbidden module: _foreign_module"]


@pytest.mark.parametrize(("location", "accepted"), [
    ("_internal.py", True),
    ("lib-dynload/_internal.so", True),
    ("site-packages/_internal.py", False),
    ("dist-packages/_internal/__init__.py", False),
    ("../_internal.py", False),
    (None, False),
])
def test_the_standard_library_is_recognized_by_location(location, accepted):
    module = ModuleType("_internal")
    if location:
        module.__file__ = str(Path(os.__file__).parent / location)
    assert gates._in_stdlib(module) is accepted
