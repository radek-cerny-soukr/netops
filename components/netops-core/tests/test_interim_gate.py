"""A provisional import is restricted to its statement and its runtime dependency closure."""

import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("interim_gate", Path(__file__).with_name("support") / "check_gates.py")
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)
FILE = "components/netops-core/src/netops_core/plugins/xt/plan/exos.py"
ROW = (10, "netops_admin.example_planner", "1025-p-xt-a5")
ENTRY = (FILE, "1025-p-xt-a2", ROW[2], (ROW,))
EXCEPTION = (FILE, 3, "p-xt-a5", "V4")
IMPORT = "from netops_admin import example_planner\n"
BIND = "example_planner, = interim(example_planner)\n"


@pytest.fixture
def tree(tmp_path, monkeypatch):
    core = tmp_path / "components/netops-core"
    for package in ("netops-core/src/netops_core", "netops-core/src/netops_core/plugins",
                    "netops-core/src/netops_core/plugins/xt", "netops-admin/src/netops_admin"):
        path = core.parent / package
        path.mkdir(parents=True)
        (path / "__init__.py").write_text("")
    admin = core.parent / "netops-admin/src/netops_admin"
    (admin / "example_planner.py").write_text("from . import indirect")
    (admin / "indirect.py").write_text("")
    (admin / "other.py").write_text("")
    (core / "src/netops_core/host.py").write_text("def interim(*items): return items")
    (tmp_path / FILE).parent.mkdir()
    monkeypatch.setattr(gates, "XT_INTERIM", (ENTRY,))
    monkeypatch.setattr(gates, "EXCEPTIONS", (EXCEPTION,))
    return core


def source(core, code):
    (core.parents[1] / FILE).write_text("from netops_core.host import interim" + "\n" * 9 + code)


@pytest.mark.parametrize(("code", "detail"), [
    ("", "stale"),
    (IMPORT + "from netops_admin import other\n" + BIND, "netops_admin.other"),
    (IMPORT, "rebind"),
    (IMPORT + BIND + "try: pass\nexcept (ValueError, example_planner.Refused): pass", "except"),
    (IMPORT + "value = example_planner\n" + BIND, "rebind"),
])
def test_exact_import(tree, code, detail):
    source(tree, code)
    assert any(detail in error for error in gates.gate_boundaries(tree, (EXCEPTION,)))


def test_runtime_closure(tree):
    source(tree, IMPORT + BIND)
    assert gates.gate_boundaries(tree, (EXCEPTION,)) == []
    assert gates.gate_runtime(tree) == []
    source(tree, IMPORT + BIND + "from netops_admin import other")
    assert any("forbidden module: netops_admin.other" in error for error in gates.gate_runtime(tree))


def test_empty_table(tree, monkeypatch):
    monkeypatch.setattr(gates, "XT_INTERIM", ())
    source(tree, "import sys\nassert not any(p.endswith('netops-admin/src') for p in sys.path)")
    assert gates.gate_runtime(tree) == []


def test_removal_and_order(tree, monkeypatch):
    source(tree, IMPORT + BIND)
    assert gates.interim_errors(tree, (EXCEPTION,), completed={ROW[2]})
    assert gates.interim_errors(tree, ())
    monkeypatch.setattr(gates, "XT_INTERIM", ((FILE, ENTRY[1], "1025-p-xt-a7", (ROW,)),))
    assert any("last" in error for error in gates.interim_errors(tree, ((FILE, 3, "p-xt-a7", "V4"),)))


def test_local_import_needs_its_own_binding(tree):
    source(tree, "def read():\n    from netops_admin import example_planner\n    return example_planner")
    assert any("stale" in error for error in gates.gate_boundaries(tree, (EXCEPTION,)))
    (tree.parents[1] / FILE).write_text(
        "from netops_core.host import interim\n" + "\n" * 7 + "def read():\n    " + IMPORT + "    " + BIND)
    assert gates.gate_boundaries(tree, (EXCEPTION,)) == []


def test_empty_record_is_stale(tree, monkeypatch):
    source(tree, "")
    monkeypatch.setattr(gates, "XT_INTERIM", ((*ENTRY[:3], ()),))
    assert any("stale" in error for error in gates.gate_boundaries(tree, (EXCEPTION,)))
