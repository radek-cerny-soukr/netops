"""Rule 7 for the Extreme moves into P/xt: copy, pending, done move, re-export, split and --xt-complete."""

import importlib.util
from pathlib import Path
import subprocess
import sys

import pytest

GATE_PATH = Path(__file__).with_name("support") / "check_gates.py"
SPEC = importlib.util.spec_from_file_location("core_check_gates_xt", GATE_PATH)
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)

CORE = Path(__file__).resolve().parents[1]
CORE_SRC = "components/netops-core/src/netops_core/"
HELPER = "components/netops-helper/src/netops_helper/"
AUDITOR = "components/netops-auditor/src/netops_auditor/"

MOVE = (CORE_SRC + "exos_config.py", CORE_SRC + "plugins/xt/identity/exos_config.py", "1025-p-xt-i1")
SPLIT = (AUDITOR + "management.py", CORE_SRC + "plugins/xt/audit/management_exos.py", "1025-p-xt-u1")
C1 = (AUDITOR + "collect.py", CORE_SRC + "plugins/xt/audit/exos_collect.py", "1025-p-xt-c1")


def write(path, source=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


@pytest.fixture
def tree(tmp_path):
    """Core with the fixed list, the P/xt skeleton and every listed original on its path (all pending)."""
    core = tmp_path / "components/netops-core"
    write(tmp_path / "src/netops/__init__.py", "__version__ = '1'")
    write(core / "src/netops_core/__init__.py")
    write(core / "src/netops_core/plugins/__init__.py", "PACKAGES = ()")
    write(tmp_path / gates.XT_PACKAGE, "FAMILY = 'xt'")
    for role in ("helper", "auditor", "admin"):
        write(tmp_path / f"components/netops-{role}/src/netops_{role}/__init__.py")
    symbols = gates.XT_SPLITS[SPLIT[1]]
    for original, _, _ in gates.XT_READ:
        write(tmp_path / original, "".join(f"{name} = 1\n" for name in symbols) if original == SPLIT[0] else "")
    return core


def move(core, entry):
    repo = core.parents[1]
    write(repo / entry[1], (repo / entry[0]).read_text(encoding="utf-8"))
    (repo / entry[0]).unlink()


def test_list_is_literal_and_complete():
    assert len(gates.XT_READ) == 42 and len(set(gates.XT_READ)) == 42
    assert gates.XT_PARTS == {"read": gates.XT_READ, "write": gates.XT_WRITE}
    assert MOVE in gates.XT_READ and SPLIT in gates.XT_READ and gates.XT_READ[41] == C1
    assert set(gates.XT_SPLITS) == {SPLIT[1], C1[1]} and len(gates.XT_SPLITS[SPLIT[1]]) == 20
    for original, target, point in gates.XT_READ:
        assert point.startswith("1025-p-xt-") and original != target
        assert target.startswith(CORE_SRC + "plugins/xt/") or target.startswith("components/netops-core/tests/test_xt_")


def test_all_pending_passes_and_lists_every_entry(tree):
    errors, pending = gates.xt_removal(tree)
    assert errors == [] and pending == [*gates.XT_READ, *gates.XT_WRITE]


def test_copy_fails(tree):
    write(tree.parents[1] / MOVE[1], "")
    errors, pending = gates.xt_removal(tree)
    assert errors == [f"rule 7: xt {MOVE[2]} {MOVE[0]} -> {MOVE[1]}: both paths exist (copy instead of a move)"]
    assert MOVE not in pending


def test_done_move_passes(tree):
    move(tree, MOVE)
    errors, pending = gates.xt_removal(tree)
    assert errors == [] and MOVE not in pending and len(pending) == 41 + len(gates.XT_WRITE)


@pytest.mark.parametrize(("relative", "source"), [
    (CORE_SRC + "exos_cfg.py", "from .plugins.xt.identity.exos_config import parse\n__all__ = ('parse',)"),
    (HELPER + "exos_identity.py", "from netops_core.plugins.xt.identity.exos_config import parse, header"),
])
def test_re_export_under_another_name_fails(tree, relative, source):
    move(tree, MOVE)
    write(tree.parents[1] / relative, source)
    errors, _ = gates.xt_removal(tree)
    assert len(errors) == 1 and errors[0].startswith(f"rule 7: {relative}") and "under another name" in errors[0]


def test_re_export_of_a_pending_entry_is_not_checked_yet(tree):
    write(tree.parents[1] / CORE_SRC / "exos_cfg.py", "from .exos_config import parse\n__all__ = ('parse',)")
    assert gates.xt_removal(tree)[0] == []


def test_incomplete_split_fails_and_a_complete_split_passes(tree):
    repo = tree.parents[1]
    symbols = gates.XT_SPLITS[SPLIT[1]]
    write(repo / SPLIT[1], "".join(f"{name} = 1\n" for name in symbols[1:]))
    write(repo / SPLIT[0], f"{symbols[0]} = 1\n{symbols[1]} = 1\ndef load_policy():\n    return None\n")
    errors, pending = gates.xt_removal(tree)
    label = f"rule 7: xt {SPLIT[2]} {SPLIT[0]} -> {SPLIT[1]}"
    assert errors == [f"{label}: split symbols still defined in the original: {', '.join(sorted(symbols[:2]))}",
                      f"{label}: split symbols not defined in the target: {symbols[0]}"]
    assert SPLIT not in pending
    write(repo / SPLIT[1], "".join(f"{name} = 1\n" for name in symbols))
    write(repo / SPLIT[0], f"from netops_core import registry\ndef load_policy():\n    return {symbols[0]!r}\n")
    assert gates.xt_removal(tree)[0] == []


@pytest.mark.parametrize(("statement", "allowed"), [
    ("from netops_core import audit_shared as _hit", False),
    ("import netops_core.audit_shared as _hit", False),
    ("from ....audit_shared import hit as _hit", False),
    ("from .helpers import hit as _hit", True),
    ("from netops_core.plugins.xt.audit.helpers import hit as _hit", True),
])
def test_split_target_only_counts_imports_from_xt(tree, statement, allowed):
    repo = tree.parents[1]
    write(repo / SPLIT[0], "def load_policy():\n    return None\n")
    definitions = "".join(f"{name} = 1\n" for name in gates.XT_SPLITS[SPLIT[1]] if name != "_hit")
    write(repo / SPLIT[1], statement + "\n" + definitions)
    errors, pending = gates.xt_removal(tree)
    assert SPLIT not in pending
    label = f"rule 7: xt {SPLIT[2]} {SPLIT[0]} -> {SPLIT[1]}"
    assert errors == ([] if allowed else [label + ": split symbols not defined in the target: _hit"])


@pytest.mark.parametrize(("statement", "imported"), [
    ("from netops_core.plugins.xt.audit.management_exos import ports, exos_model\n", "exos_model, ports"),
    ("from netops_core.plugins.xt.audit.management_exos import port_inventory as port_inventory\n",
     "port_inventory"),
    ("def load_policy():\n    from netops_core.plugins.xt.audit.management_exos import _exos\n    return _exos\n",
     "_exos"),
])
def test_split_symbol_imported_back_into_the_original_fails(tree, statement, imported):
    """Review R3a-0 N2: an original that imports a moved name again (instead of defining it) keeps a re-export."""
    repo = tree.parents[1]
    symbols = gates.XT_SPLITS[SPLIT[1]]
    write(repo / SPLIT[1], "".join(f"{name} = 1\n" for name in symbols))
    write(repo / SPLIT[0], statement + "def validate_policy():\n    return None\n")
    errors, pending = gates.xt_removal(tree)
    assert errors == [f"rule 7: xt {SPLIT[2]} {SPLIT[0]} -> {SPLIT[1]}: split symbols imported into the original: "
                      + imported]
    assert SPLIT not in pending


def test_complete_part_turns_pending_into_failure(tree):
    move(tree, MOVE)
    errors, pending = gates.xt_removal(tree, ("read",))
    assert pending == list(gates.XT_WRITE) and len(errors) == 41
    assert all(error.endswith(" is still pending (--xt-complete read)") for error in errors)
    result = subprocess.run([sys.executable, "-I", "-B", str(GATE_PATH), "--root", str(tree), "--removal",
                             "--xt-complete", "read"], capture_output=True, text=True, timeout=120)
    assert result.returncode == 1
    failed = [line for line in result.stdout.splitlines() if line.startswith("gate_removal=failed detail=")]
    assert len(failed) == 41 and result.stdout.splitlines()[-1] == "gate_removal=failed"


@pytest.mark.parametrize("extra", [["--removal"], []])
def test_complete_part_prints_each_manifest_entry_once(tree, extra):
    move(tree, MOVE)
    result = subprocess.run([sys.executable, "-I", "-B", str(GATE_PATH), "--root", str(tree), *extra,
                             "--xt-complete", "read"], capture_output=True, text=True, timeout=120)
    assert result.returncode == 1
    lines = result.stdout.splitlines()
    assert [line for line in lines if line.startswith("gate_xt=pending")] == [
        f"gate_xt=pending detail={point} {original} -> {target}" if target else
        f"gate_xt=pending detail={point} {original} (part)"
        for original, target, point in gates.XT_PARTS["write"]
    ]
    pending = [entry for entry in gates.XT_PARTS["read"] if entry != MOVE]
    assert len(pending) == 41
    for original, target, point in pending:
        assert len([line for line in lines if f"rule 7: xt {point} {original} -> {target} " in line]) == 1


def test_removal_mode_lists_pending_and_passes(tree):
    result = subprocess.run([sys.executable, "-I", "-B", str(GATE_PATH), "--root", str(tree), "--removal"],
                            capture_output=True, text=True, timeout=120)
    lines = result.stdout.splitlines()
    assert result.returncode == 0, result.stdout + result.stderr
    assert lines == [f"gate_xt=pending detail={point} {original} -> {target}" if target else
                     f"gate_xt=pending detail={point} {original} (part)"
                     for original, target, point in (*gates.XT_READ, *gates.XT_WRITE)] + ["gate_removal=passed"]


def test_default_run_reports_xt_failures_under_roles(tree):
    write(tree.parents[1] / MOVE[1], "")
    xt = [error for error in gates.check(tree)["roles"] if error.startswith("rule 7: xt ")]
    assert xt == [f"rule 7: xt {MOVE[2]} {MOVE[0]} -> {MOVE[1]}: both paths exist (copy instead of a move)"]


def test_repository_has_no_xt_failure():
    assert (CORE.parents[1] / gates.XT_PACKAGE).is_file()
    errors, pending = gates.xt_removal(CORE)
    assert errors == []
    assert len(pending) <= len(gates.XT_READ) + len(gates.XT_WRITE)
