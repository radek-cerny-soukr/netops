"""The Admin execution is split by responsibility; netops_admin.execute stays its entry with every name."""

import ast
from pathlib import Path
import symtable

import pytest

from netops_admin import execute

PACKAGE = Path(execute.__file__).parent
# One characteristic name of every part.
PARTS = {
    "execute_values": "PLAN_CHANGED", "execute_journal": "_finish", "execute_adapters": "_adapter",
    "execute_wait": "_Deadline", "execute_return": "_settle_after_expiry", "execute_compensating": "_compensate",
    "execute_fabric_engine": "_fabric_engine_apply", "execute_fabric_engine_ops": "fabric_engine_restore",
    "execute_prepare": "_prepared", "execute_apply": "apply", "execute_preview": "preview",
    "execute_clear": "_execute_clear", "execute_change": "_execute", "execute_undo": "undo",
    "execute_recover": "recover", "execute_unblock": "unblock",
}
ENTRY = {"Runtime", "_keyed", "_target_lock", "run_maintenance", "load_profiles"}
# Tests replace these names on the entry, so the parts must read them there at every call.
REPLACED = {
    "PREVIEW_TICKET_SECONDS", "_adapter", "_audit_start", "_budgets", "_count_rejection", "_deliver_notification",
    "_execute", "_fabric_engine_audit_after", "_finish", "_known", "_measured", "_persist", "_prepared",
    "_restarted_end", "_settle_after_expiry", "_spec", "_step", "_target", "_wait_for_ios_enrollment_expiry", "apply",
    "gate_plan", "load_profiles", "preview", "preview_undo", "recover", "refresh_delivery", "since_on_sent",
    "target_lock", "time", "undo",
}


def tree(module):
    return ast.parse((PACKAGE / (module + ".py")).read_text(encoding="utf-8"))


def global_reads(module):
    """Names that the functions of a module read from the module itself, not from their own scope."""
    path = PACKAGE / (module + ".py")
    tables, names = [symtable.symtable(path.read_text(encoding="utf-8"), str(path), "exec")], set()
    while tables:
        table = tables.pop()
        tables += table.get_children()
        names |= {symbol.get_name() for symbol in table.get_symbols() if symbol.is_global() and symbol.is_referenced()}
    return names


def defined(module):
    names = []
    for node in tree(module).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.append(node.name)
        elif isinstance(node, ast.Assign):
            names += [name.id for target in node.targets for name in ast.walk(target) if isinstance(name, ast.Name)]
    return names


def test_entry_keeps_only_the_runtime_and_the_profile_loader():
    assert set(defined("execute")) == ENTRY


def test_the_parts_are_complete():
    assert {path.stem for path in PACKAGE.glob("execute_*.py")} == set(PARTS)


@pytest.mark.parametrize("module,name", PARTS.items())
def test_part_owns_its_names_and_the_entry_exports_them(module, name):
    names = defined(module)
    assert name in names
    assert len(names) == len(set(names))
    part = __import__("netops_admin." + module, fromlist=["*"])
    for each in names:
        assert vars(execute)[each] is vars(part)[each], each


def test_every_name_has_one_owner():
    names = [name for module in ("execute", *PARTS) for name in defined(module)]
    assert sorted(names) == sorted(set(names))


@pytest.mark.parametrize("module", PARTS)
def test_part_reaches_the_entry_only_at_run_time(module):
    for node in tree(module).body:
        if isinstance(node, ast.ImportFrom):
            imported = {f"{node.module}.{alias.name}" for alias in node.names} | {node.module}
        elif isinstance(node, ast.Import):
            imported = {alias.name for alias in node.names}
        else:
            continue
        assert "netops_admin.execute" not in imported, node.lineno
        parts = {name for name in imported if name.startswith("netops_admin.execute_")}
        assert all(name.startswith("netops_admin.execute_values") for name in parts), node.lineno
    assert not global_reads(module) & REPLACED


@pytest.mark.parametrize("name", sorted(REPLACED))
def test_entry_holds_every_replaced_name(name):
    assert name in vars(execute)


def test_replacement_on_the_entry_reaches_a_caller_in_the_same_part(monkeypatch):
    from netops_admin import execute_adapters

    seen = []

    class Adapter:
        @staticmethod
        def prompt_spec(hostname):
            return "spec of " + hostname

    monkeypatch.setattr(execute, "_adapter", lambda *arguments: seen.append(arguments) or Adapter)
    record = {"plan": {"platform": "eos", "table": "vlan"}, "hostname": "lab"}
    assert execute_adapters._spec(record) == "spec of lab"
    assert seen == [("eos", False, "vlan")]
