"""Native Extreme declarations, role isolation and the write-layer boundaries."""

import ast
import importlib.util
from pathlib import Path
import subprocess
import sys

import pytest

from netops_core import api, plugins, registry
from netops_core.api import Family
from netops_core.domain import Role
from netops_core.host import ConvertingObject
from netops_core.plugins import xt

PACKAGE = Path(xt.__file__).parent
LAYERS = ("identity", "read", "disclosure", "audit", "adapter", "plan")
WRITE_LAYERS = ("adapter", "plan")

GATE_PATH = Path(__file__).with_name("support") / "check_gates.py"
SPEC = importlib.util.spec_from_file_location("core_check_gates_skeleton", GATE_PATH)
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)

CORE = Path(__file__).resolve().parents[1]
CORE_SRC = "components/netops-core/src/netops_core/"
ADMIN = "components/netops-admin/src/netops_admin/"
AUDITOR = "components/netops-auditor/src/netops_auditor/"
WRITE_POINTS = {"1025-p-xt-" + point for point in (
    "x1", "x2", "x3", "x4", "a1", "a2", "a3", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12")}
MOVE = (ADMIN + "exos_aaa.py", CORE_SRC + "plugins/xt/plan/exos_aaa.py", "1025-p-xt-a5")
PART = (CORE_SRC + "plugins/xt/plan/exos.py", None, "1025-p-xt-a3")
PART_MOVE = (ADMIN + "exos.py", CORE_SRC + "plugins/xt/plan/exos.py", "1025-p-xt-a2")
COLLECT = (AUDITOR + "collect.py", CORE_SRC + "plugins/xt/audit/exos_collect.py", "1025-p-xt-c1")


def test_skeleton_has_the_six_layers():
    assert xt.LAYERS == LAYERS
    for layer in LAYERS:
        assert (PACKAGE / layer / "__init__.py").is_file()


@pytest.mark.parametrize("layer", WRITE_LAYERS)
def test_write_layers_are_packages_without_imports(layer):
    body = ast.parse((PACKAGE / layer / "__init__.py").read_text(encoding="utf-8")).body
    assert len(body) == 1 and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
    assert isinstance(body[0].value.value, str) and body[0].value.value.isascii()


def test_family_is_native_and_the_registry_is_unchanged():
    """The fixed list declares Extreme. The operations remain unchanged."""
    assert xt.FAMILY is Family.EXTREME
    assert plugins.PACKAGES == (plugins.ft, xt, plugins.lx, plugins.ru, plugins.ar, plugins.ju, plugins.cs)
    assert registry.native_families() == frozenset({
        Family.FORTINET, Family.EXTREME, Family.LINUX, Family.RUCKUS, Family.ARISTA, Family.JUNIPER, Family.CISCO})


def test_package_import_builds_no_layer():
    """Importing the package builds no operation or layer."""
    code = ("import sys, netops_core.plugins.xt as xt\n"
            "assert not [m for m in sys.modules if m.startswith(xt.__name__ + '.')]")
    subprocess.run([sys.executable, "-B", "-c", code], check=True, timeout=120)
    from netops_core.plugins.xt.identity.tested_builds import CONNECTION

    assert xt.strict_grammars() == ()
    assert tuple(CONNECTION) == ("exos", "fabric_engine")
    assert xt.identities() == tuple(
        api.TestedIdentity(os, entry) if isinstance(entry, str) else api.TestedIdentity(os, entry[1], entry[0])
        for os, entries in CONNECTION.items() for entry in entries)
    assert not xt.snapshot_parsers()


@pytest.mark.parametrize("role", Role)
def test_native_catalogue_and_disclosures(role):
    from netops_core.domain import Operation
    from netops_core.registry import Registry

    counts = {Role.HELPER: (120, 106), Role.AUDITOR: (28, 25), Role.ADMIN: (96, 43)}
    view = Registry(role)
    for os, count in zip(("exos", "fabric_engine"), counts[role], strict=True):
        system = view.systems[os]
        assert {cap.role for cap in system.capabilities if cap.operation == "disclosure"} == set(Role)
        assert all(callable(cap.handler) for cap in system.capabilities)
        ops = [op for op in view.operations if op.os == os]
        assert len(ops) == count and ops[0] == Operation(role, os, "disclosure")
        assert not {op.name for op in ops} & {
            "rule_engine", "planning", "execution", "profile_files", "audit.engine", "ssh_steps"}
        assert [op.name for op in ops] == [
            cap.operation for system in xt.declaration(*Role).systems if system.name == os
            for cap in system.capabilities if cap.role is role]


def test_native_profiles_are_counted_per_family():
    from netops_core.api import CapabilityKind
    from netops_core.registry import Registry

    view = Registry(Role.ADMIN)
    profiles = {op for op, (cap,) in view.operations.items() if cap.kind is CapabilityKind.PROFILE}
    extreme = {op for op in profiles if op.os in ("exos", "fabric_engine")}
    assert len(extreme) == 94 + 37
    fortinet = {op for op in profiles if op.os in ("fortios", "fortiadc")}
    assert len(fortinet) == len(list((PACKAGE.parent / "ft/plan/profiles").glob("*.json")))
    # Linux and ZoneFlex have step adapters instead.
    ruckus = {op for op in profiles if op.os == "ruckus_unleashed"}
    assert len(ruckus) == 15
    # The released Admin catalogue has 94 EOS and 125 Junos operations plus one batch each.
    eos = {op for op in profiles if op.os == "arista_eos"}
    junos = {op for op in profiles if op.os == "juniper_junos"}
    assert len(eos) == 94 + 1
    assert len(junos) == 125 + 1
    cisco = {op for op in profiles if op.os in plugins.cs.SYSTEMS}
    assert len(cisco) == 453 - 3 - 1  # Exclude disclosure per OS and the NX-OS grammar.
    assert profiles == extreme | fortinet | ruckus | eos | junos | cisco


@pytest.mark.parametrize("role,entry", [
    ("helper", "server"), ("auditor", "cli"), ("auditor", "mcp_server"),
    ("admin", "cli"), ("admin", "mcp_server"),
])
def test_native_startup_in_clean_process(role, entry):
    script = f"""
from netops_core.api import Family, PluginResources
from netops_core.domain import Operation, Role
from netops_core import api
from netops_{role} import {entry}, plugin_host
view = plugin_host.registry()
assert [p.id for p in view.plugins].count(Family.EXTREME) == 1
assert plugin_host.xt_layer("identity.fabric_engine")
for os in ("exos", "fabric_engine"):
    cap = view.select(Operation(Role("{role}"), os, "disclosure"))
    if "{role}" == "auditor":
        if "{entry}" == "mcp_server":
            assert plugin_host._host is None
        request = api.AuditDisclosure({{}}, "unknown", "withheld")
    elif "{role}" == "helper":
        request = api.ReadDisclosure("unknown", "withheld")
    else:
        continue
    assert not cap.requires_host
    assert "withheld" not in cap.handler(PluginResources("edge"), request).text
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_declaration_is_split_by_role():
    assert set(xt.ROLE_LAYERS) == set(Role)
    for role, layers in xt.ROLE_LAYERS.items():
        assert layers and set(layers) <= set(LAYERS) and len(set(layers)) == len(layers)
    assert set().union(*xt.ROLE_LAYERS.values()) == set(LAYERS)
    assert xt.ROLE_LAYERS[Role.ADMIN] == ("identity", "disclosure", "audit", "adapter", "plan")
    assert not set(WRITE_LAYERS) & set(xt.ROLE_LAYERS[Role.HELPER] + xt.ROLE_LAYERS[Role.AUDITOR])


def test_auditor_loads_only_its_own_layers():
    script = (
        "import importlib, sys\n"
        "from netops_core.domain import Role\n"
        "from netops_core.plugins import xt\n"
        "for layer in xt.ROLE_LAYERS[Role.AUDITOR]:\n"
        "    importlib.import_module(xt.__name__ + '.' + layer)\n"
        "print(sorted(name for name in sys.modules if name.startswith(('netops_core.plugins.xt.', 'netops_helper',"
        " 'netops_admin', 'netops_auditor'))))\n"
    )
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    loaded = ["netops_core.plugins.xt." + layer for layer in sorted(xt.ROLE_LAYERS[Role.AUDITOR])]
    assert result.stdout.strip() == repr(loaded)


# The Admin's stable object of a write-layer module (plugin_host.xt_layer for adapter and plan) -------------------

def test_admin_write_layer_object_is_cached_by_name_and_converts_plugin_errors(monkeypatch):
    from netops_admin import errors, plugin_host
    from netops_core.plugins.xt import plan

    def refuse():
        raise api.Rejected(["synthetic refusal"], reason_codes=["synthetic_code"])

    monkeypatch.setattr(plugin_host, "_XT_OBJECTS", {})
    monkeypatch.setattr(plan, "refuse", refuse, raising=False)
    first = plugin_host.xt_write_object("plan", plan)
    assert isinstance(first, ConvertingObject) and first is plugin_host.xt_write_object("plan", plan)
    assert first.__name__ == plan.__name__
    with pytest.raises(errors.Rejected) as caught:
        first.refuse()
    assert type(caught.value) is errors.Rejected and not isinstance(caught.value, api.PluginError)
    assert caught.value.reasons == ["synthetic refusal"] and caught.value.reason_codes == ["synthetic_code"]
    assert isinstance(caught.value.__cause__, api.Rejected)


def test_admin_xt_layer_keeps_the_other_layers_unchanged():
    from netops_admin import plugin_host
    from netops_core.plugins.xt.identity import exos_config

    assert plugin_host.XT_WRITE_LAYERS == WRITE_LAYERS
    assert plugin_host.xt_layer("identity.exos_config") is exos_config


# Rule 7 of the write layers (XT_WRITE) and the split of the collection (p-xt-c1) in the Core gate ---------------

def write(path, source=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


@pytest.fixture
def tree(tmp_path):
    """Core with the fixed list, the P/xt skeleton and every original of the read and write lists on its path."""
    core = tmp_path / "components/netops-core"
    write(tmp_path / "src/netops/__init__.py", "__version__ = '1'")
    write(core / "src/netops_core/__init__.py")
    write(core / "src/netops_core/plugins/__init__.py", "PACKAGES = ()")
    write(tmp_path / gates.XT_PACKAGE, "FAMILY = 'xt'")
    for role in ("helper", "auditor", "admin"):
        write(tmp_path / f"components/netops-{role}/src/netops_{role}/__init__.py")
    for original, target, _ in (*gates.XT_READ, *gates.XT_WRITE):
        if target is not None:
            write(tmp_path / original)
    return core


def move(core, entry):
    repo = core.parents[1]
    write(repo / entry[1], (repo / entry[0]).read_text(encoding="utf-8"))
    (repo / entry[0]).unlink()


def test_write_list_is_literal_and_covers_every_move_and_part():
    assignment = next(node for node in ast.parse(GATE_PATH.read_text(encoding="utf-8")).body
                      if isinstance(node, ast.Assign) and [getattr(target, "id", None) for target in node.targets]
                      == ["XT_WRITE"])
    assert isinstance(assignment.value, ast.Tuple) and len(assignment.value.elts) == 107
    assert all(isinstance(entry, ast.Tuple) and len(entry.elts) == 3 for entry in assignment.value.elts)
    assert len(set(gates.XT_WRITE)) == 107 and gates.XT_PARTS["write"] == gates.XT_WRITE
    moves = [entry for entry in gates.XT_WRITE if entry[1] is not None]
    assert len(moves) == 105 and len([entry for entry in moves if entry[0].endswith(".json")]) == 73
    assert {entry for entry in gates.XT_WRITE if entry[1] is None} == {
        PART, (CORE_SRC + "plugins/xt/adapter/exec_exos.py", None, "1025-p-xt-x2")}
    assert {point for _, _, point in gates.XT_WRITE} == WRITE_POINTS and {MOVE, PART_MOVE} <= set(gates.XT_WRITE)
    for original, target, _ in moves:
        assert original.startswith(ADMIN) and original != target
        assert target.startswith((CORE_SRC + "plugins/xt/adapter/", CORE_SRC + "plugins/xt/plan/"))
    targets = {target for _, target, _ in moves}
    assert all(file in targets for file, target, _ in gates.XT_WRITE if target is None)


def test_collect_split_is_listed_with_its_symbols_and_entries():
    assert COLLECT in gates.XT_READ and COLLECT in gates.XT_PARTS["read"] and "collect" not in gates.XT_PARTS
    assert gates.XT_SPLITS[COLLECT[1]] == (
        "EXOS_ERROR", "EXOS_MODEL", "_EXOS_TERMINAL_MODULES", "_exos_metadata", "_exos_readbacks",
        "_exos_statements", "exos_config", "exos_readback", "l1_exos")
    assert gates.XT_SPLIT_ENTRIES[COLLECT[1]] == (("SSH_STEPS", "PLATFORM_EXOS"),
                                                   ("SECTION_HEADERS", "PLATFORM_EXOS"))


def test_write_entries_are_pending_until_their_target_exists(tree):
    errors, pending = gates.xt_removal(tree)
    assert errors == [] and pending == [*gates.XT_READ, *gates.XT_WRITE]
    move(tree, MOVE)
    move(tree, PART_MOVE)
    errors, pending = gates.xt_removal(tree)
    assert errors == [] and not {MOVE, PART_MOVE, PART} & set(pending)
    assert len([entry for entry in pending if entry in gates.XT_WRITE]) == 104


def test_source_left_after_its_target_exists_fails(tree):
    write(tree.parents[1] / MOVE[1])
    errors, pending = gates.xt_removal(tree)
    assert errors == [f"rule 7: xt {MOVE[2]} {MOVE[0]} -> {MOVE[1]}: both paths exist (copy instead of a move)"]
    assert MOVE not in pending


@pytest.mark.parametrize(("relative", "source"), [
    (ADMIN + "aaa_profiles.py", "from netops_core.plugins.xt.plan.exos_aaa import render_create, render_delete\n"),
    (ADMIN + "aaa_shim.py", "from netops_core.plugins.xt.plan import exos_aaa as aaa\n__all__ = ('aaa',)\n"),
])
def test_re_export_of_a_moved_module_in_a_role_fails(tree, relative, source):
    move(tree, MOVE)
    write(tree.parents[1] / relative, source)
    errors, _ = gates.xt_removal(tree)
    assert len(errors) == 1 and errors[0].startswith(f"rule 7: {relative}") and "under another name" in errors[0]


def test_pending_write_entry_fails_with_complete_write(tree):
    # Use a move without interim imports in this otherwise empty package.
    move(tree, next(entry for entry in gates.XT_WRITE if entry[0] == ADMIN + "fabric_engine_accounts.py"))
    errors, pending = gates.xt_removal(tree, ("write",))
    assert len(errors) == 106 and all(error.endswith(" is still pending (--xt-complete write)") for error in errors)
    assert f"rule 7: xt {PART[2]} {PART[0]} (part) is still pending (--xt-complete write)" in errors
    assert pending == list(gates.XT_READ)
    result = subprocess.run([sys.executable, "-I", "-B", str(GATE_PATH), "--root", str(tree), "--removal",
                             "--xt-complete", "write"], capture_output=True, text=True, timeout=120)
    assert result.returncode == 1
    lines = result.stdout.splitlines()
    assert len([line for line in lines if line.startswith("gate_removal=failed detail=")]) == 106
    assert lines[-1] == "gate_removal=failed"


@pytest.mark.parametrize(("original", "target", "error"), [
    ("from netops_core.plugins.xt.audit.exos_collect import EXOS_MODEL\n", None,
     "split symbols imported into the original: EXOS_MODEL"),
    ("SSH_STEPS = {PLATFORM_EXOS: ('show configuration',)}\n", None,
     "split dictionary entries still defined in the original: SSH_STEPS[PLATFORM_EXOS]"),
    ("", "EXOS_MODEL = 1\n", "split symbols not defined in the target: "),
    ("SSH_STEPS = {PLATFORM_EXOS: _exos_collect.SSH_STEPS}\nSECTION_HEADERS = {}\n", None, None),
])
def test_collect_split(tree, original, target, error):
    repo = tree.parents[1]
    complete = "from ..identity import exos_config\nfrom . import exos_readback, l1_exos\n" + "".join(
        f"{name} = 1\n" for name in gates.XT_SPLITS[COLLECT[1]] if name not in ("exos_config", "exos_readback",
                                                                               "l1_exos"))
    write(repo / COLLECT[1], complete if target is None else target)
    write(repo / COLLECT[0], original)
    errors, pending = gates.xt_removal(tree)
    assert COLLECT not in pending
    label = f"rule 7: xt {COLLECT[2]} {COLLECT[0]} -> {COLLECT[1]}"
    assert errors == ([] if error is None else [e for e in errors if e.startswith(label + ": " + error)])
    assert error is None or len(errors) == 1


def test_repository_tip_has_no_waiting_move():
    errors, pending = gates.xt_removal(CORE)
    assert errors == [] and pending == []
