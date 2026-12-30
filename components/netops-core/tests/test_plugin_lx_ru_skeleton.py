"""The Linux and Ruckus plugin packages: layers, registry rows, the move gate and the native declarations."""

import ast
import importlib.util
from pathlib import Path
import re
import subprocess
import sys

import pytest

from netops_core import api, platforms, plugins, registry
from netops_core.api import Family
from netops_core.domain import Operation, Role, RoleKeys
from netops_core.host import ConvertingObject

CORE = Path(__file__).resolve().parents[1]
PLUGINS = CORE / "src/netops_core/plugins"
LAYERS = ("identity", "read", "disclosure", "audit", "adapter", "plan")
FAMILIES = {"lx": Family.LINUX, "ru": Family.RUCKUS}
# Rows of modules that a later step creates. A tested_builds module must declare its builds as soon as it exists.
LATER = set()

GATE_PATH = Path(__file__).with_name("support") / "check_gates.py"
SPEC = importlib.util.spec_from_file_location("core_check_gates_lx_ru", GATE_PATH)
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)

# The whole moves of the two plugins; test_1028_kostra.py covers the single definitions (SYMBOLS) of all plugins.
LISTS = {family: gates.FAMILY_MOVES[family] for family in FAMILIES}
CORE_SRC = "components/netops-core/src/netops_core/"
ADMIN = "components/netops-admin/src/netops_admin/"
HELPER = "components/netops-helper/src/netops_helper/"
REDACTION = (CORE_SRC + "ruckus_redaction.py", CORE_SRC + "plugins/ru/disclosure/ruckus_redaction.py", "0-kostra")
TABLES = (HELPER + "linux_tables.py", CORE_SRC + "plugins/lx/read/linux_tables.py", "1-lx-cteni")


def rows(family):
    """The layer names that module(name) of one plugin package serves, read from the source."""
    tree = ast.parse((PLUGINS / family / "__init__.py").read_text(encoding="utf-8"))
    lookup = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "module")
    return [node.test.comparators[0].value for node in ast.walk(lookup) if isinstance(node, ast.If)]


def modules(family):
    base = PLUGINS / family
    return {".".join(path.relative_to(base).with_suffix("").parts) for path in base.rglob("*.py")
            if path.name not in ("__init__.py", "bindings.py")}


@pytest.mark.parametrize("family", FAMILIES)
def test_the_package_has_the_six_layers(family):
    package = importlib.import_module("netops_core.plugins." + family)
    assert package.FAMILY is FAMILIES[family] and package.LAYERS == LAYERS
    assert set(package.ROLE_LAYERS) == set(Role) and set().union(*package.ROLE_LAYERS.values()) == set(LAYERS)
    for layer in (*LAYERS, "read/overview", "read/query_catalog"):
        assert (PLUGINS / family / layer / "__init__.py").is_file()


def test_linux_and_ruckus_are_native():
    order = [Family.FORTINET, Family.EXTREME, Family.LINUX, Family.RUCKUS, Family.ARISTA, Family.JUNIPER, Family.CISCO]
    assert registry.native_families() == set(order)
    assert [package.FAMILY for package in plugins.PACKAGES] == order


KEYS = {"linux": RoleKeys("linux", "linux", "linux"),
        "ruckus_unleashed": RoleKeys("ruckus_unleashed", "ruckus", "ruckus"),
        "ruckus_zoneflex": RoleKeys("ruckus_zoneflex", "ruckus", "ruckus_zoneflex")}


@pytest.mark.parametrize(("os", "role", "count"), [
    ("linux", Role.HELPER, 19), ("linux", Role.AUDITOR, 29), ("linux", Role.ADMIN, 34),
    ("ruckus_unleashed", Role.HELPER, 25), ("ruckus_unleashed", Role.AUDITOR, 20), ("ruckus_unleashed", Role.ADMIN, 16),
    ("ruckus_zoneflex", Role.HELPER, 11), ("ruckus_zoneflex", Role.AUDITOR, 20), ("ruckus_zoneflex", Role.ADMIN, 9),
])
def test_the_native_catalogue(os, role, count):
    view = registry.Registry(role)
    ops = [op for op in view.operations if op.os == os]
    assert len(ops) == count and ops[0] == Operation(role, os, "disclosure")
    system = view.systems[os]
    assert system.role_keys == KEYS[os] and system.aliases == ()
    assert all(callable(cap.handler) and not cap.requires_host for cap in system.capabilities)
    assert {cap.role for cap in system.capabilities if cap.operation == "disclosure"} == set(Role)


def test_linux_lists_no_tested_connection_build_yet():
    from netops_core import tested
    from netops_core.plugins import lx
    from netops_core.plugins.lx.identity.tested_builds import ADMIN, CONNECTION

    assert CONNECTION == {} and lx.strict_grammars() == () and lx.snapshot_parsers() == {}
    assert "linux" not in tested.VERIFIED_FIRMWARE and tested.identities("linux") == ()
    # the rows are operations of the Admin only; the network manager is the model of a row
    assert [(row.build, row.model, row.function) for row in lx.identities()] == [
        (build, manager, "admin_profile:" + operation)
        for (build, manager), operations in ADMIN.items() for operation in operations]


def test_ruckus_declares_its_tested_builds():
    from netops_core import tested
    from netops_core.plugins import ru
    from netops_core.plugins.ru.identity.tested_builds import CONNECTION

    assert [(row.os, row.model, row.build, row.function) for row in ru.identities()] == [
        ("ruckus_unleashed", None, "200.15.6.212 build 27", None),
        ("ruckus_zoneflex", "7055", "104.0.0.0.1347", None)]
    assert ru.strict_grammars() == () and ru.snapshot_parsers() == {}
    assert {os: tested.VERIFIED_FIRMWARE[os] for os in CONNECTION} == CONNECTION
    assert not CONNECTION.keys() & {row.os for package in plugins.PACKAGES if package is not ru
                                    for row in package.identities()}


@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("family", FAMILIES)
def test_the_declaration_loads_only_the_layers_of_its_role(family, role):
    code = (f"import sys\nfrom netops_core.domain import Role\nfrom netops_core.plugins import {family} as plugin\n"
            "assert not [name for name in sys.modules if name.startswith(plugin.__name__ + '.')]\n"
            f"plugin.declaration(Role({role.value!r}))\n"
            "loaded = {name.split('.')[3] for name in sys.modules if name.startswith(plugin.__name__ + '.')}\n"
            f"assert loaded <= set(plugin.ROLE_LAYERS[Role({role.value!r})]), loaded\n"
            "assert not [name for name in sys.modules if name.startswith(('netops_helper', 'netops_auditor', "
            "'netops_admin'))]\n")
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("family", FAMILIES)
def test_the_registry_serves_every_module_of_the_package(family):
    names = rows(family)
    later = {name for owner, name in LATER if owner == family}
    assert len(names) == len(set(names)) == {"lx": 50, "ru": 69}[family]
    assert set(names) - later == modules(family) - later
    for name in set(names) - later:
        found = registry.layer(FAMILIES[family], name)
        assert found.__name__ == f"netops_core.plugins.{family}.{name}"


def test_the_registry_tells_the_families_apart():
    # The names that both plugins have.
    assert set(rows("lx")) & set(rows("ru")) == {"identity.tested_builds", "audit.collect_role", "audit.cli_role",
                                                 "audit.disclosure_role", "disclosure.class_rules",
                                                 "read.overview_rules"}
    for family, name in ((Family.LINUX, "plan.ruckus"), (Family.RUCKUS, "plan.common"), (Family.LINUX, "read.edp"),
                         (Family.EXTREME, "plan.common"), (Family.CISCO, "plan.common"), (Family.RUCKUS, "identity")):
        with pytest.raises(KeyError):
            registry.layer(family, name)


@pytest.mark.parametrize(("family", "name"), [("lx", "plan.common"), ("ru", "identity.ruckus_zoneflex")])
def test_a_layer_loads_no_other_plugin(family, name):
    code = (f"import sys\nfrom netops_core import registry\nfrom netops_core.api import Family\n"
            f"registry.layer(Family({family!r}), {name!r})\n"
            "print(sorted({m.split('.')[2] for m in sys.modules if m.startswith('netops_core.plugins.')}))")
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == repr([family])


def test_the_moved_ruckus_modules_are_the_ones_in_use():
    from netops_admin import plugin_host as admin
    from netops_auditor import collect, plugin_host as auditor
    from netops_helper import plugin_host as helper

    ssh = registry.layer(Family.RUCKUS, "identity.ruckus_zoneflex_ssh")
    identity = registry.layer(Family.RUCKUS, "identity.ruckus_zoneflex")
    assert admin.ru_layer("identity.ruckus_zoneflex_ssh") is ssh and collect.ZONEFLEX_PLATFORM == identity.PLATFORM
    for host in (admin, auditor, helper):
        assert host.ru_layer("identity.ruckus_zoneflex") is identity
        assert host.lx_layer("read.linux_tables") is registry.layer(Family.LINUX, "read.linux_tables")
    version = "Ruckus 7055 Multimedia Hotzone Wireless AP\nVersion: 104.0.0.0.1347\n"
    assert platforms.require_identity("ruckus_zoneflex", version) == "ruckus_zoneflex"
    for name in ("ruckus_zoneflex", "ruckus_zoneflex_ssh", "ruckus_redaction"):
        assert importlib.util.find_spec("netops_core." + name) is None


@pytest.mark.parametrize(("accessor", "family", "name"), [
    ("lx_layer", Family.LINUX, "plan.common"), ("ru_layer", Family.RUCKUS, "plan.ruckus"),
])
def test_admin_write_layers_convert_plugin_errors(monkeypatch, accessor, family, name):
    from netops_admin import errors, plugin_host

    def refuse():
        raise api.Rejected(["synthetic refusal"], reason_codes=["synthetic_code"])

    monkeypatch.setattr(plugin_host, "_FAMILY_OBJECTS", {})
    monkeypatch.setattr(registry.layer(family, name), "refuse", refuse, raising=False)
    first = getattr(plugin_host, accessor)(name)
    assert isinstance(first, ConvertingObject) and first is getattr(plugin_host, accessor)(name)
    with pytest.raises(errors.Rejected) as caught:
        first.refuse()
    assert caught.value.reasons == ["synthetic refusal"] and caught.value.reason_codes == ["synthetic_code"]


# The moves in the Core gate -----------------------------------------------------------------------------------------

def write(path, source=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


@pytest.fixture
def tree(tmp_path):
    """Both packages empty and every original on its path; a shared original defines its listed symbols.

    The reserved modules of the single definitions (SYMBOLS) are missing, so those rows are not checked here.
    """
    core = tmp_path / "components/netops-core"
    write(tmp_path / "src/netops/__init__.py", "__version__ = '1'")
    write(core / "src/netops_core/__init__.py")
    write(core / "src/netops_core/plugins/__init__.py", "PACKAGES = ()")
    for role in ("helper", "auditor", "admin"):
        write(tmp_path / f"components/netops-{role}/src/netops_{role}/__init__.py")
    symbols = {}
    for family, moves in LISTS.items():
        write(core / f"src/netops_core/plugins/{family}/__init__.py")
        for original, target, _ in moves.MOVES:
            write(tmp_path / original, "VALUE = 1\n")
            if target.endswith(".py"):
                write(tmp_path / target)
        for original, _, _, names in moves.SPLITS:
            symbols.setdefault(original, []).extend(names)
    for original, names in symbols.items():
        methods = [name.split(".") for name in names if "." in name]
        text = "".join(f"{name} = 1\n" for name in names if "." not in name)
        for owner in sorted({owner for owner, _ in methods}):
            text += f"class {owner}:\n" + "".join(f"    def {method}(self): pass\n"
                                                    for name, method in methods if name == owner)
        write(tmp_path / original, text)
    return core


def test_the_lists_name_a_registry_row_or_a_role_module():
    for family, moves in LISTS.items():
        prefix = CORE_SRC + f"plugins/{family}/"
        targets = [entry[1] for entry in (*moves.MOVES, *moves.SPLITS)]
        assert len(set(targets)) == len(moves.MOVES) + len({entry[1] for entry in moves.SPLITS})
        for target in targets:
            if target.startswith(prefix) and target.endswith(".py") and not target.endswith("/bindings.py"):
                assert target.removeprefix(prefix).removesuffix(".py").replace("/", ".") in rows(family)
            elif not target.startswith(prefix):
                assert target == ADMIN + "family_ruckus.py"


def test_every_move_is_pending_beside_an_empty_target(tree):
    errors, pending = gates.family_removal(tree)
    assert errors == []
    for family, moves in LISTS.items():
        assert pending[family] == [*moves.MOVES, *(entry[:3] for entry in moves.SPLITS)]
    result = subprocess.run([sys.executable, "-I", "-B", str(GATE_PATH), "--root", str(tree), "--removal"],
                            capture_output=True, text=True, timeout=120)
    lines = [line for line in result.stdout.splitlines() if re.match("gate_(lx|ru)=pending ", line)]
    assert lines == [f"gate_{family}=pending detail={point} {original} -> {target}"
                     for family in ("lx", "ru") for original, target, point in pending[family]]


def test_a_docstring_does_not_fill_a_target(tree):
    write(tree.parents[1] / TABLES[1], '"""Linux tables."""\n')
    errors, pending = gates.family_removal(tree)
    assert errors == [] and TABLES in pending["lx"]


@pytest.mark.parametrize(("family", "entry"), [("lx", TABLES), ("ru", REDACTION)])
def test_a_module_on_both_paths_fails(tree, family, entry):
    write(tree.parents[1] / entry[1], "VALUE = 1\n")
    errors, pending = gates.family_removal(tree)
    assert errors == [f"rule 7: {family} {entry[2]} {entry[0]} -> {entry[1]}: "
                      "both paths hold the module (copy instead of a move)"]
    assert entry not in pending[family]
    assert errors[0] in gates.check(tree)["roles"]


def test_a_finished_move_leaves_the_pending_list(tree):
    repo = tree.parents[1]
    write(repo / TABLES[1], "VALUE = 1\n")
    (repo / TABLES[0]).unlink()
    errors, pending = gates.family_removal(tree)
    assert errors == [] and TABLES not in pending["lx"]
    (repo / TABLES[1]).write_text("", encoding="utf-8")
    errors, _ = gates.family_removal(tree)
    assert len(errors) == 1 and errors[0].endswith("neither the original nor the target holds the module")


def test_a_split_must_leave_the_original(tree):
    repo = tree.parents[1]
    original, target, point, names = next(entry for entry in gates.FAMILY_MOVES["ru"].SPLITS
                                          if entry[1].endswith("adapter/access.py"))
    label = f"rule 7: ru {point} {original} -> {target}: "
    source = (repo / original).read_text(encoding="utf-8")
    write(repo / target, "VALUE = 1\n")
    errors, pending = gates.family_removal(tree)
    assert errors == [label + "split symbols still defined in the original: " + ", ".join(names)]
    # A name bound from the plugin layer is a reference, not a definition.
    write(repo / original, "ZoneFlexAdminShell = layer.ZoneFlexAdminShell\n")
    errors, pending = gates.family_removal(tree)
    assert errors == [] and (original, target, point) not in pending["ru"]
    write(repo / target)
    errors, _ = gates.family_removal(tree)
    assert errors == [label + "split symbols missing while the target is empty: " + ", ".join(names)]
    write(repo / original, source)
    assert gates.family_removal(tree)[0] == []


def test_a_copy_and_a_wrong_direction_fail_for_the_new_plugins(tree):
    """Rules 2, 3 and 5 cover P/lx and P/ru; an empty module of the same name does not hide a copy."""
    repo = tree.parents[1]
    source = "".join(f"def function_{number}():\n    return {number}\n" for number in range(20))
    write(repo / CORE_SRC / "plugins/lx/read/linux_tables.py", source)
    write(repo / HELPER / "linux_tables.py", source)
    write(repo / ADMIN / "ruckus.py", source)  # its name has only the empty P/ru/plan/ruckus.py
    write(repo / CORE_SRC / "plugins/ru/plan/ruckus_users.py", "from netops_admin import errors\n")
    (repo / ADMIN / "ruckus_users.py").unlink()
    write(repo / CORE_SRC / "plugins/lx/plan/ntp.py", "from netops_core.plugins.ru.plan import ruckus\n")
    write(repo / ADMIN / "exec_ruckus.py", "from netops_core.plugins.ru.adapter import exec_ruckus\n")
    found = {(file, rule) for file, rule, _ in gates.violations(tree)}
    assert found == {(HELPER + "linux_tables.py", 5), (ADMIN + "ruckus.py", 5), (ADMIN + "exec_ruckus.py", 2),
                     (CORE_SRC + "plugins/ru/plan/ruckus_users.py", 3), (CORE_SRC + "plugins/lx/plan/ntp.py", 3)}


def test_the_repository_has_no_unfinished_or_doubled_move():
    errors, pending = gates.family_removal(CORE)
    assert errors == []
    assert [pending[family] for family in LISTS] == [[] for _ in LISTS]
