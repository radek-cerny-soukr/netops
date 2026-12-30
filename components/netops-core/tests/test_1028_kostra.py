"""The reserved plugin modules, the layers that each package serves, the role lookups and the lists of single moves."""

import ast
import importlib
import importlib.util
from pathlib import Path
import subprocess
import sys

import pytest

from netops_core import platforms, registry
from netops_core.api import Family
from netops_core.domain import Role
from netops_core.plugins import cs

CORE = Path(__file__).resolve().parents[1]
REPO = CORE.parents[1]
PLUGINS = CORE / "src/netops_core/plugins"
CORE_SRC = "components/netops-core/src/netops_core/"
FAMILIES = {"ft": Family.FORTINET, "xt": Family.EXTREME, "lx": Family.LINUX, "ru": Family.RUCKUS}
HOSTS = {Role.HELPER: "netops_helper", Role.AUDITOR: "netops_auditor", Role.ADMIN: "netops_admin"}
OPERATOR = {
    "access": ("HOSTNAME", "LOGIN_TIMEOUT_SECONDS", "PASSWORD_PROMPT", "QUERY_TIMEOUT_SECONDS"),
    "audit_gate": ("FabricEngineSnapshot", "sha256"),
    "cli": ("EXIT_NOT_CONFIRMED", "EXIT_REJECTED", "build_runtime", "emit"),
    "config": ("DEVICE_NAME", "absolute", "require"),
    "engine": ("adapters", "build_plan", "checks", "decode_snapshot", "difference", "entry_state", "find_entry",
               "normalizer", "snapshot_after"),
    "enrollment": ("binding",),
    "execute": ("PLAN_SHA256", "adapters", "compensate", "stored_plan"),
    "profiles": ("ProfileError",),
    "readiness": ("REFUSED",),
}

SPEC = importlib.util.spec_from_file_location("core_check_gates_kostra",
                                              Path(__file__).with_name("support") / "check_gates.py")
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)


def served(family):
    """The layer names of module(name), read from the source of the package."""
    tree = ast.parse((PLUGINS / family / "__init__.py").read_text(encoding="utf-8"))
    lookup = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "module")
    return [node.test.comparators[0].value for node in ast.walk(lookup) if isinstance(node, ast.If)]


def reserved(family):
    """The targets of the single moves of one plugin, as layer names."""
    prefix = CORE_SRC + f"plugins/{family}/"
    return {row[1].removeprefix(prefix).removesuffix(".py").replace("/", ".")
            for row in gates.FAMILY_MOVES[family].SYMBOLS}


@pytest.mark.parametrize("family", FAMILIES)
def test_the_package_serves_its_layers_and_every_reserved_module(family):
    names = served(family)
    assert len(names) == len(set(names))
    existing = {name for name in reserved(family) if name not in names}
    # A target that a named operation of the Fortinet plugin already reaches needs no layer.
    assert family == "ft" or not existing, existing
    for name in names:
        assert registry.layer(FAMILIES[family], name).__name__ == f"netops_core.plugins.{family}.{name}"
    for name in ("identity", "plan.missing"):
        with pytest.raises(KeyError) as caught:
            registry.layer(FAMILIES[family], name)
        assert caught.value.args == ((FAMILIES[family], name),)


@pytest.mark.parametrize("family", [family.value for family in Family])
def test_a_layer_loads_no_other_plugin(family):
    code = (f"import sys\nfrom netops_core import registry\nfrom netops_core.api import Family\n"
            f"registry.layer(Family({family!r}), {served(family)[0]!r})\n"
            "print(sorted({m.split('.')[2] for m in sys.modules if m.startswith('netops_core.plugins.')}))")
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == repr([family])


def test_the_registry_names_no_layer_of_a_plugin():
    names = {node.name for node in ast.parse((CORE / "src/netops_core/registry.py").read_text(encoding="utf-8")).body
             if isinstance(node, ast.FunctionDef)}
    assert "layer" in names and not names & {"_linux_layer", "_ruckus_layer"}


@pytest.mark.parametrize("role", list(Role))
def test_family_layer_takes_the_family_from_the_platform_table(role):
    host = importlib.import_module(HOSTS[role] + ".plugin_host")
    platforms_seen = set()
    for spec in platforms.MANIFEST.values():
        name = getattr(spec, role.value)
        if name is None:
            continue
        platforms_seen.add(spec.vendor)
        layer = "audit.uaudit" if spec.vendor in {"arista", "juniper", "cisco"} else "audit.cli_role"
        found = host.family_layer(name, layer)
        family = Family[spec.vendor.upper()]
        assert found is registry.layer(family, layer), name
        with pytest.raises(KeyError):
            host.family_layer(name, "plan.missing")
    assert platforms_seen >= {"fortinet", "extreme", "linux", "ruckus", "arista", "juniper", "cisco"}
    with pytest.raises(Exception, match="platform") as caught:
        host.family_layer("no-such-system", "audit.cli_role")
    assert not isinstance(caught.value, KeyError)


def test_the_admin_takes_a_write_layer_as_its_stable_object():
    from netops_admin import plugin_host

    assert plugin_host.family_layer("exos", "plan.exos") is plugin_host.xt_layer("plan.exos")
    assert plugin_host.family_layer("linux", "plan.common") is plugin_host.lx_layer("plan.common")
    assert plugin_host.family_layer("ruckus", "plan.ruckus") is plugin_host.ru_layer("plan.ruckus")
    first = plugin_host.family_layer("fortios", "adapter.apply_fortinet")
    assert isinstance(first, plugin_host.ConvertingObject)
    assert first is plugin_host.family_layer("fortiadc", "adapter.apply_fortinet")


def test_the_admin_host_offers_the_members_that_the_plugins_will_take():
    from netops_admin import plugin_host

    # The host reads its members once; one assembled under another test's patch is not this one.
    plugin_host.host.cache_clear()
    host = plugin_host.host()
    for group, members in OPERATOR.items():
        module = importlib.import_module("netops_admin." + group)
        for member in members:
            source = getattr(module, member, None)
            source = getattr(module, "_" + member) if source is None else source
            offered = getattr(getattr(host, group), member)
            assert getattr(offered, "__wrapped__", offered) is source or offered is source, (group, member)


@pytest.mark.parametrize(("lookup", "table", "module", "os"), [
    (registry_lookup, table, module, os) for registry_lookup, table, rows in (
        ("login_patterns", "LOGIN_PATTERNS", (("ft.disclosure.failed_login_fortios", "fortios"),
                                              ("xt.disclosure.failed_login_exos", "exos"))),
        ("firmware_records", "FIRMWARE_RECORDS", (("ft.identity.firmware_fortinet", "fortiadc"),
                                                  ("xt.identity.firmware_extreme", "fabric_engine"),
                                                  ("ru.identity.firmware_ruckus", "ruckus_unleashed"))))
    for module, os in rows])
def test_core_asks_the_plugin_for_its_rows(monkeypatch, lookup, table, module, os):
    ask = getattr(registry, lookup)
    assert ask("no-such-system") is None
    if lookup == "login_patterns":
        assert ask("linux") is registry.layer(Family.LINUX, "identity.login_patterns").LOGIN_PATTERNS["linux"]
    else:
        assert ask("linux") is None
    identity = registry.layer(Family.CISCO, "identity.ksys")
    for platform in cs.SYSTEMS:
        expected = getattr(identity, table)[platform]
        assert getattr(cs, lookup)()[platform] is expected
        assert ask(platform) is expected
    for family, platform in (("ar", "arista_eos"), ("ju", "juniper_junos")):
        identity = importlib.import_module(f"netops_core.plugins.{family}.identity.ksys")
        assert ask(platform) is getattr(identity, table)[platform]
    target = importlib.import_module("netops_core.plugins." + module)
    row = object()
    monkeypatch.setattr(target, table, {os: row}, raising=False)
    assert ask(os) is row


def test_core_asks_the_plugin_for_its_lag_members():
    from netops_core.plugins.xt.read import fabric_engine_tables as tables

    selectors = registry.lag_members("fabric_engine")
    assert selectors is tables.LAG_MEMBERS["fabric_engine"]
    assert (selectors.bounds, selectors.covers) == (tables.mlt_bounds, tables.mlt_covers)
    assert selectors.evidence({"members": ["1/1"], "local_members": ["1/2"], "remote_members": ["1/3"]}) == (
        ["1/1"], ["1/2"])
    for other in ("exos", "fortios", "fortinet", "linux", "cisco_ios", "arista_eos", "no-such-system", None):
        assert registry.lag_members(other) is None


# The lists of single moves -------------------------------------------------------------------------------------------

def write(path, source=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


ROW = next(row for row in gates.FAMILY_MOVES["ft"].SYMBOLS if row[3] and any("." not in name for name in row[4])) \
    if "ft" in gates.FAMILY_MOVES else None


@pytest.fixture
def tree(tmp_path):
    """One row of the Fortinet list: the shared original defines its symbols, the reserved module is empty."""
    write(tmp_path / CORE_SRC / "plugins/ft/__init__.py")
    write(tmp_path / ROW[1])
    write(tmp_path / ROW[0], "".join(f"def {name}():\n    return {name!r}\n" for name in ROW[4]))
    return tmp_path


def check(tree):
    errors, pending = gates.family_removal(tree / "components/netops-core")
    return errors, pending["ft"]


def test_a_symbol_waits_in_the_original_or_in_its_part(tree):
    assert check(tree) == ([], [ROW[:3]])
    write(tree / ROW[3][0], (tree / ROW[0]).read_text(encoding="utf-8"))
    write(tree / ROW[0], f"from .{Path(ROW[3][0]).stem} import {', '.join(ROW[4])}\n")
    assert check(tree) == ([], [ROW[:3]])


def test_a_copied_and_a_lost_symbol_fail_and_a_binding_passes(tree):
    source = (tree / ROW[0]).read_text(encoding="utf-8")
    label = f"rule 7: ft {ROW[2]} {ROW[0]} -> {ROW[1]}: "
    write(tree / ROW[1], source)
    assert check(tree) == ([label + "symbols defined on both sides (copy instead of a move): " + ", ".join(ROW[4])], [])
    write(tree / ROW[0], "".join(f"{name} = layer.{name}\n" for name in ROW[4]))
    assert check(tree) == ([], [])
    write(tree / ROW[0])
    assert check(tree) == ([], [])
    write(tree / ROW[1])
    errors, pending = check(tree)
    assert errors == [label + "symbols defined on neither side: " + ", ".join(ROW[4])] and pending == [ROW[:3]]


def test_the_repository_has_no_waiting_move():
    errors, pending = gates.family_removal(CORE)
    assert errors == []
    for family, moves in gates.FAMILY_MOVES.items():
        rows = {row[:3] for row in moves.SYMBOLS}
        assert len(rows) == len(moves.SYMBOLS) and pending[family] == []
        assert all((REPO / row[1]).is_file() for row in moves.SYMBOLS)


def test_the_removal_run_leaves_the_fortinet_list_to_the_default_run():
    result = subprocess.run([sys.executable, "-I", "-B", str(Path(gates.__file__)), "--removal"],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "gate_ft=pending" not in result.stdout


HELPER, ADMIN = "components/netops-helper/src/netops_helper/", "components/netops-admin/src/netops_admin/"


@pytest.mark.parametrize(("original", "limit", "divided", "waiting"), [
    (HELPER + "engine.py", (21, 54), (
        "engine_config.py", "engine_locate.py", "engine_overview.py", "engine_page.py", "engine_probes.py",
        "engine_tables.py", "engine_triage.py", "family_cisco_engine.py", "family_eos_engine.py",
        "family_extreme_engine.py", "family_extreme_page.py", "family_fortinet_engine.py", "family_fortinet_page.py",
        "family_junos_engine.py", "family_linux_page.py", "family_ruckus_engine.py", "family_ruckus_page.py"),
     "family_cisco_page.py"),
    (ADMIN + "execute.py", (75, 37), (
        "execute_adapters.py", "execute_apply.py", "execute_change.py", "execute_clear.py", "execute_compensating.py",
        "execute_fabric_engine.py", "execute_fabric_engine_ops.py", "execute_journal.py", "execute_prepare.py",
        "execute_preview.py", "execute_recover.py", "execute_return.py", "execute_unblock.py", "execute_undo.py",
        "execute_values.py", "execute_wait.py"), "family_eos_dispatch.py"),
    (ADMIN + "engine.py", (33, 75), (
        "engine_build.py", "engine_build_commands.py", "engine_build_document.py", "engine_build_input.py",
        "engine_build_state.py", "engine_digest.py", "engine_operations.py", "engine_read.py", "engine_state.py",
        "engine_values.py", "engine_verify.py"), "family_junos_state.py")])
def test_the_parts_share_the_limit_of_the_divided_module(original, limit, divided, waiting):
    """The limits of a divided module and its parts add up to the former limit of the module; a file that a later
    point creates has that former limit."""
    limits, folder = gates.XT_ADAPTER_PLACES, original.rpartition("/")[0] + "/"
    moved = {
        "family_cisco_engine.py": CORE_SRC + "plugins/cs/read/",
        "family_cisco_page.py": CORE_SRC + "plugins/cs/read/",
        "family_eos_engine.py": CORE_SRC + "plugins/ar/read/",
        "family_junos_engine.py": CORE_SRC + "plugins/ju/read/",
        "family_eos_dispatch.py": CORE_SRC + "plugins/ar/adapter/",
        "family_junos_state.py": CORE_SRC + "plugins/ju/adapter/",
    }
    parts = []
    for part in divided:
        path = moved.get(part, folder) + part
        replacements = gates.HELPER_PARTS.get(path, ())
        if replacements:
            assert not (REPO / path).exists()
            assert all(gates._filled(REPO / target) and gates._own_symbols(REPO / target) for target in replacements)
            parts.extend(replacements)
        else:
            parts.append(path)
    waiting = moved.get(waiting, folder) + waiting
    shares = [limits.get(path, (0, 0)) for path in (original, *parts)]
    assert all((REPO / part).is_file() for part in parts)
    assert all(sum(kind) <= maximum for kind, maximum in zip(zip(*shares), limit)), shares
    assert (REPO / waiting).is_file() or limits[waiting] == limit


# The names of the parts of the modules whose except branches were measured before the division.
MEASURED_PARTS = {
    "netops-admin": (ADMIN, ("execute_*.py", *(f"family_*_{part}.py" for part in (
        "apply", "change", "clear", "dispatch", "prepare", "recover", "return", "undo")))),
    "netops-helper": (HELPER, ("engine_*.py", *(f"family_*_{part}.py" for part in (
        "config", "engine", "locate", "page", "proxy", "tables", "transport", "triage")))),
}


@pytest.fixture(scope="module")
def coverage():
    spec = importlib.util.spec_from_file_location("coverage_parts", REPO / "scripts/except_branch_coverage.py")
    coverage = importlib.util.module_from_spec(spec)
    with pytest.MonkeyPatch.context() as patch:
        patch.setitem(sys.modules, spec.name, coverage)
        spec.loader.exec_module(coverage)
    return coverage


@pytest.mark.parametrize("original", gates.HELPER_PARTS, ids=lambda path: Path(path).stem)
def test_helper_part_handover(tmp_path, coverage, original):
    """Neither an old path nor an empty module may stand in for any measured replacement."""
    body = "def step(): return True\n"
    for targets in gates.HELPER_PARTS.values():
        for target in targets:
            write(tmp_path / target, body)
    listed = coverage.SECURITY_MODULES["netops-helper"]
    assert original.split("/src/")[1] not in listed
    assert not gates.helper_part_errors(tmp_path)
    write(tmp_path / original, body)
    assert gates.helper_part_errors(tmp_path) == [f"rule 7: retired Helper module {original}"]
    for target in gates.HELPER_PARTS[original]:
        assert target.split("/src/")[1] in listed
        for missing in (None, '"Reserved"\n', "step = plugin.step\n"):
            if missing is None:
                (tmp_path / target).unlink()
            else:
                write(tmp_path / target, missing)
            retired, error = gates.helper_part_errors(tmp_path)
            assert original in retired and original in error and target in error
        write(tmp_path / target, body)
    (tmp_path / original).unlink()
    assert not gates.helper_part_errors(tmp_path)


@pytest.mark.parametrize("component", MEASURED_PARTS)
def test_the_except_branch_gate_lists_every_part_of_a_measured_module(component, coverage):
    """A part is listed also while it has no except branch, so that a later branch is measured."""
    listed = coverage.SECURITY_MODULES[component]
    folder, patterns = MEASURED_PARTS[component]
    layer = "read" if component == "netops-helper" else "adapter"
    package = Path(folder).name
    moved = REPO / CORE_SRC / "plugins/cs" / layer
    parts = {path.name for pattern in patterns for path in (REPO / folder).glob(pattern)}
    cisco = {pattern.replace("*", "cisco") for pattern in patterns if pattern.startswith("family_*_")}
    assert all((moved / name).is_file() for name in cisco)
    parts.update(cisco)
    expected = {f"netops_core/plugins/cs/{layer}/{name}" if name.startswith("family_cisco_")
                else f"{package}/{name}" for name in parts}
    if component == "netops-helper":
        assert len(gates.HELPER_PARTS) == 12
        assert not gates.helper_part_errors(REPO)
        for original, targets in gates.HELPER_PARTS.items():
            assert original.split("/src/")[1] not in listed
            expected.update(target.split("/src/")[1] for target in targets)
    assert expected and expected <= set(listed), sorted(expected - set(listed))
    assert {path for path in listed if "/family_cisco_" in path} == {
        f"netops_core/plugins/cs/{layer}/{name}" for name in cisco}


def test_coverage_patch_is_local_and_keeps_each_floor(tmp_path, monkeypatch, coverage):
    old, other = "netops_helper/original.py", "netops_helper/unrelated.py"
    first, second = "netops_core/plugins/xt/read/first.py", "netops_core/plugins/xt/read/second.py"
    monkeypatch.setattr(coverage, "ROOT", tmp_path)
    monkeypatch.setattr(coverage, "MODULES", {"netops-helper": (first, second, other), "netops-core": ()})
    branch = "try: run()\nexcept ValueError: report()\nelse: done()\n"
    write(tmp_path / CORE_SRC / "plugins/xt/read/first.py", branch)
    write(tmp_path / CORE_SRC / "plugins/xt/read/second.py", branch * 2)
    untouched = {"min_percent": 71, "branches_in_source": 3}
    helper = {"min_percent": 85, "modules": {old: {"min_percent": 92, "branches_in_source": 6}, other: untouched}}
    core = {"min_percent": 98, "modules": {first: {"min_percent": 96, "branches_in_source": 1}}}
    baseline = {"components": {"netops-helper": helper, "netops-core": core}}
    with pytest.raises(ValueError, match="not measured"):
        coverage.update_modules(baseline, [old + "=missing.py"])
    with pytest.raises(ValueError, match="no recorded floor"):
        coverage.update_modules(baseline, ["unknown.py=" + first])
    coverage.update_modules(baseline, [old + "=" + first, old + "=" + second])
    assert core == {"min_percent": 98, "modules": {}}
    assert helper["min_percent"] == 85 and helper["modules"] == {
        first: {"min_percent": 96, "branches_in_source": 2, "branches": 2},
        second: {"min_percent": 92, "branches_in_source": 4, "branches": 4},
        other: {"min_percent": 71, "branches_in_source": 3},
    }
