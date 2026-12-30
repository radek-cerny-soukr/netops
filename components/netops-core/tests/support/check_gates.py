#!/usr/bin/env python3
"""Check Core and plugin imports in source, and in an isolated interpreter.

The default run (the one CI makes through release/check_source.py) also checks the direction of dependencies
between Core, plugins and roles, the copies of plugin modules in the roles, the named exceptions (rules 1-5) and the
named removal check (rule 7, required from gate G2, with the Extreme moves of XT_PARTS) and that no file gains a
refusal without a reason code (UNCODED_REFUSALS), all reported under the roles gate; pending Extreme moves are listed
as gate_xt=pending. `--removal` runs only the named removal check (rule 7). `--xt-complete <part>` turns every
pending Extreme move of that part into a failure.

The moves of gates_fortinet.py, gates_extreme.py, gates_linux.py and gates_ruckus.py are checked the same way: pending
ones are listed as gate_<plugin>=pending, a source beside its filled target is a failure under the roles gate. The
Fortinet ones are listed only by the default run: `--removal` reports the finished Fortinet removal (REMOVAL).
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import difflib
import gc
import importlib
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "netops_core"
PLUGINS = PACKAGE + ".plugins"
FIXED_LIST = PACKAGE + ".registry.PLUGINS"
ROLES = ("helper", "auditor", "admin")


def _family_gates(name):
    """A list beside this file; loaded by its path, as the gate also runs isolated and from a file location."""
    spec = importlib.util.spec_from_file_location("core_" + name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CS_SOURCES = _family_gates("cs_odkazy")

# Plugin -> its moves (MOVES, SPLITS, SYMBOLS).
FAMILY_MOVES = {"ft": _family_gates("gates_fortinet"), "xt": _family_gates("gates_extreme"),
                "lx": _family_gates("gates_linux"), "ru": _family_gates("gates_ruckus")}


_PARSED = None  # path -> syntax tree (or its parse error), only while check() shares the trees between the gates


def _parse(path: Path):
    if _PARSED is None:
        return ast.parse(path.read_text(encoding="utf-8"))
    key = path.resolve()
    if key not in _PARSED:
        try:
            _PARSED[key] = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, SyntaxError) as error:
            _PARSED[key] = error
        # The shared trees live until the check ends; keep the cyclic collector from scanning them again and again.
        gc.freeze()
    if isinstance(_PARSED[key], Exception):
        raise _PARSED[key]
    return _PARSED[key]


@contextmanager
def _shared_trees():
    """Parse each file once for all gates of one check (the files do not change during a check)."""
    global _PARSED
    _PARSED = {}
    try:
        yield
    finally:
        _PARSED = None
        gc.unfreeze()


def _module(path: Path) -> str:
    parts = path.with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _aliases(tree):
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(node, ast.ImportFrom) and not node.level:
            for item in node.names:
                aliases[item.asname or item.name] = f"{node.module}.{item.name}"
    return aliases


def _qualified(node, aliases):
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return _qualified(node.value, aliases) + "." + node.attr
    return ""


# Existing role-local adapters use fixed tables or a literal platform guard. Keep
# only these expressions until the adapters move to the registry. Never exempt
# an entire file, a line number or any call in Core.
_FIXED_ADAPTERS = {
    ("netops_helper.overview", "adapter"): (
        "module = ADAPTERS.get(platform)", "if module is None:", "return None",
        "name = f'{__name__}.{module}'", "try:", "return import_module(name)",
    ),
    ("netops_auditor.engine", "load_catalog_digest"): (
        "name = f'{__package__}.{PLATFORMS[platform].checks_module}'", "try:", "import_module(name)",
    ),
    ("netops_auditor.platforms", "optional_collector"): (
        "name = PLATFORMS[platform].collector_module", "if name is None:", "return None",
        "qualified = f'{__package__}.{name}'", "try:", "return import_module(qualified)",
    ),
}


def _fixed_calls(module, tree):
    allowed = set()
    for function in tree.body:
        if isinstance(function, ast.FunctionDef):
            block = _FIXED_ADAPTERS.get((module, function.name))
            if not block:
                continue
            lines = tuple(line.strip() for line in ast.unparse(function).splitlines())
            if any(lines[i:i + len(block)] == block for i in range(len(lines))):
                matches = [node for node in ast.walk(function) if isinstance(node, ast.Call)
                           and block[-1].endswith(ast.unparse(node))]
                if len(matches) == 1:
                    allowed.add(matches[0])
    return allowed


def _argument(call, index, name):
    if len(call.args) > index:
        return call.args[index]
    return next((kw.value for kw in call.keywords if kw.arg == name), None)


def _dynamic_names(call, loader, package):
    """Only literal module names can be checked against the same rules as import statements."""
    arg = _argument(call, 0, "name")
    if not isinstance(arg, ast.Constant) or not isinstance(arg.value, str):
        return [None]
    name = arg.value
    if loader == "importlib.import_module":
        if name.startswith("."):
            anchor = _argument(call, 1, "package")
            if isinstance(anchor, ast.Constant) and isinstance(anchor.value, str):
                package = anchor.value
            elif not isinstance(anchor, ast.Name) or anchor.id != "__package__":
                return [None]
        return [importlib.util.resolve_name(name, package)]

    level = _argument(call, 4, "level")
    if level is not None:
        if (not isinstance(level, ast.Constant) or not isinstance(level.value, int)
                or not 0 <= level.value <= len(package.split("."))):
            return [None]
        name = importlib.util.resolve_name("." * level.value + name, package)
    members = _argument(call, 3, "fromlist")
    if members is None:
        return [name]
    if not isinstance(members, (ast.List, ast.Tuple)):
        return [None]
    return [f"{name}.{item.value}" if isinstance(item, ast.Constant) and isinstance(item.value, str)
            else None for item in members.elts] or [name]


def _plugin_reference(name):
    return name in (FIXED_LIST, PLUGINS) or name.startswith(PLUGINS + ".")


def _imports(tree, module, package):
    """Expand from-list entries too: 'from .. import other' may load a sibling."""
    aliases = _aliases(tree)
    fixed = _fixed_calls(module, tree)
    prefixes = {node.value for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                yield node, item.name
        elif isinstance(node, ast.ImportFrom):
            try:
                base = importlib.util.resolve_name("." * node.level + (node.module or ""), package)
            except ImportError:
                yield node, None
                continue
            for item in node.names:
                yield node, f"{base}.{item.name}"
        elif isinstance(node, ast.Attribute) and node not in prefixes:
            name = _qualified(node, aliases)
            if _plugin_reference(name):
                yield node, name
        elif isinstance(node, ast.Call):
            loader = _qualified(node.func, aliases)
            if loader not in ("importlib.import_module", "builtins.__import__", "__import__"):
                continue
            arg = _argument(node, 0, "name")
            if node in fixed or (module == "netops_helper.tables" and loader == "__import__"
                                 and isinstance(arg, ast.Name) and arg.id == "__name__"):
                continue
            try:
                for name in _dynamic_names(node, loader, package):
                    yield node, name
            except ImportError:
                yield node, None


def _source_errors(root: Path, core: bool):
    errors = []
    if core:
        # The regular Core walk below already includes every layer.
        CS_SOURCES.plugin_sources(root, (), errors)
    for path in CS_SOURCES.sources(root, sorted((root / "src").rglob("*.py")), errors):
        relative = path.relative_to(root)
        source = path.relative_to(root / "src")
        module = _module(source)
        package = ".".join(source.parent.parts)
        try:
            tree = _parse(path)
        except (OSError, UnicodeError, SyntaxError) as error:
            errors.append(f"{relative} is unreadable or not valid Python: {error}")
            continue
        CS_SOURCES.check(tree, relative, errors, plugin=core and relative.is_relative_to(CS_SOURCES.ROOT))
        for node, name in _imports(tree, module, package):
            location = f"{relative}:{node.lineno}"
            if not name:
                errors.append(f"{location} dynamic or unresolved import")
                continue
            top = name.partition(".")[0]
            if core and top != PACKAGE and top not in sys.stdlib_module_names:
                if (source == Path("netops_core/__init__.py") and isinstance(node, ast.ImportFrom)
                        and node.module == "netops" and not node.level and name == "netops.__version__"):
                    continue
                if isinstance(node, ast.ImportFrom) and _interim_import(module, node.lineno, name):
                    continue
                errors.append(f"{location} imports a module outside the standard library: {top}")
            if _plugin_reference(name):
                if core and module in (PACKAGE + ".registry", PLUGINS):
                    continue
                if core and module.startswith(PLUGINS + ".") and module.split(".")[:3] == name.split(".")[:3]:
                    continue
                errors.append(f"{location} forbidden plugin import: {name}")
    return errors


def gate_core_stdlib(root: Path) -> list:
    directory = root / "src" / PACKAGE
    if not directory.is_dir():
        return ["package directory is missing: src/%s" % PACKAGE]
    if not any(directory.rglob("*.py")):
        return ["package directory holds no module: src/%s" % PACKAGE]
    return _source_errors(root, core=True)


def gate_roles(root: Path) -> list:
    return [f"netops-{role}/{error}" for role in ROLES
            for error in _source_errors(root.parent / ("netops-" + role), core=False)]


def _in_stdlib(module):
    """The file lies in the standard library directory; sys.stdlib_module_names omits some internal modules."""
    file = getattr(module, "__file__", None)
    stdlib = Path(os.__file__).resolve().parent
    if not file or not (path := Path(file).resolve()).is_relative_to(stdlib):
        return False
    return path.relative_to(stdlib).parts[0] not in ("site-packages", "dist-packages")


def _probe(paths, target, allowed):
    """Import one target under -I -S without other installations or previous targets."""
    sys.path.extend(paths)
    before = set(sys.modules)
    try:
        with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
            if target.startswith(PLUGINS + ".") and not allowed:
                # The fixed list has its own probe. Running it here would preload
                # siblings before the selected plugin can import them itself.
                core = importlib.import_module(PACKAGE)
                spec = importlib.util.find_spec(PLUGINS)
                core.plugins = sys.modules[PLUGINS] = importlib.util.module_from_spec(spec)
            importlib.import_module(target)
    except (Exception, SystemExit) as error:
        missing = error.name if isinstance(error, ImportError) else None
        print(f"{target} failed to import: {type(error).__name__} {missing or ''}")
        return 1
    for name in sorted(set(sys.modules) - before):
        if sys.modules[name] is None:
            continue
        top = name.partition(".")[0]
        if top in sys.stdlib_module_names or name == "__main__" or _in_stdlib(sys.modules[name]):
            continue
        if name in allowed:
            continue
        if top != PACKAGE and name != "netops":
            print(f"{target} loaded forbidden module: {name}")
            return 1
        if (target.startswith(PLUGINS + ".") and name.startswith(PLUGINS + ".")
                and target.split(".")[2] != name.split(".")[2]):
            print(f"{target} loaded another plugin: {name}")
            return 1
    return 0


def gate_runtime(root: Path, installed: Path | None = None) -> list:
    # Import the pool only in the parent, never in the isolated probes.
    from concurrent.futures import ThreadPoolExecutor

    root = root.resolve()
    src = root / "src"
    paths = [installed] if installed else [src, root.parents[1] / "src"]
    plugins = src / PACKAGE / "plugins"
    targets = [PACKAGE]
    if plugins.is_dir():
        # A zero-byte module awaits its code; the probe of its package covers it.
        targets.extend(_module(path.relative_to(src)) for path in sorted(plugins.rglob("*.py"))
                       if path.name == "__init__.py" or path.stat().st_size)
    if (src / PACKAGE / "registry.py").is_file():
        targets.append(PACKAGE + ".registry")
    search_path = os.pathsep.join(map(str, paths))

    imports = defaultdict(set)
    for file, _, _, rows in XT_INTERIM:
        for _, name, _ in rows:
            imports[_dotted(file)].add(name)

    # A layer importing an interim owner at module scope loads that owner's
    # dependencies too. Direct role imports still require an exact manifest row.
    if imports:
        owners = dict(imports)
        for path in (plugins / "xt").rglob("*.py"):
            module = _module(path.relative_to(src))
            package = ".".join(path.parent.relative_to(src).parts)
            statements = [node for node in _parse(path).body if isinstance(node, (ast.Import, ast.ImportFrom))]
            for _, dependency in _imports(ast.Module(body=statements, type_ignores=[]), module, package):
                if dependency in owners:
                    imports[module].update(owners[dependency])

    def probe(target):
        search = search_path
        allowed = []
        if imports.get(target):
            if not installed:
                search += os.pathsep + str(root.parent / "netops-admin/src")
            result = subprocess.run(
                [sys.executable, "-I", "-S", "-B", __file__, "--closure", search, *sorted(imports[target])],
                capture_output=True, text=True,
            )
            if result.returncode:
                return result
            allowed = result.stdout.splitlines()
        return subprocess.run(
            [sys.executable, "-I", "-S", "-B", __file__, "--probe", search, target, *allowed],
            capture_output=True, text=True,
        )

    # Each target still gets a fresh interpreter. Consume results in target
    # order so the first reported failure is independent of completion order.
    with ThreadPoolExecutor(max_workers=4) as pool:
        for target, result in zip(targets, pool.map(probe, targets)):
            if result.returncode:
                return [result.stdout.strip() or f"isolated import of {target} failed (exit {result.returncode})"]
    return []


# --- Direction of dependencies (rules 1-5), copies and named exceptions ---------------------------------------------
#
# Rule 1: Core outside its plugins imports neither a plugin nor a role; netops_core/registry.py is the only
#         module that may read the fixed plugin list (part of the rule, not an exception).
# Rule 2: production code of the roles (and the launcher in src/netops) reaches a plugin only through the
#         registry, never by import; a dynamic import that cannot be resolved here is treated as a plugin import.
# Rule 3: a role imports no other role; a plugin imports no role and no other plugin.
# Rule 4: Core holds no forwarding module (every public symbol taken from a role or a plugin) and no role
#         package name in a string outside docstrings.
# Rule 5: a production module of a role is not a copy of a plugin module (similarity >= 40 % of
#         the lines other than blank lines, lone brackets and imports).
# Imports, literal dynamic imports and module names in strings (import_module, __import__, plugin_host
# calls, comparisons) all count. Violations and stale exceptions are reported under the "roles" gate.

ROLE_PACKAGES = tuple("netops_" + role for role in ROLES)
LAUNCHER = "netops"
REGISTRY = PACKAGE + ".registry"
MODULE_NAME = re.compile(r"netops_[A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\.?")
ROLE_WORD = re.compile(r"\b(?:%s)\b" % "|".join(ROLE_PACKAGES))
COPY_RATIO = 0.4
COPY_MIN_LINES = 20
COPY_MIN_COMPARED = 10  # 40 % of two such modules is 4 common lines; fewer would be a chance match
SHIM_MARKER = "Compatibility exports"

_HELPER = "components/netops-helper/src/netops_helper/"
_AUDITOR = "components/netops-auditor/src/netops_auditor/"
_ADMIN = "components/netops-admin/src/netops_admin/"
_CORE = "components/netops-core/src/netops_core/"

# _compared / _ratio: IOS and XE share 44% and 42% with EOS, ios_cycle shares 58% with eos_cycle.
# They are plugin-to-plugin pairs. Rule 5 compares role files with plugins and needs no exemption.
REVIEWED_COPIES = ()

# No provisional Extreme imports remain.
XT_INTERIM = ()
XT_ORDER = tuple("1025-p-xt-" + step for step in
                 ("a2", "a3", "a4", "a1", "a9", "a11", "x4", "a10", "a12", "a5", "a6", "a8", "x1", "x2", "x3", "a7"))


def _exceptions():
    return tuple((file, 3, removed.removeprefix("1025-"), "V4") for file, _, removed, _ in XT_INTERIM)


# Only the interim records of a plugin may appear here. A role importing another role is never excepted
# (gate_boundaries): the code both need belongs to Core.
EXCEPTIONS = _exceptions()


def _interim_import(module, line, name):
    return any(_dotted(file) == module and (line, name) == (number, imported)
               for file, _, _, rows in XT_INTERIM for number, imported, _ in rows)


def _binding_errors(file, tree, rows):
    """Match actual imports, local aliases and the first assignment after each import block."""
    expected = Counter((line, name) for line, name, _ in rows)
    found = Counter()
    bindings = defaultdict(list)
    errors = []
    for parent in ast.walk(tree):
        for _, body in ast.iter_fields(parent):
            if not isinstance(body, list):
                continue
            for index, node in enumerate(body):
                if not isinstance(node, ast.ImportFrom) or node.level:
                    continue
                for item in node.names:
                    key = (node.lineno, f"{node.module}.{item.name}")
                    if key not in expected:
                        continue
                    found[key] += 1
                    end = index + 1
                    if parent is tree:
                        while end < len(body) and isinstance(body[end], (ast.Import, ast.ImportFrom)):
                            end += 1
                    bindings[body[end] if end < len(body) else None].append(item.asname or item.name)
    if found != expected or len(expected) != len(rows):
        errors.append(f"{file}: stale interim rows {expected - found}, duplicates {found - expected}")
    aliases = _aliases(tree)
    for statement, names in bindings.items():
        if (not isinstance(statement, ast.Assign) or len(statement.targets) != 1
                or not isinstance(statement.targets[0], ast.Tuple)
                or [ast.unparse(item) for item in statement.targets[0].elts] != names
                or not isinstance(statement.value, ast.Call) or statement.value.keywords
                or _qualified(statement.value.func, aliases) != "netops_core.host.interim"
                or [ast.unparse(item) for item in statement.value.args] != names):
            errors.append(f"{file}: missing immediate interim rebind of {names}")
    temporary = {name for names in bindings.values() for name in names}
    for handler in ast.walk(tree):
        if isinstance(handler, ast.ExceptHandler) and handler.type:
            for node in ast.walk(handler.type):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in temporary:
                    errors.append(f"{file}:{handler.lineno} except names temporary {node.value.id}")
    return errors


def _v4(entry):
    file, rule, _, wave = entry
    return file.startswith(_CORE + "plugins/xt/") and rule == 3 and wave == "V4"


def interim_errors(core, exceptions, completed=()):
    repo = core.resolve().parents[1]
    errors = []
    listed = [entry for entry in exceptions if _v4(entry)]
    if Counter(listed) != Counter(_exceptions()) or len(set(listed)) != len(listed):
        errors.append("V4 rule 3 exceptions do not match the interim records")
    seen = set()
    for file, added, removed, rows in XT_INTERIM:
        if (file, added) in seen or not rows or not (repo / file).is_file():
            errors.append(f"{file}: stale or duplicate interim record ({added})")
            continue
        seen.add((file, added))
        ends = {end for _, _, end in rows}
        if ends.difference(XT_ORDER) or removed != max(ends, key=XT_ORDER.index):
            errors.append(f"{file}: record must end at the last interim row")
        for point in sorted((ends | {removed}).intersection(completed)):
            errors.append(f"{file}: stale interim exception after {point}")
        try:
            errors.extend(_binding_errors(file, _parse(repo / file), rows))
        except (OSError, UnicodeError, SyntaxError) as error:
            errors.append(f"{file}: invalid interim source: {error}")
    return errors


# Rule 7 (enforced from gate G2, part of the default run): these modules must be gone from their paths and must not
# survive as a re-export under another name. Admin shims and Helper facades name their export in plugin_host.shim.
_ADMIN_SHIMS = (
    "fortiadc", "fortinet_cli", "fortios", "fortios_ap", "fortios_lease", "fortios_maintenance", "fortios_ntp",
    "fortios_path_profiles", "fortios_redact", "fortios_restore", "fortios_scoped_actions", "fortios_secrets",
    "fortios_tab_admin", "fortios_tab_ipv6", "fortios_tab_ntp", "fortios_tab_policy", "fortios_tab_services",
    "fortios_tab_snmp", "fortios_tab_users", "fortios_tab_vpn", "fortios_tab_webfilter", "fortios_tab_wifi",
    "fortios_tables", "fortios_write_scope", "schema_plan", "schema_policy", "schema_request", "schema_runtime",
)
_HELPER_FACADES = (
    ("fortigate_tables", "table.gate"), ("fortilink_tables", "table.link"), ("fortiswitch_ports", "table.ports"),
    ("switch_managed", "table.managed"), ("switch_mclag", "switch_mclag"), ("fortios_vdom", "fortios_vdom"),
    ("fortios_bgp_paths", "fortios_bgp_paths"), ("triage_slb", "triage_slb"),
)
REMOVAL = (
    *(("dead Helper copy", _HELPER + name) for name in (
        "query_catalog/fortinet.py", "query_catalog/fortiadc.py", "fortios_monitoring.py", "adc_monitoring.py",
        "fortios_ipv6.py")),
    *(("live Helper copy", _HELPER + name + ".py") for name in (
        "fortiadc_diagnostics", "config_fortiadc", "wifi_rest", "config_fortios", "schema_read", "fortiextender",
        "fortios_diagnostics", "triage_vpn", "sanitize_forti")),
    *(("Admin shim", _ADMIN + name + ".py") for name in _ADMIN_SHIMS),
    ("Core shim", _CORE + "snmp.py"),
    ("Core shim", _CORE + "transport_errors.py"),
    *(("Helper facade", _HELPER + name + ".py") for name, _ in _HELPER_FACADES),
    ("Auditor facade", _AUDITOR + "l1_fortios.py"),
    *(("Fortinet module in Core", _CORE + name) for name in (
        "fortios.py", "fortiadc_https.py", "disclosure_strict/grammars/forti.py",
        "disclosure_strict/grammars/log_fortios.py", "disclosure_strict/tables/forti.py")),
)
# What the listed forwarding modules re-export: their export names in plugin_host.shim and their source modules.
REMOVAL_EXPORTS = frozenset(_ADMIN_SHIMS) | {export for _, export in _HELPER_FACADES}
REMOVAL_SOURCES = frozenset({PACKAGE + ".transport_snmp", PACKAGE + ".transport", PACKAGE + ".fortios"})

# Rule 7 for Extreme (plan section 4, "conversion X without an intermediate state with copies"): the read part (V3)
# moves these files and tests (git mv, no copy) into P/xt. Literal (original path, target path, plan point) for every
# move and split of the V3 manifest, tests included. Each entry activates on its own: while only the original exists
# it is pending (reported, not a failure, until --xt-complete names its part); once the target exists the original
# must be gone and must not survive as a re-export under another name. A split keeps the original file: its symbols
# must be defined in the target and no longer in the original.
XT_READ = (
    (_CORE + "exos_config.py", _CORE + "plugins/xt/identity/exos_config.py", "1025-p-xt-i1"),
    (_CORE + "fabric_engine.py", _CORE + "plugins/xt/identity/fabric_engine.py", "1025-p-xt-i1"),
    (_CORE + "fabric_engine_config.py", _CORE + "plugins/xt/identity/fabric_engine_config.py", "1025-p-xt-i1"),
    (_CORE + "fabric_engine_ssh.py", _CORE + "plugins/xt/identity/fabric_engine_ssh.py", "1025-p-xt-i1"),
    (_HELPER + "query_catalog/extreme.py", _CORE + "plugins/xt/read/query_catalog/extreme.py", "1025-p-xt-q1"),
    (_HELPER + "edp.py", _CORE + "plugins/xt/read/edp.py", "1025-p-xt-q1"),
    (_HELPER + "exos_ports.py", _CORE + "plugins/xt/read/exos_ports.py", "1025-p-xt-q1"),
    (_HELPER + "exos_routing_tables.py", _CORE + "plugins/xt/read/exos_routing_tables.py", "1025-p-xt-q1"),
    (_HELPER + "exos_services.py", _CORE + "plugins/xt/read/read_exos_services.py", "1025-p-xt-q1"),
    (_HELPER + "exos_stack.py", _CORE + "plugins/xt/read/exos_stack.py", "1025-p-xt-q1"),
    (_HELPER + "overview/exos.py", _CORE + "plugins/xt/read/overview/overview_exos.py", "1025-p-xt-q2"),
    (_HELPER + "switch_mlag_exos.py", _CORE + "plugins/xt/read/switch_mlag_exos.py", "1025-p-xt-q2"),
    (_HELPER + "log_exos.py", _CORE + "plugins/xt/read/log_exos.py", "1025-p-xt-q2"),
    ("components/netops-helper/tests/test_switch_mlag_exos_review115.py",
     "components/netops-core/tests/test_xt_switch_mlag_exos_review115.py", "1025-p-xt-q2"),
    (_HELPER + "query_catalog/fabric_engine.py",
     _CORE + "plugins/xt/read/query_catalog/catalog_fabric_engine.py", "1025-p-xt-q3"),
    (_HELPER + "fabric_engine_reads.py", _CORE + "plugins/xt/read/fabric_engine_reads.py", "1025-p-xt-q3"),
    (_HELPER + "fabric_engine_tables.py", _CORE + "plugins/xt/read/fabric_engine_tables.py", "1025-p-xt-q3"),
    (_HELPER + "overview/fabric_engine.py",
     _CORE + "plugins/xt/read/overview/overview_fabric_engine.py", "1025-p-xt-q3"),
    (_CORE + "disclosure_strict/grammars/exos.py", _CORE + "plugins/xt/disclosure/grammar_exos.py", "1025-p-xt-d1"),
    (_CORE + "disclosure_strict/tables/exos.py", _CORE + "plugins/xt/disclosure/tables/table_exos.py", "1025-p-xt-d1"),
    (_CORE + "disclosure_strict/grammars/log_exos.py",
     _CORE + "plugins/xt/disclosure/grammar_log_exos.py", "1025-p-xt-d1"),
    (_CORE + "disclosure_strict/grammars/fabric_engine.py",
     _CORE + "plugins/xt/disclosure/grammar_fabric_engine.py", "1025-p-xt-d1"),
    (_CORE + "disclosure_strict/tables/fabric_engine.py",
     _CORE + "plugins/xt/disclosure/tables/table_fabric_engine.py", "1025-p-xt-d1"),
    (_HELPER + "config_exos.py", _CORE + "plugins/xt/disclosure/config_exos.py", "1025-p-xt-d1"),
    (_HELPER + "config_exos_adapter.py", _CORE + "plugins/xt/disclosure/config_exos_adapter.py", "1025-p-xt-d1"),
    (_HELPER + "config_fabric_engine_adapter.py",
     _CORE + "plugins/xt/disclosure/config_fabric_engine_adapter.py", "1025-p-xt-d1"),
    ("components/netops-helper/tests/test_product_safety.py",
     "components/netops-core/tests/test_xt_product_safety.py", "1025-p-xt-d1"),
    (_HELPER + "secret_syntax/exos.py", _CORE + "plugins/xt/disclosure/secret_syntax_exos.py", "1025-p-xt-d2"),
    (_HELPER + "secret_syntax/voss.py", _CORE + "plugins/xt/disclosure/voss.py", "1025-p-xt-d2"),
    (_HELPER + "sanitize_exos.py", _CORE + "plugins/xt/disclosure/sanitize_exos.py", "1025-p-xt-d2"),
    ("components/netops-helper/tests/test_secret_syntax_voss.py",
     "components/netops-core/tests/test_xt_secret_syntax_voss.py", "1025-p-xt-d2"),
    (_AUDITOR + "l1_exos.py", _CORE + "plugins/xt/audit/l1_exos.py", "1025-p-xt-u1"),
    (_AUDITOR + "exos_readback.py", _CORE + "plugins/xt/audit/exos_readback.py", "1025-p-xt-u1"),
    (_AUDITOR + "checks_exos.py", _CORE + "plugins/xt/audit/checks_exos.py", "1025-p-xt-u1"),
    (_AUDITOR + "management.py", _CORE + "plugins/xt/audit/management_exos.py", "1025-p-xt-u1"),
    ("components/netops-auditor/tests/test_l1_exos.py",
     "components/netops-core/tests/test_xt_l1_exos.py", "1025-p-xt-u1"),
    (_AUDITOR + "catalog/exos.json", _CORE + "plugins/xt/audit/catalog/exos.json", "1025-p-xt-u2"),
    (_AUDITOR + "l1_fabric_engine.py", _CORE + "plugins/xt/audit/l1_fabric_engine.py", "1025-p-xt-u3"),
    (_AUDITOR + "fabric_engine_collect.py", _CORE + "plugins/xt/audit/fabric_engine_collect.py", "1025-p-xt-u3"),
    (_AUDITOR + "checks_fabric_engine.py", _CORE + "plugins/xt/audit/checks_fabric_engine.py", "1025-p-xt-u3"),
    (_AUDITOR + "catalog/fabric-engine.json", _CORE + "plugins/xt/audit/catalog/fabric-engine.json", "1025-p-xt-u4"),
    (_AUDITOR + "collect.py", _CORE + "plugins/xt/audit/exos_collect.py", "1025-p-xt-c1"),
)
XT_SPLITS = {
    _CORE + "plugins/xt/audit/management_exos.py": (
        "ALL_PORTS", "DESCRIPTION_LIST", "EXOS_NEEDS", "MEMBERSHIP_FORM", "MEMBERSHIP_LIST", "POLICY_FIELD",
        "RESERVED_VLANS", "UNRESOLVED", "_exos", "_exos_content", "_exos_status", "_exos_view", "_hit",
        "_lag_masters", "_port_order", "_ports", "_slot_range", "exos_model", "port_inventory", "ports"),
    _CORE + "plugins/xt/audit/exos_collect.py": (
        "EXOS_ERROR", "EXOS_MODEL", "_EXOS_TERMINAL_MODULES", "_exos_metadata", "_exos_readbacks",
        "_exos_statements", "exos_config", "exos_readback", "l1_exos"),
}
# Dictionary entries of a split (dictionary, key name): once the target exists the original's dictionary must not
# define the entry by a literal value any more (a reference to the target, or no entry, is the split).
XT_SPLIT_ENTRIES = {
    _CORE + "plugins/xt/audit/exos_collect.py": (
        ("SSH_STEPS", "PLATFORM_EXOS"), ("SECTION_HEADERS", "PLATFORM_EXOS")),
}

# Rule 7 for the write part (V4): the adapter (x1-x4) and plan (a1-a12) points move these files (git mv, no copy)
# into P/xt/adapter and P/xt/plan, the Admin profiles of Switch Engine and Fabric Engine included. Literal
# (original path, target path, plan point) for every move of the V4 manifest; a part of a move is (file, None, point):
# the file of the move it continues, without a path of its own. An entry is pending until its target (for a part: its
# file) exists; once it exists the original must be gone and must not survive as a re-export under another name.
_ADMIN_PROFILES = _ADMIN + "profiles/"
_PLAN_PROFILES = _CORE + "plugins/xt/plan/profiles/"
XT_WRITE = (
    (_ADMIN + "exec_exos.py", _CORE + "plugins/xt/adapter/exec_exos.py", "1025-p-xt-x1"),
    (_CORE + "plugins/xt/adapter/exec_exos.py", None, "1025-p-xt-x2"),
    (_ADMIN + "backup_exos.py", _CORE + "plugins/xt/adapter/backup_exos.py", "1025-p-xt-x3"),
    (_ADMIN + "exec_exos_acl.py", _CORE + "plugins/xt/adapter/exec_exos_acl.py", "1025-p-xt-x3"),
    (_ADMIN + "exos_maintenance.py", _CORE + "plugins/xt/adapter/exos_maintenance.py", "1025-p-xt-x3"),
    (_ADMIN + "exos_restore.py", _CORE + "plugins/xt/adapter/exos_restore.py", "1025-p-xt-x3"),
    (_ADMIN + "exos_save.py", _CORE + "plugins/xt/adapter/exos_save.py", "1025-p-xt-x3"),
    (_ADMIN + "backup_fabric_engine.py", _CORE + "plugins/xt/adapter/backup_fabric_engine.py", "1025-p-xt-x4"),
    (_ADMIN + "exec_fabric_engine.py", _CORE + "plugins/xt/adapter/exec_fabric_engine.py", "1025-p-xt-x4"),
    (_ADMIN + "fabric_engine_execution.py", _CORE + "plugins/xt/adapter/fabric_engine_execution.py", "1025-p-xt-x4"),
    (_ADMIN + "fabric_engine_restore.py", _CORE + "plugins/xt/adapter/fabric_engine_restore.py", "1025-p-xt-x4"),
    (_ADMIN + "fabric_engine_save.py", _CORE + "plugins/xt/adapter/fabric_engine_save.py", "1025-p-xt-x4"),
    (_ADMIN_PROFILES + "exos-account.json", _PLAN_PROFILES + "exos-account.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-acl-attachment.json", _PLAN_PROFILES + "exos-acl-attachment.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-acl-policy.json", _PLAN_PROFILES + "exos-acl-policy.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-bgp-neighbor.json", _PLAN_PROFILES + "exos-bgp-neighbor.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-bgp.json", _PLAN_PROFILES + "exos-bgp.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-bootprelay.json", _PLAN_PROFILES + "exos-bootprelay.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-dhcp-server.json", _PLAN_PROFILES + "exos-dhcp-server.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-dhcp-snooping.json", _PLAN_PROFILES + "exos-dhcp-snooping.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-dhcp-trusted-port.json", _PLAN_PROFILES + "exos-dhcp-trusted-port.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-dns-server.json", _PLAN_PROFILES + "exos-dns-server.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-dns-suffix.json", _PLAN_PROFILES + "exos-dns-suffix.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-elrp.json", _PLAN_PROFILES + "exos-elrp.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-inline-power-port.json", _PLAN_PROFILES + "exos-inline-power-port.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-inline-power.json", _PLAN_PROFILES + "exos-inline-power.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-iproute.json", _PLAN_PROFILES + "exos-iproute.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-jumbo-frame-size.json", _PLAN_PROFILES + "exos-jumbo-frame-size.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-lldp-voice.json", _PLAN_PROFILES + "exos-lldp-voice.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-mirror.json", _PLAN_PROFILES + "exos-mirror.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-mlag-peer.json", _PLAN_PROFILES + "exos-mlag-peer.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-mlag-port.json", _PLAN_PROFILES + "exos-mlag-port.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-netlogin-mac.json", _PLAN_PROFILES + "exos-netlogin-mac.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-netlogin-port.json", _PLAN_PROFILES + "exos-netlogin-port.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-ntp-server.json", _PLAN_PROFILES + "exos-ntp-server.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-ntp.json", _PLAN_PROFILES + "exos-ntp.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-ospf-area.json", _PLAN_PROFILES + "exos-ospf-area.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-ospf-interface.json", _PLAN_PROFILES + "exos-ospf-interface.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-ospf.json", _PLAN_PROFILES + "exos-ospf.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-poe-cycle.json", _PLAN_PROFILES + "exos-poe-cycle.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-port-bounce.json", _PLAN_PROFILES + "exos-port-bounce.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-port-flood-limit.json", _PLAN_PROFILES + "exos-port-flood-limit.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-port-link.json", _PLAN_PROFILES + "exos-port-link.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-ports.json", _PLAN_PROFILES + "exos-ports.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-radius-server.json", _PLAN_PROFILES + "exos-radius-server.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-sharing.json", _PLAN_PROFILES + "exos-sharing.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-snmpv3-group.json", _PLAN_PROFILES + "exos-snmpv3-group.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-snmpv3-target.json", _PLAN_PROFILES + "exos-snmpv3-target.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-snmpv3-user.json", _PLAN_PROFILES + "exos-snmpv3-user.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-sntp-server.json", _PLAN_PROFILES + "exos-sntp-server.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-stpd-port.json", _PLAN_PROFILES + "exos-stpd-port.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-stpd-vlan-port.json", _PLAN_PROFILES + "exos-stpd-vlan-port.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-stpd.json", _PLAN_PROFILES + "exos-stpd.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-syslog-target.json", _PLAN_PROFILES + "exos-syslog-target.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-system-name.json", _PLAN_PROFILES + "exos-system-name.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-tacacs-server.json", _PLAN_PROFILES + "exos-tacacs-server.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-virtual-router.json", _PLAN_PROFILES + "exos-virtual-router.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-vlan-membership.json", _PLAN_PROFILES + "exos-vlan-membership.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-vlan-tag.json", _PLAN_PROFILES + "exos-vlan-tag.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-vlan.json", _PLAN_PROFILES + "exos-vlan.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-vr-vlan.json", _PLAN_PROFILES + "exos-vr-vlan.json", "1025-p-xt-a1"),
    (_ADMIN_PROFILES + "exos-vrrp.json", _PLAN_PROFILES + "exos-vrrp.json", "1025-p-xt-a1"),
    (_ADMIN + "exos.py", _CORE + "plugins/xt/plan/exos.py", "1025-p-xt-a2"),
    (_ADMIN + "membership.py", _CORE + "plugins/xt/plan/membership.py", "1025-p-xt-a2"),
    (_CORE + "plugins/xt/plan/exos.py", None, "1025-p-xt-a3"),
    (_ADMIN + "exos_aaa.py", _CORE + "plugins/xt/plan/exos_aaa.py", "1025-p-xt-a5"),
    (_ADMIN + "exos_access_profiles.py", _CORE + "plugins/xt/plan/exos_access_profiles.py", "1025-p-xt-a5"),
    (_ADMIN + "exos_acl.py", _CORE + "plugins/xt/plan/exos_acl.py", "1025-p-xt-a5"),
    (_ADMIN + "exos_g44.py", _CORE + "plugins/xt/plan/exos_g44.py", "1025-p-xt-a6"),
    (_ADMIN + "exos_g46.py", _CORE + "plugins/xt/plan/exos_g46.py", "1025-p-xt-a6"),
    (_ADMIN + "exos_netlogin.py", _CORE + "plugins/xt/plan/exos_netlogin.py", "1025-p-xt-a7"),
    (_ADMIN + "exos_poe.py", _CORE + "plugins/xt/plan/exos_poe.py", "1025-p-xt-a7"),
    (_ADMIN + "exos_port_controls.py", _CORE + "plugins/xt/plan/exos_port_controls.py", "1025-p-xt-a7"),
    (_ADMIN + "exos_secrets.py", _CORE + "plugins/xt/plan/exos_secrets.py", "1025-p-xt-a8"),
    (_ADMIN + "exos_services.py", _CORE + "plugins/xt/plan/exos_services.py", "1025-p-xt-a8"),
    (_ADMIN + "exos_vlan_vr.py", _CORE + "plugins/xt/plan/exos_vlan_vr.py", "1025-p-xt-a8"),
    (_ADMIN_PROFILES + "fabric-engine-bgp-neighbor.json",
     _PLAN_PROFILES + "fabric-engine-bgp-neighbor.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-interface.json", _PLAN_PROFILES + "fabric-engine-interface.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-ip-interface.json",
     _PLAN_PROFILES + "fabric-engine-ip-interface.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-isis.json", _PLAN_PROFILES + "fabric-engine-isis.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-lacp.json", _PLAN_PROFILES + "fabric-engine-lacp.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-local-account.json",
     _PLAN_PROFILES + "fabric-engine-local-account.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-mlt-member.json",
     _PLAN_PROFILES + "fabric-engine-mlt-member.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-mlt.json", _PLAN_PROFILES + "fabric-engine-mlt.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-ntp-server.json",
     _PLAN_PROFILES + "fabric-engine-ntp-server.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-ospf-interface.json",
     _PLAN_PROFILES + "fabric-engine-ospf-interface.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-smlt.json", _PLAN_PROFILES + "fabric-engine-smlt.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-snmp-host.json", _PLAN_PROFILES + "fabric-engine-snmp-host.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-snmpv3-user.json",
     _PLAN_PROFILES + "fabric-engine-snmpv3-user.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-spbm.json", _PLAN_PROFILES + "fabric-engine-spbm.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-startup-config.json",
     _PLAN_PROFILES + "fabric-engine-startup-config.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-static-route.json",
     _PLAN_PROFILES + "fabric-engine-static-route.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-syslog-host.json",
     _PLAN_PROFILES + "fabric-engine-syslog-host.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-system-name.json",
     _PLAN_PROFILES + "fabric-engine-system-name.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-virtual-ist.json",
     _PLAN_PROFILES + "fabric-engine-virtual-ist.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-vlan-i-sid.json",
     _PLAN_PROFILES + "fabric-engine-vlan-i-sid.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-vlan-membership.json",
     _PLAN_PROFILES + "fabric-engine-vlan-membership.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-vlan.json", _PLAN_PROFILES + "fabric-engine-vlan.json", "1025-p-xt-a9"),
    (_ADMIN_PROFILES + "fabric-engine-vrf.json", _PLAN_PROFILES + "fabric-engine-vrf.json", "1025-p-xt-a9"),
    (_ADMIN + "fabric_engine_accounts.py", _CORE + "plugins/xt/plan/fabric_engine_accounts.py", "1025-p-xt-a10"),
    (_ADMIN + "fabric_engine_admin.py", _CORE + "plugins/xt/plan/fabric_engine_admin.py", "1025-p-xt-a10"),
    (_ADMIN + "fabric_engine_enrollment.py", _CORE + "plugins/xt/plan/fabric_engine_enrollment.py", "1025-p-xt-a10"),
    (_ADMIN + "fabric_engine_fabric.py", _CORE + "plugins/xt/plan/fabric_engine_fabric.py", "1025-p-xt-a10"),
    (_ADMIN + "fabric_engine_l2.py", _CORE + "plugins/xt/plan/fabric_engine_l2.py", "1025-p-xt-a11"),
    (_ADMIN + "fabric_engine_l3.py", _CORE + "plugins/xt/plan/fabric_engine_l3.py", "1025-p-xt-a11"),
    (_ADMIN + "fabric_engine_pair.py", _CORE + "plugins/xt/plan/fabric_engine_pair.py", "1025-p-xt-a12"),
    (_ADMIN + "fabric_engine_services.py", _CORE + "plugins/xt/plan/fabric_engine_services.py", "1025-p-xt-a12"),
)
# The parts of --xt-complete: read (the read layers, the split of the Auditor's SSH collection included) and write
# (the V4 write layers).
XT_PARTS = {
    "read": XT_READ,
    "write": XT_WRITE,
}
XT_PACKAGE = _CORE + "plugins/xt/__init__.py"


def _walk(tree):
    """All nodes, each parent before its children (faster than ast.walk on large data modules)."""
    stack = [tree]
    while stack:
        node = stack.pop()
        yield node
        for field in node._fields:
            value = getattr(node, field, None)
            if isinstance(value, list):
                stack.extend(item for item in value if isinstance(item, ast.AST))
            elif isinstance(value, ast.AST):
                stack.append(value)


_EXPRESSIONS = re.compile(r"import_module|__import__|plugins|PLUGINS|['\"]netops_")
_SHIM_CALLS = re.compile(r"shim")


_BLOCKS = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.For, ast.AsyncFor,
           ast.While, ast.With, ast.AsyncWith, ast.Try, getattr(ast, "TryStar", ast.Try), ast.Match,
           ast.ExceptHandler, ast.match_case)


def _statements(tree):
    """Statements only, nested blocks included: enough to find every import statement."""
    stack = [tree]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, _BLOCKS):
            for field in ("body", "orelse", "finalbody", "handlers", "cases"):
                stack.extend(getattr(node, field, ()))


class _Source:
    """One parsed production module: repository path, dotted name, package, syntax tree and its nodes."""

    def __init__(self, repo: Path, base: Path, path: Path, extra=None):
        self.relative = path.relative_to(repo).as_posix()
        source = path.relative_to(base)
        self.module = _module(source)
        self.package = ".".join(source.parent.parts)
        try:
            self.tree = _parse(path)
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError, SyntaxError):
            self.tree = None  # reported by the existing gates
            return
        self.imports, self.attributes, self.calls, self.strings = [], [], [], []
        docstrings = set()
        # Expressions only matter if the text can hold a loader call, a shim, a reference to the plugins or a
        # module or role name in a string; otherwise import statements are all there is to collect.
        full = _EXPRESSIONS.search(text) or (extra and extra.search(text))
        for node in _walk(self.tree) if full else _statements(self.tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self.imports.append(node)
            elif isinstance(node, ast.Attribute):
                self.attributes.append(node)
            elif isinstance(node, ast.Call):
                self.calls.append(node)
            elif isinstance(node, ast.Constant):
                if isinstance(node.value, str) and node not in docstrings:
                    self.strings.append(node)
            elif isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    docstrings.add(first.value)  # module, class and function docstrings are not strings
        self.aliases = {}
        for node in self.imports:
            if isinstance(node, ast.Import):
                self.aliases.update((item.asname, item.name) for item in node.names if item.asname)
            elif not node.level:
                self.aliases.update((item.asname or item.name, f"{node.module}.{item.name}") for item in node.names)


def _sources(repo: Path, base: Path, skip=None, extra=None):
    if not base.is_dir():
        return []
    return [_Source(repo, base, path, extra) for path in sorted(base.rglob("*.py"))
            if not (skip and skip in path.relative_to(base).parents)]


def _references(source: _Source):
    """(line, module name) for each module a file imports or names; the name is None for an unresolved import."""
    package, aliases = source.package, source.aliases
    found = {}
    for node in source.imports:
        if isinstance(node, ast.Import):
            names = [item.name for item in node.names]
        else:
            try:
                base = importlib.util.resolve_name("." * node.level + (node.module or ""), package)
                names = [f"{base}.{item.name}" for item in node.names]
            except ImportError:
                names = [None]
        for name in names:
            found.setdefault((node.lineno, name))
    prefixes = {node.value for node in source.attributes}
    for node in source.attributes:
        if node not in prefixes:
            name = _qualified(node, aliases)
            if _plugin_reference(name):
                found.setdefault((node.lineno, name))
    for node in source.calls:
        loader = _qualified(node.func, aliases)
        if loader not in ("importlib.import_module", "builtins.__import__", "__import__"):
            continue
        arg = _argument(node, 0, "name")
        if isinstance(arg, ast.Name) and arg.id == "__name__":
            continue  # the module itself
        try:
            names = _dynamic_names(node, loader, package)
        except ImportError:
            names = [None]
        for name in names:
            found.setdefault((node.lineno, name))
    for node in source.strings:
        if MODULE_NAME.fullmatch(node.value):
            found.setdefault((node.lineno, node.value.rstrip(".")))
    return sorted(found, key=lambda item: (item[0], item[1] or ""))


def _owner(name, plugins):
    """('plugin', family), ('fixed', None), ('role', package) or None for any other module.

    `plugins` holds the plugin names and the names that the fixed list module binds itself (such as PLUGINS).
    """
    if name == FIXED_LIST or name == PLUGINS:
        return "fixed", None
    if name.startswith(PLUGINS + "."):
        family = name.split(".")[2]
        return ("fixed", None) if family in plugins.fixed else ("plugin", family)
    top = name.partition(".")[0]
    if top in ROLE_PACKAGES:
        return "role", top
    return None


class _Plugins(set):
    """Plugin names; `fixed` holds the other names bound by the fixed list module."""

    fixed = frozenset()


def _plugin_names(core: Path):
    directory = core / "src" / PACKAGE / "plugins"
    names = _Plugins()
    if not directory.is_dir():
        return names
    names.update(path.stem if path.is_file() else path.name for path in directory.iterdir()
                 if (path.is_dir() and (path / "__init__.py").is_file())
                 or (path.suffix == ".py" and path.name != "__init__.py"))
    try:
        tree = _parse(directory / "__init__.py")
    except (OSError, UnicodeError, SyntaxError):
        return names
    bound = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            bound.update(item.id for target in targets for item in ast.walk(target) if isinstance(item, ast.Name))
    names.fixed = frozenset(bound - names)
    return names


def _forwarded(tree, package):
    """The sources of each public symbol of a module whose public symbols are all imported; None otherwise.

    One tuple per symbol (and per star import): 'from module import name' gives ('module', 'module.name'), as the
    name may be a submodule.
    """
    imported, own, star, explicit = {}, set(), [], None

    def visit(body):
        nonlocal explicit
        for node in body:
            if isinstance(node, ast.Import):
                for item in node.names:
                    imported[item.asname or item.name.partition(".")[0]] = (item.name,)
            elif isinstance(node, ast.ImportFrom):
                try:
                    base = importlib.util.resolve_name("." * node.level + (node.module or ""), package)
                except ImportError:
                    continue
                if base == "__future__":
                    continue
                for item in node.names:
                    if item.name == "*":
                        star.append(base)
                    else:
                        imported[item.asname or item.name] = (base, f"{base}.{item.name}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                own.add(node.name)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    for name in ast.walk(target):
                        if isinstance(name, ast.Name):
                            own.add(name.id)
                            if name.id == "__all__" and isinstance(node.value, (ast.List, ast.Tuple)):
                                explicit = [item.value for item in node.value.elts
                                            if isinstance(item, ast.Constant) and isinstance(item.value, str)]
            elif isinstance(node, (ast.If, ast.Try, ast.With)):
                for block in ("body", "orelse", "finalbody"):
                    visit(getattr(node, block, []))
                for handler in getattr(node, "handlers", []):
                    visit(handler.body)

    visit(tree.body)
    public = explicit if explicit is not None else [
        name for name in [*imported, *own] if not name.startswith("_")]
    if not public and not star:
        return None
    sources = [(base,) for base in star]
    for name in public:
        if name in own and name != "__all__":
            return None
        if name in imported:
            sources.append(imported[name])
        elif not star:
            return None
    return sources


def _meaningful(lines):
    return sum(1 for line in lines if line.strip() and not line.lstrip().startswith("#"))


def _compared(path, text):
    """The lines that tell a copy: without blank lines, lines of brackets only and import statements."""
    imports = set()
    try:
        for node in ast.walk(_parse(path)):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                imports.update(range(node.lineno, node.end_lineno + 1))
    except (UnicodeError, SyntaxError):
        pass  # reported as unreadable by the import gates; its import lines stay in the comparison
    return [line for number, line in enumerate(text.split("\n"), 1)
            if number not in imports and line.strip(" \t()[]{},:")]


def _ratio(first, second):
    return difflib.SequenceMatcher(None, first, second, autojunk=False).ratio()


def copies(repo: Path, core: Path):
    """(role file, plugin file, ratio, same name) for every role module that copies a plugin module.

    Measure: difflib ratio without autojunk over the lines of _compared. Same name: the last plugin module of that
    file name, role initializers and compatibility exports excluded. Other name: role modules without such a pair,
    both sides with at least 20 meaningful lines, 10 of them compared. quick_ratio (computed from an index of
    lines) is an upper bound of ratio, so the prefilter never drops a pair at or above 40 %.
    """
    def measured(path):
        """The compared lines and whether the module is large enough to be matched under another name."""
        text = path.read_text(encoding="utf-8", errors="ignore")
        lines = _compared(path, text)
        return lines, _meaningful(text.split("\n")) >= COPY_MIN_LINES and _meaningful(lines) >= COPY_MIN_COMPARED

    plugins_dir = core / "src" / PACKAGE / "plugins"
    families = {}
    for family in sorted(_plugin_names(core)):
        base = plugins_dir / family
        files = sorted(base.rglob("*.py")) if base.is_dir() else [plugins_dir / (family + ".py")]
        families[family] = [(path.relative_to(repo).as_posix(), *measured(path)) for path in files]
    # A module of a plugin without compared lines awaits its code: it neither pairs with a role module nor hides it
    # from the search below.
    by_name = {family: {Path(relative).name: (relative, lines) for relative, lines, _ in files if _meaningful(lines)}
               for family, files in families.items()}
    roles = []
    for role in ROLES:
        base = repo / "components" / ("netops-" + role) / "src"
        if base.is_dir():
            roles.extend(sorted(base.rglob("*.py")))
    found, unpaired = [], []
    for path in roles:
        relative = path.relative_to(repo).as_posix()
        lines, matchable = measured(path)
        pairs = [names[path.name] for names in by_name.values() if path.name in names]
        if path.name == "__init__.py" or not pairs:
            if matchable:
                unpaired.append((relative, lines))
            continue
        if SHIM_MARKER in path.read_text(encoding="utf-8", errors="ignore"):
            continue
        for other, other_lines in pairs:
            ratio = _ratio(lines, other_lines)
            if ratio >= COPY_RATIO:
                found.append((relative, other, ratio, True))
    large = [(relative, lines) for files in families.values() for relative, lines, matchable in files if matchable]
    index = defaultdict(list)
    for number, (_, lines) in enumerate(large):
        for line, count in Counter(lines).items():
            index[line].append((number, count))
    for relative, lines in unpaired:
        matches = [0] * len(large)
        for line, count in Counter(lines).items():
            for number, other in index.get(line, ()):
                matches[number] += count if count < other else other
        for number, common in enumerate(matches):
            other, other_lines = large[number]
            total = len(lines) + len(other_lines)
            if 2 * common >= COPY_RATIO * total:  # quick_ratio >= 40 %
                ratio = _ratio(lines, other_lines)
                if ratio >= COPY_RATIO:
                    found.append((relative, other, ratio, False))
    return found


def violations(core: Path, *, reviewed_copies=()):
    """Rule 1-5 violations after the exact V4 import check, before file-wide exceptions."""
    repo = core.parents[1]
    plugins = _plugin_names(core)
    src = core / "src"
    found = []
    for source in _sources(repo, src, extra=ROLE_WORD):
        if source.tree is None or source.module.partition(".")[0] != PACKAGE:
            continue
        in_plugin = source.module.startswith(PLUGINS + ".")
        family = source.module.split(".")[2] if in_plugin else None
        for line, name in _references(source):
            if _interim_import(source.module, line, name):
                continue
            owner = name and _owner(name, plugins)
            where = f"{source.relative}:{line}"
            if not owner:
                continue
            if in_plugin:
                if owner[0] == "role" or (owner[0] == "plugin" and owner[1] != family):
                    found.append((source.relative, 3, f"{where} plugin imports or names {name}"))
            elif source.module == PLUGINS:
                continue  # the fixed plugin list itself
            elif owner[0] == "role" or source.module != REGISTRY:
                found.append((source.relative, 1, f"{where} Core outside the plugins imports or names {name}"))
        if in_plugin or source.module == PLUGINS:
            continue
        sources = _forwarded(source.tree, source.package)
        if sources and all(any((_owner(name, plugins) or ("",))[0] in ("plugin", "role") for name in symbol)
                           for symbol in sources):
            found.append((source.relative, 4, f"{source.relative} only forwards symbols of a role or a plugin: "
                          + ", ".join(sorted({symbol[0] for symbol in sources}))))
        for node in source.strings:
            match = ROLE_WORD.search(node.value)
            if match:
                found.append((source.relative, 4,
                              f"{source.relative}:{node.lineno} names the role package {match.group()} in a string"))
    roles = [(role, src) for role in ROLE_PACKAGES
             for src in [repo / "components" / role.replace("_", "-") / "src"]]
    for package, base in roles + [(LAUNCHER, repo / "src")]:
        for source in _sources(repo, base):
            if source.tree is None or source.module.partition(".")[0] != package:
                continue
            for line, name in _references(source):
                where = f"{source.relative}:{line}"
                if name is None:
                    found.append((source.relative, 2, f"{where} dynamic import outside the registry"))
                    continue
                owner = _owner(name, plugins)
                if not owner:
                    continue
                if owner[0] in ("plugin", "fixed"):
                    found.append((source.relative, 2, f"{where} role code imports or names {name}"
                                  " instead of using the registry"))
                elif package != LAUNCHER and owner[1] != package:
                    found.append((source.relative, 3, f"{where} role imports or names another role: {name}"))
    for relative, other, ratio, same in copies(repo, core):
        percent = round(100 * ratio)
        if not same and (relative, other, percent) in reviewed_copies:
            continue
        kind = "same name" if same else "another name"
        found.append((relative, 5, f"{relative} copies {other} ({percent} % of lines, {kind})"))
    return found


def gate_boundaries(core: Path, exceptions=EXCEPTIONS, *, reviewed_copies=()) -> list:
    repo = core.resolve().parents[1]
    found = violations(core.resolve(), reviewed_copies=reviewed_copies)
    wide = [entry for entry in exceptions if not _v4(entry)]
    excepted = {(file, rule) for file, rule, _, _ in wide}
    errors = [f"rule {rule}: {message}" for file, rule, message in found if (file, rule) not in excepted]
    violated = {(file, rule) for file, rule, _ in found}
    errors.extend(f"rule 3: {file} may not be excepted: a role imports no other role"
                  for file, rule, _, _ in wide if rule == 3 and not file.startswith(_CORE))
    if any(map(_v4, exceptions)) or any((repo / file).is_file() for file, _, _, _ in XT_INTERIM):
        errors.extend(interim_errors(core, exceptions))
    for file, rule, point, wave in wide:
        label = f"stale exception: {file} rule {rule} ({point}, {wave})"
        if not (repo / file).is_file():
            errors.append(label + ": the file does not exist")
        elif (file, rule) not in violated:
            errors.append(label + ": the file no longer violates the rule")
    return errors


def _reexport_errors(core: Path, listed, stems, modules, exports) -> list:
    """Modules of the roles, the launcher and Core outside the plugins that re-export a listed module under another
    name: a plugin_host.shim call with a listed export, or a module whose public symbols all come from one of
    `modules` or from a module whose last name is one of `stems`. Files in `listed` are reported by their caller."""
    repo = core.parents[1]
    bases = [repo / "components" / role.replace("_", "-") / "src" for role in ROLE_PACKAGES]
    sources = [source for base in bases + [repo / "src"] for source in _sources(repo, base, extra=_SHIM_CALLS)]
    sources += _sources(repo, core / "src", skip=Path(PACKAGE) / "plugins", extra=_SHIM_CALLS)
    errors = []
    for source in sources:
        if source.tree is None or source.relative in listed:
            continue
        for node in source.calls:
            export = next((arg.value for arg in node.args
                           if isinstance(arg, ast.Constant) and isinstance(arg.value, str)), None)
            if _qualified(node.func, source.aliases).rpartition(".")[2] == "shim" and export in exports:
                errors.append(f"rule 7: {source.relative}:{node.lineno} re-exports a removed shim or facade "
                              "under another name")
        forwarded = {name for symbol in _forwarded(source.tree, source.package) or () for name in symbol}
        for name in sorted(forwarded):
            if name in modules or name.rpartition(".")[2] in stems:
                errors.append(f"rule 7: {source.relative} re-exports {name} under another name")
    return errors


def removal_errors(core: Path) -> list:
    """Rule 7: listed Fortinet modules still on their paths, or re-exported under another name."""
    core = core.resolve()
    repo = core.parents[1]
    listed = {file for _, file in REMOVAL}
    stems = {Path(file).stem for file in listed}
    errors = [f"rule 7: {file} is still present ({group})" for group, file in REMOVAL if (repo / file).is_file()]
    return errors + _reexport_errors(core, listed, stems, REMOVAL_SOURCES, REMOVAL_EXPORTS)


def _defined(path: Path) -> set:
    """Names a module binds at its top level by a definition or an assignment (imports do not count)."""
    names = set()
    for node in _parse(path).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names.update(item.id for target in targets for item in ast.walk(target) if isinstance(item, ast.Name))
    return names


def _imported(path: Path, *, xt_package=None) -> set:
    """Names bound by imports anywhere in the file, restricted to P/xt for a split target."""
    names = set()
    prefix = "netops_core.plugins.xt."
    for node in ast.walk(_parse(path)):
        if isinstance(node, ast.ImportFrom):
            if xt_package is not None:
                try:
                    base = importlib.util.resolve_name("." * node.level + (node.module or ""), xt_package)
                except ImportError:
                    continue
                if not (base + ".").startswith(prefix):
                    continue
            names.update(item.asname or item.name for item in node.names if item.name != "*")
        elif isinstance(node, ast.Import):
            names.update(item.asname or item.name.partition(".")[0] for item in node.names
                         if xt_package is None or item.name.startswith(prefix))
    return names


def _dotted(file: str):
    """Module name of a product source file (components/<component>/src/... or src/...), None otherwise."""
    parts = Path(file).with_suffix("").parts
    if file.endswith(".py") and "src" in parts and "tests" not in parts:
        return ".".join(parts[parts.index("src") + 1:])
    return None


def _literal_entries(path: Path, entries) -> list:
    """The (dictionary, key name) entries that a module still defines by a literal value at its top level."""
    displays = (ast.Constant, ast.Tuple, ast.List, ast.Set, ast.Dict, ast.JoinedStr)
    found = []
    for node in _parse(path).body:
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Dict):
            continue
        names = {target.id for target in node.targets if isinstance(target, ast.Name)}
        for key, value in zip(node.value.keys, node.value.values):
            entry = next((entry for entry in entries if entry[0] in names and isinstance(key, ast.Name)
                          and key.id == entry[1]), None)
            if entry is not None and isinstance(value, displays):
                found.append(entry)
    return found


def _label(entry) -> str:
    original, target, point = entry
    return f"rule 7: xt {point} {original} (part)" if target is None else f"rule 7: xt {point} {original} -> {target}"


def xt_removal(core: Path, complete=()) -> tuple:
    """Rule 7 for the Extreme moves: (errors, pending entries). `complete` names the parts that must be done.

    Nothing to check before the P/xt package exists (the skeleton activates the list). A write entry is pending
    until its target exists; a read entry whose original and target are both missing is an error.
    """
    core = core.resolve()
    repo = core.parents[1]
    if not (repo / XT_PACKAGE).is_file():
        return [], []
    errors, pending, done = [], [], []
    for part, entries in XT_PARTS.items():
        for entry in entries:
            original, target, point = entry
            label = _label(entry)
            if target is None:
                # A part of a move: its file is the target of the move it continues.
                if not (repo / original).is_file():
                    (errors.append(label + f" is still pending (--xt-complete {part})") if part in complete
                     else pending.append(entry))
                continue
            before, after = (repo / original).is_file(), (repo / target).is_file()
            if target in XT_SPLITS:
                if not after:
                    (errors.append(label + f" is still pending (--xt-complete {part})") if part in complete
                     else pending.append(entry))
                    continue
                left = sorted(set(XT_SPLITS[target]) & _defined(repo / original)) if before else []
                # A symbol imported back into the original (from the target or elsewhere) keeps the moved name in
                # the role: the split is a re-export, not a move.
                back = sorted(set(XT_SPLITS[target]) & _imported(repo / original)) if before else []
                # The target binds a moved name by a definition or by an import from any module of P/xt.
                local = _imported(repo / target, xt_package=_dotted(target).rpartition(".")[0])
                missing = sorted(set(XT_SPLITS[target]) - _defined(repo / target) - local)
                entries_left = (_literal_entries(repo / original, XT_SPLIT_ENTRIES.get(target, ()))
                                if before else [])
                if left:
                    errors.append(label + ": split symbols still defined in the original: " + ", ".join(left))
                if back:
                    errors.append(label + ": split symbols imported into the original: " + ", ".join(back))
                if missing:
                    errors.append(label + ": split symbols not defined in the target: " + ", ".join(missing))
                if entries_left:
                    errors.append(label + ": split dictionary entries still defined in the original: "
                                  + ", ".join(f"{name}[{key}]" for name, key in entries_left))
            elif before and after:
                errors.append(label + ": both paths exist (copy instead of a move)")
            elif part == "write" and not after:
                (errors.append(label + f" is still pending (--xt-complete {part})") if part in complete
                 else pending.append(entry))
            elif before:
                (errors.append(label + f" is still pending (--xt-complete {part})") if part in complete
                 else pending.append(entry))
            elif not after:
                errors.append(label + ": neither the original nor the target exists")
            else:
                done.append(entry)
    listed = {original for original, _, _ in done}
    stems = {Path(file).stem for entry in done for file in entry[:2] if _dotted(file)}
    modules = {_dotted(file) for entry in done for file in entry[:2]} - {None}
    if done:
        errors += _reexport_errors(core, listed, stems, modules, stems)
    return errors, pending


def _filled(path: Path) -> bool:
    """A file with content: a module with a statement besides its docstring, any other file that is not empty."""
    if not path.is_file():
        return False
    if path.suffix != ".py":
        return path.stat().st_size > 0
    body = _parse(path).body
    return any(not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)) for node in body)


def _own_symbols(path: Path) -> set:
    """Names a module defines itself ("Class.method" included). A plain reference to a name or an attribute, such as
    a symbol bound from a plugin layer, is no definition."""
    def reference(value):
        if isinstance(value, ast.Tuple):
            return bool(value.elts) and all(map(reference, value.elts))
        return isinstance(value, (ast.Name, ast.Attribute))

    names = set()
    for node in _parse(path).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            if isinstance(node, ast.ClassDef):
                names.update(f"{node.name}.{item.name}" for item in node.body
                             if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and not reference(node.value):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names.update(item.id for target in targets for item in ast.walk(target) if isinstance(item, ast.Name))
    return names


def _definitions(path: Path) -> dict:
    """Name -> syntax of each definition of a module, "Class.method" included (also under the bare method name)."""
    found = {}
    for node in _parse(path).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            found[node.name] = ast.dump(node)
            for item in node.body if isinstance(node, ast.ClassDef) else ():
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found[f"{node.name}.{item.name}"] = ast.dump(item)
                    found.setdefault(item.name, ast.dump(item))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            found.update((item.id, ast.dump(node.value)) for target in targets for item in ast.walk(target)
                         if isinstance(item, ast.Name))
    return found


def _symbol_errors(repo: Path, family: str, row) -> tuple:
    """(errors, pending) of one SYMBOLS row. The role may keep a binding or a call of its own under the moved name;
    the same definition on both sides is a copy, a definition on neither side is lost."""
    original, target, point, parts, symbols = row
    if not (repo / target).is_file():
        return [], False  # a reduced tree without the reserved module
    if not symbols:
        return [], not _filled(repo / target)
    label = f"rule 7: {family} {point} {original} -> {target}: "
    sources = [path for path in (repo / file for file in (original, *parts)) if _filled(path)]
    before = [_definitions(path) for path in sources]
    own = set().union(*map(_own_symbols, sources))
    after = _definitions(repo / target)
    reached = after.keys() | _imported(repo / target)
    moved = {name for name in symbols if name.rpartition(".")[2] in reached}
    copied = [name for name in symbols if name in moved and name in own
              and any(found.get(name) == after.get(name.rpartition(".")[2]) for found in before if name in found)]
    lost = [name for name in symbols if name not in moved and not any(name in found for found in before)]
    errors = []
    if copied:
        errors.append(label + "symbols defined on both sides (copy instead of a move): " + ", ".join(copied))
    if lost:
        errors.append(label + "symbols defined on neither side: " + ", ".join(lost))
    return errors, len(moved) < len(symbols)


# Retired Helper paths and all their required replacements.
HELPER_PARTS = {
    _HELPER + "family_extreme_engine.py": FAMILY_MOVES["xt"].ENGINE_PARTS,
    _HELPER + "family_fortinet_engine.py": FAMILY_MOVES["ft"].ENGINE_PARTS,
    _HELPER + "family_extreme_page.py": (
        _CORE + "plugins/xt/read/page_exos.py", _CORE + "plugins/xt/read/page_fabric_engine.py"),
    _HELPER + "family_fortinet_config.py": (_CORE + "plugins/ft/read/config_read.py",),
    _HELPER + "family_fortinet_locate.py": (_CORE + "plugins/ft/read/locate.py",),
    _HELPER + "family_fortinet_page.py": (_CORE + "plugins/ft/read/page_fortinet.py",),
    _HELPER + "family_fortinet_tables.py": (
        _CORE + "plugins/ft/read/tables_fortinet.py", _CORE + "plugins/ft/read/planned.py"),
    _HELPER + "family_fortinet_transport.py": (_CORE + "plugins/ft/read/transport_probe.py",),
    _HELPER + "family_fortinet_triage.py": (_CORE + "plugins/ft/read/triage_steps.py",),
    _HELPER + "family_linux_page.py": (_CORE + "plugins/lx/read/page_linux.py",),
    _HELPER + "family_ruckus_engine.py": (_CORE + "plugins/ru/read/ssh_ruckus.py",),
    _HELPER + "family_ruckus_page.py": (_CORE + "plugins/ru/read/page_ruckus.py",),
}


def helper_part_errors(repo: Path) -> list:
    errors = []
    for original, targets in HELPER_PARTS.items():
        if (repo / original).exists():
            errors.append(f"rule 7: retired Helper module {original}")
        for target in targets:
            if not _filled(repo / target) or not _own_symbols(repo / target):
                errors.append(f"rule 7: missing Helper replacement {original} -> {target}")
    return errors


def family_removal(core: Path) -> tuple:
    """Rule 7 for the moves of FAMILY_MOVES: (errors, pending entries by plugin).

    A move is pending while its target is missing or empty; a filled target beside its original is a failure. A split
    keeps the original, which then must not define the moved symbols any more. Nothing to check without the package.
    """
    core = core.resolve()
    repo = core.parents[1]
    errors, pending, done = [], {}, []
    # Reduced rule fixtures may contain only a role package and individual symbols.
    if (repo / _HELPER / "engine_page.py").is_file() or any((repo / path).is_file() for path in HELPER_PARTS):
        errors.extend(helper_part_errors(repo))
    for family, moves in FAMILY_MOVES.items():
        if not (core / "src" / PACKAGE / "plugins" / family / "__init__.py").is_file():
            continue
        waiting = pending[family] = []
        for original, target, point in moves.MOVES:
            label = f"rule 7: {family} {point} {original} -> {target}"
            before, after = (repo / original).is_file(), _filled(repo / target)
            if before and after:
                errors.append(label + ": both paths hold the module (copy instead of a move)")
            elif before:
                waiting.append((original, target, point))
            elif not after:
                errors.append(label + ": neither the original nor the target holds the module")
            else:
                done.append((original, target))
        for original, target, point, symbols in moves.SPLITS:
            label = f"rule 7: {family} {point} {original} -> {target}"
            own = _own_symbols(repo / original) if (repo / original).is_file() else set()
            left = [name for name in symbols if name in own]
            if not _filled(repo / target):
                waiting.append((original, target, point))
                gone = [name for name in symbols if name not in own]
                if gone:
                    errors.append(label + ": split symbols missing while the target is empty: " + ", ".join(gone))
            elif left:
                errors.append(label + ": split symbols still defined in the original: " + ", ".join(left))
        for row in moves.SYMBOLS:
            found, waits = _symbol_errors(repo, family, row)
            errors += found
            if waits:
                waiting.append(row[:3])
    if done:
        modules = {_dotted(file) for entry in done for file in entry} - {None}
        errors += _reexport_errors(core, {original for original, _ in done}, (), modules, ())
    return errors, pending


def _declaration_probe(paths, family, role):
    """Build just one declaration of a plugin, including role-specific catalogue imports."""
    sys.path.extend(paths)
    from netops_core.domain import Role
    plugin = importlib.import_module(f"{PLUGINS}.{family}")

    selected = Role(role)
    plugin.declaration(selected)
    loaded = {name.split(".")[3] for name in sys.modules if name.startswith(plugin.__name__ + ".")}
    forbidden = loaded.difference(plugin.ROLE_LAYERS[selected])
    if forbidden:
        print(f"{role} declaration loaded forbidden layers: {sorted(forbidden)}")
        return 1
    return 0


def _declared_families(root):
    """The plugins with one declaration per role: Extreme, and Linux and Ruckus once their operations are bound."""
    plugins = root / "src/netops_core/plugins"
    return [family for family, marker in (("xt", "__init__.py"), ("lx", "read/bindings.py"), ("ru", "read/bindings.py"))
            if (plugins / family / marker).is_file()]


def gate_declarations(root):
    paths = os.pathsep.join(map(str, (root / "src", root.parents[1] / "src")))
    errors = []
    for family in _declared_families(root):
        for role in ROLES:
            result = subprocess.run([sys.executable, "-I", "-S", "-B", __file__, "--declaration", paths, family, role],
                                    capture_output=True, text=True)
            if result.returncode:
                errors.append(f"{family} {role}: {result.stdout.strip() or result.stderr.strip()}")
    return errors


# Exact (xt_layer calls, platform literals) of every module that asks for Switch Engine or Fabric Engine. Occurrences, not
# lines. A module that is not listed has none, so a new place needs an entry here.
XT_ADAPTER_PLACES = {
    _ADMIN + "access.py": (1, 1),
    _ADMIN + "audit_gate.py": (6, 2),
    _ADMIN + "changeset/model.py": (0, 1),
    _ADMIN + "cli.py": (2, 0),
    _ADMIN + "config.py": (0, 6),
    _ADMIN + "engine.py": (1, 1),
    _ADMIN + "engine_build_commands.py": (0, 1),
    _ADMIN + "engine_build_document.py": (0, 2),
    _ADMIN + "engine_build_input.py": (1, 1),
    _ADMIN + "engine_build_state.py": (0, 1),
    _ADMIN + "engine_digest.py": (1, 0),
    _ADMIN + "engine_operations.py": (1, 3),
    _ADMIN + "engine_read.py": (2, 0),
    _ADMIN + "engine_state.py": (4, 0),
    _ADMIN + "engine_verify.py": (1, 1),
    _ADMIN + "enrollment.py": (1, 0),
    _ADMIN + "execute_adapters.py": (5, 4),
    _ADMIN + "execute_apply.py": (0, 4),
    _ADMIN + "execute_change.py": (1, 0),
    _ADMIN + "execute_clear.py": (1, 0),
    _ADMIN + "execute_compensating.py": (2, 0),
    _ADMIN + "execute_fabric_engine.py": (9, 0),
    _ADMIN + "execute_fabric_engine_ops.py": (2, 0),
    _ADMIN + "execute_journal.py": (1, 3),
    _ADMIN + "execute_prepare.py": (2, 1),
    _ADMIN + "execute_preview.py": (0, 1),
    _ADMIN + "execute_recover.py": (1, 0),
    _ADMIN + "execute_return.py": (1, 0),
    _ADMIN + "execute_unblock.py": (1, 0),
    _ADMIN + "execute_undo.py": (4, 0),
    _ADMIN + "import_state.py": (0, 1),
    _ADMIN + "live_admin_builds.py": (0, 1),
    _ADMIN + "mcp_server.py": (3, 0),
    _ADMIN + "oneshot.py": (1, 0),
    _ADMIN + "operation_host.py": (1, 0),
    _ADMIN + "plugin_host.py": (2, 1),
    _ADMIN + "port_guard.py": (0, 1),
    _ADMIN + "prediction.py": (1, 0),
    _ADMIN + "profiles.py": (1, 9),
    _ADMIN + "readiness.py": (1, 0),
    _ADMIN + "request.py": (1, 0),
    _AUDITOR + "cli.py": (1, 0),
    _AUDITOR + "collect.py": (2, 2),
    _AUDITOR + "engine.py": (4, 2),
    _AUDITOR + "management.py": (1, 0),
    _AUDITOR + "platforms.py": (2, 2),
    _AUDITOR + "plugin_host.py": (1, 0),
    _HELPER + "auth.py": (1, 0),
    _HELPER + "backup/ledger.py": (0, 1),
    _HELPER + "clients/capture.py": (0, 2),
    _HELPER + "configuration.py": (1, 0),
    _HELPER + "device_logs.py": (0, 1),
    _HELPER + "engine.py": (4, 0),
    _HELPER + "engine_locate.py": (0, 1),
    _HELPER + "engine_overview.py": (0, 2),
    _HELPER + "engine_page.py": (3, 0),
    _HELPER + "engine_tables.py": (0, 2),
    _HELPER + "engine_triage.py": (0, 2),
    _HELPER + "history/kinds.py": (0, 2),
    _HELPER + "inventory.py": (1, 0),
    _HELPER + "ip_interfaces.py": (1, 0),
    _HELPER + "locate.py": (0, 1),
    _HELPER + "login_pseudonyms.py": (0, 2),
    _HELPER + "normalization.py": (0, 4),
    _HELPER + "optics.py": (0, 1),
    _HELPER + "overview/__init__.py": (1, 6),
    _HELPER + "overview/model.py": (0, 1),
    _HELPER + "overview/runner.py": (1, 0),
    _HELPER + "plugin_host.py": (1, 0),
    _HELPER + "port_errors.py": (1, 1),
    _HELPER + "port_vlan.py": (0, 2),
    _HELPER + "proxy.py": (1, 0),
    _HELPER + "query_catalog/__init__.py": (1, 2),
    _HELPER + "read_policy.py": (1, 0),
    _HELPER + "registry.py": (0, 1),
    _HELPER + "route_ipv6.py": (1, 1),
    _HELPER + "sanitize.py": (1, 2),
    _HELPER + "server.py": (0, 1),
    _HELPER + "sources.py": (0, 1),
    _HELPER + "switch_dhcp.py": (1, 0),
    _HELPER + "tables.py": (7, 2),
    _HELPER + "tables_families.py": (0, 1),
    _HELPER + "topology/collect.py": (1, 1),
    _HELPER + "topology/graph.py": (0, 1),
    _HELPER + "topology/plan.py": (0, 1),
    _HELPER + "triage_health.py": (1, 0),
    "src/netops/auditor_inputs.py": (0, 2),
}


def _xt_platform_ids(core):
    """Read the checked tree's Platform declarations without importing the product."""
    table = core / "src/netops_core/platforms.py"
    if not table.is_file():  # Reduced trees used by the boundary checks omit the table.
        table = ROOT / "src/netops_core/platforms.py"
    names = set()
    for node in _walk(_parse(table)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Platform"):
            continue
        vendor = node.args[1] if len(node.args) >= 2 else None
        if not isinstance(vendor, ast.Constant) or not isinstance(vendor.value, str):
            raise ValueError(f"line {node.lineno}: expected a positional vendor string literal")
        os_id = ast.literal_eval(node.args[0])
        if vendor.value != "extreme":
            # A vendor rename must not silently remove one OS while the other still matches.
            if os_id in ("exos", "fabric_engine"):
                raise ValueError(f'line {node.lineno}: expected vendor "extreme" for {os_id}')
            continue
        names.add(os_id)
        for field in node.keywords:
            if field.arg in ("aliases", "auditor_aliases"):
                names.update(ast.literal_eval(field.value))
            elif field.arg in ("helper", "admin", "auditor", "auditor_id"):
                names.add(ast.literal_eval(field.value))
    if not names:
        raise ValueError("no Extreme platforms found")
    return names


def _asks_extreme(call, aliases):
    """A call of xt_layer, or of the registry's layer function with the Extreme family."""
    name = _qualified(call.func, aliases).split(".")[-1]
    return name == "xt_layer" or (name == "layer" and bool(call.args)
                                  and _qualified(call.args[0], aliases).endswith("Family.EXTREME"))


def gate_xt_adapter_places(core, limits=XT_ADAPTER_PLACES):
    repo = core.resolve().parents[1]
    try:
        ids = _xt_platform_ids(core)
    except (OSError, UnicodeError, SyntaxError, ValueError) as error:
        return [f"cannot read Extreme platform IDs from platforms.py: {error}"]

    errors = []
    actual = {}
    bases = [core.parent / f"netops-{role}/src" for role in ROLES] + [repo / "src/netops"]
    plugin = PLUGINS + ".xt"
    # Inspect expressions even in modules with no imports (including escaped literals).
    all_expressions = re.compile("")
    for base in bases:
        for source in _sources(repo, base, extra=all_expressions):
            path = source.relative
            if source.tree is None:
                errors.append(f"{path}: cannot check Extreme adapters")
                continue
            for line, name in _references(source):
                if name and (name == plugin or name.startswith(plugin + ".")):
                    errors.append(f"{path}:{line} forbidden plugin import: {name}")
            calls = sum(_asks_extreme(node, source.aliases) for node in source.calls)
            literals = sum(node.value in ids for node in source.strings)
            if calls or literals:
                actual[path] = (calls, literals)

    for path in sorted(actual.keys() | limits.keys()):
        counts = actual.get(path, (0, 0))
        maxima = limits.get(path, (0, 0))
        for kind, count, maximum in zip(("xt_layer", "xt literal"), counts, maxima):
            if count > maximum:
                errors.append(f"{path}: {kind} {count} > {maximum}")
            elif count < maximum and (path in actual or (repo / path).is_file()):
                print(f"{path}: {kind} {count} < {maximum} (lze zpřísnit)")
    return errors


# The shared steps of the Helper and the Admin ask the family of a platform instead of comparing its name. The comparisons
# that stay: file -> function -> (the names as they occur, why).
COMMON_STEPS = {
    _HELPER + "engine.py": {},
    _HELPER + "engine_page.py": {},
    _HELPER + "engine_triage.py": {},
    _ADMIN + "engine_verify.py": {},
    _ADMIN + "execute.py": {},
    _ADMIN + "execute_clear.py": {},
}


def _platform_names(core):
    """Every name of a platform in the Platform declarations of the checked tree."""
    names = set()
    for node in _walk(_parse(core / "src/netops_core/platforms.py")):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Platform":
            names.add(ast.literal_eval(node.args[0]))
            for field in node.keywords:
                if field.arg in ("helper", "admin", "auditor", "auditor_id"):
                    names.add(ast.literal_eval(field.value))
                elif field.arg in ("aliases", "auditor_aliases"):
                    names.update(ast.literal_eval(field.value))
    return names - {None}


def _compared_platforms(tree, names):
    """Function -> the platform names that its comparisons hold; a nested function answers for itself."""
    found = defaultdict(list)

    def visit(node, function):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, ast.Compare):
            found[function].extend(part.value for part in ast.walk(node)
                                   if isinstance(part, ast.Constant) and isinstance(part.value, str) and part.value in names)
        for child in ast.iter_child_nodes(node):
            if not (isinstance(node, ast.Compare) and isinstance(child, ast.Compare)):
                visit(child, function)

    visit(tree, "<module>")
    return {function: tuple(sorted(platforms)) for function, platforms in found.items() if platforms}


def gate_common_steps(core, listed=COMMON_STEPS):
    repo = core.resolve().parents[1]
    errors = []
    for path, exceptions in listed.items():
        if not (repo / path).is_file():  # Reduced trees used by the boundary checks omit the roles.
            continue
        try:
            found = _compared_platforms(_parse(repo / path), _platform_names(core))
        except (OSError, UnicodeError, SyntaxError, ValueError) as error:
            errors.append(f"{path}: cannot check the shared steps: {error}")
            continue
        for function in sorted(found.keys() | exceptions.keys()):
            expected = exceptions.get(function, ((), ""))[0]
            if found.get(function, ()) != expected:
                errors.append(f"{path}: {function} compares platforms {list(found.get(function, ()))}, "
                              f"listed {list(expected)}; ask the family")
    return errors


# --- Refusals without a reason code ----------------------------------------------------------------------------------
#
# A Rejected(...) without reason_codes, or whose reason_codes can be None (a condition, `x or None`, a function of the
# scanned trees that returns None), answers unspecified_refusal, which tells a program nothing. So does the record that
# finish(..., "rejected") or _finish(..., "rejected") writes without reason_code and reason_codes. No file
# holds such a call; an entry here (file: number of calls) would allow a file that many. The shared codes are used by
# their names from netops_core/api.py: only the name marks a refusal without a code of its own.
UNCODED_REFUSALS = {}
# The shared codes that also exist as the own code of a check, where the literal text is right.
OWN_SHARED_CODES = frozenset((
    "action_unsupported", "operation_running", "operation_unfinished", "port_protected", "state_unreadable",
))


def _shared_codes(repo):
    """The texts of SharedCode("...") in netops_core/api.py; empty for a reduced tree without the file."""
    path = repo / _CORE / "api.py"
    if not path.is_file():
        return frozenset()
    return frozenset(node.args[0].value for node in ast.walk(_parse(path))
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "SharedCode"
                     and len(node.args) == 1 and isinstance(node.args[0], ast.Constant))


def _may_be_none(value, functions):
    """The expression can give None: the literal, a branch of a condition, the last `or`, a call of such a function, an
    item of a list that holds None."""
    if isinstance(value, ast.Constant):
        return value.value is None
    if isinstance(value, ast.IfExp):
        return _may_be_none(value.body, functions) or _may_be_none(value.orelse, functions)
    if isinstance(value, ast.BoolOp):
        parts = value.values[-1:] if isinstance(value.op, ast.Or) else value.values
        return any(_may_be_none(part, functions) for part in parts)
    if isinstance(value, ast.Call):
        return (getattr(value.func, "id", None) or getattr(value.func, "attr", None)) in functions
    if isinstance(value, ast.Subscript):
        return any(isinstance(node, (ast.List, ast.Tuple)) and any(_may_be_none(item, functions) for item in node.elts)
                   for node in ast.walk(value.value))
    return False


def _none_functions(trees):
    """The names of the functions with a return that can give None. The name decides, whatever the module."""
    return frozenset(
        function.name for tree in trees for function in ast.walk(tree)
        if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(isinstance(node, ast.Return) and (node.value is None or _may_be_none(node.value, ()))
                for node in ast.walk(function)))


def _may_reject(result):
    """The result of a finish(...) call names "rejected", also in one branch of a condition."""
    if isinstance(result, ast.IfExp):
        return _may_reject(result.body) or _may_reject(result.orelse)
    return isinstance(result, ast.Constant) and result.value == "rejected"


def _refusal_codes(tree, functions):
    """(line, value of the code, whether the refusal can go without a code) of each Rejected(...) call and of each
    finish(runtime, record, "rejected", ...); a call with **fields and a result in a variable are not judged."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", None)
        fields = {keyword.arg: keyword.value for keyword in node.keywords}
        if name == "Rejected" and None not in fields:
            codes = fields.get("reason_codes")
            yield node.lineno, codes, codes is None or _may_be_none(codes, functions)
        elif name in ("finish", "_finish") and None not in fields:
            # finish(runtime, record, result, reason, differences, reason_code, *, reason_codes)
            fields.update(zip(("runtime", "record", "result", "reason", "differences", "reason_code"), node.args))
            if _may_reject(fields.get("result")):
                given = [fields[key] for key in ("reason_codes", "reason_code") if key in fields]
                without = all(_may_be_none(value, functions) for value in given)
                yield from ((node.lineno, value, False) for value in given)
                if without:
                    yield node.lineno, None, True


def gate_refusal_codes(core, limits=UNCODED_REFUSALS):
    repo = core.resolve().parents[1]
    errors, trees = [], {}
    try:
        shared = _shared_codes(repo) - OWN_SHARED_CODES
    except (OSError, UnicodeError, SyntaxError) as error:
        return [f"{_CORE}api.py: cannot read the shared reason codes: {error}"]
    for directory in (_ADMIN, _CORE):
        for path in sorted((repo / directory).rglob("*.py")):
            file = path.relative_to(repo).as_posix()
            try:
                trees[file] = _parse(path)
            except (OSError, UnicodeError, SyntaxError) as error:
                errors.append(f"{file}: cannot check the reason codes: {error}")
    functions = _none_functions(trees.values())
    for file, tree in trees.items():
        calls = list(_refusal_codes(tree, functions))
        uncoded = [line for line, _codes, without in calls if without]
        if len(uncoded) > limits.get(file, 0):
            errors.append(f"{file}: {len(uncoded)} refusals without reason_codes, at most {limits.get(file, 0)}; "
                          f"lines {', '.join(map(str, uncoded))}")
        errors.extend(f"{file}:{line} writes the shared code {node.value} as text; use its name from "
                      "netops_core.api or netops_admin.errors"
                      for line, codes, _without in calls if codes is not None
                      for node in ast.walk(codes) if isinstance(node, ast.Constant) and node.value in shared)
    return errors


GATES = {
    "core_stdlib": gate_core_stdlib,
    "roles": gate_roles,
    "runtime": gate_runtime,
}


def check(root: Path, exceptions=EXCEPTIONS, xt_complete=(), with_pending=False):
    with _shared_trees():
        results = {name: gate(root) for name, gate in GATES.items()}
        results["runtime"].extend(gate_declarations(root))
        xt_errors, pending = xt_removal(root, xt_complete)
        results["roles"] = (results["roles"] + gate_boundaries(root, exceptions, reviewed_copies=REVIEWED_COPIES)
                            + removal_errors(root)
                            + xt_errors + family_removal(root)[0] + gate_xt_adapter_places(root)
                            + gate_common_steps(root) + gate_refusal_codes(root))
    return (results, pending) if with_pending else results


def _print_pending(pending):
    for original, target, point in pending:
        if target is None:
            print("gate_xt=pending detail=%s %s (part)" % (point, original))
        else:
            print("gate_xt=pending detail=%s %s -> %s" % (point, original, target))


def _print_family_pending(pending):
    for family, entries in pending.items():
        for original, target, point in entries:
            print("gate_%s=pending detail=%s %s -> %s" % (family, point, original, target))


def main() -> int:
    if sys.argv[1:2] == ["--declaration"]:
        return _declaration_probe(sys.argv[2].split(os.pathsep), *sys.argv[3:5])
    if sys.argv[1:2] == ["--probe"]:
        return _probe(sys.argv[2].split(os.pathsep), sys.argv[3], set(sys.argv[4:]))
    if sys.argv[1:2] == ["--closure"]:
        sys.path.extend(sys.argv[2].split(os.pathsep))
        with open(os.devnull, "w") as sink, redirect_stdout(sink):
            for name in sys.argv[3:]:
                importlib.import_module(name)
        for name in sorted(sys.modules):
            if name.partition(".")[0] == "netops_admin" and sys.modules[name] is not None:
                print(name)
        return 0
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--removal", action="store_true",
                        help="only the named removal check (rule 7, enforced from gate G2; the default run includes it)")
    parser.add_argument("--xt-complete", action="append", choices=sorted(XT_PARTS), default=[],
                        help="the Extreme moves of this part must be done: a pending entry fails")
    arguments = parser.parse_args()
    root = arguments.root.resolve()
    if not root.is_dir():
        print("gate_root=failed detail=root is not a directory: %s" % root)
        print("core_gates=failed")
        return 2
    complete = tuple(arguments.xt_complete)
    if arguments.removal:
        with _shared_trees():
            xt_errors, pending = xt_removal(root, complete)
            family_errors, family_pending = family_removal(root)
            errors = removal_errors(root) + xt_errors + family_errors
            completed = {point for _, target, point in XT_WRITE if target and (root.parents[1] / target).is_file()}
            if (any(added in completed or (root.parents[1] / file).is_file() for file, added, _, _ in XT_INTERIM)
                    or any(_v4(entry) and entry not in _exceptions() for entry in EXCEPTIONS)):
                errors.extend(interim_errors(root, EXCEPTIONS, completed))
            _print_pending(pending)
            _print_family_pending({family: rows for family, rows in family_pending.items() if family != "ft"})
        for error in errors:
            print("gate_removal=failed detail=%s" % error)
        print("gate_removal=%s" % ("failed" if errors else "passed"))
        return 1 if errors else 0
    for file, rule, point, wave in EXCEPTIONS:
        print(f"gate_exception={file} rule={rule} point={point} wave={wave}")
    results, pending = check(root, xt_complete=complete, with_pending=True)
    family_pending = family_removal(root)[1]
    _print_pending(pending)
    _print_family_pending(family_pending)
    if root == ROOT and (pending or any(family_pending.values())):
        # The lists of moves are finished in this repository; only the reduced trees of the tests hold waiting ones.
        results["roles"].append("rule 7: a listed move waits for its target")
    failed = False
    for name, errors in results.items():
        if not errors:
            if name == "runtime":
                for family in _declared_families(root):
                    for role in ROLES:
                        print(f"gate_{family}_declaration={role} passed")
            print("gate_%s=passed" % name)
            continue
        failed = True
        for error in errors:
            print("gate_%s=failed detail=%s" % (name, error))
    print("core_gates=%s" % ("failed" if failed else "passed"))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
