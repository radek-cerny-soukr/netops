#!/usr/bin/env python3
"""Check Core and plugin imports in source, and in an isolated interpreter."""

from __future__ import annotations

import argparse
import ast
from contextlib import redirect_stderr, redirect_stdout
import importlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "netops_core"
PLUGINS = PACKAGE + ".plugins"
FIXED_LIST = PACKAGE + ".registry.PLUGINS"
ROLES = ("helper", "auditor", "admin")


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
    ("netops_helper.configuration", "_snapshot_profile"): (
        "if platform in ('cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos'):",
        "import importlib",
        "adapter = importlib.import_module('.config_%s_adapter' % platform, __package__)",
    ),
    ("netops_helper.configuration", "profile_redaction_version"): (
        "for name in _VERSION_MODULES.get(platform, ()):",
        "try:",
        "module = importlib.import_module('.' + name, __package__)",
    ),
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
    for path in sorted((root / "src").rglob("*.py")):
        relative = path.relative_to(root)
        source = path.relative_to(root / "src")
        module = _module(source)
        package = ".".join(source.parent.parts)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, SyntaxError) as error:
            errors.append(f"{relative} is unreadable or not valid Python: {error}")
            continue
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


def _probe(paths, target):
    """Import one target under -I -S without other installations or previous targets."""
    sys.path.extend(paths)
    before = set(sys.modules)
    try:
        with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
            if target.startswith(PLUGINS + "."):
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
        if top in sys.stdlib_module_names or name == "__main__":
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
    root = root.resolve()
    src = root / "src"
    paths = [installed] if installed else [src, root.parents[1] / "src"]
    plugins = src / PACKAGE / "plugins"
    targets = [PACKAGE]
    if plugins.is_dir():
        targets.extend(_module(path.relative_to(src)) for path in sorted(plugins.rglob("*.py")))
    if (src / PACKAGE / "registry.py").is_file():
        targets.append(PACKAGE + ".registry")
    search_path = os.pathsep.join(map(str, paths))
    for target in targets:
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", __file__, "--probe", search_path, target],
            capture_output=True, text=True,
        )
        if result.returncode:
            return [result.stdout.strip() or f"isolated import of {target} failed (exit {result.returncode})"]
    return []


GATES = {
    "core_stdlib": gate_core_stdlib,
    "roles": gate_roles,
    "runtime": gate_runtime,
}


def check(root: Path) -> dict:
    return {name: gate(root) for name, gate in GATES.items()}


def main() -> int:
    if sys.argv[1:2] == ["--probe"]:
        return _probe(sys.argv[2].split(os.pathsep), sys.argv[3])
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args()
    root = arguments.root.resolve()
    if not root.is_dir():
        print("gate_root=failed detail=root is not a directory: %s" % root)
        print("core_gates=failed")
        return 2
    results = check(root)
    failed = False
    for name, errors in results.items():
        if not errors:
            print("gate_%s=passed" % name)
            continue
        failed = True
        for error in errors:
            print("gate_%s=failed detail=%s" % (name, error))
    print("core_gates=%s" % ("failed" if failed else "passed"))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
