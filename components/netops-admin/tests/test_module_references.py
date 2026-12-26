"""Every module.name that the roles and the plugins read exists in that module.

A name that moved to another module otherwise fails only when its line runs. The names come from the globals of the
loaded module, from the imports inside a function and from ``x = plugin_host.<accessor>("literal", ...)``. Names bound
in another way (arguments, attributes of objects, other calls) are not followed."""

import ast
import importlib
import importlib.util
import types
from pathlib import Path

import pytest

from netops_core.host import ConvertingObject

ACCESSORS = {"exports", "xt_layer", "lx_layer", "ru_layer", "family_layer", "capability"}
PACKAGES = ("netops_admin", "netops_auditor", "netops_core", "netops_helper")
MODULES = (types.ModuleType, ConvertingObject)
UNKNOWN = object()
# Findings that are not defects: (module, expression) -> why. An entry that is no longer reported has to go.
PARSER = "schema_plan is first the argparse parser of the subcommand; the plugin module takes the name later in _main"
READS = "reads is wifi_parse_ruckus in the Unleashed branch and zoneflex_reads in the ZoneFlex branch"
FALSE_FINDINGS = {
    ("netops_admin.cli", "schema_plan.add_argument"): PARSER,
    **{("netops_core.plugins.ru.read.bindings", "reads." + name): READS for name in (
        "RUCKUS_PARSERS", "ruckus_identity", "summarize_ruckus")},
}


def imported(node, package, faults, outer):
    """The names that the imports and the accessor calls inside a function bind."""
    names = {}
    for item in ast.walk(node):
        if isinstance(item, ast.ImportFrom):
            base = importlib.util.resolve_name("." * item.level + (item.module or ""), package) if item.level else item.module
            module = importlib.import_module(base)
            for alias in item.names:
                if not hasattr(module, alias.name):
                    try:
                        importlib.import_module(base + "." + alias.name)
                    except ModuleNotFoundError:
                        faults.add(f"from {base} import {alias.name}")
                        continue
                names[alias.asname or alias.name] = getattr(module, alias.name)
        elif isinstance(item, ast.Import):
            for alias in item.names:
                module = importlib.import_module(alias.name)
                names[alias.asname or alias.name.partition(".")[0]] = (
                    module if alias.asname else importlib.import_module(alias.name.partition(".")[0]))
        elif (isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name)
                and isinstance(item.value, ast.Call) and isinstance(item.value.func, ast.Attribute)
                and ast.unparse(item.value.func.value) == "plugin_host" and item.value.func.attr in ACCESSORS
                and item.value.args and not item.value.keywords
                and all(isinstance(argument, ast.Constant) for argument in item.value.args)):
            # the plugin_host of the role that the module belongs to
            accessor = getattr({**outer, **names}["plugin_host"], item.value.func.attr)
            names[item.targets[0].id] = accessor(*(argument.value for argument in item.value.args))
    return names


def local_names(function):
    arguments = function.args
    names = {item.arg for item in (*arguments.args, *arguments.kwonlyargs, *arguments.posonlyargs,
                                   *filter(None, (arguments.vararg, arguments.kwarg)))}
    return names | {item.id for item in ast.walk(function) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store)}


def value_of(node, names):
    if isinstance(node, ast.Name):
        return names.get(node.id, UNKNOWN)
    if isinstance(node, ast.Attribute):
        owner = value_of(node.value, names)
        return getattr(owner, node.attr, UNKNOWN) if isinstance(owner, MODULES) else UNKNOWN
    return UNKNOWN


def missing(source, names, package):
    """(checked references, those whose module has no such name)."""
    faults, checked = set(), 0

    def walk(node, names):
        nonlocal checked
        for child in ast.iter_child_nodes(node):
            inner = names
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                own = local_names(child)
                inner = {name: value for name, value in names.items() if name not in own}
                if not isinstance(child, ast.Lambda):
                    inner |= imported(child, package, faults, inner)
            if isinstance(child, ast.Attribute) and isinstance(child.ctx, ast.Load):
                owner = value_of(child.value, inner)
                if isinstance(owner, MODULES):
                    checked += 1
                    if not hasattr(owner, child.attr):
                        faults.add(ast.unparse(child))
            walk(child, inner)

    walk(ast.parse(source), names)
    return checked, faults


def modules(root):
    for path in sorted(root.rglob("*.py")):
        if path.name != "__main__.py":
            parts = (root.name, *path.relative_to(root).with_suffix("").parts)
            yield path, ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


@pytest.mark.parametrize("package", PACKAGES)
def test_every_name_read_from_a_module_exists(package):
    found, checked = set(), 0
    for path, name in modules(Path(importlib.import_module(package).__file__).parent):
        module = importlib.import_module(name)
        count, faults = missing(path.read_text(encoding="utf-8"), vars(module), module.__package__)
        checked += count
        found |= {(name, fault) for fault in faults}
    print(package, "references:", checked)
    assert checked > 100
    assert sorted(found) == sorted(key for key in FALSE_FINDINGS if key[0].partition(".")[0] == package)


def test_a_name_of_a_neighbouring_module_is_reported():
    from netops_core.plugins.ft.adapter import apply_fortinet
    from netops_core.plugins.ft.plan import fortiadc

    source = Path(apply_fortinet.__file__).read_text(encoding="utf-8")
    defect = source.replace("fortiadc_plan.load(", "fortiadc.load(")
    names = {**vars(apply_fortinet), "fortiadc": fortiadc}
    assert missing(defect, names, apply_fortinet.__package__)[1] == {"fortiadc.load"}
