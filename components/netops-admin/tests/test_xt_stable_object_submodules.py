"""The Admin calls a module of the Extreme plugin taken through a stable object only inside a conversion boundary.

A stable object (`plugin_host.xt_layer` of an adapter or plan layer, or a secret grammar) converts plugin errors
only for its own callable members (`netops_core.host._Members`); a module attribute comes back as the raw plugin
module. A call such as `xt_layer("plan.exos").exos_g44.prediction(...)` therefore raises `api.Rejected` unless a
boundary converts it: a function decorated with `@plugin_host.converting()` or a `with plugin_host.converting():`
block, with no handler in between that catches the Admin `Rejected` but not `api.Rejected`. Reading a constant
of such a module (`exos.exos_vlan_vr.VR`) needs no boundary; the module itself must not leave the expression.
The guard reads the Admin source (ast) and resolves each attribute through the real stable objects;
`xt_layer("plan.exos_g44")` itself is the stable object of that module.
"""

import ast
import inspect
import re
from pathlib import Path
from types import ModuleType

import pytest

from netops_admin import plugin_host
from netops_core import registry

SOURCE = Path(plugin_host.__file__).parent
PLUGIN = "netops_core.plugins.xt."


def _stable(layer):
    return layer.partition(".")[0] in plugin_host.XT_WRITE_LAYERS or layer in plugin_host.XT_SECRET_SYNTAX.values()


STABLE_LAYERS = tuple(layer for layer in re.findall(r'name == "([^"]+)"', inspect.getsource(registry.layer))
                      if _stable(layer))


def _modules(layer):
    stable = plugin_host.xt_layer(layer)
    return frozenset(name for name in dir(stable._target)
                     if isinstance(value := getattr(stable, name, None), ModuleType)
                     and value.__name__.startswith(PLUGIN))


MODULES = {layer: _modules(layer) for layer in STABLE_LAYERS}
ANY_MODULE = frozenset().union(*MODULES.values())


def _layer(node):
    match node:
        case ast.Call(func=ast.Name(id="xt_layer") | ast.Attribute(attr="xt_layer"),
                      args=[ast.Constant(value=str(name))], keywords=[]) if name in MODULES:
            return name
    return None


def _reachable(node, bound):
    """The plugin module names reachable as attributes of the expression, if it is a stable object."""
    if (layer := _layer(node)) is not None:
        return MODULES[layer]
    if (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Name) and node.value.func.id == "_adapters"):
        # The adapter table of the engine and the executor (_adapters()["exos"]) gives stable objects as well.
        return ANY_MODULE
    if isinstance(node, ast.Name):
        return bound.get(node.id, frozenset())
    if isinstance(node, ast.Attribute) and node.attr in _reachable(node.value, bound):
        # A plugin module taken through a stable object (exec_exos.exos) is the raw module: any of its modules too.
        return ANY_MODULE
    return frozenset()


def _converting(node):
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "converting"
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "plugin_host")


def _admin_only(handler):
    """A handler that catches the Admin Rejected but lets api.Rejected pass."""
    if handler.type is None:
        return False
    names = [ast.unparse(item) for item in (handler.type.elts if isinstance(handler.type, ast.Tuple)
                                             else [handler.type])]
    if any(name in ("Exception", "BaseException", "api.Rejected", "api.PluginError") for name in names):
        return False
    return any(name.rsplit(".", 1)[-1] == "Rejected" for name in names)


def _boundary_error(call, parent):
    child, node = call, parent.get(call)
    while node is not None:
        if isinstance(node, ast.Try) and child in node.body and any(map(_admin_only, node.handlers)):
            return "call under an except Rejected inside its conversion boundary"
        if isinstance(node, ast.With) and child in node.body and any(_converting(item.context_expr)
                                                                     for item in node.items):
            return None
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None if any(map(_converting, node.decorator_list)) else "call outside a conversion boundary"
        if isinstance(node, ast.Lambda):
            return "call outside a conversion boundary"
        child, node = node, parent.get(node)
    return "call outside a conversion boundary"


def module_uses(source):
    """(line, expression, reason) for each plugin module taken through a stable object and not used safely."""
    tree = ast.parse(source)
    parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    bound = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if reachable := _reachable(node.value, {}):
                bound[node.targets[0].id] = bound.get(node.targets[0].id, frozenset()) | reachable
    found = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Attribute) and node.attr in _reachable(node.value, bound)):
            continue
        member = parent.get(node)
        if isinstance(member, ast.Attribute) and member.value is node:
            if member.attr in ANY_MODULE:
                continue  # a module of the module: judged where it is used
            call = parent.get(member)
            if isinstance(call, ast.Call) and call.func is member:
                if reason := _boundary_error(call, parent):
                    found.append((node.lineno, ast.unparse(member), reason))
            continue  # a constant of the module
        found.append((node.lineno, ast.unparse(node), "the plugin module leaves the expression"))
    return found


def test_the_guard_knows_the_link_planner_modules_of_plan_exos():
    assert {"exos_g44", "exos_g46", "exos_vlan_vr", "exos_secrets"} <= MODULES["plan.exos"]


@pytest.mark.parametrize("source", [
    'def f(snapshot):\n    return plugin_host.xt_layer("plan.exos").exos_g44.prediction(snapshot)\n',
    'exos = plugin_host.xt_layer("plan.exos")\ndef f(snapshot):\n    return exos.exos_g46.prediction(snapshot)\n',
    'def f(snapshot):\n    exos = _adapters()["exos"]\n    return exos.exos_g44.entries(snapshot)\n',
    'def f(access):\n    exec_exos = _adapters()["exos"]\n    return exec_exos.exos.exos_vlan_vr.vr_type(access)\n',
    'exos = plugin_host.xt_layer("plan.exos")\n@plugin_host.converting()\ndef f(plan):\n    try:\n'
    '        exos.exos_secrets.check_plan(plan)\n    except Rejected:\n        return None\n',
    'exos = plugin_host.xt_layer("plan.exos")\ndef f(snapshot):\n    return g(exos.exos_g46)\n',
    'exos = plugin_host.xt_layer("plan.exos")\n@plugin_host.converting()\ndef f(snapshot):\n'
    '    return lambda: exos.exos_g46.prediction(snapshot)\n',
], ids=["direct", "bound", "adapter-table", "module-of-module", "admin-except", "escape", "lambda"])
def test_an_unconverted_use_of_a_plugin_module_is_reported(source):
    assert len(module_uses(source)) == 1


@pytest.mark.parametrize("source", [
    'exos_g44 = plugin_host.xt_layer("plan.exos_g44")\ndef f(snapshot):\n    return exos_g44.prediction(snapshot)\n',
    'exos = plugin_host.xt_layer("plan.exos")\ndef f(text):\n    return exos.load(text)\n',
    'exos = plugin_host.xt_layer("plan.exos")\ndef f(table):\n    return table == exos.exos_vlan_vr.VR\n',
    'exos = plugin_host.xt_layer("plan.exos")\ndef f(snapshot):\n    with plugin_host.converting():\n'
    '        return exos.exos_vlan_vr.prediction(snapshot)\n',
    'exos = plugin_host.xt_layer("plan.exos")\n@plugin_host.converting()\ndef f(plan):\n'
    '    exos.exos_secrets.check_plan(plan)\n',
    'exos = plugin_host.xt_layer("plan.exos")\n@plugin_host.converting()\ndef f(plan):\n    try:\n'
    '        exos.exos_secrets.check_plan(plan)\n    except (Rejected, api.Rejected):\n        return None\n',
], ids=["own-stable-object", "member", "constant", "with-block", "decorated", "both-errors"])
def test_converted_uses_and_constants_pass(source):
    assert module_uses(source) == []


def test_the_admin_uses_plugin_modules_of_stable_objects_only_inside_conversion_boundaries():
    found = {path.relative_to(SOURCE).as_posix(): uses for path in sorted(SOURCE.rglob("*.py"))
             if (uses := module_uses(path.read_text(encoding="utf-8")))}
    assert found == {}
