"""Code that the role and the Core had twice is the Core's.

`wifi_parse`, `normalization` and `ip_interfaces` held definitions that are, by their syntax tree, the same as the Core's
(`netops_core.read.wifi`, `netops_core.read.normalization`, `netops_core.read.ip_interfaces`). The role keeps the names
and no copy. The Core's own tests pin the behaviour against the 1.0.23 outputs; here: one object, no definition left in
the role, and every global that a moved function reads is the same object in both namespaces."""
import ast
import importlib
from pathlib import Path

import pytest

MOVED = {
    "wifi_parse": ("netops_core.read.wifi", "MAX_UNPARSED_REPORTED _MAC _MAC_RE _int _lines _local_time _none_if _result "
                                           "_split _yes_no classify_logdesc"),
    "normalization": ("netops_core.read.normalization", "IDENTITY_FIELDS IdentityError RESULT_STATES _one _optional "
                                                         "counter_delta source_record"),
    "ip_interfaces": ("netops_core.read.ip_interfaces", "TABLE gateways masks"),
}
CASES = [(role, core, name) for role, (core, names) in MOVED.items() for name in names.split()]


def modules(role, core):
    return importlib.import_module(f"netops_helper.{role}"), importlib.import_module(core)


@pytest.mark.parametrize(("role", "core", "name"), CASES)
def test_the_name_of_the_role_is_the_object_of_the_core(role, core, name):
    mine, theirs = modules(role, core)
    assert getattr(mine, name) is getattr(theirs, name)


@pytest.mark.parametrize("role", MOVED)
def test_the_role_defines_none_of_the_moved_names(role):
    mine = importlib.import_module(f"netops_helper.{role}")
    tree = ast.parse(Path(mine.__file__).read_text(encoding="utf-8"))
    defined = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            defined.add(node.name)
        elif isinstance(node, ast.Assign):
            defined.update(target.id for target in node.targets if isinstance(target, ast.Name))
    assert defined.isdisjoint(MOVED[role][1].split())


@pytest.mark.parametrize("role", MOVED)
def test_a_global_that_a_moved_function_reads_is_the_same_object_in_both_namespaces(role):
    mine, theirs = modules(role, MOVED[role][0])
    from release_pins import check_globals
    check_globals(mine, theirs, MOVED[role][1].split())


@pytest.mark.parametrize("role", MOVED)
def test_constants(request, role):
    from release_pins import check_release
    module = importlib.import_module("netops_helper." + role)
    check_release(request.node.name, {n: getattr(module, n) for n in MOVED[role][1].split()
                                      if not callable(getattr(module, n))})
