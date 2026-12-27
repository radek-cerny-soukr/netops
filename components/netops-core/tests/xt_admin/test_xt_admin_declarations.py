"""The Admin declaration of P/xt (adapter/bindings.py, not wired yet) against the Admin catalogue of legacy for Switch
Engine (exos) and Fabric Engine (fabric_engine).

The declaration gives the same operations in the same order, nothing else; every handler names its targets (an
Admin host member of ADMIN_HOST_MEMBERS or a module of the plugin), accepts the Admin request types of REQUEST_KINDS
and refuses the others with the exception of the legacy binding; `secret_syntax` gives the grammar of the legacy
binding. The Admin catalogue and registry are the real ones. Importing the declaration loads no Admin module and no
other layer of the plugin, and nothing in the product reads it yet.

The reference is frozen in fixtures/admin_reference.json (taken from the legacy Admin registry before the declaration
is wired): the sorted items, the declaration order, the refused requests and the output of the grammars. Once the
Admin registry uses the declaration, a comparison with the live registry alone would compare the declaration with
itself; the frozen reference keeps the comparison independent. While the legacy binding (`_Binding`) exists, the
tests compare with it as well.
"""

import ast
import collections
import importlib
import importlib.util
import inspect
import json
from pathlib import Path
import subprocess
import sys

import pytest

from netops_core import api, legacy as core_legacy
from netops_core.api import Capability, CapabilityKind as Kind, Family, MissingOperation, OperationContext, \
    PluginResources
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST
from netops_core.profile_request import Request
from netops_core.plugins.xt.adapter import bindings

SYSTEMS = ("exos", "fabric_engine")
COUNTS = {"exos": 96, "fabric_engine": 43}
KINDS = {
    "exos": {"disclosure": 1, "secret_syntax": 1, "profile": 94},
    "fabric_engine": {"disclosure": 1, "secret_syntax": 1, "profile": 37, "pair": 4},
}
PROFILE_FILES = {"exos": 50, "fabric_engine": 21}
PAIRS = ["pair:smlt:update", "pair:virtual-ist:create", "pair:virtual-ist:update", "pair:virtual-ist:delete"]
FORBIDDEN = {"planning", "execution", "profile_files", "rule_engine", "audit.engine", "ssh_steps"}
MEMBERS = ("engine.build_plan_with_operation", "execute.preview", "execute.apply", "execute.undo",
           "execute.preview_undo", "public_output.response")
RUNTIME_KINDS = {"Preview", "Apply", "Pair", "Undo"}
PAIR_MODULE = "netops_core.plugins.xt.plan.fabric_engine_pair"
GRAMMAR_MODULES = {"exos": "netops_core.plugins.xt.disclosure.secret_syntax_exos",
                   "fabric_engine": "netops_core.plugins.xt.disclosure.voss"}
CORE = Path(__file__).resolve().parents[2]
COMPONENTS = CORE.parent
SOURCES = [str(COMPONENTS / name / "src") for name in ("netops-core", "netops-helper", "netops-auditor",
                                                       "netops-admin")]
GATE_PATH = CORE / "tests" / "support" / "check_gates.py"
REFERENCE_PATH = Path(__file__).resolve().parent / "fixtures" / "admin_reference.json"
LEGACY_BINDING = "netops_admin.legacy._Binding"
XT_HANDLER = "netops_core.plugins.xt.adapter.bindings.Handler"


def secret():
    """A synthetic secret, joined at run time from parts."""
    return "".join(("Wq", "4t", "Rn", "Xe", "-", "syn", "th", "7"))


def rows(capabilities, os):
    return [(cap.role.value, os, cap.operation, cap.kind.value,
             (cap.variant.name, cap.variant.model, cap.variant.version, cap.variant.build)) for cap in capabilities]


def kind_of(name):
    if name in ("disclosure", "secret_syntax"):
        return name
    return "pair" if name.startswith("pair:") else "profile"


def split(name):
    table, _, op = name.removeprefix("pair:").rpartition(":")
    return table, op


@pytest.fixture(scope="module")
def admin_legacy():
    from netops_admin import legacy

    return legacy


@pytest.fixture(scope="module")
def catalog(admin_legacy):
    return admin_legacy.catalogs()


def load_reference():
    """The frozen reference (see the module docstring)."""
    return json.loads(REFERENCE_PATH.read_text(encoding="utf-8"))


def frozen_rows(reference, os):
    """The rows of `rows()` in the frozen declaration order of the legacy Admin catalogue."""
    return [(Role.ADMIN.value, os, name, kind, tuple(variant)) for name, kind, variant in reference["order"][os]]


def frozen_items(reference, os):
    """The sorted (operation, kind, variant name) of the legacy Admin registry, measured before wiring."""
    return [tuple(item) for item in reference["items"][os]]


@pytest.fixture(scope="module")
def reference():
    return load_reference()


@pytest.fixture(scope="module")
def legacy_admin(catalog):
    """The Admin catalogue of Core legacy for Extreme, or None once Core legacy no longer declares Extreme."""
    plugins = [plugin for plugin in core_legacy.declarations(Role.ADMIN, catalog) if plugin.id is Family.EXTREME]
    assert len(plugins) <= 1
    if not plugins:
        return None
    return {system.name: [cap for cap in system.capabilities if cap.role is Role.ADMIN]
            for system in plugins[0].systems}


@pytest.fixture(scope="module")
def admin_view(admin_legacy):
    return admin_legacy.registry()


@pytest.fixture(scope="module")
def declared():
    return {os: list(bindings.admin(os)) for os in SYSTEMS}


# (a) The set and order of the operations ---------------------------------------------------------------------------


@pytest.mark.parametrize("os", SYSTEMS)
def test_admin_declaration_equals_legacy(declared, reference, os):
    assert len(declared[os]) == COUNTS[os]
    assert rows(declared[os], os) == frozen_rows(reference, os)
    assert sorted(rows(declared[os], os)) == sorted(frozen_rows(reference, os))
    assert sorted((cap.operation, cap.kind.value, cap.variant.name) for cap in declared[os]) \
        == frozen_items(reference, os)
    assert dict(collections.Counter(kind_of(cap.operation) for cap in declared[os])) == KINDS[os]
    assert len({split(cap.operation)[0] for cap in declared[os] if kind_of(cap.operation) in ("profile", "pair")}) \
        == PROFILE_FILES[os] + (2 if os == "fabric_engine" else 0)
    assert all(isinstance(cap, Capability) and cap.handler is not None for cap in declared[os])


def test_admin_declaration_equals_the_registry_of_the_admin(declared, admin_view, reference):
    for os in SYSTEMS:
        registered = sorted((op.name, cap.kind.value, cap.variant.name) for op, caps in admin_view.operations.items()
                            if op.os == os for cap in caps)
        # Both against the frozen reference: after wiring the registry holds the declaration itself.
        assert registered == frozen_items(reference, os)
        assert sorted((cap.operation, cap.kind.value, cap.variant.name) for cap in declared[os]) == registered


def test_frozen_reference_is_the_measured_registry_and_the_live_legacy_catalogue(reference, legacy_admin):
    assert {os: len(reference["items"][os]) for os in SYSTEMS} == COUNTS
    assert {os: len(reference["order"][os]) for os in SYSTEMS} == COUNTS
    for os in SYSTEMS:
        assert sorted((name, kind, variant[0]) for name, kind, variant in reference["order"][os]) \
            == frozen_items(reference, os)
    if legacy_admin is None:
        # Core legacy stops declaring Extreme only when the family is no longer adapted.
        assert Family.EXTREME.adapted is False
    else:
        for os in SYSTEMS:
            assert rows(legacy_admin[os], os) == frozen_rows(reference, os)


# (b) Nothing else (N6, N12) ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("os", SYSTEMS)
def test_admin_declaration_has_no_other_entry(declared, reference, os):
    from netops_core.plugins.xt.plan import fabric_engine_fabric

    names = [cap.operation for cap in declared[os]]
    assert len(names) == len(set(names))
    assert not set(names) & FORBIDDEN
    assert {cap.role for cap in declared[os]} == {Role.ADMIN}
    assert {cap.kind for cap in declared[os]} <= {Kind.DISCLOSURE, Kind.PROFILE, Kind.STEP_ADAPTER}
    assert not [name for name in names if name.startswith("undo:") or name == "batch:update"]
    legacy_names = [name for name, _, _ in reference["order"][os]]
    pairs = [name for name in names if name.startswith("pair:")]
    assert pairs == (PAIRS if os == "fabric_engine" else [])
    for name in pairs:
        assert legacy_names.count(name) == 1
        assert split(name)[0] in fabric_engine_fabric.PAIR_PROFILES
    assert bindings.PAIR_TABLES == fabric_engine_fabric.PAIR_PROFILES


# (c) Targets and contracts -----------------------------------------------------------------------------------------


def expected_targets(os, name):
    T = bindings.Target
    if name == "disclosure":
        return {"Disclosure": (T("public_output.response", None, None, None, None, "default"),)}
    if name == "secret_syntax":
        return {"Grammar": (T(None, GRAMMAR_MODULES[os], None, None, None, "default"),)}
    table, op = split(name)
    undo = (T("execute.undo", None, None, table, op, "default"),
            T("execute.preview_undo", None, None, table, op, "default"))
    if name.startswith("pair:"):
        return {"Pair": (T(None, PAIR_MODULE, "operate", table, op, "default"),), "Undo": undo}
    return {"Plan": (T("engine.build_plan_with_operation", None, None, table, op, "default"),),
            "Preview": (T("execute.preview", None, None, table, op, "default"),),
            "Apply": (T("execute.apply", None, None, table, op, "default"),), "Undo": undo}


@pytest.mark.parametrize("os", SYSTEMS)
def test_handler_targets_follow_the_legacy_binding(declared, os):
    for cap in declared[os]:
        handler = cap.handler
        assert isinstance(handler, bindings.Handler)
        assert handler.operation == Operation(Role.ADMIN, os, cap.operation)
        assert handler.key == MANIFEST[os].admin
        assert dict(handler.target) == expected_targets(os, cap.operation), cap.operation
        if kind_of(cap.operation) in ("profile", "pair"):
            assert (handler.table, handler.op) == split(cap.operation)


def test_members_and_request_kinds_are_the_contracts(declared, admin_legacy):
    targets = [target for os in SYSTEMS for cap in declared[os] for items in cap.handler.target.values()
               for target in items]
    assert bindings.ADMIN_HOST_MEMBERS == MEMBERS
    assert {target.member for target in targets} - {None} == set(MEMBERS)
    assert not {"execute.preview_plan", "execute.apply_counted", "public_response"} & {t.member for t in targets}
    kinds = {kind for os in SYSTEMS for cap in declared[os] for kind in cap.handler.target}
    assert set(bindings.REQUEST_KINDS) == kinds
    assert {kind for kind, runtime in bindings.REQUEST_KINDS.items() if runtime} == RUNTIME_KINDS
    for name, contract in {"Plan": api.Plan, "Preview": api.Preview, "Apply": api.Apply, "Undo": api.Undo}.items():
        assert getattr(admin_legacy, name) is contract
    assert issubclass(admin_legacy.Disclosure, api.AdminDisclosure)
    for name in ("Disclosure", "Grammar", "Pair"):
        value = getattr(admin_legacy, name)
        assert isinstance(value, type) and value.__module__ == admin_legacy.__name__, name


def literal_module(function):
    tree = ast.parse(inspect.getsource(function))
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    assert len(calls) == 1 and ast.unparse(calls[0].func) == "importlib.import_module"
    assert len(calls[0].args) == 1 and isinstance(calls[0].args[0], ast.Constant)
    return calls[0].args[0].value


def test_plugin_targets_are_literal_imports_of_existing_or_pending_modules(declared):
    spec = importlib.util.spec_from_file_location("core_check_gates_xt_admin", GATE_PATH)
    gates = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gates)
    modules = {target.module for os in SYSTEMS for cap in declared[os] for items in cap.handler.target.values()
               for target in items} - {None}
    assert set(bindings.MODULES) == modules == {PAIR_MODULE, *GRAMMAR_MODULES.values()}
    _, pending = gates.xt_removal(CORE)
    pending_targets = {target for _, target, _ in pending}
    write_targets = {target for _, target, _ in gates.XT_WRITE}
    functions = {target.module: target.function for os in SYSTEMS for cap in declared[os]
                 for items in cap.handler.target.values() for target in items if target.module}
    for module, loader in bindings.MODULES.items():
        assert literal_module(loader) == module
        relative = "components/netops-core/src/" + module.replace(".", "/") + ".py"
        if (COMPONENTS.parent / relative).is_file():
            loaded = importlib.import_module(module)
            assert functions[module] is None or callable(getattr(loaded, functions[module]))
        else:
            assert module == PAIR_MODULE, module
            assert relative in write_targets and relative in pending_targets


def refusal_calls(legacy, os, name, kinds):
    """The labelled (resources, request) pairs the binding of one operation refuses: every Admin request type the
    handler does not target (`kinds`), plain objects, requests for another table or a pair of the wrong peers, and a
    grammar request without plugin resources."""
    edge = PluginResources("edge")
    request = Request("edge", "other-table", "create", "k", {}, "reason", "user request", "request-0001")
    plain = [("Plan", legacy.Plan(b"", None)), ("Preview", legacy.Preview(None)), ("Apply", legacy.Apply(None)),
             ("Pair", legacy.Pair(None)), ("Undo", legacy.Undo("change", "reason")),
             ("Disclosure", legacy.Disclosure(None)), ("Grammar", legacy.Grammar()), ("object", object()),
             ("str", "text")]
    calls = [(label, edge, call) for label, call in plain if type(call).__name__ not in kinds]
    if "Plan" in kinds:
        calls += [("Plan(other-table)", edge, legacy.Plan(b"", request)),
                  ("Preview(other-table)", edge, legacy.Preview(request)),
                  ("Apply(other-table)", edge, legacy.Apply(request))]
    if "Pair" in kinds:
        table, op = split(name)
        peer = Request("peer", table, op, "k", {}, "reason", "user request", "request-0002")
        calls += [("Pair(peer, peer)", edge, legacy.Pair((peer, peer))),
                  ("Pair(other-table)", edge, legacy.Pair((request, request)))]
    calls.append(("Grammar(resources=None)", None, legacy.Grammar()))
    return calls


def test_refused_requests_raise_the_exception_of_the_legacy_binding(declared, admin_legacy, admin_view, reference):
    for os in SYSTEMS:
        assert sorted(reference["refused"][os]) == sorted(cap.operation for cap in declared[os])
        for cap in declared[os]:
            calls = refusal_calls(admin_legacy, os, cap.operation, cap.handler.target)
            # The frozen labels the legacy binding refused before wiring: the same calls, none dropped.
            assert [label for label, _, _ in calls] == reference["refused"][os][cap.operation], cap.operation
            registered = admin_view.select(Operation(Role.ADMIN, os, cap.operation)).handler
            legacy = type(registered).__module__ + "." + type(registered).__name__ == LEGACY_BINDING
            # A handler of the legacy binding is never left uncompared: its constructor no longer exists.
            assert not legacy, cap.operation
            for label, resources, call in calls:
                with pytest.raises(MissingOperation) as raised:
                    cap.handler(resources, call)
                if resources is not None:
                    assert cap.operation in str(raised.value) and type(call).__name__ in str(raised.value), label


def test_missing_host_member_names_its_path(declared, admin_legacy):
    from netops_helper import plugin_host

    # A real host without the Admin groups.
    for os in SYSTEMS:
        cap = declared[os][0]
        resources = PluginResources("edge", services=OperationContext(cap.handler.operation, plugin_host.host()))
        with pytest.raises(AttributeError, match="public_output.response"):
            cap.handler(resources, admin_legacy.Disclosure({"text": "x"}))


# (d) Lazy imports --------------------------------------------------------------------------------------------------


def clean_process(body):
    script = f"import sys\nsys.path[:0] = {SOURCES!r}\n" + body
    result = subprocess.run([sys.executable, "-I", "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    return ast.literal_eval(result.stdout.strip().splitlines()[-1])


def test_declaration_loads_no_role_and_no_other_layer_in_a_clean_process():
    names, counts = clean_process(
        "from netops_core.plugins.xt.adapter import bindings\n"
        "counts = [len(list(bindings.admin(os))) for os in bindings.SYSTEMS]\n"
        "names = sorted(name for name in sys.modules if name.startswith(('netops_admin', 'netops_core.plugins.xt')))\n"
        "print((names, counts))\n"
    )
    assert counts == [96, 43]
    assert not [name for name in names if name.split(".")[0] == "netops_admin"]
    layers = tuple(f"netops_core.plugins.xt.{layer}" for layer in ("plan", "read", "audit", "disclosure"))
    assert not [name for name in names if name in layers or name.startswith(tuple(f"{layer}." for layer in layers))]
    assert [name for name in names if name.startswith("netops_core.plugins.xt.adapter.")] == [
        "netops_core.plugins.xt.adapter.bindings"]


# (e) secret_syntax -------------------------------------------------------------------------------------------------


EXOS_TEXT = ("configure snmpv3 add community {0} name {0} user v1v2c_ro\n"
             "configure account admin encrypted {0}\n"
             "configure radius primary server 192.0.2.1 client-ip 192.0.2.2 vr VR-Default shared-secret {0}\n")
FABRIC_ENGINE_TEXT = ("snmp-server community {0} index first secname readview\n"
                      "username admin rwa password {0}\n"
                      "radius server host 192.0.2.1 key {0}\n")


def grammar_output(module, os):
    """The output of one grammar on the synthetic configuration text of the OS."""
    value = secret()
    if os == "exos":
        lines = EXOS_TEXT.format(value).splitlines()
        return {"Masker()": [module.Masker().line(line) for line in lines],
                "Masker(<redacted-secret>)": [module.Masker("<redacted-secret>").line(line) for line in lines]}
    text = FABRIC_ENGINE_TEXT.format(value)
    return {"mask_text": module.mask_text(text),
            "mask_line": [module.mask_line(line) for line in text.splitlines()],
            "mask_line(known)": [module.mask_line(line, (value,)) for line in text.splitlines()]}


@pytest.mark.parametrize("os", SYSTEMS)
def test_secret_syntax_gives_the_grammar_of_the_legacy_binding(declared, admin_legacy, reference, os):
    value = secret()
    cap = next(cap for cap in declared[os] if cap.operation == "secret_syntax")
    module = cap.handler(PluginResources("edge"), admin_legacy.Grammar())
    assert module.__name__ == GRAMMAR_MODULES[os]
    ours = grammar_output(module, os)
    assert ours == reference["grammar"][os]
    if os == "exos":
        lines = EXOS_TEXT.format(value).splitlines()
        for masked in ours.values():
            assert masked != lines  # the grammar masked something: the comparison would see a difference
            assert value not in "\n".join(masked)
    else:
        text = FABRIC_ENGINE_TEXT.format(value)
        assert ours["mask_text"] != text  # the grammar masked something
        assert value not in ours["mask_text"]
        assert value not in "\n".join(ours["mask_line"])
        assert value not in "\n".join(ours["mask_line(known)"])


# (f) Not wired -----------------------------------------------------------------------------------------------------


def test_declaration_is_not_wired_in_a_clean_process(reference):
    state = clean_process(
        "from netops_core import plugins\n"
        "from netops_core.api import Family\n"
        "from netops_core.domain import Role\n"
        "from netops_core.registry import Registry\n"
        "packages = [package.__name__ for package in plugins.PACKAGES]\n"
        "Registry(Role.ADMIN)\n"
        "after_core = 'netops_core.plugins.xt.adapter.bindings' in sys.modules\n"
        "from netops_admin import legacy\n"
        "view = legacy.registry()\n"
        "handlers = sorted({type(cap.handler).__module__ + '.' + type(cap.handler).__name__\n"
        "                   for op, caps in view.operations.items() if op.os in ('exos', 'fabric_engine')\n"
        "                   for cap in caps})\n"
        "items = {os: sorted([op.name, cap.kind.value, cap.variant.name] for op, caps in view.operations.items()\n"
        "                    if op.os == os for cap in caps) for os in ('exos', 'fabric_engine')}\n"
        "after_admin = 'netops_core.plugins.xt.adapter.bindings' in sys.modules\n"
        "print((packages, Family.EXTREME.adapted, after_core, handlers, after_admin, items))\n"
    )
    packages, adapted, after_core, handlers, after_admin, items = state
    # Before and after wiring: the Admin registry of a clean process holds exactly the frozen items, all bound by
    # one kind of handler.
    assert items == {os: [list(item) for item in reference["items"][os]] for os in SYSTEMS}
    assert handlers in ([LEGACY_BINDING], [XT_HANDLER])
    if handlers == [LEGACY_BINDING]:
        # Not wired: nothing loads the declaration and the family is still adapted through legacy.
        assert "netops_core.plugins.xt" not in packages
        assert adapted is True
        assert after_core is False and after_admin is False
    else:
        assert after_admin is True
