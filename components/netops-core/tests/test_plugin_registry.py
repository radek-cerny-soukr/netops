"""Registry startup and dispatch with synthetic package declarations."""

from contextlib import contextmanager, nullcontext
from dataclasses import FrozenInstanceError, replace
from functools import partial
from pathlib import Path

import pytest

from netops_core import plugins, registry
from netops_core.api import (
    AmbiguousOperation, Capability, CapabilityKind, Family, MissingOperation,
    OperatingSystem, PluginResources, PluginV1,
)
from netops_core.domain import Operation, Role, RoleKeys, Variant
from netops_core.plugins import cs
from netops_core.registry import Registry


def echo(resources, request):
    return resources.target, resources.session, request


READ = Operation(Role.HELPER, "primary", "status")
BASE = Capability(READ.role, CapabilityKind.QUERY, READ.name, slots=("port", "vlan"), handler=echo)
OS = OperatingSystem(READ.os, RoleKeys(helper="catalog"), (BASE,), aliases=("main", "first"))
PLUGIN = PluginV1(Family.FORTINET, "1", "Example", (OS,))


@pytest.fixture
def package(monkeypatch):
    """Supply only static input data. Every test uses the production constructor."""
    def install(*plugins):
        monkeypatch.setitem(vars(registry), "PLUGINS", plugins)
    return install


def capabilities(*items):
    return replace(PLUGIN, systems=(replace(OS, capabilities=items),))


def unbound_plugin(system):
    """Inject incomplete input into Registry independently of PluginV1 constructor checks."""
    plugin = replace(PLUGIN)
    object.__setattr__(plugin, "systems", (system,))
    return plugin


def test_startup_uses_packaged_list():
    source = Path(__file__).resolve().parents[1] / "src" / "netops_core"
    assert Path(registry.__file__).resolve() == source / "registry.py"
    for role in Role:
        view = Registry(role)
        assert view.plugins == registry._fixed_list(role)
        assert tuple(p.id.value for p in view.plugins) == plugins.PACKAGE_NAMES
        assert plugins.declarations(role) is plugins.declarations(role)


@pytest.mark.parametrize("api", [2, True, 1.0])
def test_foreign_api_is_rejected_at_startup(package, api):
    foreign = replace(PLUGIN)
    object.__setattr__(foreign, "api", api)
    package(foreign)
    with pytest.raises(ValueError, match="API"):
        Registry(Role.HELPER)


@pytest.mark.parametrize(("family", "other"), [
    (Family.FORTINET, replace(OS, name="second", aliases=())),
    (Family.CISCO, replace(OS, aliases=())),
    (Family.CISCO, replace(OS, name="main", aliases=())),
    (Family.CISCO, replace(OS, name="second", aliases=("primary",))),
    (Family.CISCO, replace(OS, name="second", aliases=("MAIN",))),
    (Family.CISCO, replace(OS, name="second", aliases=("two", "two"))),
])
def test_family_name_and_alias_collisions_are_atomic(package, family, other):
    package(PLUGIN, PluginV1(family, "1", "Other", (other,)))
    with pytest.raises(ValueError):
        Registry(Role.HELPER)
    package(PLUGIN)
    assert Registry(Role.HELPER).select(READ) is BASE


@pytest.mark.parametrize("controller", ["missing", "main", "PRIMARY", "secondary", "primary"])
def test_controller_requires_an_acyclic_chain_of_canonical_names(package, controller):
    child = replace(OS, name="secondary", aliases=(), controller_os=OS.name)
    package(replace(PLUGIN, systems=(child, OS)))
    original = Registry(READ.role)
    assert original.systems[child.name].controller_os == OS.name
    broken = replace(child, controller_os=controller)
    parent = replace(OS, controller_os=child.name) if controller == OS.name else OS
    package(replace(PLUGIN, systems=(broken, parent)))
    candidate = Registry.__new__(Registry)
    with pytest.raises(ValueError, match="controller"):
        candidate.__init__(READ.role)
    for field in ("plugins", "systems", "aliases", "operations"):
        assert not hasattr(candidate, field)
    assert original.select(READ) is BASE
    package(PLUGIN)
    assert Registry(READ.role).systems == {OS.name: OS}


@pytest.mark.parametrize("field", ["helper", "auditor", "admin", "name"])
def test_fixed_list_checks_all_manifest_keys_by_os(monkeypatch, field):
    monkeypatch.delitem(vars(registry), "PLUGINS", raising=False)
    role = Role.HELPER
    declarations = plugins.declarations(role)
    plugin = next(p for p in declarations if p.id is Family.ARISTA)
    system, = plugin.systems
    if field == "name":
        bad = replace(system, name="unknown")
    else:
        bad = replace(system, role_keys=replace(system.role_keys, **{field: "linux"}))
    changed = replace(plugin, systems=(bad,), identities=())
    with monkeypatch.context() as patch:
        patch.setitem(plugins._ROLES, role, tuple(changed if p is plugin else p for p in declarations))
        with pytest.raises(ValueError, match="manifest"):
            Registry(role)
    view = Registry(role)
    assert view.systems[system.name] == system
    assert view.systems["fortiswitch"].controller_os == "fortios"
    assert view.systems["juniper_junos"].role_keys.auditor == view.systems["juniper_junos_els"].role_keys.auditor


def test_manifest_also_checks_cisco_declarations(monkeypatch):
    monkeypatch.delitem(vars(registry), "PLUGINS", raising=False)
    role = Role.AUDITOR
    fixed = tuple(p for p in plugins.declarations(role) if p.id is not Family.CISCO)
    rule = Capability(role, CapabilityKind.RULE, "check", handler=echo)
    plugin = cs.declaration(role)
    systems = tuple(replace(system, capabilities=(*(cap for cap in system.capabilities if cap.role is not role), rule))
                    for system in plugin.systems)
    plugin = replace(plugin, systems=systems)
    monkeypatch.setitem(plugins._ROLES, role, (*fixed, plugin))
    view = Registry(role)
    for name in ("cisco_ios", "cisco_xe"):
        assert view.select(Operation(role, name, "check")).handler is echo
    first, *others = plugin.systems
    bad = replace(first, role_keys=replace(first.role_keys, auditor="cisco-nxos"))
    monkeypatch.setitem(plugins._ROLES, role, (*fixed, replace(plugin, systems=(bad, *others))))
    with pytest.raises(ValueError, match="manifest"):
        Registry(role)


class OpaqueHandler:
    __signature__ = False

    def __call__(self, resources, request):
        raise AssertionError("registration must not invoke a handler")


@pytest.mark.parametrize("handler", [lambda: None, lambda r, q, extra: None, lambda r, *, q: None, OpaqueHandler()])
@pytest.mark.parametrize("source", ["native", "inactive", "binding"])
def test_handler_must_accept_two_positional_arguments(package, handler, source):
    if source == "binding":
        system = replace(OS, capabilities=(replace(BASE, handler=None),))
        package(unbound_plugin(system))
        bindings = {(READ, "default"): handler}
    else:
        package(capabilities(replace(BASE, handler=handler)))
        bindings = {}
    with pytest.raises(ValueError, match="handler"):
        Registry(Role.ADMIN if source == "inactive" else READ.role, bindings)


def test_bound_method_and_partial_are_valid_handlers(package):
    class Service:
        def call(self, resources, request, /):
            return echo(resources, request)

    def wrapped(function, resources, request):
        return function(resources, request)

    for handler in (Service().call, partial(wrapped, echo)):
        package(capabilities(replace(BASE, handler=handler)))
        with Registry(READ.role).pin(READ, nullcontext(PluginResources("edge"))) as invoke:
            assert invoke("status") == ("edge", None, "status")


@pytest.mark.parametrize("items", [
    (BASE, BASE),
    (BASE, replace(BASE, kind=CapabilityKind.PARSER, variant=Variant("default", model="M"))),
    (replace(BASE, slots=("port", "port")),),
])
def test_duplicate_variant_name_or_slot_is_invalid_even_for_inactive_role(package, items):
    package(capabilities(*items))
    with pytest.raises(ValueError):
        Registry(Role.AUDITOR)


@pytest.mark.parametrize("variant", [Variant(), Variant("special", model="M", version="2", build="01")])
def test_different_names_cannot_share_the_same_restrictions(package, variant):
    package(capabilities(replace(BASE, variant=variant),
                         replace(BASE, variant=replace(variant, name="other"))))
    with pytest.raises(ValueError, match="duplicate variant"):
        Registry(READ.role)


@pytest.mark.parametrize("field", ["model", "version", "build"])
def test_each_restriction_distinguishes_variants(package, field):
    first = Variant("special", model="M", version="2", build="01")
    other = replace(first, name="other", **{field: "different"})
    package(capabilities(replace(BASE, variant=first), replace(BASE, variant=other)))
    view = Registry(READ.role)
    assert view.select(READ, model=other.model, version=other.version, build=other.build).variant == other


def test_preserves_order_and_freezes_views(package):
    special = replace(BASE, variant=Variant("special", version="2"))
    other = replace(BASE, operation="before")
    second = replace(OS, name="another", aliases=("alt",), capabilities=(other, BASE, special))
    last = replace(OS, name="last", aliases=())
    plugins = (replace(PLUGIN, systems=(OS, second)), PluginV1(Family.CISCO, "1", "Other", (last,)))
    package(*plugins)
    view = Registry(Role.HELPER)
    assert view.plugins == plugins
    assert tuple(view.systems) == ("primary", "another", "last")
    assert tuple(view.aliases.items()) == (("main", "primary"), ("first", "primary"), ("alt", "another"))
    key = replace(READ, os="another")
    assert tuple(view.operations) == (READ, replace(key, name="before"), key, replace(READ, os="last"))
    assert view.operations[key] == (BASE, special)
    assert view.operations[key][0].slots == ("port", "vlan")
    with pytest.raises(FrozenInstanceError):
        view.plugins = ()
    for mapping in (view.systems, view.aliases, view.operations):
        with pytest.raises(TypeError):
            mapping["new"] = ()
    package()
    assert view.select(READ) is BASE


def test_bindings_are_exact_complete_and_copied_at_startup(package):
    unbound = replace(BASE, handler=None)
    other = replace(unbound, variant=Variant("special", model="M"))
    system = replace(OS, capabilities=(unbound, other))
    package(unbound_plugin(system))
    bindings = {(READ, "default"): echo}
    with pytest.raises(ValueError):
        Registry(READ.role, bindings)
    with pytest.raises((TypeError, ValueError)):
        Registry(READ.role, {**bindings, (READ, "special"): None})
    bindings[READ, "special"] = echo
    with pytest.raises(ValueError):
        Registry(READ.role, {**bindings, (replace(READ, os="main"), "default"): echo})
    view = Registry(READ.role, bindings)
    bindings.clear()
    assert view.select(READ, model="M").handler is echo
    assert unbound.handler is None


def test_role_key_requires_a_declared_capability(package):
    incomplete = replace(OS, role_keys=RoleKeys(helper="catalog", admin="profile"))
    package(replace(PLUGIN, systems=(incomplete,)))
    with pytest.raises(ValueError):
        Registry(Role.ADMIN)


def test_fixed_handler_cannot_be_replaced(package):
    package(PLUGIN)
    with pytest.raises(ValueError):
        Registry(READ.role, {(READ, "default"): echo})


def test_shared_auditor_catalog_does_not_grant_admin_profile(package):
    rule = Capability(Role.AUDITOR, CapabilityKind.RULE, "inspect", handler=echo)
    profile = Capability(Role.ADMIN, CapabilityKind.PROFILE, "inspect", handler=echo)
    junos = OperatingSystem("juniper_junos", RoleKeys(auditor="shared", admin="junos"), (rule, profile))
    els = OperatingSystem("juniper_junos_els", RoleKeys(auditor="shared"), (rule,))
    package(PluginV1(Family.JUNIPER, "1", "Example", (junos, els)))
    admin = Operation(Role.ADMIN, junos.name, "inspect")
    auditor = replace(admin, role=Role.AUDITOR)
    check_els = replace(auditor, os=els.name)
    audit = Registry(Role.AUDITOR)
    assert audit.select(check_els).kind is CapabilityKind.RULE
    write = Registry(Role.ADMIN)
    assert write.select(admin).kind is CapabilityKind.PROFILE
    for op in (replace(admin, os=els.name), replace(admin, os="shared"), auditor):
        with pytest.raises(MissingOperation) as error:
            write.select(op)
        assert error.value.operation == op
    with pytest.raises(ValueError):
        Registry(Role.ADMIN, {(replace(admin, os=els.name), "default"): echo})


def test_restrictions_are_exact_and_take_precedence_over_general_case(package):
    special = replace(BASE, variant=Variant("special", model="M", version="2.1", build="0012"))
    package(capabilities(BASE, special))
    view = Registry(READ.role)
    assert view.select(READ, model="M", version="2.1", build="0012") is special
    for model, version, build in (("m", "2.1", "0012"), ("M", "2", "0012"), ("M", "2.1", "12"),
                                  ("M", "2.1", None)):
        assert view.select(READ, model=model, version=version, build=build) is BASE


def test_no_implicit_alias_or_first_match(package):
    model = replace(BASE, variant=Variant("model", model="M"))
    version = replace(BASE, variant=Variant("version", version="2"))
    package(capabilities(model, version))
    view = Registry(READ.role)
    for op in (READ, replace(READ, name="unknown"), replace(READ, os="main")):
        with pytest.raises(MissingOperation) as error:
            view.select(op, model="M" if op != READ else None)
        assert error.value.operation == op
    with pytest.raises(AmbiguousOperation) as error:
        view.select(READ, model="M", version="2")
    assert error.value.operation == READ


def test_pin_keeps_variant_target_and_session_until_exit(package):
    special = replace(BASE, variant=Variant("model", model="M"), handler=lambda r, q: ("M", echo(r, q)))
    package(capabilities(BASE, special))
    view = Registry(READ.role)
    left, right = PluginResources("left", session=object()), PluginResources("right", session=object())
    with view.pin(READ, nullcontext(left), model="M") as first:
        with view.pin(READ, nullcontext(right)) as second:
            assert first(1) == ("M", ("left", left.session, 1))
            assert second(2) == ("right", right.session, 2)
        assert first(3) == ("M", ("left", left.session, 3))
    with pytest.raises(RuntimeError):
        first(4)


@pytest.mark.parametrize("failure", ["selection", "handler", "caller", None])
def test_host_cleanup_once_even_after_error(package, failure):
    events = []

    @contextmanager
    def acquire():
        events.append("open")
        try:
            yield PluginResources("target", session=object())
        finally:
            events.append("close")

    def handle(resources, request):
        events.append(request)
        if failure == "handler":
            raise ArithmeticError
        return request

    package(capabilities(replace(BASE, handler=handle)))
    view = Registry(READ.role)
    op = replace(READ, name="missing") if failure == "selection" else READ
    errors = {"selection": MissingOperation, "handler": ArithmeticError, "caller": OSError}
    with pytest.raises(errors[failure]) if failure else nullcontext():
        with view.pin(op, acquire()) as invoke:
            assert invoke("call") == "call"
            if failure == "caller":
                raise OSError
    assert events == (["open", "close"] if failure == "selection" else ["open", "call", "close"])


def test_diff_platforms_keep_only_canonical_names():
    from netops_core.plugins.ft.disclosure import config_store
    from netops_core.plugins.ft.read import config_read

    assert config_store.LINE_DIFF_PLATFORMS == {"fortios", "fortiadc"}
    assert config_store.LINE_DIFF_PLATFORMS == frozenset(config_read.DIFF_PLATFORMS.values())
    assert config_read.baseline_platform("fortinet") == "fortios"
    assert "fortinet" not in config_store.LINE_DIFF_PLATFORMS


def test_native_fortinet_is_registered_once():
    for role in Role:
        view = Registry(role)
        assert [p.id for p in view.plugins].count(Family.FORTINET) == 1
        assert view.systems["fortios"].role_keys == RoleKeys("fortinet", "fortios", "fortios")
        assert view.operations


def _free_names(node):
    """Names read by a top-level definition that it does not bind itself.

    Reads cover the body, default values, decorators and class bases. Parameters and every name stored, imported or
    defined inside the definition (nested scopes included) count as local; the definition's own name is not free,
    because in each module it is bound to that definition itself.
    """
    import ast

    read, bound = set(), {node.name}
    for item in ast.walk(node):
        if isinstance(item, ast.Name):
            (read if isinstance(item.ctx, ast.Load) else bound).add(item.id)
        elif isinstance(item, ast.arg):
            bound.add(item.arg)
        elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and item is not node:
            bound.add(item.name)
        elif isinstance(item, ast.alias):
            bound.add((item.asname or item.name).split(".")[0])
        elif isinstance(item, ast.ExceptHandler) and item.name:
            bound.add(item.name)
    return read - bound


def _definition_owners(root, package):
    """Split top-level class/function definitions with the same ``ast.dump`` into duplicates and distinct ones.

    Two definitions with the same AST are a duplicate only when every free name (``_free_names``) is bound to the
    same object (``is``) in the imported modules of both; a builtin counts as the same binding in both. Definitions
    without free names are compared by their AST alone. Returns ``(duplicates, distinct)``: ``duplicates`` lists
    ``(name, owner, copy)`` and ``distinct`` lists ``(name, first, second, names bound differently)``.
    """
    import ast
    import builtins
    import importlib

    missing = object()
    groups = {}
    for path in sorted(root.rglob("*.py")):
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                groups.setdefault(ast.dump(node), []).append((path, node))

    def module(path):
        parts = path.relative_to(root).with_suffix("").parts
        parts = parts[:-1] if parts[-1] == "__init__" else parts
        return importlib.import_module(".".join((package,) + parts))

    def binding(found, name):
        return getattr(found, name, getattr(builtins, name, missing))

    duplicates, distinct = [], []
    for definitions in groups.values():
        owners = []
        for path, node in definitions:
            names = sorted(_free_names(node))
            found = module(path) if names and len(definitions) > 1 else None
            for owner_path, owner in owners:
                differ = [name for name in names if binding(owner, name) is not binding(found, name)]
                if not differ:
                    duplicates.append((node.name, str(owner_path.relative_to(root)), str(path.relative_to(root))))
                    break
                distinct.append((node.name, str(owner_path.relative_to(root)), str(path.relative_to(root)), differ))
            else:
                owners.append((path, found))
    return duplicates, distinct


def test_shared_audit_handler_passes_only_the_requested_argument():
    from netops_core.api import RuleRequest
    from netops_core.plugins.ar.audit import bindings as arista
    from netops_core.plugins.cs.audit import bindings as cisco
    from netops_core.rules import Check

    assert arista._rule is cisco._rule
    tree, argument = object(), object()
    request = RuleRequest(tree, argument)
    check = Check("probe", lambda *args: args)
    assert arista._rule(check, None, request) == (tree,)
    for contextual in (replace(check, contextual=True), replace(check, audit_context=True)):
        assert cisco._rule(contextual, None, request) == (tree, argument)
    with pytest.raises(TypeError, match="^invalid Auditor rule request$"):
        cisco._rule(check, None, None)


def test_shared_trunk_addition_preserves_the_early_return():
    from netops_core.plugins.ar.adapter import acli as eos
    from netops_core.plugins.cs.adapter import acli as cisco

    check = eos.changeset_model__check_trunk_addition
    assert check is cisco.changeset_model__check_trunk_addition
    seen = []

    def numbers(value):
        seen.append(value)
        return {int(value)} if value.isdecimal() else set()

    assert check(["7"], {"mode": "trunk"}, {}, vlan_numbers=numbers, unrelated=set.isdisjoint) is None
    assert seen == ["all"]
    assert check(["7"], {"allowed-vlans": "7"}, {"allowed-vlans": "5"},
                 vlan_numbers=numbers, unrelated=set.isdisjoint) == ({7}, {7}, {5}, True)
    assert seen == ["all", "7", "5"]


def test_shared_plan_checks_preserve_refusals():
    from netops_core.api import Rejected, VALUE_INVALID
    from netops_core.plugins.ar.adapter import exec_eos
    from netops_core.plugins.ar.plan import eos
    from netops_core.plugins.cs.adapter import exec_nxos
    from netops_core.plugins.cs.plan import ios, nxos

    assert exec_eos._refuse_clear is exec_nxos._refuse_clear
    with pytest.raises(Rejected) as clear:
        exec_nxos._refuse_clear("uplink")
    assert clear.value.reasons == ["the selected clear scope includes a protected object: uplink"]
    assert clear.value.reason_codes == ["clear_protected_target"]
    assert eos._text is ios._text is nxos._text
    assert eos.CONTROL.pattern == ios.CONTROL.pattern == nxos.CONTROL.pattern == r"[\x00-\x1f\x7f]"
    assert ios._text("a b") == "a b"
    for value in (" a", "a ", "a\x00b", "a\x1fb", "a\x7fb"):
        with pytest.raises(Rejected) as invalid:
            ios._text(value)
        assert invalid.value.reasons == ["the value cannot be written safely"]
        assert invalid.value.reason_codes == [VALUE_INVALID]
    assert eos.unreadable is ios.unreadable is nxos.unreadable
    error = eos.unreadable("port")
    assert type(error) is Rejected
    assert error.reasons == ["the port is not recognised"]
    assert error.reason_codes == ["port_usage_unreadable"]


def test_shared_query_handler_returns_only_the_requested_contract():
    from netops_core.api import Slots
    from netops_core.plugins.ar.read import bindings as arista
    from netops_core.plugins.cs.read import bindings as cisco
    from netops_core.read.query import Query, Slot

    assert arista._query is cisco._query
    entry = Query("show", {"port": Slot("ports", "interface")}, "probe", optional_slots={"port"})
    assert arista._query(entry, None, None) is entry
    assert cisco._query(entry, None, Slots()) == {
        "port": {"inventory": "ports", "kind": "interface", "optional": True}}
    with pytest.raises(TypeError, match="^invalid Helper query request$"):
        cisco._query(entry, None, object())


def test_cisco_parsers_follow_table_registration(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from netops_core.plugins.cs.read import cisco_monitoring, cisco_multicast, cisco_system_state, ios_ports

    monkeypatch.setattr(ios_ports, "_tables", None, raising=False)
    parsers = (cisco_monitoring.span_sessions, cisco_multicast.eigrp_neighbors, cisco_system_state.boot)
    for _ in range(2):
        tables = SimpleNamespace(FIELDS={}, BINDINGS={key: {} for key in ios_ports.PROFILES},
                                 QUERY_PARSERS={}, PROFILE_OPTIONAL_FIELDS={}, scan=Mock(return_value=([], [])))
        ios_ports.register(tables)
        for parse in parsers:
            parse("table", "")
        assert tables.scan.call_count == len(parsers)


def test_core_definitions_have_one_owner():
    """A top-level class/function of the Core package has one owner.

    A duplicate is a pair of definitions with the same complete ``ast.dump`` (private helpers included) whose free
    names - names read in the body, default values, decorators or class bases that are neither parameters nor
    local - are bound to the same objects (``is``) in the imported modules of both definitions; builtins count as
    the same binding. Definitions without free names are compared by AST alone. The same AST reading module
    globals with other values (for example a module-specific reason code) behaves differently and is not a copy.
    """
    duplicates, _ = _definition_owners(Path(registry.__file__).parent, registry.__package__)
    # Released definitions across Core, Admin and Helper, now visible in the same scan.
    # Each group has one pair per copy after the first path.
    released = {
        ("persist", "plan_state.py", "plugins/ju/adapter/exec_junos.py"),
        ("_sha", "plugins/ar/adapter/eos_save.py", "plugins/cs/adapter/ios_save.py"),
        ("_refuse_clear", "plan_state.py", "plugins/ju/adapter/exec_junos.py"),
        ("_refuse_clear", "plan_state.py", "plugins/xt/adapter/exec_exos.py"),
        ("ports", "plugins/ar/adapter/exec_eos.py", "plugins/cs/adapter/exec_ios.py"),
        ("ports", "plugins/ar/adapter/exec_eos.py", "plugins/cs/adapter/exec_nxos.py"),
        ("ports", "plugins/ar/adapter/exec_eos.py", "plugins/ft/adapter/exec_fortios.py"),
        ("ports", "plugins/ar/adapter/exec_eos.py", "plugins/ju/adapter/exec_junos.py"),
        ("Block", "plugins/ar/plan/eos.py", "plugins/cs/plan/ios.py"),
        ("Block", "plugins/ar/plan/eos.py", "plugins/cs/plan/nxos.py"),
        ("_once", "plugins/ar/plan/eos.py", "plugins/cs/plan/ios.py"),
        ("_once", "plugins/ar/plan/eos.py", "plugins/cs/plan/nxos.py"),
        ("_vlan_list", "plugins/ar/plan/eos.py", "plugins/cs/plan/nxos.py"),
        ("_Entry", "plugins/ar/plan/eos_access_profiles.py", "plugins/ar/plan/eos_management_profiles.py"),
        ("_Entry", "plugins/ar/plan/eos_access_profiles.py", "plugins/cs/plan/ios_acl.py"),
        ("address", "plugins/ar/plan/eos_management_profiles.py", "plugins/ar/plan/eos_services.py"),
        ("key_parts", "plugins/ar/plan/eos_management_profiles.py", "plugins/ar/plan/eos_services.py"),
        ("_utf8_size", "plugins/ar/read/config_arista_eos_adapter.py", "plugins/cs/identity/nxos_config.py"),
        ("_utf8_size", "plugins/ar/read/config_arista_eos_adapter.py", "plugins/cs/read/config_cisco_ios_adapter.py"),
        ("_utf8_size", "plugins/ar/read/config_arista_eos_adapter.py", "plugins/cs/read/config_cisco_xe_adapter.py"),
        ("_utf8_size", "plugins/ar/read/config_arista_eos_adapter.py", "plugins/ju/read/config_junos_adapter.py"),
        ("_interface_slot", "plugins/ar/read/query_catalog/arista.py", "plugins/ju/read/query_catalog/junos.py"),
        ("affected", "plugins/cs/adapter/cisco_maintenance.py", "plugins/cs/plan/cisco_bfd_profiles.py"),
        ("affected", "plugins/cs/adapter/cisco_maintenance.py", "plugins/cs/plan/cisco_qos_profiles.py"),
        ("affected", "plugins/cs/adapter/cisco_maintenance.py", "plugins/cs/plan/cisco_vrf_profiles.py"),
        ("affected", "plugins/cs/adapter/cisco_maintenance.py", "plugins/cs/plan/ios_ap_profile.py"),
        ("affected", "plugins/cs/adapter/cisco_maintenance.py", "plugins/cs/plan/iosxe_wlc_profiles.py"),
        ("refuse", "plugins/cs/plan/cisco_management_auth.py", "plugins/cs/plan/cisco_snmp_profile.py"),
        ("Entry", "plugins/cs/plan/ios.py", "plugins/cs/plan/nxos.py"),
        ("Entry", "plugins/cs/plan/ios.py", "plugins/ft/plan/fortiadc_plan.py"),
        ("Entry", "plugins/cs/plan/ios.py", "plugins/ju/plan/junos.py"),
        ("_is_header", "plugins/cs/read/config_cisco_ios_adapter.py", "plugins/cs/read/config_cisco_xe_adapter.py"),
        ("_text", "plugins/cs/read/config_cisco_ios_adapter.py", "plugins/cs/read/config_cisco_xe_adapter.py"),
        ("Result", "plugins/ju/audit/checks_juniper_junos.py", "plugins/lx/audit/checks_linux.py"),
    }
    # Reviewed plugin bindings introduced by the move. Each pair is tied to its exact
    # owners and implementation; a new binding or a changed pair needs another review.
    bindings = {
        ("_disclose", "plugins/ar/__init__.py", "plugins/ju/__init__.py"),
        ("bind_routing", "plugins/ar/read/hdiag.py", "plugins/ju/read/hdiag.py"),
        ("_config_read", "plugins/ar/read/hpage.py", "plugins/ju/read/hpage.py"),
    }
    assert sorted(duplicates) == sorted(released | bindings)
    _check_plugin_bindings(bindings)


def _check_plugin_bindings(bindings):
    import ast

    expected = ast.parse("""
def _disclose(role, os, resources, request):
    from . import bindings
    disclosure = next(iter(bindings.capabilities(role, os)))
    return disclosure.handler(resources, request)

def bind_routing(load_tables):
    global _routing_tables
    _routing_tables = load_tables

def _config_read(platform, family_rule):
    return family_rule(platform, 'CLI_CONFIG_READ', False)
""")
    bodies = {node.name: ast.dump(node) for node in expected.body}
    for name, first, second in bindings:
        for relative in (first, second):
            tree = ast.parse((Path(registry.__file__).parent / relative).read_text(encoding="utf-8"))
            assert [ast.dump(node) for node in tree.body if getattr(node, "name", None) == name] == [bodies[name]]


def test_definition_owner_compares_ast_and_free_name_bindings(tmp_path, monkeypatch):
    import sys

    package = "owner_probe_%s" % tmp_path.name.replace("-", "_")
    (tmp_path / package).mkdir()
    (tmp_path / package / "__init__.py").write_text("")
    shared = (
        "from os import sep\n"
        "def joined(left, right):\n    return left + sep + right\n"
        "def code(message, value=CODE):\n    return value, message\n"
        "def pure(value):\n    return value\n"
    )
    (tmp_path / package / "first.py").write_text("CODE = 'first_scope'\n" + shared)
    (tmp_path / package / "second.py").write_text("CODE = 'second_scope'\n" + shared)
    monkeypatch.syspath_prepend(str(tmp_path))
    try:
        duplicates, distinct = _definition_owners(tmp_path / package, package)
    finally:
        for name in [name for name in sys.modules if name == package or name.startswith(package + ".")]:
            del sys.modules[name]
    # (a) same AST and same bindings, (c) same AST without free names: reported
    assert sorted(duplicates) == [("joined", "first.py", "second.py"), ("pure", "first.py", "second.py")]
    # (b) same AST, a module global with another value: not reported
    assert distinct == [("code", "first.py", "second.py", ["CODE"])]


def native(role, os, name, request=None, *, services=None, session=None):
    operation = Operation(role, os, name)
    resources = PluginResources("edge", session=session, services=services)
    with Registry(role).pin(operation, nullcontext(resources)) as invoke:
        return invoke(request)


def test_native_catalogues_and_explicit_handlers_are_exhaustive():
    import importlib
    from collections import Counter
    from netops_core.plugins import ft
    from netops_core.plugins.ft.read.query_catalog import fortiadc, fortinet

    plugin, = [plugin for plugin in registry.PLUGINS if plugin.id == Family.FORTINET]
    systems = {system.name: system for system in plugin.systems}
    assert list(systems) == ["fortios", "fortiadc", "fortiswitch"]
    assert systems["fortiswitch"].controller_os == "fortios"
    assert systems["fortiswitch"].role_keys == RoleKeys(auditor="fortiswitch")
    assert systems["fortios"].aliases == ("fortinet",)
    caps = [cap for system in plugin.systems for cap in system.capabilities]
    assert {cap.kind for cap in caps} == set(CapabilityKind)
    for system in plugin.systems:
        assert len({(c.role, c.operation) for c in system.capabilities}) == len(system.capabilities)
    declared = []
    root = Path(ft.__file__).parent
    for path in sorted(root.rglob("*.py")):
        if path.name == "__init__.py":
            continue
        module = importlib.import_module(ft.__name__ + "." + ".".join(path.relative_to(root).with_suffix("").parts))
        if hasattr(module, "CAPABILITY"):
            declared.append(module.CAPABILITY)
        declared.extend(getattr(module, "CAPABILITIES", ()))
    assert declared and len(set(map(id, declared))) == len(declared)
    counts = Counter(map(id, caps))
    assert all(counts[id(item)] == 1 for item in declared)
    for os, catalogue in (("fortios", fortinet.QUERIES), ("fortiadc", fortiadc.QUERIES)):
        view = Registry(Role.HELPER)
        for name, query in catalogue.items():
            cap = view.select(Operation(Role.HELPER, os, name))
            assert cap.kind is CapabilityKind.QUERY and cap.slots == tuple(query.slots)
            assert cap.handler(PluginResources("edge"), None) is query


def test_native_rule_catalogues_and_disclosure():
    from netops_core.disclosure_strict import markers, projection
    from netops_core.plugins.ft.disclosure.forti import FortiGrammar
    from netops_core.plugins.ft.audit import checks_fortios
    from netops_core.plugins.ft.disclosure import forti, log_fortios

    for os, size in (("fortios", len(checks_fortios.checks())), ("fortiadc", 9), ("fortiswitch", 27)):
        engine = native(Role.AUDITOR, os, "rule_engine")
        assert len(engine.checks) == size
        if os == "fortios":
            assert engine.catalogs[os].scope_markers == checks_fortios.SCOPE_MARKERS
        rules = engine.load_catalog(os)
        view = Registry(Role.AUDITOR)
        assert [op.name for op, (cap,) in view.operations.items()
                if op.os == os and cap.kind is CapabilityKind.RULE and op.name != "rule_engine"] == [
                    rule.id for rule in rules]
        assert all(rule.check in engine.checks for rule in rules)
    for grammar in forti.GRAMMARS:
        assert isinstance(grammar, FortiGrammar)
        assert native(Role.HELPER, grammar.platform, "grammar") is grammar
        assert grammar in projection.default_grammars()
    assert native(Role.HELPER, "fortios", "log_grammar") is log_fortios.GRAMMAR
    assert log_fortios.GRAMMAR in projection.default_grammars()
    assert native(Role.ADMIN, "fortios", "markers") is markers.REGISTRY


def test_native_profiles_and_hooks_match_the_shipped_resources():
    import json
    from importlib.resources import files
    from netops_admin.profiles import parse_profile
    from netops_core.plugins.ft.plan import fortios_tables

    view = Registry(Role.ADMIN)
    profiles = {}
    for path in (files("netops_core.plugins.ft.plan") / "profiles").iterdir():
        if not path.name.endswith(".json"):
            continue
        expected = json.loads(path.read_bytes())
        key = expected["platform"], expected["table"]
        assert key not in profiles
        cap = view.select(Operation(Role.ADMIN, key[0], "profile:" + key[1]))
        assert cap.kind is CapabilityKind.PROFILE
        document = cap.handler(PluginResources("edge"), None)
        assert document == expected
        profiles[key] = parse_profile(document)
        fortios_tables.check_profile(profiles[key])
    fortinet = {system.name for plugin in view.plugins if plugin.id is Family.FORTINET for system in plugin.systems}
    assert len(profiles) == 54 == sum(
        cap.kind is CapabilityKind.PROFILE for op, (cap,) in view.operations.items() if op.os in fortinet
    )
    assert len(set(fortios_tables.MODULES)) == len(fortios_tables.MODULES) == 11
    hooks = native(Role.ADMIN, "fortios", "tables.registry", {})
    assert set(hooks) == fortios_tables.PLANNED_TABLES | {"system admin"}
    assert hooks.keys() - {name for platform, name in profiles if platform == "fortios"} == {
        "system ntp", "system ntp/ntpserver", "system sdwan"}
    native(Role.ADMIN, "fortios", "tables.check_secret_profiles", {"profiles": profiles})


def test_extender_history_contains_only_closed_serials():
    def read(output, refused=False):
        return native(Role.HELPER, "fortios", "extender_list", dict(output=output, refused=refused))

    serial = "FXE11FTQ00000001"
    text = ('config extension-controller extender\nedit "example"\nset id ' + serial +
            '\nset login-password ENC synthetic\nnext\nend\n')
    assert read("") == dict(serials=[], status="ok", complete=True)
    assert read(text) == dict(serials=[serial], status="ok", complete=True)
    assert read(text.split("next")[0]) == dict(serials=[], status="incomplete", complete=False)
    assert read(text.replace(serial, "invalid")) == read(text, refused=True) == dict(
        serials=[], status="incomplete", complete=False)
    for name in ("extender_modem_status", "extender_firmware"):
        result = native(Role.HELPER, "fortios", name,
                        dict(serial=serial, output="no session created", refused=True))
        assert not result["complete"] and result["refusal_hint"]
        with pytest.raises(ValueError):
            native(Role.HELPER, "fortios", name, dict(serial="invalid", output=""))


def test_native_identity_and_managed_targets():
    from netops_core.plugins.ft.identity import fortios, fortiadc_https

    for role in Role:
        assert native(role, "fortios", "fortios.parse", "config system global\nend\n").section("system global")
        assert native(role, "fortios", "CONFIG_HEADER") is fortios.CONFIG_HEADER
        assert native(role, "fortios", "SWITCH_PORT_HEADER") is fortios.SWITCH_PORT_HEADER
        with pytest.raises(fortiadc_https.RequestError):
            native(role, "fortiadc", "https.management", dict(address="example.invalid", port=443, pin=None))
    with pytest.raises(MissingOperation):
        native(Role.ADMIN, "fortiswitch", "execution")
    with pytest.raises(MissingOperation):
        native(Role.HELPER, "fortiextender", "extender_list")


def requested_layers(tree):
    """The layer names that a module passes to registry.layer or family_layer: written in the call, or a string of the
    table or the constant of the module that the call names. A text elsewhere in the module requests nothing."""
    import ast

    def strings(node):
        return {n.value for n in ast.walk(node)
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and "." in n.value}

    tables = {target.id: strings(node.value) for node in tree.body if isinstance(node, ast.Assign)
              for target in node.targets if isinstance(target, ast.Name)}
    found = set()
    for node in ast.walk(tree):
        if (not isinstance(node, ast.Call) or len(node.args) < 2
                or getattr(node.func, "attr", getattr(node.func, "id", "")) not in ("layer", "family_layer")):
            continue
        found |= strings(node.args[1])
        for name in (n.id for n in ast.walk(node.args[1]) if isinstance(n, ast.Name)):
            found |= tables.get(name, set())
    return found


def test_only_a_layer_request_registers_a_module():
    import ast

    source = 'STEPS = {"fortinet": "read.a"}\nTEXT = "read.b"\nfamily_layer(platform, STEPS[platform])\nlayer(F, "read.c")\n'
    assert requested_layers(ast.parse(source)) == {"read.a", "read.c"}


def _unregistered_handlers(root):
    """An additional module needs an operation, a table, a rule, a layer request or an explicit composite binding."""
    import ast
    from netops_core.plugins import ft
    from netops_core.plugins.ft.plan import fortios_tables

    public = set()
    for path in root.rglob("*.py"):
        if path.name.startswith("_"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("_")
               for n in tree.body):
            public.add(".".join(path.relative_to(root).with_suffix("").parts))

    registered = set()
    for plugin in registry.PLUGINS:
        if plugin.id is not Family.FORTINET:
            continue
        for system in plugin.systems:
            for cap in system.capabilities:
                fn = cap.handler
                if isinstance(fn, partial):
                    fn = fn.args[0]
                registered.add(getattr(fn, "__module__", "").removeprefix(ft.__name__ + "."))
    registered.update("plan." + name for name in fortios_tables.MODULES)
    for os in ("fortios", "fortiadc", "fortiswitch"):
        engine = native(Role.AUDITOR, os, "rule_engine")
        for check in engine.checks.values():
            registered.add(check.function.__module__.removeprefix(ft.__name__ + "."))
    # Endpoints implemented by a composite handler instead of a standalone function.
    indirect = {
        "audit.fortios_rules": (Role.AUDITOR, "fortios", "rule_engine"),
        "adapter.exec_schema_fortios": (Role.ADMIN, "fortios", "execution"),
        "adapter.fortios_cfg_save": (Role.ADMIN, "fortios", "fortios-maintenance"),
        "identity.fortinet_cli": (Role.ADMIN, "fortios", "dialog"),
        "plan.fortiadc": (Role.ADMIN, "fortiadc", "snmp.require_polling_path"),
        "plan.fortiadc_plan": (Role.ADMIN, "fortiadc", "planning"),
        "plan.fortios": (Role.ADMIN, "fortios", "planning"),
        "read.fortiextender": (Role.HELPER, "fortios", "extender_list"),
        "read.fortios_monitoring": (Role.HELPER, "fortios", "monitoring.project"),
        "read.switch_mclag": (Role.HELPER, "fortios", "switch_mclag_icl"),
    }
    for module, (role, os, operation) in indirect.items():
        assert Registry(role).select(Operation(role, os, operation)).handler
        registered.add(module)
    # Layer modules that Core or a role requests from the registry by name (registry.layer, family_layer).
    components = Path(__file__).resolve().parents[2]
    requested = set()
    sources = [components / f"netops-{package}" / "src" / f"netops_{package}"
               for package in ("core", "helper", "auditor", "admin")]
    sources.append(components.parent / "src" / "netops")
    for source in sources:
        for path in source.rglob("*.py"):
            if "plugins" not in path.relative_to(source).parts:
                requested |= requested_layers(ast.parse(path.read_text(encoding="utf-8")))
    for module in (public - registered) & requested:
        assert registry.layer(Family.FORTINET, module).__name__ == f"{ft.__name__}.{module}"
        registered.add(module)
    # The page reader calls the capacity projection inside the pinned DHCP read.
    assert "read.page_fortinet" in requested
    page = registry.layer(Family.FORTINET, "read.page_fortinet")
    capacity = registry.layer(Family.FORTINET, "read.dhcp_capacity")
    assert page.dhcp_capacity is capacity
    assert capacity.__name__ == f"{ft.__name__}.read.dhcp_capacity"
    registered.add("read.dhcp_capacity")
    return public - registered


def test_all_public_handler_modules_contribute_to_the_registry():
    from netops_core.plugins import ft

    missing = _unregistered_handlers(Path(ft.__file__).parent)
    assert not missing, sorted(missing)


def test_unused_public_handler_is_detected(tmp_path):
    (tmp_path / "read").mkdir()
    (tmp_path / "read" / "unused.py").write_text("def project(): pass\n", encoding="utf-8")
    assert _unregistered_handlers(tmp_path) == {"read.unused"}


def test_native_extender_firmware_and_requested_modem():
    from types import SimpleNamespace
    from netops_helper import sanitize

    fixtures = (Path(__file__).resolve().parents[2] / "netops-helper/tests/fixtures/real/fortios"
                / "fortiextender_101f_8.0.1_fortios_8.0.3")
    services = SimpleNamespace(host=SimpleNamespace(sanitize=SimpleNamespace(
        LOG_QUOTED=sanitize._LOG_QUOTED, LOG_VALUE=sanitize._LOG_VALUE, LOG_CLI_VALUE=sanitize._LOG_CLI_VALUE,
        mask_log_values=sanitize._mask_log_values)))
    serial = "FXE11FTQ00000001"
    result = native(Role.HELPER, "fortios", "extender_firmware", dict(
        serial=serial, output=(fixtures / "sys-info-unit1.out").read_text()), services=services)
    assert result["complete"] and result["firmware"]["serial"] == serial
    text = (fixtures / "modem-status-unit1-modem1.out").read_text()
    for requested in ("1", "2"):
        result = native(Role.HELPER, "fortios", "extender_modem_status",
                        dict(serial=serial, output=text, requested=requested), services=services)
        assert result["complete"] == (requested == "1")


def test_controller_identity_and_maintenance_type():
    from types import SimpleNamespace
    from netops_core.plugins.ft.adapter import fortiadc_maintenance

    shell = SimpleNamespace(_platform="fortinet", _last_prompt=b"controller (root) # ")
    assert native(Role.AUDITOR, "fortiswitch", "has_hostname", b"controller", session=shell)
    assert not native(Role.AUDITOR, "fortiswitch", "has_hostname", b"switch", session=shell)
    device = SimpleNamespace(name="edge", protected_device=False, fortiadc_maintenance={"enabled": True})
    request = SimpleNamespace(table="reboot", key="edge", endpoint_impact="edge", changes={})
    target = native(Role.ADMIN, "fortiadc", "fortiadc_maintenance.target", dict(request=request, device=device))
    assert type(target) is fortiadc_maintenance.MaintenanceAction


def test_snapshot_validation_cannot_be_replaced_by_a_request():
    request = dict(profile="fortios", hidden=[], include_defaults=False, metadata=None)
    assert native(Role.HELPER, "fortios", "config_store.check_store", request) == ()
    with pytest.raises(TypeError):
        native(Role.HELPER, "fortios", "config_store.check_store", dict(request, capture_metadata=lambda _: ()))


def test_fortinet_grammar_scope_and_certificate_client():
    from netops_core.plugins.ft.disclosure import forti
    from netops_core.plugins.ft.identity import fortiadc_https as adc

    assert forti.REGISTRY.families == {"fortios": "forti", "fortiadc": "forti"}
    assert adc.Management.__module__ == adc.__name__
    assert callable(adc.Management.upload_certificate)


def test_health_check_exports():
    from netops_core.plugins.ft.read import health_checks, triage_health

    assert health_checks.CRASH_LOG_QUERY == triage_health.CRASH_LOG_QUERY == "crash_log"
    assert health_checks._NEXT is triage_health._NEXT


def test_transport_classifier_exports():
    from netops_core import transport

    error = TimeoutError()
    assert list(transport._exception_chain(error)) == [error]
    assert transport._typed_cause(error) == "timeout"
    assert transport._TRANSPORT_MARKERS
    assert transport._status("timeout") == "timeout"


@pytest.mark.parametrize("first,second", [
    ("disclosure.strict_projection", "plugins.xt.disclosure.grammar_fabric_engine"),
    ("plugins.xt.disclosure.grammar_fabric_engine", "disclosure.strict_projection"),
])
def test_strict_projection_and_fabric_grammar_import_independently(first, second):
    import subprocess
    import sys

    code = (f"import netops_core.{first} as a, netops_core.{second} as b\n"
            "assert a._no_duplicate_keys is b._no_duplicate_keys")
    subprocess.run([sys.executable, "-B", "-S", "-c", code], check=True,
                   cwd=Path(__file__).resolve().parents[3] / "src",  # netops.__version__
                   env={"PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")})


@pytest.mark.parametrize(("platform", "names"), [
    ("fortios", ("checks_fortios", "fortios_delegated_target_allowed", "schema_checks.SECRET_ATTRIBUTE",
                 "schema_checks.upgrade", "schema_reports.read", "schema_reports.MAX_CATALOG_COVERAGE",
                 "scoped_fortios.views")),
    ("fortiadc", ("checks_fortiadc", "fortiadc_audit", "fortiadc_failure")),
    ("fortiswitch", ("serial",)),
])
def test_native_auditor_operations(platform, names):
    view = Registry(Role.AUDITOR)
    if platform != "fortiswitch":
        names += ("section_header", "fortios_missing_sections", "fortios_unterminated_line")
    for name in (*names, "sarif.merged_device"):
        operation = Operation(Role.AUDITOR, platform, name)
        assert callable(view.select(operation).handler)
    with view.pin(Operation(Role.AUDITOR, platform, "sarif.merged_device"),
                  nullcontext(PluginResources("audit"))) as merge:
        device = {"platform": platform, "snapshot_sha256": "0" * 64}
        assert ("snapshot_sha256" in merge(dict(device=device))) == (platform != "fortiadc")


@pytest.mark.parametrize("os,extra", [
    ("fortios", ("plan.verify", "plan.redaction", "planning.shown_attributes")),
    ("fortiadc", ("plan.maintenance", "plan.ha", "plan.counters", "fortiadc_audit", "fortiadc_failure")),
])
def test_admin_plan_services(os, extra):
    view = Registry(Role.ADMIN)
    for name in ("plan.normalize", "plan.batch", "plan.digest", "plan.secrets", *extra):
        capability = view.select(Operation(Role.ADMIN, os, name))
        assert capability.kind == CapabilityKind.STEP_ADAPTER
