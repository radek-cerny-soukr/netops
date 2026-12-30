"""Cisco package boundaries, permanent registration and host contracts."""

import ast
import importlib
import inspect
import json
import subprocess
import sys
from contextlib import contextmanager
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import get_protocol_members

import pytest

from netops_core import api, host, plugins, registry, tested
from netops_core.api import Family
from netops_core.domain import Role
from netops_core.plugins import cs

ROOT = Path(cs.__file__).parent
SYSTEMS = ("cisco_ios", "cisco_xe", "cisco_nxos")


def test_isolated_import():
    script = """
import importlib
import sys
from netops_core import plugins
from netops_core.api import Family
from netops_core.plugins import cs

assert cs.FAMILY is Family.CISCO
assert cs.LAYERS == ("identity", "read", "disclosure", "audit", "adapter", "plan")
def loaded():
    return {name for name in sys.modules if name.startswith("netops_core.plugins.")}
assert loaded() == {cs.__name__}
layers = (*cs.LAYERS, "read.overview", "read.query_catalog")
for name in layers:
    importlib.import_module(cs.__name__ + "." + name)
assert loaded() == {cs.__name__, *(cs.__name__ + "." + name for name in layers)}
assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_registered_module_inventory():
    tree = ast.parse(inspect.getsource(cs.module))
    names = [node.comparators[0].value for node in ast.walk(tree) if isinstance(node, ast.Compare)]
    imports = [node.names[0].name for node in ast.walk(tree) if isinstance(node, ast.Import)]
    prefix = cs.__name__ + "."
    assert imports == [prefix + name for name in names]
    files = sorted(".".join(path.relative_to(ROOT).with_suffix("").parts)
                   for path in ROOT.rglob("*.py") if path.name != "__init__.py")
    assert len(names) == 135
    assert names == files
    # The complete set of module names from the migration inventory, in lookup order.
    assert sha256(repr(names).encode()).hexdigest() == (
        "c4c42e1263f14ff567c7adce5c7a5dc5be4bf246200ba08be57eec8751e3c2ba")
    for name in ("", "read.unknown", "plan..ios", "netops_core.plugins.ar.plan.eos"):
        with pytest.raises(KeyError) as error:
            cs.module(name)
        assert error.value.args == ((Family.CISCO, name),)
    for name in names:
        module = cs.module(name)
        assert Path(module.__file__) == ROOT.joinpath(*name.split(".")).with_suffix(".py")
        if name != "bindings":
            assert registry.layer(Family.CISCO, name) is module


def test_startup_loads_cisco_only_through_a_requested_layer():
    script = """
import sys
from netops_core import plugins, registry
from netops_core.api import Family

assert "netops_core.plugins.cs" not in sys.modules
from netops_admin import plugin_host as admin
from netops_auditor import plugin_host as auditor
from netops_helper import plugin_host as helper
for service in (helper, auditor, admin):
    view = service.registry()
    assert any(op.os == "cisco_ios" for op in view.operations)
    assert "netops_core.plugins.cs" in sys.modules
    assert [p.id for p in view.plugins].count(Family.CISCO) == 1
assert plugins.PLUGINS and Family.CISCO in registry.native_families()
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.mark.parametrize("bound", [False, True])
def test_layers_load_while_the_family_is_on(monkeypatch, bound):
    if bound:
        monkeypatch.setitem(vars(plugins), "PACKAGES", plugins.PACKAGES)
    else:
        monkeypatch.delitem(vars(plugins), "PACKAGES", raising=False)
    loaded = ModuleType(cs.__name__ + ".plan.ios")
    with monkeypatch.context() as patch:
        patch.setattr(cs, "module", {"plan.ios": loaded}.__getitem__)
        assert registry.layer(Family.CISCO, "plan.ios") is loaded
    for name in ("", "bindings", "unknown.ios", "plan.unknown"):
        with pytest.raises(KeyError) as error:
            registry.layer(Family.CISCO, name)
        assert error.value.args == ((Family.CISCO, name),)
    # A layer lookup leaves the lazy package list as it was.
    assert ("PACKAGES" in vars(plugins)) is bound
    assert registry._package(Family.CISCO) is cs
    for system in SYSTEMS:
        assert all(registry.role_family(system, role) is Family.CISCO for role in Role)
        assert registry.login_patterns(system) is cs.login_patterns()[system]
        assert registry.firmware_records(system) is cs.firmware_records()[system]
        assert registry.lag_members(system) is None
    assert ("PACKAGES" in vars(plugins)) is bound


def test_oneshot_checks_action_kinds_without_loading_cycle_adapters():
    script = """
import sys
from netops_admin import oneshot, profiles
modules = {"netops_core.plugins.ar.adapter.eos_cycle", "netops_core.plugins.ju.adapter.junos_cycle"}
assert modules.isdisjoint(sys.modules)
assert set(profiles.ACTIONS) == set(oneshot.ONESHOT)
assert modules <= sys.modules.keys()
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_profile_systems_keep_release_order_and_follow_the_packages(monkeypatch):
    from netops_admin import plugin_host

    native, bound = registry.profile_systems()
    assert native == ("fortios", "fortiadc")
    assert bound == ("arista_eos", "juniper_junos", *plugin_host.CISCO_SYSTEMS)
    monkeypatch.setattr(plugins, "PACKAGES", (SimpleNamespace(BOUND_PROFILE_SYSTEMS=("demo",)),))
    assert registry.profile_systems() == ((), ("demo",))


def test_registry_is_unchanged():
    from netops_admin import plugin_host as admin
    from netops_auditor import plugin_host as auditor
    from netops_helper import plugin_host as helper

    assert plugins.PACKAGE_NAMES.count("cs") == plugins.PACKAGES.count(cs) == 1
    assert registry.native_families() == set(Family)
    for system in SYSTEMS:
        for role in Role:
            assert registry.role_family(system, role) is Family.CISCO
    rows = sorted((op.role.value, op.os, op.name)
                  for service in (helper, auditor, admin) for op in service.registry().operations)
    assert len(rows) == len(set(rows)) == 3546
    assert sha256(repr(rows).encode()).hexdigest() == "b404eb45e0d6f0e0c98864ecc54103b06cb76a439adc1a883f59b43512320b23"
    approved = json.loads((Path(__file__).parent / "fixtures/approved_queries.json").read_text())
    for query in approved:
        key = (Role.HELPER.value, query["os"], query["name"])
        assert rows.count(key) == 1
        rows.remove(key)
    assert len(rows) == len(set(rows)) == 3545
    assert [sum(os == system for _, os, _ in rows) for system in SYSTEMS] == [322, 364, 339]
    assert sha256(repr(rows).encode()).hexdigest() == "4b9c868ab7daffca9910cc9aeed59061a0f7f837e4092cb2d6fb82e7c1df3ab8"


@pytest.mark.parametrize("grammar", [SimpleNamespace(), SimpleNamespace(Masker=None)])
def test_missing_nxos_masker_stops_admin_startup_and_grammar_lookup(monkeypatch, grammar):
    execution = registry.layer(Family.CISCO, "adapter.exec_nxos")
    bindings = registry.layer(Family.CISCO, "adapter.bindings")
    monkeypatch.setattr(execution, "cisco", grammar)
    monkeypatch.setattr(plugins, "_ROLES", {})
    monkeypatch.delitem(vars(registry), "PLUGINS", raising=False)
    message = "grammar for cisco_nxos does not satisfy CommandGrammar"
    with pytest.raises(ValueError, match=message):
        registry.Registry(Role.ADMIN)
    assert Role.ADMIN not in plugins._ROLES
    with pytest.raises(ValueError, match=message):
        bindings.secret_syntax("cisco_nxos")


# Swap wrappers, since cache_clear() would discard the caller's entries and counters.
_CACHES = {
    "netops_core.registry": ("tested_identities",),
    "netops_core.host": ("_interim",),
    "netops_core.disclosure_strict.projection": ("default_layer",),
    "netops_helper.plugin_host": ("host", "registry", "read_catalogue"),
    "netops_helper.engine": ("_audit_rules", "_fortios_probe_target"),
    "netops_auditor.plugin_host": ("registry", "native_registry"),
    "netops_auditor.engine": ("rule_engine",),
    "netops_admin.plugin_host": ("host", "registry", "native_registry", "exports", "_bind_eos", "_layer_host"),
    "netops_admin.engine": ("_adapters", "_port_tables", "_impact_platforms", "_batch_platforms",
                            "_batch_rollback", "_plan_ops"),
    "netops_admin.execute_adapters": ("_adapters", "_expiry_wait_limit_seconds", "_ft_adapters",
                                      "_other_clear_kinds", "_clear_kinds", "_save_kinds", "_irreversible_kinds"),
    "netops_admin.profiles": ("_checked_profiles",),
    "netops_core.plugins.cs.plan.cisco_routing": ("registry", "contextual_tables", "forwarding_keys", "profile_keys"),
}
_STATE = {
    "netops_core.plugins": ("_ROLES", "PLUGINS", "PACKAGES"),
    "netops_core.registry": ("PLUGINS",),
    "netops_core.tested": ("VERIFIED_FIRMWARE",),
    "netops_admin.plugin_host": ("_XT_OBJECTS", "_FAMILY_OBJECTS", "_CONFIGURATION"),
    "netops_auditor.plugin_host": ("_host",),
}
_ABSENT = object()


def _restore(namespace, name, previous):
    if previous is _ABSENT:
        namespace.pop(name, None)
    else:
        namespace[name] = previous


def _replace_imports(replacements):
    # Some roles also use "from .plugin_host import native_registry" and similar imports.
    for name, module in tuple(sys.modules.items()):
        if module is not None and name.startswith(("netops_core.", "netops_admin.", "netops_helper.", "netops_auditor.")):
            for key, value in vars(module).items():
                if id(value) in replacements:
                    vars(module)[key] = replacements[id(value)]


@contextmanager
def _isolated():
    state = {}
    wrappers = {}
    for module, names in _CACHES.items():
        if module in sys.modules:
            for name in names:
                original = vars(sys.modules[module]).get(name)
                if hasattr(original, "cache_parameters"):
                    fresh = lru_cache(**original.cache_parameters())(original.__wrapped__)
                    wrappers[module, name] = original, fresh
    try:
        _replace_imports({id(old): new for old, new in wrappers.values()})
        for module, names in _STATE.items():
            if module not in sys.modules:
                continue
            namespace = vars(sys.modules[module])
            for name in names:
                old = state[module, name] = namespace.pop(name, _ABSENT)
                if name in ("_ROLES", "_XT_OBJECTS", "_FAMILY_OBJECTS"):
                    namespace[name] = {}
                elif name == "_host":
                    namespace[name] = None
                elif name == "_CONFIGURATION":
                    namespace[name] = [] if old is _ABSENT else old.copy()
        yield
    finally:
        _replace_imports({id(new): old for old, new in wrappers.values()})
        for module, names in _CACHES.items():
            if module in sys.modules:
                for name in names:
                    if (module, name) in wrappers:
                        vars(sys.modules[module])[name] = wrappers[module, name][0]
                    else:
                        # The role may have been imported for the first time in this block.
                        function = vars(sys.modules[module]).get(name)
                        if hasattr(function, "cache_clear"):
                            function.cache_clear()
        for module, names in _STATE.items():
            if module not in sys.modules:
                continue
            for name in names:
                previous = state.get((module, name), _ABSENT)
                if (module, name) not in state and module == "netops_admin.plugin_host":
                    previous = [] if name == "_CONFIGURATION" else {}
                if (module, name) not in state and name == "_host":
                    previous = None
                _restore(vars(sys.modules[module]), name, previous)


def _state():
    return {(module, name): vars(sys.modules[module]).get(name, _ABSENT)
            for table in (_STATE, _CACHES)
            for module, names in table.items() if module in sys.modules for name in names}


def _assert_restored(before):
    after = _state()
    for key, value in before.items():
        assert after[key] is value, key


def test_nested_isolation_and_cache_restoration(monkeypatch):
    from netops_admin import plugin_host as admin
    from netops_auditor import plugin_host as auditor
    from netops_helper import engine, plugin_host as helper

    hosts = (helper, auditor, admin)
    probe_target = engine._fortios_probe_target()
    audit_rules = engine._audit_rules()
    views = [service.registry() for service in hosts]
    identities = registry.tested_identities()
    evidence = tested.VERIFIED_FIRMWARE
    monkeypatch.setitem(vars(registry), "PLUGINS", plugins.PLUGINS)
    before = _state()
    names, packages = plugins.PACKAGE_NAMES, plugins.PACKAGES
    assert names.count("cs") == packages.count(cs) == 1
    for _ in range(2):
        with _isolated():
            assert not plugins._ROLES and "PLUGINS" not in vars(plugins) and "PLUGINS" not in vars(registry)
            assert "VERIFIED_FIRMWARE" not in vars(tested)
            assert not registry.tested_identities.cache_info().currsize
            assert not admin._XT_OBJECTS and not admin._FAMILY_OBJECTS
            assert all(not service.registry.cache_info().currsize for service in hosts)
            assert not engine._fortios_probe_target.cache_info().currsize
            assert not engine._audit_rules.cache_info().currsize
            assert "PACKAGES" not in vars(plugins)
            assert plugins.PACKAGE_NAMES is names and plugins.PACKAGES == packages
            for system in SYSTEMS:
                for role in Role:
                    assert registry.role_family(system, role) is Family.CISCO
            assert registry.layer(Family.CISCO, "plan.ios") is cs.module("plan.ios")
            plugins._ROLES[Role.HELPER] = ()
            outer = _state()
            with pytest.raises(RuntimeError, match="nested"):
                with _isolated():
                    assert not plugins._ROLES and plugins.PACKAGES.count(cs) == 1
                    assert plugins.PACKAGE_NAMES is names and plugins.PACKAGES == packages
                    raise RuntimeError("nested")
            _assert_restored(outer)
            assert plugins._ROLES == {Role.HELPER: ()}
        _assert_restored(before)
        assert registry.tested_identities() is identities and tested.VERIFIED_FIRMWARE is evidence
        assert all(service.registry() is view for service, view in zip(hosts, views))
        assert engine._fortios_probe_target() is probe_target
        assert engine._audit_rules() is audit_rules


def test_unbound_packages_and_role(monkeypatch):
    monkeypatch.delitem(vars(plugins), "PACKAGES", raising=False)
    monkeypatch.delitem(vars(plugins), "PLUGINS", raising=False)
    before = _state()
    names = plugins.PACKAGE_NAMES
    assert names.count("cs") == 1
    with _isolated():
        assert plugins.PACKAGE_NAMES is names
        assert tuple(p.FAMILY.value for p in plugins.PACKAGES) == names
        assert plugins.PACKAGES.count(cs) == 1
        assert registry._package(Family.CISCO) is cs
    _assert_restored(before)
    for roles in ((), ("admin",)):
        with pytest.raises(ValueError):
            cs.declaration(*roles)

    def capabilities(role, os):
        return [api.Capability(role, api.CapabilityKind.DISCLOSURE, "disclosure", handler=lambda *_: os)]

    module = cs.module
    bindings = SimpleNamespace(capabilities=capabilities)
    monkeypatch.setattr(cs, "module", lambda name: bindings if name == "bindings" else module(name))
    monkeypatch.setattr(cs, "identities", lambda: ())
    with _isolated():
        declaration, = (p for p in plugins.declarations(Role.ADMIN) if p.id is Family.CISCO)
        assert plugins.PACKAGE_NAMES is names and plugins.PACKAGES.count(cs) == 1
        assert declaration.id is Family.CISCO
        assert tuple(system.name for system in declaration.systems) == SYSTEMS
        assert declaration in plugins.declarations(Role.ADMIN)
    _assert_restored(before)


# Each row names the source of the additions to the inherited protocol.
SWITCH = """supports secret_slot load scope read names render validate plan_change scope_tag check_plan
            verify_before predicted_lines omit_scope switch_observe fresh_check fresh_subject spec_for_write
            observed_transition plan_start plan_after target_tag matches_after inventory transition finalize"""
EOS = """cisco_accounts__TABLES cisco_accounts__supports cisco_accounts__secret_slot cisco_accounts__load
         cisco_accounts__scope cisco_accounts__read cisco_accounts__render cisco_accounts__validate
         unexpected_impact cisco_accounts__plan_change normalize_local require_key_ref cisco_accounts__check_plan
         cisco_accounts__predicted_lines cisco_accounts__omit_scope cisco_accounts__observe cisco_accounts__fresh_subject"""
CONTRACTS = {
    host.CiscoAccess: (host.SwitchAccess, {"access": "AccessError SSHConnectionRefused"}),
    host.CiscoAccounts: (host.AdminAccounts, {
        "admin_accounts": "verify",
        "switch_accounts": SWITCH + " UserSpec",
        "ar.adapter.aacct": EOS,
        "ar.plan.eos_identity": "bind_accounts",
        "ar.adapter.acs": "family_cisco_change__new_login family_cisco_prepare__undoes_account "
                          "family_cisco_recover__account_after family_cisco_state__bind_profile",
    }),
    host.CiscoConfig: (host.AdminConfig, {"config": "SAFEGUARD_MAX_SECONDS"}),
    host.CiscoEndpointNeighbors: (host.AdminEndpointNeighbors, {
        "endpoint_neighbors": "ReturnWatch SWITCH_RETURN_SECONDS approved_switch cdp_switch chassis_ids identity "
                              "ordered retryable_read_errors switch_returned",
    }),
    host.CiscoEngine: (host.AdminEngine, {
        "engine": "PLAN_FORMAT check_create_values check_value_requirements adapter_for build_clear_plan "
                  "canonical_changes find_profile firmware_support",
    }),
    host.CiscoExecution: (host.SwitchExecution, {
        "execute": "BudgetExhausted adapter error_detail sleep_to_end snapshot wait_for_ios_enrollment_expiry "
                   "load_profiles time",
        "execute_values": "CYCLE_KINDS EXPIRY_POLL_SECONDS",
        "fortinet_execution": "PromptSpec",
    }),
    host.CiscoOneshot: (host.AdminOneshot, {"oneshot": "OffOn kind port_name port_protected recheck"}),
    host.CiscoProfiles: (host.AdminProfiles, {"profiles": "CISCO_EXEC_ACTIONS PLATFORM_NAMES"}),
    host.CiscoSlots: (None, {"slots": "SECRET_CREATE SECRET_REMOVE"}),
    host.CiscoSave: (None, {
        "ar.adapter.eos_save": "SNAPSHOT_INPUT parse_diff valid_plan redaction_changed read_diff compare_check",
    }),
    host.CiscoPoe: (None, {
        "xt.plan.exos_poe": "MARGIN_REASON MARGIN_CODE wait_reads",
        "ft.plan.fortios": "SAFEGUARD_PREFIX",
    }),
    host.CiscoSecrets: (None, {
        "ft.plan.fortios_secrets": "placeholder REFERENCE VALUE_UNSUPPORTED SecretUnusable",
        "plugin_host": "load",
    }),
}


def _parameters(function):
    return [(p.name, p.kind, p.default) for p in inspect.signature(function).parameters.values()]


@pytest.mark.parametrize("protocol", CONTRACTS)
def test_protocol_members_bind_to_current_sources(protocol):
    from netops_admin import plugin_host

    base, groups = CONTRACTS[protocol]
    inherited = get_protocol_members(base) if base else frozenset()
    sources = {}
    for owner, names in groups.items():
        path = "netops_core.plugins." + owner if "." in owner else "netops_admin." + owner
        sources.update(dict.fromkeys(names.split(), importlib.import_module(path)))
    assert get_protocol_members(protocol) == inherited | sources.keys()
    assert inherited.isdisjoint(vars(protocol)) and inherited.isdisjoint(protocol.__annotations__)
    renamed = {}
    if protocol is host.CiscoExecution:
        renamed = plugin_host.RENAMED["execute"]
        sources["EXPIRY_WAIT_LIMIT_SECONDS"] = plugin_host.host().execute
    elif protocol is host.CiscoAccounts:
        renamed = {"switch_observe": "observe"}
    elif protocol is host.CiscoSecrets:
        renamed = {"load": "_load_bundle"}
    group = host.bind_group(protocol, next(iter(sources.values())), sources=sources, renamed=renamed)
    assert vars(group).keys() == get_protocol_members(protocol)
    for name in sources.keys() - inherited:
        if inspect.isfunction(vars(protocol).get(name)):
            assert _parameters(getattr(protocol, name))[1:] == _parameters(getattr(group, name)), name
