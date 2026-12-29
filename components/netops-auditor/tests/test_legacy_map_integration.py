"""Native role catalogues against released operation keys."""

from contextlib import nullcontext
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

# The engine runs all three roles together. Standalone Auditor installations may omit the others.
pytest.importorskip("netops_admin")
pytest.importorskip("netops_helper")

from netops_admin import cli as admin_cli, config, profiles
from netops_admin import mcp_server as admin_mcp
from netops_auditor import cli as audit_cli, query
from netops_auditor import mcp_server as audit_mcp
from netops_core import registry
from netops_core.api import CapabilityKind, Family, MissingOperation, OperationContext, PluginResources
from netops_core.domain import Operation, Role, RoleKeys
from netops_core.registry import Registry
from netops_helper import plugin_host, query_catalog
from netops_helper.query_catalog import READ_QUERIES


COMPONENTS = Path(__file__).resolve().parents[2]
# Independent of MANIFEST and the declarations. The shared keys apply only in their own column.
SYSTEMS = {
    "exos": ("xt", "exos", "exos", "exos"),
    "fabric_engine": ("xt", "fabric_engine", "fabric-engine", "fabric_engine"),
    "cisco_ios": ("cs", "cisco_ios", "cisco-ios", "ios"),
    "cisco_xe": ("cs", "cisco_xe", "cisco-ios", "iosxe"),
    "cisco_nxos": ("cs", "cisco_nxos", "cisco-nxos", "nxos"),
    "arista_eos": ("ar", "arista_eos", "arista-eos", "eos"),
    "juniper_junos": ("ju", "juniper_junos", "juniper-junos", "junos"),
    "juniper_junos_els": ("ju", "juniper_junos_els", "juniper-junos", None),
    "ruckus_unleashed": ("ru", "ruckus_unleashed", "ruckus", "ruckus"),
    "ruckus_zoneflex": ("ru", "ruckus_zoneflex", "ruckus", "ruckus_zoneflex"),
    "linux": ("lx", "linux", "linux", "linux"),
}
# Compare Cisco, Arista and Juniper against the same released data.
PREVIOUSLY_NATIVE = ("exos", "fabric_engine", "ruckus_unleashed", "ruckus_zoneflex", "linux")
MOVED = (Family.ARISTA, Family.JUNIPER, Family.CISCO)
GRAMMARS = {"cisco_nxos"}
# The released batch operation has no profile JSON. Junos ELS has no Admin role.
BATCH_OS = ("cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "juniper_junos")


def released_operations(systems):
    # Pin only the fields used for dispatch. SHA-256 of sorted JSON rows extracted
    # from components tree add81f08d5d379300d7de7bb520c2d64d24f209c (1.0.23); the query rows name the Switch Engine
    # profile exos since 1.0.25 (xt-id) and since 1.0.27 include ruckus_zoneflex ntp and management_access and linux
    # system_support. The Admin rows include the update of ruckus_zoneflex ntp and management-access since 1.0.27.
    # Since 1.0.28 the query rows include eight fabric_engine reads for its diagnostics.
    # No earlier row is missing or changed.
    sources = json.loads((COMPONENTS / "netops-helper/docs/query-sources.json").read_text())
    queries = [(q["profile"], q["query"]) for q in sources["queries"].values()
               if q["profile"] not in ("fortinet", "fortiadc")]
    catalogs = sorted((COMPONENTS / "netops-core/src/netops_core/plugins").glob("*/audit/catalog"))
    rules = [(path.stem, rule["id"])
             for directory in catalogs for path in directory.glob("*.json")
             if path.stem not in ("fortios", "fortiadc", "fortiswitch")
             for rule in json.loads(path.read_text())["rules"]]
    # Read the profile JSON from the role and plugin plan layers, as the loader does.
    operations = []
    for _, platform, _, entry in profiles.profile_sources():
        if platform is not None:  # FortiOS and FortiADC tables of their plugin, excluded below anyway
            continue
        profile = json.loads(entry.read_text())
        if profile["platform"] not in ("fortios", "fortiadc"):
            operations.extend((profile["platform"], profile["table"], field, op)
                              for field in ("ops", "undo_ops") for op in profile.get(field, ()))
    for rows, digest in (
        (queries, "65b7ab40b1219c7b418df9a744a6e24533348d764b376e81fdbf5dc2a88dbe0e"),
        (rules, "ade37fa3f638fdf04a02ab4d0a10032a8029c0a14dc4b93a09ad68c352910306"),
        (operations, "f2702eb716b934dadc80e17035f7284b861df927527e8817c82aca4d28551ab7"),
    ):
        assert hashlib.sha256(json.dumps(sorted(rows)).encode()).hexdigest() == digest

    expected = {}
    for os in systems:
        _, helper, auditor, admin = SYSTEMS[os]
        for role in Role:
            if role != Role.ADMIN or admin:
                expected[Operation(role, os, "disclosure")] = CapabilityKind.DISCLOSURE
        if os in GRAMMARS:
            expected[Operation(Role.ADMIN, os, "secret_syntax")] = CapabilityKind.DISCLOSURE
        if os in BATCH_OS:
            expected[Operation(Role.ADMIN, os, "batch:update")] = CapabilityKind.PROFILE
        for key, name in queries:
            if key == helper:
                expected[Operation(Role.HELPER, os, name)] = CapabilityKind.QUERY
        for key, name in rules:
            if key == auditor:
                expected[Operation(Role.AUDITOR, os, name)] = CapabilityKind.RULE
        for key, table, field, op in operations:
            if key != admin:
                continue
            operation, kind = admin_operation(os, table, field, op)
            expected[operation] = kind
    return expected


def admin_operation(os, table, field, op):
    name = f"{table}:{op}"
    if field == "undo_ops":
        name = f"undo:{name}"
    special = os in ("linux", "ruckus_zoneflex")
    kind = CapabilityKind.STEP_ADAPTER if special else CapabilityKind.PROFILE
    return Operation(Role.ADMIN, os, name), kind


def unused(resources, request):
    raise AssertionError("declarations must not invoke handlers")


@pytest.fixture(scope="module")
def views():
    return {role: Registry(role) for role in Role}


def test_complete_map_matches_released_operations(views):
    actual = {}
    for role, view in views.items():
        assert {p.id for p in view.plugins} == set(Family)
        systems = {s.name: (p.id, s.role_keys) for p in view.plugins if p.id in MOVED
                   for s in p.systems}
        assert systems == {os: (family, RoleKeys(*keys)) for os, (family, *keys) in SYSTEMS.items()
                           if os not in PREVIOUSLY_NATIVE}
        handlers = {Operation(role, s.name, cap.operation): cap.handler
                    for p in view.plugins if p.id in MOVED
                    for s in p.systems for cap in s.capabilities if cap.role == role}
        for operation, variants in view.operations.items():
            if operation.os in systems:
                cap, = variants
                expected = handlers[operation]
                assert callable(expected)
                assert cap.variant.name == "default" and view.select(operation).handler is expected
                actual[operation] = cap.kind
                if cap.kind == CapabilityKind.QUERY:
                    key = systems[operation.os][1].helper
                    assert cap.slots == tuple(READ_QUERIES[key][operation.name].slots)
    assert actual == released_operations([os for os in SYSTEMS if os not in PREVIOUSLY_NATIVE])


@pytest.mark.parametrize("systems, count", [(("linux",), 82), (("ruckus_unleashed", "ruckus_zoneflex"), 101)])
def test_a_native_family_matches_released_operations(views, systems, count):
    released = released_operations(systems)
    assert len(released) == count
    actual = {}
    for role, view in views.items():
        for os in systems:
            assert view.systems[os].role_keys == RoleKeys(*SYSTEMS[os][1:])
        for operation, (cap,) in view.operations.items():
            if operation.os not in systems:
                continue
            assert cap.variant.name == "default" and callable(cap.handler) and cap.handler is not unused
            actual[operation] = cap.kind
            if cap.kind == CapabilityKind.QUERY:
                assert cap.slots == tuple(READ_QUERIES[SYSTEMS[operation.os][1]][operation.name].slots)
    assert actual == released


def test_internal_linux_identity_does_not_add_a_public_query(views):
    view = views[Role.HELPER]
    assert READ_QUERIES["linux"]["version"] is READ_QUERIES["linux"]["kernel"]
    assert view.select(Operation(Role.HELPER, "linux", "kernel")).kind == CapabilityKind.QUERY
    with pytest.raises(MissingOperation):
        view.select(Operation(Role.HELPER, "linux", "version"))


def test_special_routes_and_no_implicit_admin(views):
    admin = views[Role.ADMIN]
    assert admin.aliases["voss"] == admin.aliases["vsp"] == "fabric_engine"
    assert admin.aliases["extreme_switch_engine"] == "exos"
    assert admin.select(Operation(Role.ADMIN, "fabric_engine", "pair:smlt:update"))
    assert admin.select(Operation(Role.ADMIN, "ruckus_zoneflex", "radio:update"))
    assert not any(op.os == "juniper_junos_els" for op in admin.operations)
    for os, name in (("fabric_engine", "smlt:update"), ("voss", "pair:smlt:update"),
                     ("juniper_junos_els", "vlan:create"), ("ruckus_zoneflex", "radio:delete")):
        with pytest.raises(MissingOperation):
            admin.select(Operation(Role.ADMIN, os, name))
    op = Operation(Role.ADMIN, "juniper_junos_els", "vlan:create")
    with pytest.raises(ValueError, match="unexpected"):
        Registry(Role.ADMIN, {(op, "default"): unused})


def cisco_plugin(view):
    return next(plugin for plugin in view.plugins if plugin.id is Family.CISCO)


def test_native_collision_and_duplicate_variant(monkeypatch, views):
    plugin = cisco_plugin(views[Role.HELPER])
    first, *rest = plugin.systems
    duplicate = replace(first, capabilities=(*first.capabilities, first.capabilities[0]))
    monkeypatch.setitem(vars(registry), "PLUGINS", (replace(plugin, systems=(duplicate, *rest)),))
    with pytest.raises(ValueError, match="duplicate variant"):
        Registry(Role.HELPER)
    collision = replace(plugin, id=Family.FORTINET)
    monkeypatch.setitem(vars(registry), "PLUGINS", (plugin, collision))
    with pytest.raises(ValueError, match="duplicate OS"):
        Registry(Role.HELPER)


def test_missing_catalog_refused_and_zoneflex_left_to_its_plugin(monkeypatch, views):
    monkeypatch.setattr(query_catalog, "READ_QUERIES", {k: v for k, v in READ_QUERIES.items() if k != "cisco_ios"})
    with pytest.raises(ValueError, match="catalogue for cisco_ios"):
        plugin_host.registry.__wrapped__()
    owners = {s.name: p.id for p in views[Role.ADMIN].plugins for s in p.systems if s.name.startswith("ruckus_")}
    assert owners == {"ruckus_zoneflex": Family.RUCKUS, "ruckus_unleashed": Family.RUCKUS}


def with_handler(plugin, op, handler):
    system = next(s for s in plugin.systems if s.name == op.os)
    original, = (cap for cap in system.capabilities if cap.role == op.role and cap.operation == op.name)
    caps = tuple(replace(cap, handler=handler) if cap is original else cap for cap in system.capabilities)
    systems = tuple(replace(s, capabilities=caps) if s is system else s for s in plugin.systems)
    return replace(plugin, systems=systems)


@pytest.mark.parametrize("role", list(Role))
def test_disclosure_requires_a_binding_and_refuses_output_on_failure(views, monkeypatch, role):
    plugin = cisco_plugin(views[role])
    op = Operation(role, "cisco_ios", "disclosure")
    with pytest.raises(ValueError, match="native capabilities require a handler"):
        with_handler(plugin, op, None)

    calls = []

    def unavailable(resources, request):
        calls.append(request)
        raise MissingOperation(op)

    monkeypatch.setitem(vars(registry), "PLUGINS", (with_handler(plugin, op, unavailable),))
    view = Registry(role)
    resources = PluginResources("target", services=OperationContext(op, object()))
    output = []
    with pytest.raises(MissingOperation) as error:
        with view.pin(op, nullcontext(resources)) as invoke:
            output.append(invoke("unprocessed text"))
    assert calls == ["unprocessed text"] and not output and "unprocessed text" not in str(error.value)

    # Fault injection after a successful startup. Selection must reject the lost
    # binding before an output writer ever receives a callable.
    object.__setattr__(view.select(op), "handler", None)
    with pytest.raises(MissingOperation) as missing:
        with view.pin(op, nullcontext(resources)) as invoke:
            output.append(invoke("unprocessed text"))
    assert missing.value.operation == op and not output and len(calls) == 1


def test_grammar_contracts_are_required_only_for_the_declared_admin_systems(views):
    view = views[Role.ADMIN]
    plugin = cisco_plugin(view)
    assert {op.os for op in view.operations if op.os in SYSTEMS and op.name == "secret_syntax"} == (
        GRAMMARS | {"exos", "fabric_engine"})
    for os in GRAMMARS:
        op = Operation(Role.ADMIN, os, "secret_syntax")
        with pytest.raises(ValueError, match="native capabilities require a handler"):
            with_handler(plugin, op, None)
        host = SimpleNamespace(Grammar=SimpleNamespace)
        resources = PluginResources("target", services=OperationContext(op, host))
        with view.pin(op, nullcontext(resources)) as invoke:
            assert callable(invoke(host.Grammar()).Masker)


def test_auditor_cli_mcp_and_query_lists(views):
    view = views[Role.AUDITOR]
    keys = {view.systems[os].role_keys.auditor for os in SYSTEMS}
    native = {"fortios", "fortiadc", "fortiswitch"}
    parser = audit_cli._parser()
    commands = next(action.choices for action in parser._actions if action.dest == "command")
    choices = next(action.choices for action in commands["run"]._actions if action.dest == "platform")
    for options in (choices, audit_mcp.PLATFORMS, query.PLATFORMS):
        assert set(options) - native == keys
    for key in keys:
        rules = audit_mcp._rules(key)
        expected = {op.name for op in view.operations if op.os in SYSTEMS
                    and view.systems[op.os].role_keys.auditor == key and view.select(op).kind == CapabilityKind.RULE}
        assert {rule.id for rule in audit_cli._load_rules(key)[0]} == expected
        assert {item["id"] for item in query.list_rules(rules)} == expected


def test_admin_cli_and_mcp_choices_within_each_interface(views, capsys, monkeypatch):
    view = views[Role.ADMIN]
    systems = {view.systems[os].role_keys.admin: os for os in SYSTEMS if view.systems[os].role_keys.admin}

    def choices(command):
        with pytest.raises(SystemExit) as result:
            admin_cli.main([command, "--help"])
        assert result.value.code == 0
        return set(re.search(r"--platform \{([^}]+)\}", capsys.readouterr().out).group(1).split(","))

    assert choices("plan") - {"fortios", "fortiadc"} == systems.keys()
    unseal = {"iosxe" if key == "xe" else key for key in choices("backup-unseal") - {"fortios"}}
    assert unseal == {key for key, os in systems.items() if os.startswith("cisco_") or os == "arista_eos"}
    cycles = {(p.platform, p.table): p.action for p in profiles.load_profiles().values()
              if p.platform in systems and p.action in ("poe-cycle", "port-bounce")}
    for key, os in systems.items():
        runtime = SimpleNamespace(config=SimpleNamespace(devices={"device": SimpleNamespace(platform=key)}))
        for table in {table for _, table in cycles}:
            module, action = admin_mcp._cycle(runtime, {"device": "device", "table": table})
            assert action == cycles.get((key, table))
            if action:
                assert view.select(Operation(Role.ADMIN, os, f"{table}:update"))
                # Exercise the CLI selector and request builder up to the device preview.
                requests = []

                def preview(*args, **kwargs):
                    requests.append(args[-1])
                    return {"result": "ready"}

                with monkeypatch.context() as patch:
                    patch.setattr(config, "load_config", lambda path: runtime.config)
                    patch.setattr(admin_cli, "build_runtime", lambda config: runtime)
                    patch.setattr(module, "preview", preview)
                    assert admin_cli.main([action, "--preview", "--device", "device", "--config", "unused",
                                           "--port", "1", "--request-id", "cycle-test", "--reason", "check",
                                           "--user-request", "preview"]) == 0
                assert [(req.table, req.op) for req in requests] == [(table, "update")]
