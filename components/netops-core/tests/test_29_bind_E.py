"""Direct EOS bindings and registry operations."""

from contextlib import nullcontext
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import __version__, api, disclosure_strict, formats, registry, rules
from netops_core.disclosure_strict import projection
from netops_core.domain import Operation, Role, RoleKeys
from netops_core.platforms import MANIFEST
from netops_core.plugins import ar
from netops_core.plugins.ar import bindings
from netops_core.profile_request import ProfileBatch, Request
from netops_core.read.query import slot_contract

OS = "arista_eos"
COUNTS = {Role.HELPER: 139, Role.AUDITOR: 21, Role.ADMIN: 96}
RESOURCES = api.PluginResources("target")


def test_layer_names_in_isolation():
    script = """
import sys
from pathlib import Path
from netops_core import plugins
from netops_core.plugins import ar

root = Path(ar.__file__).parent
for path in sorted(root.rglob("*.py")):
    if path.name != "__init__.py":
        name = ".".join(path.relative_to(root).with_suffix("").parts)
        assert ar.module(name).__name__ == ar.__name__ + "." + name
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert all(m.split(".")[2] == "ar" for m in sys.modules if m.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)
    for name in ("", "read.unknown", "adapter.exec_eos.py", "read.query_catalog", "os.path"):
        with pytest.raises(KeyError) as error:
            ar.module(name)
        assert error.value.args == ((api.Family.ARISTA, name),)


@pytest.mark.parametrize("role", Role)
def test_role_imports_in_isolation(role):
    script = f"""
import sys
from netops_core import plugins
from netops_core.domain import Role
from netops_core.plugins import ar

role = Role.{role.name}
caps = tuple(ar.module("bindings").capabilities(role, ar.OS))
assert len(caps) == {COUNTS[role]}
assert not plugins._ROLES and "PACKAGES" not in vars(plugins)
assert all(m.split(".")[2] == "ar" for m in sys.modules if m.startswith("netops_core.plugins."))
ar.declaration(role)
assert not plugins._ROLES and "PLUGINS" not in vars(plugins)
assert not {{"netops_helper", "netops_auditor", "netops_admin"}}.intersection(sys.modules)
modules = {{m.removeprefix(ar.__name__ + ".") for m in sys.modules if m.startswith(ar.__name__ + ".")}}
layers = {{m.split(".")[0] for m in modules}} - {{"identity", "bindings"}}
assert layers == {{Role.HELPER: {{"read"}}, Role.AUDITOR: {{"audit"}}, Role.ADMIN: {{"adapter", "plan"}}}}[role]
if role is Role.ADMIN:
    assert modules == {{"identity", "identity.ksys", "bindings", "adapter", "adapter.bindings", "plan", "plan.bindings"}}
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_manifest_and_contributions():
    plugin = ar.declaration(*Role)
    spec = MANIFEST[OS]
    assert (plugin.id, plugin.version, plugin.vendor) == (api.Family.ARISTA, __version__, spec.vendor)
    system, = plugin.systems
    assert (system.name, system.aliases) == (OS, spec.aliases)
    assert system.role_keys == RoleKeys("arista_eos", "arista-eos", "eos")
    source = ar.module("identity.ksys")
    assert plugin.identities == tuple(api.TestedIdentity(OS, build, model) for model, build in source.CONNECTION[OS])
    assert len(plugin.identities) == 2
    assert ar.login_patterns() is source.LOGIN_PATTERNS
    assert ar.firmware_records() is source.FIRMWARE_RECORDS
    assert ar.snapshot_parsers() == {} and ar.strict_grammars() == ()
    for roles in ((), ("helper",), (Role.ADMIN, None)):
        with pytest.raises(ValueError):
            ar.declaration(*roles)
    with pytest.raises(ValueError):
        bindings.capabilities("helper", OS)
    with pytest.raises(KeyError):
        bindings.capabilities(Role.ADMIN, "eos")


@pytest.mark.parametrize("role", Role)
def test_role_union_and_duplicate_key(monkeypatch, role):
    plugin = ar.declaration(role)
    system, = plugin.systems
    own = [c for c in system.capabilities if c.role is role]
    union = [c for c in ar.declaration(*Role).systems[0].capabilities if c.role is role]
    assert [replace(c, handler=None) for c in own] == [replace(c, handler=None) for c in union]
    assert len(own) == COUNTS[role]
    assert [c.role for c in system.capabilities if c.operation == "disclosure"] == list(Role)
    assert own[0].kind is api.CapabilityKind.DISCLOSURE and len(system.capabilities) == len(own) + 2
    assert all(callable(c.handler) and c.requires_host == (c.role is Role.ADMIN) for c in system.capabilities)
    view = registry.Registry(role)
    assert [op for op in view.operations if op.os == OS] == [Operation(role, OS, c.operation) for c in own]
    if role is Role.HELPER:
        op = Operation(role, OS, "version")
        with view.pin(op, nullcontext(RESOURCES)) as invoke:
            assert invoke(None) is ar.module("read.query_catalog.arista").QUERIES["version"]
    duplicate = replace(system, capabilities=(*system.capabilities, own[-1]))
    monkeypatch.setitem(vars(registry), "PLUGINS", (replace(plugin, systems=(duplicate,)),))
    with pytest.raises(ValueError, match="duplicate variant"):
        registry.Registry(role)


def test_deferred_disclosure_accepts_any_iterable(monkeypatch):
    system, = ar.declaration(Role.ADMIN).systems
    handler = Mock()
    first = api.Capability(Role.HELPER, api.CapabilityKind.DISCLOSURE, "disclosure", handler=handler)
    factory = Mock(return_value=[first])
    monkeypatch.setattr(bindings, "capabilities", factory)
    request = api.ReadDisclosure("version", "")
    assert system.capabilities[0].handler(RESOURCES, request) is handler.return_value
    factory.assert_called_once_with(Role.HELPER, OS)
    handler.assert_called_once_with(RESOURCES, request)


def test_queries_are_the_catalogue_objects():
    queries = ar.module("read.query_catalog.arista").QUERIES
    _, *caps = bindings.capabilities(Role.HELPER, OS)
    assert [c.operation for c in caps] == list(queries)
    for cap in caps:
        entry = queries[cap.operation]
        assert cap.kind is api.CapabilityKind.QUERY and cap.slots == tuple(entry.slots)
        assert cap.handler(RESOURCES, None) is entry
        assert cap.handler(RESOURCES, api.Slots()) == slot_contract(entry)
    with pytest.raises(TypeError, match="invalid Helper query request"):
        caps[0].handler(RESOURCES, type("Slots", (), {})())


def test_rule_catalogue_and_argument_selection(monkeypatch):
    audit = ar.module("audit.bindings")
    audit._rules.cache_clear()
    load = rules.RuleEngine.load_catalog
    calls = []

    def record(engine, key):
        calls.append(key)
        return load(engine, key)

    monkeypatch.setattr(rules.RuleEngine, "load_catalog", record)
    _, *caps = bindings.capabilities(Role.AUDITOR, OS)
    ar.declaration(Role.AUDITOR)
    assert calls == ["arista-eos"]
    source = Path(audit.__file__).with_name("catalog") / "arista-eos.json"
    assert [c.operation for c in caps] == [r["id"] for r in json.loads(source.read_bytes())["rules"]]
    assert all(c.kind is api.CapabilityKind.RULE for c in caps)
    tree = formats.parse("management telnet\n   vrf example\n      no shutdown\n")
    telnet = next(c for c in caps if c.operation == "arista-eos.mgmt.telnet-enabled")
    findings = list(telnet.handler(RESOURCES, api.RuleRequest(tree, rules.AuditContext())))
    assert [finding["object_key"] for finding in findings] == ["example"]
    request = api.RuleRequest(object(), object())
    with pytest.raises(TypeError):
        caps[0].handler(RESOURCES, object())
    for contextual, context in ((False, False), (True, False), (False, True)):
        check = SimpleNamespace(function=Mock(), contextual=contextual, audit_context=context)
        assert audit._rule(check, RESOURCES, request) is check.function.return_value
        args = (request.tree, request.argument) if contextual or context else (request.tree,)
        check.function.assert_called_once_with(*args)


def test_projections(monkeypatch):
    grammars = [ar.module("disclosure.disclosure_strict.grammars." + name).GRAMMAR
                for name in ("arista_eos", "log_arista_eos")]
    layer = projection.Layer(grammars)
    monkeypatch.setattr(projection, "default_layer", lambda: layer)
    monkeypatch.setattr(disclosure_strict, "default_layer", lambda: layer)
    read, audit, *_ = ar.declaration(Role.ADMIN).systems[0].capabilities
    for query, coverage in (("missing", "unclassified"), ("supervisor_redundancy", "opaque"),
                            ("log_messages", "log"), ("ipv4_access_lists", "allowlist")):
        result = read.handler(RESOURCES, api.ReadDisclosure(query, "withheld"))
        assert isinstance(result, projection.Projection) and result.coverage == coverage
        assert "withheld" not in result.text
    for field in ("count", "expected_vlan", "level", "reason", "vlan", "unknown"):
        for value in ("", "value"):
            result = audit.handler(RESOURCES, api.AuditDisclosure({}, field, value))
            assert isinstance(result, projection.Projection)
            hidden = field == "unknown" and value != ""
            assert (result.text != value) == hidden
            assert result.coverage == ("unclassified" if hidden else "facts")
    for cap in (read, audit):
        with pytest.raises(TypeError):
            cap.handler(RESOURCES, object())


def test_profile_sources_and_operations():
    files = list(ar.module("plan.bindings").profile_files(OS))
    assert len(files) == 48
    assert [name for name, _ in files] == sorted(path.name for _, path in files)
    names = []
    for name, path in files:
        assert path.name == name and path.parent.name == "profiles"
        profile = json.loads(path.read_bytes())
        assert profile["platform"] == "eos"
        names.extend(f"{profile['table']}:{op}" for op in profile["ops"])
        names.extend(f"undo:{profile['table']}:{op}" for op in profile.get("undo_ops", ()))
    assert len(names) == len(set(names)) == 94
    _, *caps = bindings.capabilities(Role.ADMIN, OS)
    assert [c.operation for c in caps] == [*names, "batch:update"]
    assert all(c.kind is api.CapabilityKind.PROFILE for c in caps)


VLAN = Request(None, "vlan", "update", "2", {}, "reason", "request", "request1")
BATCH = ProfileBatch(None, "batch", "update", "batch", (VLAN,), "reason", "request", "request2")


def _admin(name, host):
    operation = Operation(Role.ADMIN, OS, name)
    resources = api.PluginResources("target", services=api.OperationContext(operation, host))
    handler = next(c.handler for c in bindings.capabilities(Role.ADMIN, OS) if c.operation == name)
    return handler, resources


@pytest.mark.parametrize(("name", "item", "operation"), [
    ("vlan:update", VLAN, object()), ("batch:update", BATCH, None),
])
def test_whole_plan_result_and_request_binding(name, item, operation):
    host = Mock()
    handler, resources = _admin(name, host)
    pair = ({"plan": "example"}, operation)
    host.engine.build_plan_with_operation.return_value = pair
    plan = api.Plan(b"input", item, {"undo": False})
    assert handler(resources, plan) is pair
    assert host.mock_calls == [call.engine.build_plan_with_operation("eos", b"input", item, undo=False)]
    host.reset_mock()
    wrong_type = replace(VLAN if item is BATCH else BATCH, table=item.table)
    for wrong in (wrong_type, replace(item, table="other"), replace(item, op="delete"), object()):
        for request in (api.Preview(wrong), api.Apply(wrong), api.Plan(b"", wrong)):
            with pytest.raises(api.MissingOperation):
                handler(resources, request)
    for request in (api.Plan("", item), api.Plan(b"", item, {"platform": "eos"}), api.AdminDisclosure({}),
                    type("Plan", (), {})()):
        with pytest.raises(api.MissingOperation):
            handler(resources, request)
    for invalid in (RESOURCES, _admin("disclosure", host)[1], object()):
        with pytest.raises(api.MissingOperation):
            handler(invalid, plan)
    assert not host.mock_calls


def test_admin_calls_are_forwarded_once():
    host = Mock()
    runtime = object()
    handler, resources = _admin("disclosure", host)
    host.public_output.response.return_value = {"strict_layer": None}
    assert handler(resources, api.AdminDisclosure({})) is host.public_output.response.return_value
    with pytest.raises(api.MissingOperation):
        handler(resources, api.Preview(VLAN))
    handler, resources = _admin("vlan:update", host)
    assert handler(resources, api.Preview(VLAN, True, runtime=runtime)) is host.execute.preview.return_value
    assert handler(resources, api.Apply(VLAN, "digest", runtime=runtime)) is host.execute.apply.return_value
    undo = api.Undo("change", "reason", issue=True, endpoint_impact="impact", runtime=runtime)
    assert handler(resources, undo) is host.execute.preview_undo.return_value
    apply = replace(undo, apply=True, expected_plan_sha256="digest", allow_lab=True)
    assert handler(resources, apply) is host.execute.undo.return_value
    assert host.mock_calls == [
        call.public_output.response({}),
        call.execute.preview(runtime, "target", VLAN, allow_lab=True),
        call.execute.apply(runtime, "target", VLAN, expected_plan_sha256="digest", allow_lab=False),
        call.execute.preview_undo(runtime, "change", "reason", issue=True, allow_lab=False, endpoint_impact="impact"),
        call.execute.undo(runtime, "change", "reason", expected_plan_sha256="digest", allow_lab=True,
                          endpoint_impact="impact"),
    ]


def test_inverse_verb_is_plan_only(monkeypatch, tmp_path):
    path = tmp_path / "example.json"
    path.write_text(json.dumps({"platform": "eos", "table": "vlan", "ops": ["create"], "undo_ops": ["delete"]}))
    monkeypatch.setattr(ar.module("adapter.bindings"), "profile_files", lambda os: [(path.name, path)])
    host = Mock()
    handler, resources = _admin("undo:vlan:delete", host)
    item = replace(VLAN, op="delete")
    for request in (api.Plan(b"", item), api.Plan(b"", item, {"undo": 1}),
                    api.Preview(item), api.Apply(item), api.Undo("change", "reason")):
        with pytest.raises(api.MissingOperation):
            handler(resources, request)
    handler(resources, api.Plan(b"", item, {"undo": True}))
    assert host.mock_calls == [call.engine.build_plan_with_operation("eos", b"", item, undo=True)]
