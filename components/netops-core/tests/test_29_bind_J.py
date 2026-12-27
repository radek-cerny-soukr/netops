"""Juniper declarations and registry operations."""

from contextlib import nullcontext
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import __version__, api, registry
from netops_core.disclosure_strict import projection
from netops_core.domain import Operation, Role, RoleKeys
from netops_core.platforms import MANIFEST
from netops_core.plugins import ju
from netops_core.plugins.ju import bindings
from netops_core.profile_request import ProfileBatch, Request
from netops_core.read.query import slot_contract

JUNOS, ELS = "juniper_junos", "juniper_junos_els"
H, U, A = Role
PURE = api.PluginResources("switch")


def test_direct_layers_are_isolated():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins import ju
for name in ("identity.ksys", "read.query_catalog.junos", "plan.bindings", "audit.checks_juniper_junos",
             "adapter.family_junos_dispatch", "disclosure.kmask"):
    assert ju.module(name).__name__ == ju.__name__ + "." + name
assert not plugins._ROLES and not {"PLUGINS", "PACKAGES"}.intersection(vars(plugins))
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert all(n.split(".")[2] == "ju" for n in sys.modules if n.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.mark.parametrize(("role", "layers"), [(H, {"read"}), (U, {"audit"}), (A, {"adapter", "plan"})])
def test_role_imports_only_its_catalogue(role, layers):
    script = f"""
import sys
from netops_core import plugins
from netops_core.domain import Role
from netops_core.plugins import ju
ju.declaration(Role.{role.name})
prefix = ju.__name__ + "."
loaded = {{n.removeprefix(prefix) for n in sys.modules if n.startswith(prefix)}}
assert {{n.split(".")[0] for n in loaded}} == {layers!r} | {{"identity", "bindings"}}, loaded
assert all(n in ("adapter.bindings", "plan.bindings") for n in loaded if n.startswith(("adapter.", "plan.")))
assert not plugins._ROLES and "PLUGINS" not in vars(plugins)
assert not {{"netops_helper", "netops_auditor", "netops_admin"}}.intersection(sys.modules)
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_manifest_and_connection_evidence():
    ksys = ju.module("identity.ksys")
    plugin = ju.declaration(*Role)
    assert (plugin.id, plugin.version, plugin.vendor) == (api.Family.JUNIPER, __version__, "juniper")
    assert [s.name for s in plugin.systems] == [JUNOS, ELS]
    assert plugin.identities == tuple(api.TestedIdentity(os, build) for os in (JUNOS, ELS)
                                      for build in ksys.CONNECTION[os])
    assert ju.login_patterns() is ksys.LOGIN_PATTERNS
    assert ju.firmware_records() is ksys.FIRMWARE_RECORDS
    assert ju.snapshot_parsers() == {} and ju.strict_grammars() == ()
    for system, counts in zip(plugin.systems, ((94, 20, 127), (100, 20, 0)), strict=True):
        spec = MANIFEST[system.name]
        assert system.role_keys == RoleKeys(spec.helper, spec.auditor, spec.admin)
        assert system.aliases == spec.aliases
        for role, expected in zip(Role, counts, strict=True):
            caps = [c for c in system.capabilities if c.role is role]
            assert len(caps) == len({c.operation for c in caps}) == expected
            if expected:
                assert caps[0].kind is api.CapabilityKind.DISCLOSURE and caps[0].operation == "disclosure"
            assert all(callable(c.handler) and c.requires_host == (role is A) for c in caps)


@pytest.mark.parametrize("selection", [(), ("helper",), (H, None)])
def test_invalid_selection(selection):
    with pytest.raises(ValueError):
        ju.declaration(*selection)


@pytest.mark.parametrize("role", list(Role))
def test_registry_operations_match_union_and_reject_duplicates(monkeypatch, role):
    own = ju.declaration(role)
    full = ju.declaration(*Role)
    for system, complete in zip(own.systems, full.systems, strict=True):
        for other in Role:
            caps = [c for c in system.capabilities if c.role is other]
            expected = [c for c in complete.capabilities if c.role is other]
            if other is not role:
                expected = expected[:1]
            assert [replace(c, handler=None) for c in caps] == [replace(c, handler=None) for c in expected]
    view = registry.Registry(role)
    assert [op for op in view.operations if op.os in (JUNOS, ELS)] == [
        Operation(role, s.name, c.operation) for s in full.systems for c in s.capabilities if c.role is role]
    first, second = own.systems
    duplicate = replace(first, capabilities=(*first.capabilities, first.capabilities[0]))
    monkeypatch.setitem(vars(registry), "PLUGINS", (replace(own, systems=(duplicate, second)),))
    with pytest.raises(ValueError, match="duplicate variant"):
        registry.Registry(role)


def test_helper_catalogue_order_slots_and_identity():
    queries = ju.module("read.query_catalog.junos")
    view = registry.Registry(H)
    for os, catalogue in ((JUNOS, queries.JUNOS_QUERIES), (ELS, queries.ELS_QUERIES)):
        assert [op.name for op in view.operations if op.os == os] == ["disclosure", *catalogue]
        for name, entry in catalogue.items():
            operation = Operation(H, os, name)
            cap = view.select(operation)
            assert cap.kind is api.CapabilityKind.QUERY and cap.slots == tuple(entry.slots)
            with view.pin(operation, nullcontext(PURE)) as invoke:
                assert invoke(None) is entry
            assert cap.handler(PURE, api.Slots()) == slot_contract(entry)
    with pytest.raises(TypeError):
        cap.handler(PURE, type("Slots", (), {})())


def test_audit_catalogue_is_shared_and_runs_the_bound_check(monkeypatch):
    from netops_core.rules import AuditContext, RuleEngine

    audit = ju.module("audit.bindings")
    audit._rules.cache_clear()
    load = Mock(side_effect=RuleEngine.load_catalog)
    monkeypatch.setattr(RuleEngine, "load_catalog", lambda self, key: load(self, key))
    path = Path(audit.__file__).with_name("catalog") / "juniper-junos.json"
    rules = json.loads(path.read_text(encoding="utf-8"))["rules"]
    tree = ju.module("audit.l1_junos").parse("set system services telnet")
    for system in ju.declaration(U).systems:
        caps = [c for c in system.capabilities if c.role is U][1:]
        assert all(c.kind is api.CapabilityKind.RULE for c in caps)
        assert [c.operation for c in caps] == [r["id"] for r in rules]
        assert caps[0].handler(PURE, api.RuleRequest(tree, AuditContext()))[0]["object_key"] == "telnet"
    assert load.call_count == 1


@pytest.mark.parametrize(("contextual", "audit_context"), [(False, False), (True, False), (False, True)])
def test_rule_arguments(contextual, audit_context):
    check = SimpleNamespace(function=Mock(), contextual=contextual, audit_context=audit_context)
    request = api.RuleRequest(object(), {})
    result = ju.module("audit.bindings")._rule(Operation(U, ELS, "rule"), check, PURE, request)
    assert result is check.function.return_value
    args = (request.tree, request.argument) if contextual or audit_context else (request.tree,)
    check.function.assert_called_once_with(*args)


def test_deferred_projections_accept_an_iterable(monkeypatch):
    layer = projection.Layer((ju.module("disclosure.disclosure_strict.grammars.junos").JUNOS,
                              ju.module("disclosure.disclosure_strict.grammars.log_junos").GRAMMAR))
    monkeypatch.setattr(projection, "default_layer", lambda: layer)
    system = ju.declaration(A).systems[0]
    disclose = {c.role: c.handler for c in system.capabilities if c.operation == "disclosure"}
    original = bindings.capabilities
    monkeypatch.setattr(bindings, "capabilities", lambda role, os: [next(iter(original(role, os)))])
    for role, request in [(H, api.ReadDisclosure("unknown", "example")), (U, api.AuditDisclosure({}, "other", "example"))]:
        shown = disclose[role](PURE, request)
        assert isinstance(shown, projection.Projection) and "example" not in shown.text
    for field, value in (("count", "2"), ("state", "enabled"), ("unknown", "")):
        shown = disclose[U](PURE, api.AuditDisclosure({}, field, value))
        assert shown.text == value and shown.coverage == "facts"


def test_profile_sources_and_operations():
    files = ju.module("plan.bindings").profile_files
    sources = list(files(JUNOS))
    assert len(sources) == 53 and sources == sorted(sources)
    assert not list(files(ELS)) and not list(bindings.capabilities(A, ELS))
    expected = []
    for name, path in sources:
        profile = json.loads(path.read_text(encoding="utf-8"))
        assert name == path.name and profile["platform"] == "junos"
        table = profile["table"]
        expected.extend(f"{table}:{op}" for op in profile["ops"])
        expected.extend(f"undo:{table}:{op}" for op in profile.get("undo_ops", ()))
    assert len(expected) == 125
    caps = list(bindings.capabilities(A, JUNOS))
    assert [c.operation for c in caps] == ["disclosure", *expected, "batch:update"]
    assert all(c.kind is api.CapabilityKind.PROFILE for c in caps[1:])


def _resources(name, host):
    return api.PluginResources("switch", services=api.OperationContext(Operation(A, JUNOS, name), host))


def _request(table="interface", op="update", kind=Request):
    return kind("switch", table, op, "entry", () if kind is ProfileBatch else {}, "reason", "change", "example1")


def test_admin_calls_and_return_values():
    view = registry.Registry(A)
    host, runtime = Mock(), object()

    def invoke(name, request):
        resources = _resources(name, host)
        with view.pin(resources.services.operation, nullcontext(resources)) as run:
            return run(request)

    document = {}
    assert invoke("disclosure", api.AdminDisclosure(document)) is host.public_output.response.return_value
    req = _request()
    batch = _request("batch", kind=ProfileBatch)
    plan, grouped = ({"plan": 1}, object()), ({"plan": 2}, None)
    host.engine.build_plan_with_operation.side_effect = [plan, grouped]
    name = "interface:update"
    assert invoke(name, api.Plan(b"one", req, {"undo": True})) is plan
    assert invoke("batch:update", api.Plan(b"two", batch)) is grouped
    assert invoke(name, api.Preview(req, True, runtime=runtime)) is host.execute.preview.return_value
    assert invoke(name, api.Apply(req, "digest", runtime=runtime)) is host.execute.apply.return_value
    preview = api.Undo("change", "reason", issue=True, endpoint_impact="impact", runtime=runtime)
    assert invoke(name, preview) is host.execute.preview_undo.return_value
    undo = replace(preview, apply=True, expected_plan_sha256="digest", allow_lab=True)
    assert invoke(name, undo) is host.execute.undo.return_value
    assert host.mock_calls == [
        call.public_output.response(document),
        call.engine.build_plan_with_operation("junos", b"one", req, undo=True),
        call.engine.build_plan_with_operation("junos", b"two", batch),
        call.execute.preview(runtime, "switch", req, allow_lab=True),
        call.execute.apply(runtime, "switch", req, expected_plan_sha256="digest", allow_lab=False),
        call.execute.preview_undo(runtime, "change", "reason", issue=True, allow_lab=False, endpoint_impact="impact"),
        call.execute.undo(runtime, "change", "reason", expected_plan_sha256="digest", allow_lab=True,
                          endpoint_impact="impact"),
    ]


def test_admin_rejects_mismatches_before_calling_host():
    host = Mock()
    caps = {c.operation: c.handler for c in bindings.capabilities(A, JUNOS)}
    name = "interface:update"
    resources = _resources(name, host)
    for request in (api.Plan("text", _request()), api.Plan(b"", _request(), {"platform": "other"}),
                    api.Preview(_request("vlan")), api.Apply(_request(op="delete")),
                    api.Preview(_request(kind=ProfileBatch)), api.AdminDisclosure({}), type("Undo", (), {})()):
        with pytest.raises(api.MissingOperation):
            caps[name](resources, request)
    with pytest.raises(api.MissingOperation):
        caps["batch:update"](_resources("batch:update", host), api.Plan(b"", _request("batch")))
    for invalid in (PURE, _resources("batch:update", host), _resources(name, object())):
        with pytest.raises(api.MissingOperation):
            caps[name](invalid, api.Preview(_request()))
    assert not host.mock_calls


def test_undo_only_operation_requires_an_explicit_undo_plan(monkeypatch, tmp_path):
    adapter = ju.module("adapter.bindings")
    path = tmp_path / "example.json"
    path.write_text(json.dumps({"platform": "junos", "table": "example", "ops": [], "undo_ops": ["delete"]}))
    monkeypatch.setattr(adapter, "profile_files", lambda os: [(path.name, path)])
    _, cap, batch = adapter.admin(JUNOS)
    assert cap.operation == "undo:example:delete" and batch.operation == "batch:update"
    host = Mock()
    resources = _resources(cap.operation, host)
    request = _request("example", "delete")
    for invalid in (api.Plan(b"", request), api.Plan(b"", request, {"undo": 1}), api.Undo("change", "reason")):
        with pytest.raises(api.MissingOperation):
            cap.handler(resources, invalid)
    cap.handler(resources, api.Plan(b"", request, {"undo": True}))
    host.engine.build_plan_with_operation.assert_called_once_with("junos", b"", request, undo=True)
