"""Admin bindings for native Extreme, Linux, Ruckus, Arista, Juniper and adapted Cisco through the Core registry.

Every case runs the released Admin entry point behind the registry handler with the fake transports and captured
fixtures of the existing Admin tests. Spies wrap the real entry points and record each call with its positional and
keyword arguments. Those are compared with the call the released Admin makes at its own call site.
"""

from __future__ import annotations

import ast
import functools
import inspect
import json
import subprocess
import sys
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path

import pytest

import test_fabric_engine_mcp_workflows as fe
import test_fabric_engine_pair as fe_pair
import test_linux_admin as lx
from test_fabric_engine_mcp_workflows import admin  # noqa: F401 (fixture)
import test_nxos_nxos_interface_ownership as nx_batch
import test_plan_required_every_table as every_table
import test_ruckus_e23 as e23
import test_zoneflex_admin as zf
from conftest import request_bytes
from netops_admin import engine, exec_nxos, execute, plugin_host
from netops_admin import legacy, mcp_server, public_output
from netops_admin.errors import Rejected
from netops_admin.request import parse_request
from netops_core import formats, legacy as declared
from netops_core.api import CapabilityKind, Family, MissingOperation, PluginResources
from netops_core.domain import Operation, Role
from netops_core.registry import layer

exos_save = plugin_host.xt_layer("adapter.exos_save")

fabric_engine_pair = plugin_host.xt_layer("plan.fabric_engine_pair")
pair_module = layer(Family.EXTREME, "plan.fabric_engine_pair")

fabric_engine_save = plugin_host.xt_layer("adapter.fabric_engine_save")

ADMIN = Role.ADMIN
NATIVE = ("fortios-firewall-address", "fortiadc-pool-member")
ADAPTED_CASES = {name: case for name, case in every_table.CASES.items() if name not in NATIVE}
# Declared by a plugin, not by the adapter (FortiOS and FortiADC have their own tests)
NATIVE_OS = ("exos", "fabric_engine", "linux", "ruckus_unleashed", "ruckus_zoneflex", "arista_eos", "juniper_junos")
# All five non-Fortinet batch bindings remain selectable. Only Cisco uses the adapter.
ADAPTED_BATCH_OS = ("cisco_ios", "cisco_xe", "cisco_nxos")
BATCH_OS = (*ADAPTED_BATCH_OS, "arista_eos", "juniper_junos")


@pytest.fixture(scope="module")
def view():
    # A previous test may have materialized registry.PLUGINS (all roles) after the
    # process registry cached Admin-only handlers. Build both views from the same
    # declarations so the identity check in invoke still compares independent registries.
    plugin_host.registry.cache_clear()
    try:
        yield legacy.registry()
    finally:
        plugin_host.registry.cache_clear()


def system_for(view, key):
    """The canonical OS of an Admin platform key among the tested families."""
    systems = [s.name for p in view.plugins for s in p.systems if s.role_keys.admin == key]
    assert len(systems) == 1, (key, systems)
    return systems[0]


def spy(monkeypatch, module, *names, calls=None):
    """Record every call as (name, args, kwargs), then run the real entry point with exactly those arguments."""
    calls = [] if calls is None else calls
    for name in names:
        real = getattr(module, name)

        @functools.wraps(real)
        def recorded(*args, _real=real, _name=name, **kwargs):
            calls.append((_name, args, dict(kwargs)))
            return _real(*args, **kwargs)

        monkeypatch.setattr(module, name, recorded)
    return calls


@pytest.fixture(autouse=True)
def reset_spies():
    yield
    plugin_host.host.cache_clear()


def names(calls):
    return [name for name, _args, _kwargs in calls]


def passed(calls, function, *args, **kwargs):
    """The last recorded call of ``function`` equals the released call site ``function(*args, **kwargs)``.

    Every parameter of the real signature must get the same value, defaults included, so a dropped, trimmed or
    pinned argument fails. The positional and keyword arguments must also match as written there, so an argument
    the call site leaves out must not be passed either.
    """
    recorded = [call for call in calls if call[0] == function.__name__]
    assert recorded, function.__name__
    _name, got_args, got_kwargs = recorded[-1]
    signature = inspect.signature(function)

    def bound(positional, keywords):
        arguments = signature.bind(*positional, **keywords)
        arguments.apply_defaults()
        return dict(arguments.arguments)

    assert bound(got_args, got_kwargs) == bound(args, kwargs)
    assert (got_args, got_kwargs) == (args, kwargs)


def invoke(view, operation, target, runtime, call):
    if operation.os in ("exos", "fabric_engine", "arista_eos", "juniper_junos"):
        # Bind the actual functions after the spies have been installed.
        plugin_host.host.cache_clear()
        assert plugin_host.registry().select(operation).handler is view.select(operation).handler
        return plugin_host.plugin_call(operation.name, operation.os, call, target=target, runtime=runtime)
    if operation.os in ("linux", "ruckus_unleashed", "ruckus_zoneflex"):
        # The Linux and Ruckus handlers take the runtime from the request and check device and journal themselves.
        plugin_host.host.cache_clear()
        assert plugin_host.registry().select(operation).handler is view.select(operation).handler
        if hasattr(call, "runtime"):
            call = replace(call, runtime=runtime)
        return plugin_host.plugin_call(operation.name, operation.os, call, target=target)
    with view.pin(operation, nullcontext(PluginResources(target, services=runtime))) as run:
        return run(call)


# ---------------------------------------------------------------------------------------------------------------
# Startup and completeness
# ---------------------------------------------------------------------------------------------------------------

def declared_admin(catalog):
    return {(Operation(ADMIN, s.name, cap.operation), cap.variant.name): cap.kind
            for p in declared.declarations(ADMIN, catalog) for s in p.systems for cap in s.capabilities
            if cap.role is ADMIN}


def test_every_declared_admin_binding_has_exactly_one_handler_and_startup_binds_them(view):
    catalog = legacy.catalogs()
    expected = declared_admin(catalog)
    handlers = legacy.bindings(catalog)
    # 854 profile operations of 1.0.23, two ZoneFlex families of 1.0.27, the profile batch on five OS, one disclosure
    # per Admin OS and three grammars
    native = {op for op in view.operations if op.os in NATIVE_OS}
    assert len(native) == 139 + 34 + 25 + 96 + 127 and not native.intersection(op for op, _ in handlers)
    assert handlers.keys() == expected.keys() and len(expected) + len(native) == 854 + 2 + 5 + 10 + 3
    assert {op for op, _ in expected if op.name == "batch:update"} == {
        Operation(ADMIN, os, "batch:update") for os in ADAPTED_BATCH_OS}
    assert len({id(handler) for handler in handlers.values()}) == len(handlers)
    for (operation, _), handler in handlers.items():
        assert handler.operation == operation and handler.kind is expected[operation, "default"]
    adapted = {op for op in view.operations if any(op.os == s.name for p in view.plugins if p.id.adapted
                                                   for s in p.systems)}
    assert len(adapted) == 453
    assert adapted == {op for op, _ in expected}
    for op in adapted:
        handler = view.select(op).handler
        assert isinstance(handler, legacy._Binding) and handler.operation == op
    assert {p.id for p in view.plugins if p.id.adapted} == {f for f in Family if f.adapted} == {Family.CISCO}


def test_a_missing_or_extra_binding_fails_the_start(monkeypatch):
    from netops_core.registry import Registry

    catalog = legacy.catalogs()
    handlers = legacy.bindings(catalog)
    for operation in (Operation(ADMIN, "exos", "vlan:create"), Operation(ADMIN, "fabric_engine", "pair:smlt:update"),
                      Operation(ADMIN, "ruckus_zoneflex", "radio:update"), Operation(ADMIN, "linux", "disclosure"),
                      Operation(ADMIN, "cisco_nxos", "secret_syntax")):
        partial = dict(handlers)
        if operation.os in NATIVE_OS:
            assert (operation, "default") not in partial
            partial[operation, "default"] = next(iter(handlers.values()))
            with pytest.raises(ValueError, match="unexpected"):
                Registry(ADMIN, partial, catalogs=catalog)
            continue
        del partial[operation, "default"]
        with pytest.raises(ValueError, match="missing handler"):
            Registry(ADMIN, partial, catalogs=catalog)
    extra = dict(handlers)
    extra[Operation(ADMIN, "juniper_junos_els", "vlan:create"), "default"] = handlers[
        Operation(ADMIN, "cisco_nxos", "vlan:create"), "default"]
    with pytest.raises(ValueError, match="unexpected"):
        Registry(ADMIN, extra, catalogs=catalog)
    # A grammar without its Admin source stops startup.
    monkeypatch.setattr(legacy, "GRAMMARS", {k: v for k, v in legacy.GRAMMARS.items() if k != "cisco_nxos"})
    with pytest.raises(ValueError, match="grammar"):
        legacy.registry()


def test_the_adapter_imports_neither_helper_nor_auditor():
    tree = ast.parse(Path(legacy.__file__).read_text(encoding="utf-8"))
    names = [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
    names += [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
    assert not [name for name in names if name.startswith(("netops_helper", "netops_auditor"))]


# ---------------------------------------------------------------------------------------------------------------
# Plans and steps: test_plan_required_every_table through the registry, one call per invocation
# ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("case", list(ADAPTED_CASES.values()), ids=list(ADAPTED_CASES))
def test_plan_required_every_table_through_the_binding(tmp_path, monkeypatch, view, case):
    device, runtime, name, item = case(tmp_path, monkeypatch)
    platform = runtime.config.devices[name].platform
    operation = Operation(ADMIN, system_for(view, platform), f"{item.table}:{item.op}")
    assert view.select(operation).kind in (CapabilityKind.PROFILE, CapabilityKind.STEP_ADAPTER)
    calls = spy(monkeypatch, execute, "preview", "apply")

    preview = invoke(view, operation, name, runtime, legacy.Preview(item))
    assert preview["result"] == "ready", preview
    assert preview["table"] == item.table and preview["platform"] == platform
    assert names(calls) == ["preview"]
    # mcp_server.py:680
    passed(calls, execute.preview, runtime, name, item, allow_lab=False)

    sessions = []
    factory = runtime.access_factory
    runtime.access_factory = lambda target: sessions.append(target.name) or factory(target)
    blocks = [list(block) for block in device.applied_blocks]
    records = len(runtime.store.records())
    with pytest.raises(Rejected) as refused:
        invoke(view, operation, name, runtime, legacy.Apply(item))
    assert refused.value.reason_codes == ["plan_changed"]
    assert sessions == [] and [list(block) for block in device.applied_blocks] == blocks
    assert runtime.store.request(item.request_id) is None and len(runtime.store.records()) == records
    assert names(calls) == ["preview", "apply"]
    passed(calls, execute.apply, runtime, name, item, expected_plan_sha256=None, allow_lab=False)

    record = invoke(view, operation, name, runtime, legacy.Apply(item, preview["plan_sha256"]))
    assert record["result"] == "confirmed", (record.get("reason"), [step["step"] for step in record["steps"]])
    assert sessions and len(device.applied_blocks) > len(blocks)
    assert names(calls) == ["preview", "apply", "apply"]
    # mcp_server.py:503
    passed(calls, execute.apply, runtime, name, item, expected_plan_sha256=preview["plan_sha256"], allow_lab=False)


def test_a_call_for_another_operation_os_or_verb_is_refused_before_admin_runs(tmp_path, monkeypatch, view):
    device, runtime, name, item = ADAPTED_CASES["exos-vlan"](tmp_path, monkeypatch)
    calls = spy(monkeypatch, execute, "preview", "apply", "undo", "preview_undo")
    spy(monkeypatch, engine, "build_plan_with_operation", calls=calls)
    spy(monkeypatch, pair_module, "operate", calls=calls)
    bound = Operation(ADMIN, "exos", f"{item.table}:{item.op}")
    other_verb = next(op for op in view.operations if op.os == "exos" and op.name.startswith(item.table + ":")
                      and op != bound)
    other_os = next(op for op in view.operations if op.name == bound.name and op.os == "fabric_engine")
    undo_only = Operation(ADMIN, "cisco_nxos", "undo:span-session:delete")
    sessions = []
    factory = runtime.access_factory
    runtime.access_factory = lambda target: sessions.append(target.name) or factory(target)
    blocks = [list(block) for block in device.applied_blocks]
    for operation, call in (
        (other_verb, legacy.Preview(item)),
        (other_verb, legacy.Apply(item, "0" * 64)),
        (other_os, legacy.Preview(item)),
        (other_os, legacy.Apply(item, "0" * 64)),
        (bound, legacy.Pair((item, item))),
        (bound, legacy.Disclosure({})),
        (bound, legacy.Grammar()),
        (bound, legacy.Undo("0" * 32, "no such change")),
        (bound, item),
        (undo_only, legacy.Preview(item)),
        (Operation(ADMIN, "exos", "disclosure"), legacy.Preview(item)),
        (Operation(ADMIN, "exos", "secret_syntax"), legacy.Preview(item)),
    ):
        with pytest.raises(MissingOperation) as refused:
            invoke(view, operation, name, runtime, call)
        assert refused.value.operation == operation and item.request_id not in str(refused.value)
    assert calls == [] and sessions == [] and [list(block) for block in device.applied_blocks] == blocks
    # A request on another target (here an unknown device) never reaches Admin.
    with pytest.raises(MissingOperation):
        invoke(view, bound, "unknown", runtime, legacy.Preview(item))
    assert calls == []


def test_junos_els_gets_no_admin_binding(view):
    assert view.systems["juniper_junos_els"].role_keys.admin is None
    assert not [op for op in view.operations if op.os == "juniper_junos_els"]
    with pytest.raises(MissingOperation):
        view.select(Operation(ADMIN, "juniper_junos_els", "interface:update"))


def test_offline_plan_keeps_result_and_errors_and_undo_verbs_need_undo(monkeypatch, view, exos_snapshot):
    calls = spy(monkeypatch, engine, "build_plan_with_operation")
    request = parse_request(request_bytes(table="vlan", key="guest", changes={"tag": 3000}))
    # the options of admin plan (cli.py:955), with values other than their defaults
    options = {"firmware": "33.7.1.6", "protected": {"vlan": ["Default"]}, "ports": None, "vdom": None}
    expected = engine.build_plan("exos", exos_snapshot, request, **options)
    calls.clear()
    plan, selected = invoke(view, Operation(ADMIN, "exos", "vlan:create"), "offline", None,
                            legacy.Plan(exos_snapshot, request, dict(options)))
    assert plan == expected and selected is not None and names(calls) == ["build_plan_with_operation"]
    # cli.py:955 calls build_plan, which passes its arguments unchanged on (engine.py:689)
    passed(calls, engine.build_plan_with_operation, "exos", exos_snapshot, request, firmware="33.7.1.6",
           protected={"vlan": ["Default"]}, ports=None, vdom=None)
    with pytest.raises(Rejected) as original:
        engine.build_plan("exos", exos_snapshot, request, firmware=None)
    with pytest.raises(Rejected) as adapted:
        invoke(view, Operation(ADMIN, "exos", "vlan:create"), "offline", None,
               legacy.Plan(exos_snapshot, request, {"firmware": None}))
    assert adapted.value.reasons == original.value.reasons
    calls.clear()
    span = parse_request(request_bytes(table="span-session", op="delete", key="1", changes={}))
    undo_only = Operation(ADMIN, "cisco_nxos", "undo:span-session:delete")
    for options in ({}, {"undo": False}, {"undo": "yes"}):
        with pytest.raises(MissingOperation):
            invoke(view, undo_only, "offline", None, legacy.Plan(b"", span, options))
    with pytest.raises(MissingOperation):
        invoke(view, Operation(ADMIN, "exos", "vlan:create"), "offline", None,
               legacy.Plan(exos_snapshot, request, {"platform": "eos"}))
    assert calls == []


# ---------------------------------------------------------------------------------------------------------------
# Special paths: Fabric Engine pair and ZoneFlex, including the journaled return
# ---------------------------------------------------------------------------------------------------------------

def test_fabric_engine_pair_through_the_pair_binding(tmp_path, monkeypatch, view):
    lab, runtime, body, peers = fe_pair.mcp_pair_lab(tmp_path, monkeypatch)
    operation = Operation(ADMIN, "fabric_engine", "pair:virtual-ist:create")
    assert view.select(operation).kind is CapabilityKind.STEP_ADAPTER
    requests = fabric_engine_pair.requests(**body)
    with pytest.raises(MissingOperation):
        view.select(Operation(ADMIN, "fabric_engine", "virtual-ist:create"))
    calls = spy(monkeypatch, pair_module, "operate")
    spy(monkeypatch, execute, "undo", "preview_undo", calls=calls)

    # Both requests must belong to this binding and the first names the target.
    for wrong in (legacy.Pair((requests[1], requests[0])), legacy.Pair(requests[:1]), legacy.Preview(requests[0])):
        with pytest.raises(MissingOperation):
            invoke(view, operation, peers[0], runtime, wrong)
    assert calls == [] and lab.events == []

    preview = invoke(view, operation, peers[0], runtime, legacy.Pair(requests))
    assert preview["result"] == "ready", preview
    # mcp_server.py:705, the only call site outside the pair module, passes no issue
    passed(calls, pair_module.operate, runtime, requests, apply=False, expected=None)
    with pytest.raises(Rejected) as refused:
        invoke(view, operation, peers[0], runtime, legacy.Pair(requests, apply=True, expected_plan_sha256="0" * 64))
    assert refused.value.reason_codes == ["plan_changed"] and lab.writes == [0, 0]
    approved = invoke(view, operation, peers[0], runtime,
                      legacy.Pair(requests, apply=True, expected_plan_sha256=preview["plan_sha256"]))
    assert approved["result"] == "confirmed", approved
    passed(calls, pair_module.operate, runtime, requests, apply=True, expected=preview["plan_sha256"])
    assert lab.writes == [1, 1] and names(calls) == ["operate"] * 3

    for index, name in enumerate(peers):
        request = dict(device=name, table="startup-config", key="startup-config", op="save", changes={},
                       reason="Save the approved pair", user_request="Save the lab config", request_id=f"example-save-{index}")
        planned = mcp_server.admin_preview(**request)
        assert planned["result"] == "ready", planned
        assert mcp_server.admin_apply(**request, expected_plan_sha256=planned["plan_sha256"])["result"] == "confirmed"
    calls.clear()
    undo = Operation(ADMIN, "fabric_engine", "pair:virtual-ist:create")
    with pytest.raises(MissingOperation):
        invoke(view, Operation(ADMIN, "fabric_engine", "pair:smlt:update"), peers[0], runtime,
               legacy.Undo(approved["change_id"], "Restore the original pair", endpoint_impact=body["key"]))
    with pytest.raises(MissingOperation):
        invoke(view, undo, peers[1], runtime,
               legacy.Undo(approved["change_id"], "Restore the original pair", endpoint_impact=body["key"]))
    assert calls == []
    reason = "Restore the original pair"
    inverse = invoke(view, undo, peers[0], runtime, legacy.Undo(
        approved["change_id"], reason, endpoint_impact=body["key"], issue=True, allow_lab=True))
    assert inverse["result"] == "ready", inverse
    # cli.py:222 (admin undo --preview)
    passed(calls, execute.preview_undo, runtime, approved["change_id"], reason, issue=True, allow_lab=True,
           endpoint_impact=body["key"])
    restored = invoke(view, undo, peers[0], runtime, legacy.Undo(
        approved["change_id"], reason, apply=True, expected_plan_sha256=inverse["plan_sha256"],
        endpoint_impact=body["key"], allow_lab=True))
    assert restored["result"] == "confirmed", restored
    # cli.py:227 (admin undo)
    passed(calls, execute.undo, runtime, approved["change_id"], reason,
           expected_plan_sha256=inverse["plan_sha256"], allow_lab=True, endpoint_impact=body["key"])
    assert lab.sides == [0, 0] and lab.writes == [2, 2]
    # the pair return runs fabric_engine_pair.operate inside execute (counted above)
    assert names(calls).count("preview_undo") == 1 and names(calls).count("undo") == 1


def test_zoneflex_through_its_own_binding_and_return(zoneflex, monkeypatch, view):
    runtime, ap, _clock = zf.enrolled(zoneflex)
    item = zf.request()
    operation = Operation(ADMIN, "ruckus_zoneflex", "device-name:update")
    assert view.select(operation).kind is CapabilityKind.STEP_ADAPTER
    calls = spy(monkeypatch, execute, "preview", "apply", "undo", "preview_undo")
    preview = invoke(view, operation, "ap", runtime, legacy.Preview(item))
    assert preview["result"] == "ready", preview
    with pytest.raises(Rejected):
        invoke(view, operation, "ap", runtime, legacy.Apply(item))
    assert ap.name == zf.BEFORE
    result = invoke(view, operation, "ap", runtime, legacy.Apply(item, preview["plan_sha256"]))
    assert result["result"] == "confirmed" and ap.name == zf.AFTER
    assert names(calls) == ["preview", "apply", "apply"]
    unissued = invoke(view, operation, "ap", runtime, legacy.Undo(result["change_id"], "return the name"))
    assert unissued["result"] == "ready" and unissued["commands"] == ["set device-name " + zf.BEFORE]
    # mcp_server.py:783 with mcp_undo disabled
    passed(calls, execute.preview_undo, runtime, result["change_id"], "return the name", issue=False,
           allow_lab=False, endpoint_impact=None)
    inverse = invoke(view, operation, "ap", runtime, legacy.Undo(result["change_id"], "return the name", issue=True))
    assert inverse["result"] == "ready" and inverse["commands"] == ["set device-name " + zf.BEFORE]
    # mcp_server.py:783 with mcp_undo enabled
    passed(calls, execute.preview_undo, runtime, result["change_id"], "return the name", issue=True,
           allow_lab=False, endpoint_impact=None)
    with pytest.raises(MissingOperation):
        invoke(view, Operation(ADMIN, "ruckus_zoneflex", "radio:update"), "ap", runtime,
               legacy.Undo(result["change_id"], "return the name"))
    restored = invoke(view, operation, "ap", runtime, legacy.Undo(
        result["change_id"], "return the name", apply=True, expected_plan_sha256=inverse["plan_sha256"]))
    assert restored["result"] == "confirmed" and ap.name == zf.BEFORE
    # mcp_server.py:814
    passed(calls, execute.undo, runtime, result["change_id"], "return the name",
           expected_plan_sha256=inverse["plan_sha256"], allow_lab=False, endpoint_impact=None)
    assert names(calls) == ["preview", "apply", "apply", "preview_undo", "preview_undo", "undo"]


def refused_before_admin(view, monkeypatch, runtime, name, item, operation, other):
    """Every call that does not belong to the binding, its device or its journal record is refused unread."""
    os, undo = operation.os, "undo:" + operation.name
    calls = spy(monkeypatch, execute, "preview", "apply", "undo", "preview_undo")
    spy(monkeypatch, engine, "build_plan_with_operation", calls=calls)
    for bound, target, call in (
        (Operation(ADMIN, os, other), name, legacy.Preview(item)),
        (Operation(ADMIN, os, other), name, legacy.Apply(item, "0" * 64)),
        (Operation(ADMIN, os, "disclosure"), name, legacy.Preview(item)),
        (operation, "unknown", legacy.Preview(item)),
        (operation, name, legacy.Plan(b"", item, {"platform": "eos"})),
        (operation, name, legacy.Undo("0" * 32, "no such change")),
        (operation, name, legacy.Pair((item, item))),
        (operation, name, legacy.Grammar()),
        (operation, name, legacy.Disclosure({})),
        (operation, name, item),
    ):
        with pytest.raises(MissingOperation) as refused:
            invoke(view, bound, target, runtime, call)
        assert refused.value.operation == bound and item.request_id not in str(refused.value)
    for call in (legacy.Preview(item), legacy.Apply(item, "0" * 64), legacy.Undo("0" * 32, "no such change")):
        with pytest.raises(MissingOperation):
            invoke(view, operation, name, None, call)
    # The same target under another platform.
    with monkeypatch.context() as patch:
        patch.setitem(runtime.config.devices, name, replace(runtime.config.devices[name], platform="eos"))
        with pytest.raises(MissingOperation):
            invoke(view, operation, name, runtime, legacy.Preview(item))
    with pytest.raises(MissingOperation):
        view.select(Operation(ADMIN, os, undo))
    assert calls == []


def test_zoneflex_refuses_foreign_calls_before_admin_runs(zoneflex, monkeypatch, view):
    runtime, ap, _clock = zf.enrolled(zoneflex)
    refused_before_admin(view, monkeypatch, runtime, "ap", zf.request(),
                         Operation(ADMIN, "ruckus_zoneflex", "device-name:update"), "radio:update")
    assert ap.name == zf.BEFORE


def test_unleashed_through_its_own_binding_and_return(tmp_path, monkeypatch, view):
    runtime, target = e23.lab(tmp_path)
    name, item = "ap", e23.change("wlan-tuning", e23.WLAN, load_balancing="enabled", directed_threshold=10)
    operation = Operation(ADMIN, "ruckus_unleashed", "wlan-tuning:update")
    assert view.select(operation).kind is CapabilityKind.PROFILE
    refused_before_admin(view, monkeypatch, runtime, name, item, operation, "wlan-roaming:update")
    before = e23.tuning(target)
    calls = spy(monkeypatch, execute, "preview", "apply", "undo", "preview_undo")
    preview = invoke(view, operation, name, runtime, legacy.Preview(item))
    assert preview["result"] == "ready", preview
    passed(calls, execute.preview, runtime, name, item, allow_lab=False)
    with pytest.raises(Rejected) as refused:
        invoke(view, operation, name, runtime, legacy.Apply(item))
    assert refused.value.reason_codes == ["plan_changed"] and e23.tuning(target) == before
    record = invoke(view, operation, name, runtime, legacy.Apply(item, preview["plan_sha256"]))
    assert record["result"] == "confirmed" and e23.tuning(target) != before
    passed(calls, execute.apply, runtime, name, item, expected_plan_sha256=preview["plan_sha256"], allow_lab=False)
    calls.clear()
    # The journal names the operation of the change.
    with pytest.raises(MissingOperation):
        invoke(view, Operation(ADMIN, "ruckus_unleashed", "wlan:update"), name, runtime,
               legacy.Undo(record["change_id"], "return it"))
    assert calls == []
    inverse = invoke(view, operation, name, runtime, legacy.Undo(record["change_id"], "return it", issue=True))
    assert inverse["result"] == "ready", inverse
    passed(calls, execute.preview_undo, runtime, record["change_id"], "return it", issue=True, allow_lab=False,
           endpoint_impact=None)
    restored = invoke(view, operation, name, runtime, legacy.Undo(
        record["change_id"], "return it", apply=True, expected_plan_sha256=inverse["plan_sha256"]))
    assert restored["result"] == "confirmed" and e23.tuning(target) == before
    passed(calls, execute.undo, runtime, record["change_id"], "return it",
           expected_plan_sha256=inverse["plan_sha256"], allow_lab=False, endpoint_impact=None)


zoneflex = zf.zoneflex
enrolled, fake, runtime = lx.enrolled, lx.fake, lx.runtime


@pytest.mark.parametrize("os, platform, count", [
    ("linux", "linux", 34), ("ruckus_unleashed", "ruckus", 16), ("ruckus_zoneflex", "ruckus_zoneflex", 9)])
def test_the_declaration_names_the_operations_of_the_admin_profiles(view, os, platform, count):
    from netops_admin.profiles import load_profiles

    expected = ["disclosure"]
    for profile in load_profiles().values():
        if profile.platform == platform:
            expected += [f"{profile.table}:{op}" for op in profile.ops]
            expected += [f"undo:{profile.table}:{op}" for op in profile.undo_ops]
    assert [op.name for op in view.operations if op.os == os] == expected and len(expected) == count


def test_linux_through_its_own_binding_and_return(runtime, fake, monkeypatch, view):
    key, name = "eth1:192.0.2.20/24", lx.DEVICE
    item = lx.request("ip-address", "create", key)
    operation = Operation(ADMIN, "linux", "ip-address:create")
    assert view.select(operation).kind is CapabilityKind.STEP_ADAPTER
    calls = spy(monkeypatch, execute, "preview", "apply", "undo", "preview_undo")
    spy(monkeypatch, engine, "build_plan_with_operation", calls=calls)
    before = lx.addresses(fake)
    for bound, target, call in (
        (Operation(ADMIN, "linux", "ip-address:delete"), name, legacy.Preview(item)),
        (Operation(ADMIN, "linux", "vlan:create"), name, legacy.Apply(item, "0" * 64)),
        (Operation(ADMIN, "linux", "undo:ip-address:create"), name, legacy.Preview(item)),
        (Operation(ADMIN, "linux", "undo:ip-address:create"), name, legacy.Undo("0" * 32, "no such change")),
        (Operation(ADMIN, "linux", "undo:ip-address:create"), name, legacy.Plan(b"", item, {})),
        (Operation(ADMIN, "linux", "disclosure"), name, legacy.Preview(item)),
        (operation, "unknown", legacy.Preview(item)),
        (operation, name, legacy.Plan(b"", item, {"platform": "eos"})),
        (operation, name, legacy.Undo("0" * 32, "no such change")),
        (operation, name, legacy.Pair((item, item))),
        (operation, name, legacy.Grammar()),
        (operation, name, legacy.Disclosure({})),
        (operation, name, item),
    ):
        with pytest.raises(MissingOperation) as refused:
            invoke(view, bound, target, runtime, call)
        assert refused.value.operation == bound and item.request_id not in str(refused.value)
    # Without a runtime there is no device and no journal to check.
    for call in (legacy.Preview(item), legacy.Apply(item, "0" * 64), legacy.Undo("0" * 32, "no such change")):
        with pytest.raises(MissingOperation):
            invoke(view, operation, name, None, call)
    # The same target under another platform.
    device = runtime.config.devices[name]
    with monkeypatch.context() as patch:
        patch.setitem(runtime.config.devices, name, replace(device, platform="eos"))
        with pytest.raises(MissingOperation):
            invoke(view, operation, name, runtime, legacy.Preview(item))
    assert calls == [] and lx.addresses(fake) == before

    preview = invoke(view, operation, name, runtime, legacy.Preview(item))
    assert preview["result"] == "ready", preview
    passed(calls, execute.preview, runtime, name, item, allow_lab=False)
    with pytest.raises(Rejected) as refused:
        invoke(view, operation, name, runtime, legacy.Apply(item))
    assert refused.value.reason_codes == ["linux_preview_required"] and lx.addresses(fake) == before
    record = invoke(view, operation, name, runtime, legacy.Apply(item, preview["plan_sha256"]))
    assert record["result"] == "confirmed", record
    passed(calls, execute.apply, runtime, name, item, expected_plan_sha256=preview["plan_sha256"], allow_lab=False)
    calls.clear()
    # The journal names the operation and the device of the change.
    for bound, target in ((Operation(ADMIN, "linux", "vlan:create"), name), (operation, "unknown")):
        with pytest.raises(MissingOperation):
            invoke(view, bound, target, runtime, legacy.Undo(record["change_id"], "return it", endpoint_impact=key))
    assert calls == []
    inverse = invoke(view, operation, name, runtime,
                     legacy.Undo(record["change_id"], "return it", issue=True, endpoint_impact=key))
    assert inverse["result"] == "ready", inverse
    passed(calls, execute.preview_undo, runtime, record["change_id"], "return it", issue=True, allow_lab=False,
           endpoint_impact=key)
    restored = invoke(view, operation, name, runtime, legacy.Undo(
        record["change_id"], "return it", apply=True, expected_plan_sha256=inverse["plan_sha256"], endpoint_impact=key))
    assert restored["result"] == "confirmed" and lx.addresses(fake) == before
    passed(calls, execute.undo, runtime, record["change_id"], "return it",
           expected_plan_sha256=inverse["plan_sha256"], allow_lab=False, endpoint_impact=key)


# ---------------------------------------------------------------------------------------------------------------
# The profile batch of 1.0.23 on NX-OS, EOS, Junos, IOS and IOS XE, with the arguments of the operator commands
# ---------------------------------------------------------------------------------------------------------------

lab = nx_batch.lab


def test_profile_batch_through_the_batch_binding_with_the_cli_arguments(lab, monkeypatch, view):
    device, runtime = lab
    for os in BATCH_OS:
        assert view.select(Operation(ADMIN, os, "batch:update")).kind is CapabilityKind.PROFILE
    for os in ("exos", "fabric_engine", "linux", "ruckus_zoneflex"):
        with pytest.raises(MissingOperation):
            view.select(Operation(ADMIN, os, "batch:update"))
    operation = Operation(ADMIN, "cisco_nxos", "batch:update")
    name = nx_batch.DEVICE
    item = nx_batch.batch(nx_batch.CREATE_VLAN, nx_batch.MOVE_PORT)
    single = nx_batch.request(**nx_batch.CREATE_VLAN)
    calls = spy(monkeypatch, execute, "preview", "apply", "undo", "preview_undo")
    # A batch goes only through the batch binding of its own OS, a single profile change never through it.
    for bound, call in ((operation, legacy.Preview(single)),
                        (Operation(ADMIN, "cisco_nxos", "vlan:create"), legacy.Preview(item)),
                        (Operation(ADMIN, "arista_eos", "batch:update"), legacy.Preview(item))):
        with pytest.raises(MissingOperation):
            invoke(view, bound, name, runtime, call)
    assert calls == [] and not device.applied_blocks

    preview = invoke(view, operation, name, runtime, legacy.Preview(item, allow_lab=True))
    assert preview["result"] == "ready", preview
    # cli.py:144 (admin preview)
    passed(calls, execute.preview, runtime, name, item, allow_lab=True)
    with pytest.raises(Rejected) as refused:
        invoke(view, operation, name, runtime, legacy.Apply(item, allow_lab=True))
    assert refused.value.reason_codes == ["plan_changed"] and not device.applied_blocks
    record = invoke(view, operation, name, runtime, legacy.Apply(item, preview["plan_sha256"], allow_lab=True))
    assert record["result"] == "confirmed", record
    # cli.py:230 (admin apply)
    passed(calls, execute.apply, runtime, name, item, expected_plan_sha256=preview["plan_sha256"],
           allow_lab=True)

    inverse = invoke(view, operation, name, runtime,
                     legacy.Undo(record["change_id"], "restore", issue=True, allow_lab=True))
    assert inverse["result"] == "ready", inverse
    # cli.py:222 (admin undo --preview)
    passed(calls, execute.preview_undo, runtime, record["change_id"], "restore", issue=True, allow_lab=True,
           endpoint_impact=None)
    restored = invoke(view, operation, name, runtime, legacy.Undo(
        record["change_id"], "restore", apply=True, expected_plan_sha256=inverse["plan_sha256"], allow_lab=True))
    assert restored["result"] == "confirmed", restored
    # cli.py:227 (admin undo)
    passed(calls, execute.undo, runtime, record["change_id"], "restore",
           expected_plan_sha256=inverse["plan_sha256"], allow_lab=True, endpoint_impact=None)
    assert names(calls) == ["preview", "apply", "apply", "preview_undo", "undo"]
    assert device.clean()


# ---------------------------------------------------------------------------------------------------------------
# Disclosure and grammars
# ---------------------------------------------------------------------------------------------------------------

def test_disclosure_binding_returns_the_public_admin_document(view):
    document = {"result": "ready", "commands": ["configure snmpv3 add user u authentication md5 x"],
                "routing_key": "R0uting-Key-Canary"}
    for os in ("exos", "linux", "ruckus_zoneflex", "fabric_engine"):
        result = invoke(view, Operation(ADMIN, os, "disclosure"), "any", None, legacy.Disclosure(dict(document)))
        assert result == public_output.response(dict(document))
        assert "R0uting-Key-Canary" not in repr(result)


def test_grammars_come_from_the_released_admin_modules_and_mask_values(view):
    sources = {"cisco_nxos": exec_nxos.cisco, "exos": exos_save.exos_syntax, "fabric_engine": fabric_engine_save.voss}
    # exos and fabric_engine are native: their grammar comes from P/xt through the registry, not from declared.GRAMMARS
    assert set(sources) == {*declared.GRAMMARS, "exos", "fabric_engine"}
    grammars = {os: invoke(view, Operation(ADMIN, os, "secret_syntax"), "any", None, legacy.Grammar())
                for os in sources}
    assert all(grammars[os] is sources[os] for os in sources)
    assert declared.GRAMMARS["cisco_nxos"] is formats.CommandGrammar
    nxos = grammars["cisco_nxos"]
    assert nxos.Masker("nxos").command("  key-string x")[0] == "  key-string " + nxos.REDACTED
    exos = grammars["exos"]
    line = 'configure isis vlan v-core hello-password encrypted hmac-md5 "#$QUFBQQ==" level 2'
    assert exos.Masker().line(line) == "configure isis vlan v-core hello-password encrypted hmac-md5 %s level 2" % (
        exos.MASK)
    voss = grammars["fabric_engine"]
    assert voss.mask_line("username u1 password MySecretKey-psk") == "username u1 password " + voss.MASK
    assert "MySecretKey-psk" not in voss.mask_text("username u1 password MySecretKey-psk\n")
    for os in ("exos", "linux", "juniper_junos"):
        if os not in sources:
            with pytest.raises(MissingOperation):
                view.select(Operation(ADMIN, os, "secret_syntax"))


@pytest.mark.parametrize(("operation", "call"), (
    (Operation(ADMIN, "exos", "secret_syntax"), legacy.Grammar()),
    (Operation(ADMIN, "exos", "disclosure"), legacy.Disclosure({"text": "unprocessed"})),
), ids=("secret_syntax", "disclosure"))
def test_lost_grammar_or_disclosure_binding_after_startup_refuses_without_output(view, operation, call):
    # The intact binding answers this very call, so the refusal below can only come from the lost binding.
    assert invoke(view, operation, "any", None, call) is not None
    handler = view.select(operation).handler
    output = []
    try:
        object.__setattr__(view.select(operation), "handler", None)
        with pytest.raises(MissingOperation):
            with view.pin(operation, nullcontext(PluginResources("any"))) as run:
                output.append(run(call))
    finally:
        object.__setattr__(view.select(operation), "handler", handler)
    assert output == []
    assert invoke(view, operation, "any", None, call) is not None


def test_isolated_fabric_engine_vlan_through_registry(view, admin):
    runtime, wire, _ = admin
    wire.running = fe.fixture("running-derived")
    wire.configure_profile = lambda command: fe.configure_vlan(wire, command)
    fe.enrollment.run(runtime, "example", None, fabric_engine=True)
    item = parse_request(json.dumps(fe.vlan_body()).encode())
    operation = Operation(ADMIN, "fabric_engine", "vlan:create")
    plan = invoke(view, operation, "example", runtime, legacy.Preview(item))
    assert plan["result"] == "ready"
    result = invoke(view, operation, "example", runtime, legacy.Apply(item, plan["plan_sha256"]))
    assert result["result"] == "confirmed"
    assert b"vlan create 3999" in wire.running


def test_pair_second_cancel_failure_reverts_both_through_registry(tmp_path, monkeypatch, view):
    lab, runtime, body, peers = fe_pair.mcp_pair_lab(tmp_path, monkeypatch)
    requests = fabric_engine_pair.requests(**body)
    operation = Operation(ADMIN, "fabric_engine", "pair:virtual-ist:create")
    plan = invoke(view, operation, peers[0], runtime, legacy.Pair(requests))
    lab.failure = "cancel"
    result = invoke(view, operation, peers[0], runtime,
                    legacy.Pair(requests, apply=True, expected_plan_sha256=plan["plan_sha256"]))
    assert result["result"] == "reverted"
    assert ("cancel-refused", 1) in lab.events
    assert lab.events.index(("inverse", 1)) < lab.events.index(("inverse", 0))
    assert lab.sides == [0, 0] and lab.armed == [False, False]


@pytest.mark.parametrize("entry", ["cli", "mcp_server"])
def test_extreme_admin_host_and_runtime_in_clean_process(entry):
    script = f"""
from netops.bootstrap import provide_admin_configuration
provide_admin_configuration()
from netops_admin import {entry}, engine, execute, legacy, plugin_host, public_output
from netops_core.plugins.xt.adapter.bindings import ADMIN_HOST_MEMBERS, REQUEST_KINDS
host = plugin_host.host()
for path in ADMIN_HOST_MEMBERS:
    group, name = path.split(".")
    assert getattr(getattr(host, group), name).__wrapped__ is getattr(globals()[group], name), path
for name, needed in REQUEST_KINDS.items():
    assert ("runtime" in getattr(legacy, name).__dataclass_fields__) == needed, name
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)
