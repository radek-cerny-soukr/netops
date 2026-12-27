"""Auditor contracts at the transition from adapted to native rule catalogs."""

from contextlib import contextmanager
from dataclasses import replace
import subprocess
import sys

import pytest

from netops_auditor import legacy, plugin_host
from netops_core import api, registry, rules
from netops_core.domain import Operation, Role, Variant
from netops_core.identity import NO_BUILD, DeviceIdentity, SessionIdentity


SYSTEMS = [
    ("arista-eos", "arista_eos", api.Family.ARISTA, 20),
    ("juniper-junos", "juniper_junos", api.Family.JUNIPER, 19),
    ("juniper-junos", "juniper_junos_els", api.Family.JUNIPER, 19),
]


def test_request_types_are_shared_with_core():
    assert legacy.RuleRequest is api.RuleRequest
    assert legacy.DisclosureRequest is api.AuditDisclosure


@pytest.mark.parametrize("key,os,family,count", SYSTEMS)
def test_layers_follow_registration(key, os, family, count, monkeypatch):
    for platform in (key, os):
        assert plugin_host.family_layer(platform, "audit.collect_role") is None
        assert plugin_host.family_layer(platform, "audit.cli_role") is None
        audit = plugin_host.family_layer(platform, "audit.disclosure_role")
        assert not family.adapted
        assert audit is registry.layer(family, "audit.uaudit")
        assert len(audit.catalog_checks()[1]) == count
        with pytest.raises(KeyError) as missing:
            plugin_host.family_layer(platform, "audit.unknown")
        assert missing.value.args == ((family, "audit.unknown"),)

    def broken(selected, name):
        assert (selected, name) == (family, "audit.uaudit")
        raise KeyError("inside layer")

    monkeypatch.setattr(registry, "layer", broken)
    with pytest.raises(KeyError, match="inside layer"):
        plugin_host.family_layer(os, "audit.disclosure_role")


def test_start_assembles_only_the_auditor_without_collection():
    script = """
import sys
from netops_auditor import plugin_host
from netops_core import plugins
from netops_core.domain import Role
from netops_core.api import Family

view = plugin_host.registry()
native = plugin_host.native_registry()
assert plugin_host.registry() is view and plugin_host.native_registry() is native
assert len(view.operations) == 397 and len(native.operations) == 331
assert set(view.operations) - set(native.operations) == {op for op in view.operations if op.os.startswith("cisco_")}
assert all(op.role is Role.AUDITOR for op in view.operations)
assert {p.id for p in view.plugins if p.id.adapted} == {Family.CISCO}
assert set(plugins._ROLES) == {Role.AUDITOR} and "PLUGINS" not in vars(plugins)
assert not {"netops_admin", "netops_helper", "netops_auditor.collect"} & sys.modules.keys()
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("key,os,family,count", SYSTEMS)
def test_native_catalog_and_projection_without_collection(key, os, family, count, monkeypatch):
    from netops_auditor import disclosure, engine

    monkeypatch.setattr(plugin_host, "_host", None)
    view = plugin_host.native_registry()
    catalog = engine.load_catalog(key)
    assert len(catalog) == count
    names = [op.name for op in view.operations if op.os == os]
    assert names == ["disclosure", *(rule.id for rule in catalog)]
    assert not any(view.select(op).requires_host for op in view.operations if op.os == os)
    layer = registry.layer(family, "audit.uaudit")
    assert disclosure.EVIDENCE_CLASSES[key] is layer.EVIDENCE_CLASSES[key]
    for field in (*layer.EVIDENCE_CLASSES[key], "unknown"):
        for value in ("", "private evidence"):
            finding = {"rule_id": catalog[0].id}
            request = legacy.DisclosureRequest(finding, field, value)
            result = plugin_host.plugin_call("disclosure", os, request, static=True)
            assert result == disclosure.project_value(key, finding, field, value)


def test_inventory_os_and_catalog_default(monkeypatch):
    observed = []
    pin = registry.Registry.pin

    def record(view, operation, *args, **kwargs):
        observed.append(operation)
        return pin(view, operation, *args, **kwargs)

    monkeypatch.setattr(registry.Registry, "pin", record)
    request = legacy.DisclosureRequest({}, "state", "active")
    device = DeviceIdentity("juniper", "juniper_junos_els", None, NO_BUILD, None)
    for platform, identity in (("juniper-junos", None), ("juniper-junos", device), ("juniper_junos_els", None)):
        plugin_host.plugin_call("disclosure", platform, request, device=identity, static=True)
    with pytest.raises(plugin_host.CollectError, match="^unsupported platform: 'arista-eos'$"):
        plugin_host.plugin_call("disclosure", "arista-eos", request, device=device, static=True)
    assert observed == [Operation(Role.AUDITOR, os, "disclosure")
                        for os in ("juniper_junos", "juniper_junos_els", "juniper_junos_els")]


def test_pin_closes_the_scope_on_selection_failure_and_on_return():
    view = plugin_host.native_registry()
    events = []

    @contextmanager
    def scope():
        events.append("enter")
        try:
            yield api.PluginResources("target")
        finally:
            events.append("exit")

    op = Operation(Role.AUDITOR, "arista_eos", "disclosure")
    for wrong in (replace(op, role=Role.ADMIN), replace(op, name="collect_ssh")):
        with pytest.raises(api.MissingOperation), view.pin(wrong, scope()):
            pytest.fail("unexpected binding")
    request = legacy.DisclosureRequest({}, "count", "2")
    with view.pin(op, scope()) as invoke:
        assert invoke(request).text == "2"
    assert events == ["enter", "exit"] * 3
    with pytest.raises(RuntimeError, match="operation scope has ended"):
        invoke(request)


@pytest.mark.parametrize("error", [
    api.CollectError("failed", event="last", events=("first", "last")),
    api.CheckError("failed", api.VALUE_INVALID),
    api.Rejected(["failed"], reason_codes=[api.VALUE_INVALID], reason_details=["detail"]),
])
def test_host_context_closes_after_one_failed_variant(monkeypatch, error):
    from netops_auditor import collect

    view = registry.Registry(Role.AUDITOR)
    op = Operation(Role.AUDITOR, "juniper_junos_els", "disclosure")
    device = DeviceIdentity("juniper", op.os, None, NO_BUILD, "special")
    session = SessionIdentity("target", object(), device)
    request = legacy.DisclosureRequest({}, "state", "active")
    calls = []

    @contextmanager
    def scope(resources):
        calls.append("enter")
        try:
            yield resources
        finally:
            calls.append("exit")

    def fail(resources, received):
        calls.append("selected")
        assert received is request
        assert resources.target == session.target and resources.device is device and resources.session is session
        context = resources.services
        assert context.operation == op and context.role is Role.AUDITOR
        assert context.host.collect.finished is collect.finished
        raise error

    default = replace(view.select(op), handler=lambda *_: pytest.fail("second handler"))
    special = replace(default, variant=Variant("special", model=device.model), handler=fail, requires_host=True)
    object.__setattr__(view, "operations", {op: (default, special)})
    monkeypatch.setattr(plugin_host, "registry", lambda: view)
    monkeypatch.setattr(plugin_host, "nullcontext", scope)

    def invoke():
        return plugin_host.plugin_call(op.name, op.os, request, model=device.model, device=device,
                                       target=session.target, session=session)

    with monkeypatch.context() as patch:
        patch.setattr(plugin_host, "_host", None)
        with pytest.raises(collect.CollectError, match="^collection services are unavailable$"):
            invoke()
    assert not calls
    expected = {api.CollectError: collect.CollectError, api.CheckError: rules.CheckError, api.Rejected: api.Rejected}
    with pytest.raises(expected[type(error)]) as caught:
        invoke()
    assert calls == ["enter", "selected", "exit"]
    if isinstance(error, api.Rejected):
        assert caught.value is error and caught.value.reason_codes[0] is api.VALUE_INVALID
        assert caught.value.reason_details == ["detail"]
    else:
        assert caught.value.__cause__ is error and caught.value.args == error.args
        if isinstance(error, api.CollectError):
            assert caught.value.event == "last" and caught.value.events == ("first", "last")
        else:
            assert caught.value.args[1] is api.VALUE_INVALID
