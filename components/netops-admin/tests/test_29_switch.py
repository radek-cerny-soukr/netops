"""Admin dispatch with the registered EOS and Junos packages."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
import hashlib
import subprocess
import sys
from types import SimpleNamespace
from typing import get_protocol_members

import pytest

from netops_core import api, host
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST


SYSTEMS = ("arista_eos", "juniper_junos")


class TestProfileSources:
    @pytest.fixture
    def profiles_loaded_once(self):
        """No application profile loading in the direct layer test."""

    @pytest.fixture
    def admin_gate_warn_unless_set(self):
        """No application gate in the direct layer test."""

    @pytest.fixture
    def approval_off_unless_set(self):
        """No application approval in the direct layer test."""

    @pytest.mark.parametrize("family, os, count", [("ar", "arista_eos", 48), ("ju", "juniper_junos", 53)])
    def test_isolated_sources(self, family, os, count):
        script = f"""
import sys
from netops_core import plugins
from netops_core.plugins import {family} as package
paths = list(package.module("plan.bindings").profile_files("{os}"))
assert len(paths) == {count}
assert paths == sorted(paths)
assert not plugins._ROLES and not {{"PACKAGES", "PLUGINS"}}.intersection(vars(plugins))
assert not {{"netops_admin", "netops_auditor", "netops_helper"}}.intersection(sys.modules)
assert all(n.split(".")[2] == "{family}" for n in sys.modules if n.startswith("netops_core.plugins."))
"""
        subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=60)


@pytest.fixture(params=SYSTEMS)
def operation(request):
    return Operation(Role.ADMIN, request.param, "interface:update")


def test_native_profiles_and_cisco_bindings():
    from netops_admin import enrollment, plugin_host

    view = plugin_host.registry()
    assert len(view.operations) == 1158
    for os, count in zip(SYSTEMS, (96, 127), strict=True):
        operations = [op for op in view.operations if op.os == os]
        assert len(operations) == count
        assert all(view.select(op).requires_host for op in operations)
    assert not any(op.os == "juniper_junos_els" for op in view.operations)
    assert view is plugin_host.native_registry()
    assert {plugin.id for plugin in view.plugins} == set(api.Family)
    cisco = [op for op in view.operations if MANIFEST[op.os].vendor == "cisco"]
    assert len(cisco) == 453
    assert all(view.select(op).handler.operation == op for op in cisco)
    paths = [(filename, path) for filename, platform, table, path in plugin_host.profile_files()
             if platform is None and table is None]
    assert len(paths) == len(set(paths)) == 101 + 209
    manifest = enrollment.profile_manifest()
    for filename, path in paths:
        assert filename == path.name
        assert manifest[filename] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_service_sources():
    from netops_admin import access, execute, fortinet_execution, plugin_host
    from netops_core import hostkey, ssh

    bound = plugin_host.host()
    for group, interface in ((bound.backup, host.EosBackup), (bound.execute, host.EosExecution),
                             (bound.execute, host.JunosExecution), (bound.access, host.SwitchAccess),
                             (bound.configuration, host.EosConfiguration),
                             (bound.execute.cycle_margin, host.CycleMargin)):
        assert get_protocol_members(interface) <= vars(group).keys()
    assert bound.backup.scan.__wrapped__ is hostkey.scan
    assert bound.backup.run_command.__wrapped__ is ssh.run_command
    assert bound.execute.PromptSpec is fortinet_execution.PromptSpec
    assert bound.execute.sleep is execute.time.sleep
    assert bound.execute.measured.__wrapped__ is execute._measured
    assert bound.execute.restarted_end.__wrapped__ is execute._restarted_end
    assert bound.access.fresh_ssh_readback.__wrapped__ is access.fresh_ssh_readback
    for platform in ("eos", "junos"):
        adapter = plugin_host.family_layer(platform, "adapter.exec_" + platform)
        assert adapter is bound.execute.adapters()[platform]
        assert isinstance(adapter.prompt_spec("switch"), fortinet_execution.PromptSpec)


def test_plan_returns_the_whole_result(operation):
    import test_eos
    import test_junos
    from netops_admin import engine, plugin_host

    case = test_eos if operation.os == "arista_eos" else test_junos
    call = api.Plan(case.BASELINE.encode(), case.request(), {"firmware": case.FIRMWARE})
    key = MANIFEST[operation.os].admin
    plan, selected = plugin_host.plugin_call(operation.name, operation.os, call)
    assert selected is not None
    assert plan == engine.build_plan(key, call.snapshot, call.request, **call.options)
    assert plan["plan_sha256"] == engine.plan_digest(plan)
    with pytest.raises(api.MissingOperation):
        plugin_host.plugin_call(operation.name, operation.os, replace(call, options={"platform": key}))


def test_batch_returns_plan_with_no_operation():
    import test_eos as case
    from test_eos_eos_port_ownership import batch, CREATE_VLAN, MOVE_PORT
    from netops_admin import engine, plugin_host

    call = api.Plan(case.BASELINE.encode(), batch(CREATE_VLAN, MOVE_PORT), {"firmware": case.FIRMWARE})
    expected = engine.build_plan("eos", call.snapshot, call.request, **call.options)
    assert plugin_host.plugin_call("batch:update", SYSTEMS[0], call) == (expected, None)


def test_direct_pin_checks_inventory_and_undo_before_dispatch(operation, monkeypatch):
    from netops_admin import plugin_host

    target = "edge"
    record = dict(device=target, plan=dict(table="interface", op="update"))
    device = SimpleNamespace(platform=MANIFEST[operation.os].admin)
    runtime = SimpleNamespace(config=SimpleNamespace(devices={target: device}),
                              store=SimpleNamespace(operation=lambda change: record))
    view = plugin_host.registry()
    bound = plugin_host.host()
    calls = []

    def observe(current, change, reason, **options):
        calls.append((current, change, reason, options))

    monkeypatch.setattr(bound.execute, "preview_undo", observe)
    monkeypatch.setattr(bound.execute, "undo", observe)
    context = host.operation_context(operation, bound)
    for wrong in (None, api.OperationContext(operation, object()),
                  replace(context, operation=replace(operation, role=Role.HELPER)),
                  replace(context, operation=replace(operation, name="disclosure"))):
        with pytest.raises(api.MissingOperation):
            with view.pin(operation, nullcontext(api.PluginResources(target, services=wrong))):
                pytest.fail("accepted foreign context")
    for apply in (False, True):
        call = api.Undo("change", "restore", apply=apply, runtime=runtime)
        for obj, name in ((record, "device"), (record["plan"], "table"), (record["plan"], "op")):
            with monkeypatch.context() as patch:
                patch.setitem(obj, name, "other")
                with view.pin(operation, nullcontext(api.PluginResources(target, services=context))) as invoke:
                    with pytest.raises(api.MissingOperation):
                        invoke(call)
        with monkeypatch.context() as patch:
            patch.setattr(device, "platform", "other")
            with view.pin(operation, nullcontext(api.PluginResources(target, services=context))) as invoke:
                with pytest.raises(api.MissingOperation):
                    invoke(call)
    assert calls == []
    with pytest.raises(RuntimeError):
        invoke(call)
    plugin_host.plugin_call(operation.name, operation.os, replace(call, runtime=None), target=target, runtime=runtime)
    plugin_host.plugin_call(operation.name, operation.os, call, target=target)
    assert [args[0] for args in calls] == [runtime, runtime]
    with pytest.raises(api.MissingOperation):
        plugin_host.plugin_call(operation.name, operation.os, call, target=target, runtime=object())
    assert len(calls) == 2


def test_single_handler_and_cleanup_on_refusal(operation, monkeypatch):
    from netops_admin import access, errors, operation_host, plugin_host, public_output

    op = replace(operation, name="disclosure")
    events = []

    @contextmanager
    def scope():
        events.append("open")
        try:
            yield plugin_host.resources(op.name, op.os, "edge")
        finally:
            events.append("close")

    def refuse(document):
        events.append(document)
        raise errors.Rejected(["reason"], reason_codes=[api.VALUE_INVALID], reason_details=[{"index": 1}])

    monkeypatch.setattr(public_output, "response", refuse)
    plugin_host.host.cache_clear()
    try:
        with pytest.raises(errors.Rejected) as caught:
            with plugin_host.converting(), plugin_host.registry().pin(op, scope()) as invoke:
                invoke(operation_host.Disclosure("document"))
        assert events == ["open", "document", "close"]
        assert caught.value.reason_codes[0] is api.VALUE_INVALID
        assert caught.value.reason_details == [{"index": 1}]
        assert str(caught.value) == "reason"
        with pytest.raises(RuntimeError):
            invoke(None)
        with pytest.raises(host.HostUnavailable):
            host.current_host(Role.ADMIN)
        with pytest.raises(ValueError, match="handler override"):
            operation_host.AdminRegistry(Role.ADMIN, {(op, "default"): refuse})
        assert type(plugin_host.to_role(plugin_host.to_api(access.SSHConnectionRefused()))) is access.SSHConnectionRefused
    finally:
        plugin_host.host.cache_clear()


@pytest.mark.parametrize("case", ["eos-interface", "eos-static-route", "junos-interface"])
def test_real_admin_round_trip_with_simulated_transport(tmp_path, monkeypatch, case):
    from test_plan_required_every_table import CASES
    from netops_admin import errors, plugin_host, profiles

    device, runtime, target, request = CASES[case](tmp_path, monkeypatch)
    os = profiles.admin_os(runtime.config.devices[target].platform)
    operation = Operation(Role.ADMIN, os, f"{request.table}:{request.op}")

    def call(item, **options):
        return plugin_host.plugin_call(operation.name, operation.os, item, target=target, **options)

    preview = call(api.Preview(request, runtime=object()), runtime=runtime)
    assert preview["result"] == "ready"
    before = len(device.applied_blocks)
    with pytest.raises(errors.Rejected) as rejected:
        call(api.Apply(request, runtime=runtime))
    assert rejected.value.reason_codes == ["plan_changed"]
    assert len(device.applied_blocks) == before
    record = call(api.Apply(request, preview["plan_sha256"], runtime=runtime))
    assert record["result"] == "confirmed"
    undo = api.Undo(record["change_id"], "restore", issue=True, runtime=runtime)
    inverse = call(undo)
    assert inverse["result"] == "ready"
    restored = call(replace(undo, apply=True, expected_plan_sha256=inverse["plan_sha256"]))
    assert restored["result"] == "confirmed"
