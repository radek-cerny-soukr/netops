"""A pinned change must belong to its operation before the first execution service."""

from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_family_recover import interrupted

from netops_admin import errors, execute, operation_host, plugin_host
from netops_core import api, host, registry
from netops_core.domain import Operation, Role, RoleKeys
from netops_core.platforms import MANIFEST
from netops_core.profile_request import ProfileBatch, Request


PROFILES = (
    ("exos", "vlan:create"), ("fabric_engine", "vlan:create"), ("linux", "vlan:create"),
    ("ruckus_unleashed", "wlan:update"), ("ruckus_zoneflex", "device-name:update"),
    ("arista_eos", "interface:update"), ("juniper_junos", "interface:update"),
    ("arista_eos", "batch:update"), ("juniper_junos", "batch:update"),
    ("exos", "port-bounce:update"), ("exos", "poe-cycle:update"),
    ("arista_eos", "port-bounce:update"), ("juniper_junos", "port-bounce:update"),
)
PAIR = ("fabric_engine", "pair:virtual-ist:create")
TARGET = "edge"


def request(table, op):
    return Request(TARGET, table, op, "example", {}, "approved change", "operator request", "req-example")


def runtime_for(os):
    devices = {name: SimpleNamespace(platform=MANIFEST[os].admin) for name in (TARGET, "peer")}
    return SimpleNamespace(config=SimpleNamespace(devices=devices), store=SimpleNamespace(operation=Mock()))


@pytest.fixture(params=["pin", "plugin_call"])
def dispatch(request):
    def run(operation, call):
        if request.param == "plugin_call":
            if isinstance(call, dict):
                return plugin_host.plugin_call(operation.name, operation.os, call, target=TARGET)
            return plugin_host.plugin_call(operation.name, operation.os, replace(call, runtime=None),
                                           target=TARGET, runtime=call.runtime)
        context = host.operation_context(operation, plugin_host.host())
        resources = api.PluginResources(TARGET, services=context)
        with plugin_host.registry().pin(operation, nullcontext(resources)) as invoke:
            return invoke(call)

    return run


@pytest.fixture
def services(monkeypatch):
    execution = Mock()
    bound = plugin_host.host().execute
    for name in ("preview", "apply", "preview_undo", "undo", "preview_plan", "expected_plan",
                 "apply_counted", "count_rejection"):
        monkeypatch.setattr(bound, name, getattr(execution, name))
    execution.preview_plan.return_value = ("ready", None)
    pair = registry.layer(api.Family.EXTREME, "plan.fabric_engine_pair")
    monkeypatch.setattr(pair, "operate", execution.operate)
    return execution


def refused(dispatch, operation, call, services):
    with pytest.raises(api.MissingOperation) as error:
        dispatch(operation, call)
    assert error.value.operation == operation
    assert not services.mock_calls


@pytest.mark.parametrize("os,name", PROFILES)
@pytest.mark.parametrize("kind", [api.Preview, api.Apply])
def test_change(dispatch, services, os, name, kind):
    operation = Operation(Role.ADMIN, os, name)
    runtime = runtime_for(os)
    item = request(*name.split(":"))
    if item.table == "batch":
        step = request("interface", "update")
        item = ProfileBatch(TARGET, "batch", "update", "batch", (step, replace(step, key="second")),
                            item.reason, item.user_request, item.request_id)
    call = kind(item, runtime=runtime)
    dispatch(operation, call)
    service = services.preview if kind is api.Preview else services.apply
    service.assert_called_once()
    assert service.call_args.args == (runtime, TARGET, item)
    services.reset_mock()
    for field in ("device", "table", "op"):
        wrong = replace(item, **{field: "peer"})
        refused(dispatch, operation, replace(call, request=wrong), services)
    if isinstance(item, ProfileBatch):
        for field in ("device", "table", "op"):
            wrong = replace(item, changes=(step, replace(step, **{field: "peer"})))
            refused(dispatch, operation, replace(call, request=wrong), services)
        refused(dispatch, operation, replace(call, request=request("batch", "update")), services)
    runtime.config.devices[TARGET].platform = "other"
    refused(dispatch, operation, call, services)
    runtime.store.operation.assert_not_called()


@pytest.mark.parametrize("os", ["cisco_ios", "cisco_xe", "cisco_nxos"])
@pytest.mark.parametrize("kind", [api.Preview, api.Apply])
def test_cisco_target(services, os, kind):
    runtime = runtime_for(os)
    service = services.preview if kind is api.Preview else services.apply
    step = request("vlan", "create")
    batch = ProfileBatch(TARGET, "batch", "update", "batch", (step, replace(step, key="second")),
                         step.reason, step.user_request, step.request_id)
    for item in (step, batch):
        operation = Operation(Role.ADMIN, os, f"{item.table}:{item.op}")
        context = host.operation_context(operation, plugin_host.host())
        resources = api.PluginResources(TARGET, services=context)
        with plugin_host.registry().pin(operation, nullcontext(resources)) as invoke:
            invoke(kind(item, runtime=runtime))
            service.assert_called_once()
            assert service.call_args.args == (runtime, TARGET, item)
            services.reset_mock()
            with pytest.raises(api.MissingOperation) as error:
                invoke(kind(replace(item, device="peer"), runtime=runtime))
            assert error.value.operation == operation
            if isinstance(item, ProfileBatch):
                with pytest.raises(api.MissingOperation) as error:
                    wrong = replace(item, changes=(step, replace(step, device="peer")))
                    invoke(kind(wrong, runtime=runtime))
                assert error.value.operation == operation
            assert not services.mock_calls


@pytest.mark.parametrize("os,name", (*PROFILES, PAIR))
@pytest.mark.parametrize("apply", [False, True])
def test_journal(dispatch, services, os, name, apply):
    operation = Operation(Role.ADMIN, os, name)
    runtime = runtime_for(os)
    table, op = name.removeprefix("pair:").split(":")
    record = dict(device=TARGET, plan=dict(table=table, op=op, platform=MANIFEST[os].admin))
    if name.startswith("pair:"):
        record["pair_devices"] = [TARGET, "peer"]
    lookup = runtime.store.operation
    lookup.return_value = record
    call = api.Undo("change", "restore", apply=apply, runtime=runtime)
    dispatch(operation, call)
    lookup.assert_called_once_with("change")
    service = services.undo if apply else services.preview_undo
    service.assert_called_once()
    assert service.call_args.args == (runtime, "change", "restore")
    services.reset_mock()
    for obj, field in ((record, "device"), (record["plan"], "table"), (record["plan"], "op"),
                       (record["plan"], "platform")):
        original, obj[field] = obj[field], "other"
        lookup.reset_mock()
        refused(dispatch, operation, call, services)
        assert lookup.call_count <= 1
        obj[field] = original
    if "pair_devices" in record:
        for wrong in (["peer", TARGET], [TARGET], [TARGET, TARGET]):
            record["pair_devices"] = wrong
            refused(dispatch, operation, call, services)
        record["pair_devices"] = [TARGET, "peer"]
        runtime.config.devices["peer"].platform = "other"
        refused(dispatch, operation, call, services)
        runtime.config.devices["peer"].platform = MANIFEST[os].admin
    runtime.config.devices[TARGET].platform = "other"
    refused(dispatch, operation, call, services)


@pytest.mark.parametrize("apply", [False, True])
def test_pair(dispatch, services, apply):
    operation = Operation(Role.ADMIN, *PAIR)
    runtime = runtime_for(operation.os)
    first = request("virtual-ist", "create")
    second = replace(first, device="peer")
    call = operation_host.Pair((first, second), apply, runtime=runtime)
    dispatch(operation, call)
    services.operate.assert_called_once_with(runtime, call.requests, apply=apply, expected=None)
    services.reset_mock()
    for wrong in ((second, first), (first, first), (first, replace(second, op="update"))):
        refused(dispatch, operation, replace(call, requests=wrong), services)
    runtime.config.devices["peer"].platform = "other"
    refused(dispatch, operation, call, services)


@pytest.mark.parametrize("action", ["port-bounce", "poe-cycle"])
@pytest.mark.parametrize("preview", [True, False])
def test_fortios_cycle(dispatch, services, action, preview):
    adapter = plugin_host.exports("exec_fortios")
    operation = Operation(Role.ADMIN, "fortios", action)
    runtime = runtime_for(operation.os)
    item = replace(request(adapter.TABLES[action], "update"), changes=adapter.ACTION_CHANGES[action])
    call = adapter.CycleCall(runtime, item, preview)
    dispatch(operation, call)
    (services.preview_plan if preview else services.apply_counted).assert_called_once()
    services.count_rejection.assert_not_called()
    if not preview:
        services.expected_plan.side_effect = api.Rejected(["changed"], reason_codes=["plan_changed"])
        with pytest.raises((api.Rejected, errors.Rejected)) as refusal:
            dispatch(operation, call)
        assert refusal.value.reason_codes == ["plan_changed"]
        services.count_rejection.assert_called_once_with(runtime)
        services.apply_counted.assert_called_once()
    services.reset_mock()
    for field in ("device", "table", "op"):
        wrong = replace(item, **{field: "peer"})
        refused(dispatch, operation, replace(call, request=wrong), services)
    runtime.config.devices[TARGET].platform = "other"
    refused(dispatch, operation, call, services)


def register(monkeypatch, operation, kind, handler):
    """Install a handler with no checks and the default requires_host=False."""
    capability = api.Capability(Role.ADMIN, kind, operation.name, handler=handler)
    system = api.OperatingSystem(operation.os, RoleKeys(admin=MANIFEST[operation.os].admin), (capability,))
    plugin = api.PluginV1(api.Family[MANIFEST[operation.os].vendor.upper()], "1", "Example", (system,))
    # Only this Admin view needs the test plugin. Host setup may still load the Helper catalogue.
    with monkeypatch.context() as patch:
        patch.setitem(vars(registry), "PLUGINS", (plugin,))
        view = operation_host.AdminRegistry(Role.ADMIN)
    monkeypatch.setattr(plugin_host, "registry", lambda: view)
    return view


@pytest.mark.parametrize("kind", [api.CapabilityKind.PROFILE, api.CapabilityKind.STEP_ADAPTER])
def test_unchecked_plugin(monkeypatch, dispatch, kind):
    operation = Operation(Role.ADMIN, "exos", "example:update")
    handler = Mock()
    view = register(monkeypatch, operation, kind, handler)
    runtime = runtime_for(operation.os)
    call = api.Apply(request("example", "update"), runtime=runtime)
    dispatch(operation, call)
    handler.assert_called_once()
    handler.reset_mock()
    refused(dispatch, operation, replace(call, request=request("other", "update")), handler)
    runtime.store.operation.return_value = dict(device="peer", plan=dict(table="example", op="update"))
    refused(dispatch, operation, api.Undo("change", "restore", runtime=runtime), handler)
    runtime.store.operation.assert_called_once_with("change")
    for context in (None, api.OperationContext(operation, object())):
        with pytest.raises(api.MissingOperation):
            with view.pin(operation, nullcontext(api.PluginResources(TARGET, services=context))):
                pytest.fail("accepted missing or incomplete host")
    context = host.operation_context(operation, plugin_host.host())
    with view.pin(operation, nullcontext(api.PluginResources(TARGET, services=context))) as invoke:
        runtime.config.devices[TARGET].platform = "other"
        with pytest.raises(api.MissingOperation):
            invoke(call)
    with pytest.raises(RuntimeError):
        invoke(call)
    handler.assert_not_called()


@pytest.mark.parametrize("os,name,table,op", [
    ("fortios", "clear.execute_fortios_clear", "sessions", "clear"),
    ("fortiadc", "exec_fortiadc.run_counter_action", "arp-flush", "clear"),
    ("fortiadc", "exec_fortiadc.run_device_action", "reboot", "execute"),
    ("fortiadc", "certificate-import.recover", None, "create"),
])
def test_journal_step(monkeypatch, dispatch, os, name, table, op):
    operation = Operation(Role.ADMIN, os, name)
    assert plugin_host.registry().select(operation).kind is api.CapabilityKind.STEP_ADAPTER
    handler = Mock()
    register(monkeypatch, operation, api.CapabilityKind.STEP_ADAPTER, handler)
    runtime = runtime_for(os)
    record = dict(device=TARGET, plan=dict(table=table, op=op, platform=os))
    arguments = dict(runtime=runtime, record=record)
    if name == "certificate-import.recover":
        certificates = plugin_host.exports("fortiadc_certificate_import", os)
        record["kind"] = certificates.KIND
        record["plan"]["table"] = certificates.CERT_TABLE
        arguments["device"] = runtime.config.devices[TARGET]
    else:
        arguments["target"] = SimpleNamespace(table=table)
    dispatch(operation, arguments)
    handler.assert_called_once()
    handler.reset_mock()
    if name == "certificate-import.recover":
        refused(dispatch, operation, dict(arguments, device=runtime.config.devices["peer"]), handler)
        refused(dispatch, operation, dict(arguments, record=dict(record, kind="other")), handler)
    else:
        with monkeypatch.context() as patch:
            patch.setattr(runtime.config.devices[TARGET], "platform", "other")
            refused(dispatch, operation, arguments, handler)
        with monkeypatch.context() as patch:
            patch.delitem(record["plan"], "platform")
            refused(dispatch, operation, arguments, handler)
            patch.setitem(record["plan"], "platform", "other")
            refused(dispatch, operation, arguments, handler)
    for obj, field in ((record, "device"), (record["plan"], "device"), (record["plan"], "table"), (record["plan"], "op")):
        with monkeypatch.context() as patch:
            patch.setitem(obj, field, "other")
            refused(dispatch, operation, arguments, handler)
    del runtime.config.devices[TARGET]
    refused(dispatch, operation, arguments, handler)
    runtime.store.operation.assert_not_called()


@pytest.mark.parametrize("os,name,field", [
    ("fortios", "actions.read_fortios_poe", "device_name"),
    ("fortiadc", "certificate-import", "device"),
])
def test_step_target(monkeypatch, dispatch, os, name, field):
    operation = Operation(Role.ADMIN, os, name)
    assert plugin_host.registry().select(operation).kind is api.CapabilityKind.STEP_ADAPTER
    handler = Mock()
    register(monkeypatch, operation, api.CapabilityKind.STEP_ADAPTER, handler)
    runtime = runtime_for(os)
    arguments = dict(runtime=runtime)
    arguments[field] = TARGET if field == "device_name" else runtime.config.devices[TARGET]
    dispatch(operation, arguments)
    handler.assert_called_once()
    handler.reset_mock()
    arguments[field] = "peer" if field == "device_name" else runtime.config.devices["peer"]
    refused(dispatch, operation, arguments, handler)
    if field == "device":
        arguments[field] = runtime.config.devices.pop(TARGET)
        refused(dispatch, operation, arguments, handler)
        refused(dispatch, operation, dict(arguments, device=None), handler)


def test_unrelated_step_cannot_receive_a_change(monkeypatch, dispatch):
    adapter = plugin_host.exports("exec_fortios")
    operation = Operation(Role.ADMIN, "fortios", "unrelated")
    handler = Mock()
    register(monkeypatch, operation, api.CapabilityKind.STEP_ADAPTER, handler)
    runtime = runtime_for(operation.os)
    item = request(adapter.TABLES["poe-cycle"], "update")
    for call in (api.Apply(item, runtime=runtime), api.Undo("change", "restore", runtime=runtime),
                 adapter.CycleCall(runtime, item, True)):
        refused(dispatch, operation, call, handler)
    runtime.store.operation.assert_not_called()


@pytest.mark.parametrize("removed", [False, True])
def test_entry_poe_and_status(tmp_path, removed):
    """PoE looks up the current platform. Status reads the record even after removal."""
    runtime = interrupted(tmp_path, "change", plan={"device": "lab"})
    if removed:
        del runtime.config.devices["lab"]
    else:
        runtime.config.devices["lab"] = replace(runtime.config.devices["lab"], platform="fortiadc")
    record, = runtime.store.records()
    assert execute.status_record(runtime, record) == record
    with pytest.raises(errors.Rejected) as error:
        execute.read_fortios_poe(runtime, "lab", "port")
    assert error.value.reason_codes == ["action_unsupported"]
    assert runtime.store.records() == [record]


@pytest.mark.parametrize("inventory", ["changed", "removed", "unchanged"])
@pytest.mark.parametrize("apply", [False, True])
def test_entry_batch(tmp_path, inventory, apply):
    step = replace(request("firewall address", "create"), device="lab")
    batch = ProfileBatch("lab", "batch", "update", "batch", (step, replace(step, key="second")),
                         step.reason, step.user_request, step.request_id)
    runtime = interrupted(tmp_path, "change", request_id=batch.request_id, request_sha256=batch.fingerprint(),
                          plan={"device": "lab", "table": "batch", "op": "update"})
    record, = runtime.store.records()

    def run():
        if apply:
            return execute.apply(runtime, "lab", batch, expected_plan_sha256="a" * 64)
        return execute.preview(runtime, "lab", batch)

    if inventory == "unchanged":
        reply = run()
        assert reply["change_id"] == record["change_id"]
        if apply:
            assert reply == record
        else:
            assert reply["result"] == "known-request"
    else:
        if inventory == "removed":
            del runtime.config.devices["lab"]
        else:
            runtime.config.devices["lab"] = replace(runtime.config.devices["lab"], platform="fortiadc")
        with pytest.raises(errors.Rejected) as error:
            run()
        assert error.value.reason_codes == ["object_missing" if inventory == "removed" else "action_unsupported"]
    assert runtime.store.records() == [record]


@pytest.mark.parametrize("inventory", ["changed", "removed", "unchanged"])
def test_entry_pair_recovery(tmp_path, inventory):
    names = ["lab", "peer"]
    runtime = interrupted(tmp_path, execute.FABRIC_ENGINE_PAIR_KIND, pair_devices=names,
                          pair_transactions=[None, None], plan={"devices": names})
    devices = runtime.config.devices
    devices["lab"] = replace(devices["lab"], platform="fabric_engine")
    peer = replace(devices["lab"], name="peer", host_key_fingerprint="SHA256:" + "B" * 42 + "A")
    record, = runtime.store.records()
    record["pair_targets"] = [devices["lab"].host_key_fingerprint, peer.host_key_fingerprint]
    runtime.store.save(record)
    if inventory == "unchanged":
        devices["peer"] = peer
        settled, = execute.recover(runtime, "lab")
        assert settled["result"] == "rejected"
        assert settled["reason_codes"] == ["fabric_engine_interrupted_before_write"]
        assert runtime.store.operation(settled["change_id"]) == settled
    else:
        if inventory == "changed":
            devices["peer"] = replace(peer, platform="fortios")
        with pytest.raises(errors.Rejected) as error:
            execute.recover(runtime, "lab")
        assert error.value.reason_codes == ["fabric_engine_pair_target"]
        assert runtime.store.records() == [record]
