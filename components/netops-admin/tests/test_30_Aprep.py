"""Contracts of the inactive preparation layer and its call sites in Admin."""

import importlib
import inspect
import json
import subprocess
import sys
from contextlib import nullcontext
from types import SimpleNamespace as NS
from unittest.mock import Mock, call

import pytest

from netops_core import api, registry
from netops_core.api import Family
from netops_core.config.policy import policy_digest
from netops_core.domain import Role
from netops_core.host import current_host

ENTRIES = (
    "execute_prepare___write_preflight", "execute_prepare___check_accounts",
    "execute_prepare___clear_target", "execute_prepare___prepared", "execute_prepare___plan_required",
    "execute_preview___preview", "prediction__snapshot_after",
)


def test_clean_import_without_registration():
    script = """
import sys
from netops_core import registry, plugins
from netops_core.api import Family
layer = registry.layer(Family.CISCO, "adapter.aprep")
for name in sys.argv[1:]:
    assert callable(getattr(layer, name)), name
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins))
assert not plugins._ROLES
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert all(name.split(".")[2] == "cs" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script, *ENTRIES], check=True, timeout=60)


@pytest.mark.parametrize("entry", ENTRIES)
def test_role_signatures(entry):
    layer = registry.layer(Family.CISCO, "adapter.aprep")
    module, name = entry.split("__", 1)
    role = importlib.import_module("netops_admin." + module)
    expected = inspect.signature(getattr(role, name))
    actual = inspect.signature(getattr(layer, entry))
    if module == "execute_preview":
        assert actual.parameters["expected_before"].default is layer.ANY_STATE
        actual = actual.replace(parameters=[
            p.replace(default=role.ANY_STATE) if p.name == "expected_before" else p for p in actual.parameters.values()])
    assert actual == expected


@pytest.fixture
def services(monkeypatch):
    from netops_admin import plugin_host

    # The first EOS lookup binds shared VLAN services. Do that before replacing IOS.
    plugin_host.family_layer("arista_eos", "plan.eos")
    calls = Mock()
    host = NS(admin_accounts=calls.accounts)
    monkeypatch.setattr(plugin_host, "host", lambda: host)
    monkeypatch.setattr(plugin_host, "_XT_OBJECTS", dict(plugin_host._XT_OBJECTS))
    layer = registry.layer(Family.CISCO, "adapter.aprep")
    for path, service in (
        ("adapter.family_cisco_prepare", calls.prepare), ("adapter.family_cisco_apply", calls.apply),
        ("plan.cisco_snmp_profile", calls.snmp), ("plan.iosxe_wlc_profiles", calls.wlc),
        ("plan.cisco_port_settings", calls.ports), ("adapter.cisco_identity", calls.identity),
        ("plan.ios", calls.ios), ("plan.nxos", calls.nxos),
    ):
        group, name = path.split(".")
        parent = importlib.import_module(layer.__package__.rsplit(".", 1)[0] + "." + group)
        monkeypatch.setitem(sys.modules, parent.__name__ + "." + name, service)
        monkeypatch.setattr(parent, name, service, raising=False)
    return calls


@pytest.mark.parametrize("running", [False, True])
def test_preflight_order(monkeypatch, services, running):
    from netops_admin import errors, execute, execute_prepare

    device = NS(name="switch", platform="ios")
    runtime = NS(store=services.store)
    records = [{"device": device.name, "status": "running"}]
    blocked = {"change_id": "id", "reason": "blocked"}
    services.store.records.return_value = records
    services.store.blocked.return_value = None if running else blocked
    services.undelivered.return_value = []
    services.prepare.blocking_change.return_value = "id"
    services.store.operation.return_value = records[0]
    monkeypatch.setattr(execute, "_budgets", services.budgets)
    monkeypatch.setattr(execute, "_undelivered", services.undelivered)
    with pytest.raises(errors.Rejected) as rejected:
        execute_prepare._write_preflight(runtime, device, 2, ios_enrolling=True)
    assert rejected.value.reason_codes == ["operation_unfinished" if running else "device_blocked"]
    assert services.mock_calls == [
        call.store.records(), call.budgets(runtime, device, 2, records=records), call.store.blocked(device.name),
    ] + ([
        call.undelivered(runtime, device.name, records=records),
        call.prepare.refuse_running_enrollment(True, runtime, device, records),
    ] if running else [
        call.prepare.blocking_change(True, blocked), call.store.operation("id"),
        call.prepare._refuse_stale_ios_enrollment(runtime, device, (records[0],)),
    ])


def test_account_baseline_and_refusal(monkeypatch, services):
    from netops_admin import admin_accounts, errors, execute, execute_prepare

    args = (object(), object(), object(), object(), "before")
    monkeypatch.setattr(admin_accounts, "check_baseline", services.baseline)
    monkeypatch.setattr(execute, "_block_accounts", services.block)
    services.accounts.observe.return_value = "observed"
    assert execute_prepare._check_accounts(*args, preview=True) == "observed"
    assert services.mock_calls == [call.accounts.observe(*args), call.baseline(args[0], args[3], "observed", preview=True)]
    services.accounts.observe.side_effect = api.Rejected(["denied"], reason_codes=["accounts_inventory_mismatch"])
    for enrolling in (True, False):
        with pytest.raises(errors.Rejected) as exc:
            execute_prepare._check_accounts(*args, enrolling=enrolling)
        assert exc.value.reason_codes == ["accounts_inventory_mismatch"]
        assert services.block.call_count == int(not enrolling)


@pytest.mark.parametrize("stop", range(5))
def test_interleaved_clear_targets(monkeypatch, services, stop):
    from netops_admin import execute_prepare, plugin_host

    monkeypatch.setattr(plugin_host, "exports", lambda name: services.actions)
    monkeypatch.setattr(plugin_host, "family_layer", lambda platform, name: services.other)
    args = ("iosxe", object())
    methods = (services.prepare.capture_target, services.actions.fortiadc_counters_target,
               services.prepare.refresh_target, services.other.action_target, services.prepare.clear_target)
    for index, method in enumerate(methods):
        method.return_value = "target" if index == stop else None
    assert execute_prepare._clear_target(*args) == "target"
    assert services.mock_calls == [
        call.prepare.capture_target(*args), call.actions.fortiadc_counters_target(*args),
        call.prepare.refresh_target(*args), call.other.action_target(*args), call.prepare.clear_target(*args),
    ][:stop + 1]


def test_preview_required_before_device_access(services):
    from netops_admin import execute_prepare, errors

    device, request = NS(platform="iosxe"), NS(table="users", op="update")
    services.prepare.preview_reason.return_value = "preview_required"
    execute_prepare._plan_required(device, request, "approved")
    execute_prepare._plan_required(device, request, None, undo=True)
    execute_prepare._plan_required(device, request, None, enrolling=True)
    with pytest.raises(errors.Rejected) as exc:
        execute_prepare._plan_required(device, request, None)
    assert exc.value.reason_codes == ["preview_required"]
    assert services.mock_calls == [call.prepare.preview_reason(device.platform, request.table)]


def test_preparation_order_through_first_read(monkeypatch, services):
    from netops_admin import access, execute, execute_prepare

    runtime = NS(config=object(), access_factory=services.factory)
    device = NS(platform="iosxe")
    adapter = NS(request_prechecks=services.guard)
    request = NS(table="table", key="key", op="update")
    stack, reader, facts = Mock(), object(), object()
    services.prepare.facts.return_value = facts
    services.prepare.enrolls_ios.return_value = False
    services.prepare.clears_ios.return_value = False
    stack.enter_context.return_value = reader
    services.wlc.channel_access.return_value = reader
    monkeypatch.setattr(execute_prepare, "_write_preflight", services.preflight)
    monkeypatch.setattr(access, "operation", services.operation)
    monkeypatch.setattr(execute, "_snapshot", services.snapshot)
    services.snapshot.side_effect = execute_prepare.Rejected(["stop"])
    with pytest.raises(execute_prepare.Rejected, match="stop"):
        execute_prepare._prepared(runtime, device, adapter, request, object(), False, stack, changeset=True)
    assert services.mock_calls == [
        call.prepare.facts(adapter, device, request, transaction=False, batch=False, saving=False),
        call.snmp.reject_user_update(device.platform, request), call.guard(device, request),
        call.prepare.clears_ios(adapter, None), call.prepare.refuse_changeset(facts, True),
        call.prepare.enrolls_ios(adapter, False), call.preflight(runtime, device, 1, ios_enrolling=False),
        call.factory(device), call.operation(services.factory.return_value),
        call.wlc.channel_access(reader, device, request.table, request.key), call.snapshot(reader, adapter, request.table),
    ]


def test_plan_services_and_undo(services):
    from netops_admin import execute_prepare

    layer = registry.layer(Family.CISCO, "adapter.aprep")
    runtime, device, adapter = NS(store=services.store), object(), object()
    request = NS(request_id="undo-original")
    access, facts, exc, target, undo, plan = object(), object(), OSError(), object(), {}, {}
    steps = execute_prepare._steps(layer.execute_prepare___prepared(
        runtime, device, adapter, request, None, False, None, action="action"))
    services.prepare.undoes_account.return_value = True
    services.prepare.identity_plan.return_value = plan
    services.store.operation.return_value = "record"
    services.accounts.inventory.side_effect = lambda *args: current_host(Role.ADMIN).admin_accounts
    steps.leftover_codes()
    steps.clears_runtime()
    steps.precheck_options(facts)
    steps.refuse_snapshot(facts, False, exc)
    steps.read_refusal(facts, exc, transaction=False, saving=True, clear_target=target)
    steps.clear_system(True)
    steps.action_plan(access, "text")
    steps.plans_target(target)
    steps.target_plan(access, target, "text", "firmware")
    steps.clear_plan(access, target, "text")
    steps.owns(adapter)
    steps.read_save_diff(access, "text")
    assert steps.inventory(device, "baseline") is services.accounts
    steps.user_plan(access, "text", object_key := object())
    assert steps.identity_plan(runtime, access, "text", undo) is plan
    steps.note_batch(facts, plan)
    steps.snmp_notify(access)
    steps.require_switch_margin()
    assert services.mock_calls == [
        call.prepare.leftover_codes(adapter), call.prepare.clears_runtime(adapter),
        call.prepare.precheck_options(facts, adapter, device, request, "action"),
        call.prepare.refuse_snapshot(facts, False, exc),
        call.prepare.read_refusal(facts, adapter, request, exc, transaction=False, saving=True, clear_target=target),
        call.prepare.clear_system(True), call.prepare.action_plan(access, device, request, "text"),
        call.prepare.plans_target(target),
        call.prepare.target_plan(access, device, request, target, "text", "firmware"),
        call.prepare.clear_plan(access, device, request, target, "text"), call.prepare.owns(adapter),
        call.prepare.read_save_diff(adapter, access, device, "text"), call.accounts.inventory(device, "baseline"),
        call.prepare.snmp_user_plan(access, device, request, "text", object_key),
        call.prepare.identity_plan(runtime, access, device, request, "text", undo), call.prepare.undoes_account(undo),
        call.store.operation("original"), call.prepare.require_same_account(runtime, "record", undo, "text"),
        call.prepare.note_batch(facts, plan), call.prepare.snmp_notify(access, device, request),
        call.prepare.require_switch_margin(adapter, device),
    ]


def _plan(platform, table):
    plan = dict(platform=platform, table=table, op="update", key="item", firmware="firmware",
                commands=["first", "second"], inverse=["undo second", "undo first"],
                prechecks=[], predicted={"before": {}, "after": {"enabled": True}},
                endpoint_impact=["port"], rollback_evidence="evidence")
    plan["plan_sha256"] = policy_digest(plan)
    return plan


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
@pytest.mark.parametrize("table", ["port", "identity", "other"])
def test_snapshot_after_preserves_plan_bytes(services, platform, table):
    from netops_admin import prediction

    plan = _plan(platform, table)
    original = json.dumps(plan).encode()
    services.ports.PLATFORMS = ("ios", "iosxe", "nxos")
    services.ports.TABLES = ("port",)
    services.identity.supports.return_value = table == "identity"
    services.ios.PLATFORMS = ("ios", "iosxe")
    for name in ("ports", "identity", "ios", "nxos"):
        getattr(services, name).snapshot_after.return_value = name + " after"
    selected = {"port": "ports", "identity": "identity"}.get(table, "nxos" if platform == "nxos" else "ios")
    assert prediction.snapshot_after("before", plan) == selected + " after"
    checks = [] if table == "port" else [call.identity.supports(platform, table)]
    assert services.mock_calls == [*checks, getattr(call, selected).snapshot_after("before", plan)]
    assert json.dumps(plan).encode() == original


def test_snapshot_priority_and_fallthrough(monkeypatch, services):
    from netops_admin import prediction, plugin_host

    services.ports.PLATFORMS = ()
    services.ios.PLATFORMS = ()
    services.identity.supports.side_effect = [True, False, False]
    services.identity.snapshot_after.return_value = None
    # Substitute only the two prediction calls. Registry checks and the declarations
    # of the supported platforms still use the real, separately addressed layers.
    original = plugin_host.family_layer

    def layer(platform, name):
        if (platform, name) in (("eos", "plan.eos"), ("junos", "plan.junos")):
            return getattr(services, platform)
        return original(platform, name)

    monkeypatch.setattr(plugin_host, "family_layer", layer)
    eos, junos = _plan("eos", "shared"), _plan("junos", "other")
    assert prediction.snapshot_after("text", {"oneshot": True}) == "text"
    assert prediction.snapshot_after("text", eos) is None
    assert prediction.snapshot_after("text", eos) is services.eos.snapshot_after.return_value
    assert prediction.snapshot_after("text", junos) is services.junos.snapshot_after.return_value
    assert services.mock_calls == [
        call.identity.supports("eos", "shared"), call.identity.snapshot_after("text", eos),
        call.identity.supports("eos", "shared"), call.eos.snapshot_after("text", eos),
        call.identity.supports("junos", "other"), call.junos.snapshot_after("text", junos),
    ]


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
@pytest.mark.parametrize("only, missing", [(False, False), (True, False), (True, True)])
def test_preview_order_and_ticket(monkeypatch, services, platform, only, missing):
    from netops_admin import execute, execute_preview, errors

    device = NS(name="switch", platform=platform, safeguard_seconds=120)
    runtime = NS(store=NS(lock=lambda name: nullcontext(), withdraw_preview=services.withdraw))
    request = NS(table="other")
    plan = _plan(platform, request.table)
    original = json.dumps(plan).encode()
    digest = plan["plan_sha256"]
    services.apply.is_exec_action.return_value = True
    services.apply.previews_only.return_value = only
    services.apply.shows_impact.return_value = True

    def prepare(*args, **kwargs):
        services.prepared()
        if missing:
            args[7].append(errors.Rejected(["missing"]))
        return NS(), "text", None, None, plan, {}, None, {}

    for name, result in (("_target", device), ("_action", None), ("_opt_in", None), ("_measured", False),
                         ("_adapter", object()), ("_target_lock", nullcontext()), ("_known", None)):
        monkeypatch.setattr(execute, name, Mock(return_value=result))
    monkeypatch.setattr(execute, "_prepared", prepare)
    monkeypatch.setattr(execute, "_issue_preview", services.issue)
    reply, refused = execute_preview._preview(runtime, device.name, request, ticket=("kind", "subject"),
                                             plan_out=services.plan_out)
    assert refused is missing
    assert reply["result"] == ("rejected" if missing else "preflight-only" if only else "ready")
    assert reply["return_mechanism"] == "manual"
    assert reply["endpoint_impact"] == plan["endpoint_impact"]
    assert reply["commands"] == ["first", "second"]
    assert reply["plan_sha256"] == digest
    assert json.dumps(plan).encode() == original
    issued = [] if missing else [call.issue(runtime, device.name, "kind", "subject", digest), call.plan_out(plan, "text")]
    result = [] if missing else [call.apply.previews_only("update")]
    assert services.mock_calls == [
        call.withdraw(device.name, "kind"), call.prepared(), *issued, call.apply.is_exec_action("update"),
        *result, call.apply.shows_impact(plan),
    ]


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
def test_prediction_with_substituted_layer(monkeypatch, platform):
    from netops_admin import prediction

    original = registry.layer
    layer = Mock()
    layer.prediction__snapshot_after.return_value = "predicted"
    plan = _plan(platform, "port")
    data = json.dumps(plan).encode()

    def lookup(family, name):
        if family is Family.CISCO:
            assert name == "adapter.aprep"
            return layer
        return original(family, name)

    monkeypatch.setattr(registry, "layer", lookup)
    assert prediction.snapshot_after("text", plan) == "predicted"
    assert layer.mock_calls == [call.prediction__snapshot_after("text", plan)]
    assert json.dumps(plan).encode() == data


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
def test_action_plan_reaches_gate_and_digest_in_order(monkeypatch, services, platform):
    from netops_admin import access, admin_accounts, endpoint_neighbors, engine, enrollment, execute, execute_prepare

    reader = object()
    device = NS(name="switch", platform=platform, audit_policy=None)
    request = NS(op="update", table="action", key="item")
    runtime = NS(config=NS(limits={"plan_commands": 10}), access_factory=lambda device: reader)
    adapter = NS(hostname=lambda *args: "switch", prompt_spec=lambda host: "prompt",
                 prechecks=services.prechecks, ports=services.ports_read,
                 AUDIT_RULES=False, AUDIT_NOT_RUN=("rule", "skipped", "reason"))
    stack = NS(enter_context=lambda manager: reader)
    facts = NS(action=True, snmp_user=False, service_change=True)
    plan = _plan(platform, request.table)
    plan["device"] = device.name
    plan["link_state"] = "up"
    data = json.dumps(plan).encode()
    services.prepare.DIGEST_FIELDS = {"link_state"}
    services.prepare.facts.return_value = facts
    services.prepare.clears_ios.return_value = services.prepare.enrolls_ios.return_value = False
    services.prepare.precheck_options.return_value = None
    services.prepare.action_plan.return_value = plan, None
    services.wlc.channel_access.return_value = reader
    services.accounts.observe.return_value = "accounts"
    services.prechecks.return_value = []
    services.digest.return_value = plan["plan_sha256"]
    monkeypatch.setattr(execute_prepare, "_write_preflight", services.preflight)
    monkeypatch.setattr(access, "operation", nullcontext)
    monkeypatch.setattr(execute, "_snapshot", lambda *args: "text")
    monkeypatch.setattr(admin_accounts, "check_baseline", services.baseline)
    monkeypatch.setattr(execute_prepare, "_gate", services.gate)
    monkeypatch.setattr(endpoint_neighbors, "approved_switch", lambda plan: True)
    monkeypatch.setattr(enrollment, "require", services.enroll)
    monkeypatch.setattr(engine, "plan_digest", services.digest)
    result = execute_prepare._prepared(runtime, device, adapter, request, execute_prepare.ANY_STATE, False, stack,
                                       missing=[], expected_plan=plan["plan_sha256"])
    assert result[4] is plan
    assert json.dumps(plan).encode() == data
    assert [item[0] for item in services.mock_calls] == [
        "prepare.facts", "snmp.reject_user_update", "prepare.clears_ios", "prepare.refuse_changeset",
        "prepare.enrolls_ios", "preflight", "wlc.channel_access", "accounts.observe", "baseline",
        "prepare.precheck_options", "prechecks", "ports_read", "prepare.action_plan", "gate",
        "prepare.require_switch_margin", "enroll", "digest",
    ]
    services.prechecks.assert_called_once_with(reader, device, "text", "prompt", saving=True)
    services.prepare.action_plan.assert_called_once_with(reader, device, request, "text")
    services.digest.assert_called_once_with(plan)
