"""Admin dispatch and preflight on simulated accounts and journal records."""

from contextlib import nullcontext
from dataclasses import replace
import sys
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest

from netops_admin import fortinet_execution as execution, plugin_host
from netops_core import api, host
from netops_core.domain import Operation, Role
from test_af34_secrets import lab  # noqa: F401
from test_fortios_tables_registry import runtime_for  # noqa: F401
from test_fortios_firewall_ipsec import wired  # noqa: F401


@pytest.mark.parametrize("schema", [False, True])
def test_execution_preserves_session_and_selects_only_the_requested_variant(monkeypatch, schema):
    binding = execution.exec_schema_fortios if schema else execution.exec_fortios
    plan = {"format": plugin_host.exports("schema_runtime").FORMAT} if schema else None
    device = NS(name="unit")
    access = NS(device=device)
    result = object()
    check = Mock(return_value=result)
    select = Mock(return_value=NS(accounts_check=check))
    monkeypatch.setattr(plugin_host, "plugin_call", select)
    assert binding.accounts_check is binding.accounts_check
    assert binding.accounts_check(access, device, "snapshot") is result
    select.assert_called_once_with("execution", "fortios", plan, target="unit", device=device, session=access)
    assert check.call_args.args[0]._access is access
    assert check.call_args.args[1:] == (device, "snapshot")
    check.side_effect = TimeoutError("read")
    with pytest.raises(TimeoutError, match="read"):
        binding.accounts_check(access=access, device=device, text="snapshot")
    assert check.call_args.kwargs["access"]._access is access


def test_execution_exports_and_missing_optional_library(monkeypatch):
    monkeypatch.setitem(sys.modules, "pysnmp", None)
    monkeypatch.setitem(sys.modules, "pysnmp.entity.rfc3413.cmdgen", None)
    assert execution.SWITCH_INFO is execution.exec_fortios.SWITCH_INFO
    for name in ("fortiadc_counter_actions", "fortiadc_admin_session_scope"):
        assert getattr(execution, name) is plugin_host.exports(name, "fortiadc")
    assert plugin_host.operation_host("execution", "fortios") is plugin_host.host()
    with pytest.raises(ModuleNotFoundError):
        plugin_host.operation_host("execution", "fortiadc")


@pytest.mark.parametrize("stage", [2, 3], ids=["before-confirm", "after-removal"])
@pytest.mark.parametrize("identity", ["same", "other", "absent"])
def test_created_identity_at_each_confirmation(tmp_path, monkeypatch, stage, identity):
    from netops_admin import admin_accounts
    from test_fortios_firewall_policies import BASE, NEW, MeasuredPolicies, approved, ask, runtime

    device = MeasuredPolicies()
    rt = runtime(tmp_path, device)
    verify = admin_accounts.verify
    observed = []

    def read(*args, **kwargs):
        verdict = verify(*args, **kwargs)
        if args[3] == "after" and "fortios_object_uuid" in verdict:
            observed.append(verdict["fortios_object_uuid"])
            if len(observed) == stage:
                verdict = verdict.copy()
                if identity == "other":
                    verdict["fortios_object_uuid"] = device._uuid()
                elif identity == "absent":
                    del verdict["fortios_object_uuid"]
        return verdict

    monkeypatch.setattr(admin_accounts, "verify", read)
    record = approved(rt, device, ask("created-identity-check", "create", NEW, BASE))
    steps = [item["step"] for item in record["steps"]]
    assert len(observed) >= stage and observed[0] == observed[stage - 1]
    if identity == "same":
        assert record["result"] == "confirmed"
        assert "confirm_start" in steps and "removal_check_failed" not in steps
    elif stage == 2:
        assert record["result"] == "reverted"
        assert "final_check_failed" in steps and "confirm_start" not in steps
        assert "fortios_object_uuid" not in record
        return
    else:
        assert record["result"] == "unknown"
        assert steps.index("confirm_start") < steps.index("removal_check_failed")
    assert record["fortios_object_uuid"] == observed[0]


@pytest.mark.parametrize("disagree", [False, True])
def test_session_clear_reads_scope_in_account_order(wired, monkeypatch, disagree):
    from netops_admin import execute
    from test_fortios_firewall_ipsec import CHECKSUM, LIST, change

    runtime, wire, _ = wired
    reply = wire.reply

    def respond(role, command):
        if disagree and role == "ro" and command == CHECKSUM:
            wire.checksum = wire.checksum.replace("02 25 c7", "01 25 c7")
        return reply(role, command)

    monkeypatch.setattr(wire, "reply", respond)
    plan = execute.preview(runtime, "lab", change())
    scope = [(account, command) for command in ("get system status", CHECKSUM) for account in ("rw", "ro")]
    assert wire.commands[:4] == scope
    assert wire.clears == 0
    if disagree:
        assert plan["reason_codes"] == ["clear_scope_unverified"]
        assert wire.commands == scope
    else:
        assert plan["result"] == "ready"
        assert wire.commands[4] == ("rw", "show system accprofile")
        assert ("ro", LIST) in wire.commands and ("rw", LIST) not in wire.commands


@pytest.mark.parametrize("missing", [None, "check_query_status", "query_status"])
def test_both_accounts_must_prove_community_before_write(lab, tmp_path, monkeypatch, missing):
    from netops_admin import execute, secret_object
    from test_fortios_snmp_community import COMMUNITY, ID, SLOT, VALUE, ask, existing, no_canary

    device = existing(hosts={"1": {"ip": "203.0.113.1 255.255.255.255", "host-type": "query"}})
    runtime = lab(device, entries={SLOT: VALUE})
    read = secret_object.read_target
    calls = []

    def answer(query, plan):
        observed, public = read(query, plan)
        calls.append(query.__name__)
        return observed, str(public) if query.__name__ == missing else public

    monkeypatch.setattr(secret_object, "read_target", answer)
    result = execute.preview(runtime, "lab", ask(COMMUNITY, ID, "update", {"hosts": "1=trap"}))
    assert calls == (["check_query_status"] if missing == "check_query_status" else ["check_query_status", "query_status"])
    if missing:
        assert result["reason_codes"] == ["secret_readback_unverified"]
    else:
        assert result["result"] == "ready"
    assert not runtime.lab.device.applied_blocks
    no_canary(runtime, tmp_path, result)


def capture_handler(monkeypatch, operation):
    view = plugin_host.registry()
    select = type(view).select
    handler = Mock()

    def capture(self, requested, **selectors):
        selected = select(self, requested, **selectors)
        return replace(selected, handler=handler) if requested == operation else selected

    monkeypatch.setattr(type(view), "select", capture)
    context = host.operation_context(operation, plugin_host.host())
    resources = api.PluginResources("unit", services=context)
    return view.pin(operation, nullcontext(resources)), handler


@pytest.mark.parametrize("name,table,op", [
    ("exec_fortiadc.run_device_action", "reboot", "execute"),
    ("exec_fortiadc.run_counter_action", "arp-flush", "clear"),
])
def test_action_step_binds_target_and_record_before_dispatch(monkeypatch, name, table, op):
    operation = Operation(Role.ADMIN, "fortiadc", name)
    scope, handler = capture_handler(monkeypatch, operation)
    runtime = NS(config=NS(devices={"unit": NS(platform=operation.os)}))
    plan = dict(platform=operation.os, device="unit", table=table, op=op)
    record = dict(device="unit", plan=plan)
    arguments = dict(runtime=runtime, record=record, target=NS(table=table))
    other = "reboot" if op == "clear" else "arp-flush"
    with scope as invoke:
        for wrong in (
            dict(runtime=NS(config=NS(devices={"unit": NS(platform="linux")}))),
            dict(record=dict(record, device="peer")), dict(record=dict(record, plan=dict(plan, op="update"))),
            dict(target=NS(table=other)), dict(target=NS(table=other), record=dict(record, plan=dict(plan, table=other))),
            dict(record=None),
        ):
            with pytest.raises(api.MissingOperation):
                invoke({**arguments, **wrong})
        handler.assert_not_called()
        invoke(arguments)
        handler.assert_called_once()


@pytest.mark.parametrize("system,platform,name", [
    ("linux", "linux", "ip-address:create"),
    ("ruckus_zoneflex", "ruckus_zoneflex", "device-name:update"),
    ("ruckus_unleashed", "ruckus", "wlan-tuning:update"),
])
@pytest.mark.parametrize("apply", [False, True])
def test_direct_return_checks_journal_once(monkeypatch, system, platform, name, apply):
    operation = Operation(Role.ADMIN, system, name)
    scope, handler = capture_handler(monkeypatch, operation)
    lookup = Mock()
    runtime = NS(config=NS(devices={"unit": NS(platform=platform)}), store=NS(operation=lookup))
    table, op = name.split(":")
    record = dict(change_id="change", device="unit", plan=dict(platform=platform, table=table, op=op))
    dispatch = Mock(return_value="returned")
    monkeypatch.setattr(plugin_host.host().execute, "undo" if apply else "preview_undo", dispatch)
    call = api.Undo("change", "restore", apply=apply, runtime=runtime)
    with scope as invoke:
        lookup.return_value = dict(record, change_id="other")
        with pytest.raises(api.MissingOperation):
            invoke(call)
        lookup.assert_called_once_with("change")
        dispatch.assert_not_called()
        lookup.reset_mock()
        lookup.return_value = record
        assert invoke(call) == "returned"
        lookup.assert_called_once_with("change")
        dispatch.assert_called_once()
        assert dispatch.call_args.args == (runtime, "change", "restore")
        handler.assert_not_called()
