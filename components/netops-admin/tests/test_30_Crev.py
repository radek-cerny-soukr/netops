"""Refusals and shared switch accounts across the Admin and plugin boundary."""

from base64 import b64encode
import json
from types import SimpleNamespace as NS
from unittest.mock import Mock, call

import pytest

from netops_admin import endpoint_neighbors as neighbors, errors, execute, plugin_host
from netops_core import api, registry
from netops_core.api import Family, Role
from netops_core.domain import Operation


def adapter(name):
    return registry.layer(Family.CISCO, "adapter." + name)


def bound(name, host):
    return plugin_host.ConvertingObject(adapter(name), plugin_host.to_role, to_api=plugin_host.to_api,
                                        host=lambda: host, role=Role.ADMIN)


@pytest.fixture
def host(monkeypatch):
    # Bind just the services used here while the native Cisco registry is disabled.
    service = plugin_host._service
    execution = NS(Deadline=execute._Deadline, BudgetExhausted=errors.BudgetExhausted,
                   count_rejection=service(execute._count_rejection),
                   counts_as_rejection=service(execute._counts_as_rejection),
                   measured=Mock(), step=Mock(), spec=Mock(), finish=Mock(), persist=Mock(return_value=True),
                   settle_after_expiry=Mock())
    result = NS(execute=execution, endpoint_neighbors=neighbors)
    monkeypatch.setattr(plugin_host, "host", lambda: result)
    monkeypatch.setattr(plugin_host, "_XT_OBJECTS", dict(plugin_host._XT_OBJECTS))
    return result


@pytest.fixture
def accounts(host):
    from netops_admin import profiles, switch_accounts

    host.profiles = profiles

    group = NS(**{name: plugin_host._service(getattr(switch_accounts, name))
                  for name in ("supports", "scope", "read", "omit_scope", "predicted_lines", "fresh_subject")})
    hooks = plugin_host.family_layer("eos", "adapter.acs")
    group.family_cisco_state__bind_profile = hooks.family_cisco_state__bind_profile
    group.family_cisco_change__new_login = hooks.family_cisco_change__new_login
    host.admin_accounts = group
    return group


EOS = "! Command: show running-config\n! device: edge (switch, EOS-4.36.1F)\nhostname edge\n"
PUBLIC = "ssh-ed25519 " + b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"x" * 32).decode()
USER = {"privilege": "1", "role": "network-operator"}
LOGIN = "username sample privilege 1 role network-operator secret sha512 <redacted>\n"
KEY_LINE = "username sample ssh-key " + PUBLIC + "\n"
RULE = "role sample\n   10 permit command show version\n"
AUTH = "aaa authentication login default group radius local\n"


def account_plan(table, after):
    return dict(platform="eos", device="edge", firmware="4.36.1F", table=table, key="sample", op="update",
                commands=[], inverse=[], predicted={"before": None, "after": after}, rest_sha256="r",
                request_sha256="q", cisco_account={})


# Measured with the released planner. An empty public state removes the old key line from the audit projection.
@pytest.mark.parametrize("table,after,lines,projected,digest", [
    ("local-account", USER, LOGIN, LOGIN, "7d046f6ac9fffd5a9bc4733123c8ab43ab00b5259bcb49ea978c421b16f23e5c"),
    ("account-ssh-key", {}, KEY_LINE, "", "8c72d46e8d5d0f1dd4743b5382e83fa03c45242dbeebdcf6faeef2af1264cbb8"),
    ("management-role", {"permit-command": "show version"}, RULE, RULE,
     "a2f232fdb6d482b93382a9021d6b5a9fcc802e6637938fcbbb47fa5baddc198b"),
    ("management-aaa", {"login-method": "group radius local"}, AUTH, AUTH,
     "8cabb9e94eb07f85080242fc3fd0c7377a0c46b457d4f7dc88bb49def8ac01bd"),
])
def test_eos_plan(host, accounts, table, after, lines, projected, digest):
    from netops_admin import engine_digest, prediction

    plan = account_plan(table, after)
    assert engine_digest.plan_digest(plan) == digest
    for field in ("key", "rest_sha256", "table"):
        assert engine_digest.plan_digest({**plan, field: "other"}) != digest
    assert prediction.snapshot_after(EOS + "end\n", plan) == EOS + projected + "end\n"
    assert prediction.snapshot_after(EOS + lines + "end\n", plan) == EOS + projected + "end\n"
    eos = plugin_host.family_layer("eos", "plan.eos")
    snapshot = eos.load(EOS + lines + "end\n", plan["firmware"])
    verify = bound("family_cisco_verify", host)
    assert verify.owns_entries("eos", table)
    assert not verify.owns_entries("junos", table)
    entries = verify.entries("eos", snapshot, table, "sample", eos.Entry)
    assert entries["sample"].attributes == after


@pytest.mark.parametrize("table,state,lines", [("local-account", USER, LOGIN), ("account-ssh-key", {}, KEY_LINE)])
def test_eos_new_login(host, accounts, monkeypatch, table, state, lines):
    identity = registry.layer(Family.ARISTA, "plan.eos_identity")
    logins = Mock()
    monkeypatch.setattr(identity, "fresh_logins", logins)
    plan = account_plan(table, state)
    plan["cisco_account"] = {"ref": "sample"}
    value = PUBLIC if table == "account-ssh-key" else "sample"
    reader = NS(check_credential=NS(login="checker"),
                check_query_status=Mock(return_value=(0, "Current privilege level is 1")),
                secret_bundle=NS(resolve=Mock(return_value='"' + value + '"')),
                cisco_password_query=Mock(return_value=(0, "Software image version: sample")))
    runtime, device = NS(monotonic=lambda: 0), NS(platform="eos", confirm_margin_seconds=10)
    login = bound("family_cisco_change", host).new_login(
        True, runtime, reader, device, plan, None, EOS + lines + "end\n", 60)
    login[-1]()
    logins.assert_called_once()
    reader.check_query_status.assert_called_once_with("show privilege")
    reader.secret_bundle.resolve.assert_called_once()
    if table == "local-account":
        reader.cisco_password_query.assert_called_once_with("sample", value, "show version")
    else:
        reader.cisco_password_query.assert_not_called()
        reader.secret_bundle.resolve.return_value = '"different"'
        with pytest.raises(api.Rejected) as rejected:
            login[-1]()
        assert rejected.value.reason_codes == ["eos_identity_login_unverified"]


def runtime_for(tmp_path, platform):
    from netops_admin.state import Store

    return NS(config=NS(devices={"edge": NS(platform=platform)}, limits={"rejections_per_hour": 1}),
              store=Store(tmp_path / "store"))


@pytest.mark.parametrize("platform", ["ios", "iosxe"])
@pytest.mark.parametrize("error,count", [(errors.DeviceBusy, 1), (errors.BudgetExhausted, 0),
                                         (errors.Rejected, 1), (api.Rejected, 1), (OSError, 0)])
def test_cycle_hourly_limit(tmp_path, host, platform, error, count):
    runtime = runtime_for(tmp_path, platform)
    cycle = bound("ios_cycle", host)
    host.execute.preview_plan = plugin_host._service(Mock(side_effect=error(["refusal"])))
    with pytest.raises(error if error is not api.Rejected else errors.Rejected):
        cycle.preview(runtime, "edge", cycle.BOUNCE, object())
    assert runtime.store.rejections_since(runtime.store.budget_now() - execute.HOUR) == count
    if count:
        with pytest.raises(errors.BudgetExhausted) as exhausted:
            execute._budgets(runtime, runtime.config.devices["edge"])
        assert exhausted.value.reason_details[0]["budget"] == "rejected_hour"
        assert runtime.store.rejections_since(0) == 1


def test_apply_counts_plugin_refusal(tmp_path):
    runtime = runtime_for(tmp_path, "ios")
    with pytest.raises(errors.Rejected) as rejected:
        execute.apply(runtime, "edge", NS(table="link-profile", op="update"))
    assert rejected.value.reason_codes == ["cisco_port_preview_required"]
    assert runtime.store.rejections_since(runtime.store.budget_now() - execute.HOUR) == 1


def test_backup_keeps_unverifiable_candidate(tmp_path):
    from netops_admin import backup

    prior = tmp_path / ("edge-20260101T000000Z-" + "a" * 32 + ".netops-backup")
    prior.touch()
    check = Mock(side_effect=api.Rejected(["unverified"]))
    name, retained, _, _ = backup._save(tmp_path, "edge", b"data", 1, bytes(32), magic=b"test", read_previous=check)
    check.assert_called_once_with(prior)
    assert retained and prior.exists() and (tmp_path / name).exists()


def switch_plan():
    peer = neighbors.identity("lldp", "chassis", "sw", ["bridge"])
    return dict(key="Ethernet1/1", table="port-bounce", cycle_state={"link": "up"},
                port_impact={"neighbors": [peer], "mode": "trunk"}, commands=["shutdown"], inverse=["no shutdown"])


def test_refusal_proves_no_gap():
    plan = switch_plan()
    read = Mock(side_effect=[api.Rejected(["read"]), (1, neighbors.approved_switch(plan))])
    watch = neighbors.ReturnWatch(read, plan, 0)
    assert not watch.returned(None, True, 1)
    assert not watch.gap and not watch.returned(None, True, 2)
    assert not neighbors.switch_returned(Mock(side_effect=api.Rejected(["read"])), None, plan)


def test_nxos_wait_and_recovery(host, monkeypatch):
    nx = adapter("exec_nxos")
    plan = switch_plan()
    runtime = NS(monotonic=lambda: 0, sleep=Mock())
    device = NS(confirm_margin_seconds=10)
    record = dict(accounts=[], audit_policy={}, audit_before={})
    host.admin_accounts = NS(observe=Mock(return_value=[]))
    host.engine = NS(verify=Mock(return_value={"result": "match"}))
    host.audit_gate = Mock()
    peer = (1, neighbors.approved_switch(plan))
    monkeypatch.setattr(nx, "port_neighbors", Mock(side_effect=[peer, api.Rejected(["read"]), peer]))
    monkeypatch.setattr(nx, "before_write", Mock(return_value=None))
    monkeypatch.setattr(nx, "remove_safeguard", Mock(return_value=True))

    def status(value):
        row = dict(interface=plan["key"], state=value, admin_state=value)
        return 0, json.dumps({"TABLE_interface": {"ROW_interface": row}})

    up = status("up")
    access = NS(check_query_status=Mock(side_effect=[up, status("down"), (1, ""), up, up, (1, "")]),
                apply=Mock(), snapshot=Mock(return_value="text"))
    bound("exec_nxos", host).run_bounce(runtime, nx, access, record, plan, device, 600)
    host.execute.settle_after_expiry.assert_not_called()
    host.execute.finish.assert_called_once_with(runtime, record, "confirmed")
    assert record["cycle"]["after"]["neighbor_chassis"] == ["chassis"]
    assert runtime.sleep.call_args_list == [call(nx.HOLD_SECONDS), call(2), call(2)]
    bound("exec_nxos", host).recover_bounce(runtime, nx, access, record, plan, True)
    host.execute.finish.assert_called_with(runtime, record, "unknown", "interrupted; bounce link unreadable")


@pytest.mark.parametrize("match", [True, False])
def test_ios_settlement_at_deadline(host, monkeypatch, match):
    from netops_admin import access, admin_accounts, execute_return

    ios = adapter("exec_ios")
    returning = adapter("family_cisco_return")
    runtime = NS(monotonic=Mock(return_value=0))
    deadline = execute._Deadline(runtime, 1, "readback expired")
    host.execute.wait_for_ios_enrollment_expiry = Mock(return_value=deadline)
    plan = dict(platform="ios", table="interface")
    record = dict(kind="enrollment", plan=plan)
    verdict = dict(object_matches=match, result="match" if match else "mismatch")
    converted = Mock(wraps=plugin_host.to_role)
    monkeypatch.setattr(plugin_host, "to_role", converted)
    banner = returning._exec_banner_lost

    def last_read(*args):
        result = banner(*args)
        runtime.monotonic.return_value = 1
        return result

    monkeypatch.setattr(returning, "_exec_banner_lost", last_read)
    monkeypatch.setattr(execute, "_adapter", lambda *args: ios)
    monkeypatch.setattr(execute, "_compensating", lambda adapter: False)
    monkeypatch.setattr(execute, "_returned_snapshot", lambda *args: ("text", verdict))
    monkeypatch.setattr(execute, "_step", host.execute.step)
    monkeypatch.setattr(execute, "_finish", host.execute.finish)
    monkeypatch.setattr(execute, "_token_revocation", Mock())
    monkeypatch.setattr(admin_accounts, "is_plan", lambda plan: False)
    monkeypatch.setattr(access, "fresh_ssh_readback", Mock())
    fortinet = Mock()
    fortinet.ntp_plan.return_value = fortinet.checked_policy_return.return_value = False
    monkeypatch.setattr(plugin_host, "family_layer", lambda *args: fortinet)
    execute_return._settle_after_expiry(runtime, NS(), record, plan, "test", 10, at_once=False)
    if match:
        host.execute.step.assert_called_once_with(runtime, record, "safeguard_removal_unverified")
        host.execute.finish.assert_called_once_with(runtime, record, "unknown", "safeguard cleanup unverified")
    else:
        # The outer handler logs the same class name for either error. Verify that
        # read_disarmed really received the plugin refusal on the way out.
        converted.assert_called_once()
        assert isinstance(converted.call_args.args[0], api.Rejected)
        host.execute.step.assert_called_once_with(runtime, record, "revert_unverified", "Rejected")
        host.execute.finish.assert_called_once_with(runtime, record, "unknown", "test")


def test_nxos_grammar_request():
    from netops_admin.operation_host import Grammar

    class Derived(Grammar):
        pass

    operation = Operation(Role.ADMIN, "cisco_nxos", "secret_syntax")
    handler = next(c.handler for c in adapter("bindings").admin(operation.os) if c.operation == operation.name)
    resources = api.PluginResources("edge", services=api.OperationContext(operation, NS(Grammar=Grammar)))
    for request in (Grammar(), Derived()):
        assert handler(resources, request) is adapter("exec_nxos").cisco
    with pytest.raises(api.MissingOperation):
        handler(resources, type("Grammar", (), {})())


def test_eos_confirmation_binds_the_new_baseline(host, accounts, monkeypatch):
    from netops_admin import execute_journal

    device = NS(platform="eos")
    runtime = NS(config=NS(devices={"edge": device}), store=Mock(), audit=Mock(), notifier=None)
    record = dict(plan=account_plan("local-account", USER), device="edge", change_id="change",
                  request_id="request", cisco_after={"names": ["sample"]})
    monkeypatch.setattr(execute_journal, "export_state", lambda config: ("not-configured", None))
    accounts.finalize = Mock()
    execute_journal._finish(runtime, record, "confirmed")
    accounts.finalize.assert_called_once_with(runtime, device, record["cisco_after"])


def test_save_preflight_preserves_plugin_code(monkeypatch):
    from netops_admin import execute_clear

    refusal = api.Rejected(["changed"], reason_codes=["plan_changed"])
    monkeypatch.setattr(adapter("family_cisco_clear"), "read_save", Mock(side_effect=refusal))
    finish = Mock()
    monkeypatch.setattr(execute, "_finish", finish)
    record = {"plan": {"platform": "nxos", "predicted": {"before": {}}}}
    execute_clear._execute_save(None, NS(), record)
    finish.assert_called_once_with(None, record, "rejected", "changed", reason_code="plan_changed")


def test_ios_cycle_deadline_is_a_refused_postcheck(host, monkeypatch):
    cycle = adapter("ios_cycle")
    monkeypatch.setattr(cycle, "_state", lambda *args: {"status": "connected"})
    host.engine = host.prediction = host.audit_gate = Mock()
    host.poe = NS(wait_reads=lambda seconds: 1)
    host.access = NS(fresh_ssh_readback=Mock())
    runtime = NS(monotonic=Mock(return_value=0))
    device = NS(platform="ios", confirm_margin_seconds=10)
    def delayed_snapshot():
        runtime.monotonic.return_value = 601
        return "late"

    reader = NS(apply=Mock(), snapshot=delayed_snapshot)
    plan = dict(key="Gi1", commands=[], cycle_state={"link": "connected"})
    record = dict(kind=cycle.BOUNCE)
    writer = NS(before_write=Mock(return_value=None), line_allowed=lambda left: True)
    bound("ios_cycle", host).run(runtime, writer, reader, record, plan, device, 600)
    host.execute.step.assert_called_with(runtime, record, "postcheck_failed", "administrator table")
    assert host.execute.settle_after_expiry.call_args.args[4] == cycle.TIME_LIMIT
    assert isinstance(host.execute.settle_after_expiry.call_args.kwargs["failure"], api.Rejected)


@pytest.mark.parametrize("kind,count", [(api.Rejected, 1), (errors.BudgetExhausted, 0), (errors.DeviceBusy, 1)])
def test_apply_counted_preserves_the_hourly_budget(tmp_path, monkeypatch, kind, count):
    from netops_admin import execute_apply

    runtime = runtime_for(tmp_path, "ios")
    monkeypatch.setattr(execute_apply, "_apply", Mock(side_effect=kind(["test"])))
    with pytest.raises(errors.Rejected):
        execute_apply._apply_counted(runtime, "edge", NS())
    assert runtime.store.rejections_since(0) == count


@pytest.mark.parametrize("refused", [False, True])
def test_cycle_returned_refusal_count(tmp_path, host, refused):
    runtime = runtime_for(tmp_path, "iosxe")
    cycle = bound("ios_cycle", host)
    result = {"result": "rejected" if refused else "ready"}
    host.execute.preview_plan = Mock(return_value=(result, refused))
    assert cycle.preview(runtime, "edge", cycle.POE, object()) == result
    assert runtime.store.rejections_since(0) == int(refused)


def test_cycle_passes_refusal_as_data(monkeypatch):
    from netops_admin import execute_return
    from netops_admin.access import SSHConnectionRefused

    record = {}
    code = SSHConnectionRefused.default_code
    failure = api.Rejected(["refused"], reason_codes=[code], reason_details=[{"code": code}])
    monkeypatch.setattr(execute, "_adapter", Mock(return_value=NS()))
    monkeypatch.setattr(execute, "_compensating", Mock(return_value=True))
    monkeypatch.setattr(execute, "_compensate", Mock())
    execute_return._settle_after_expiry(None, None, record, {"platform": "ios", "table": "interface"},
                                        "postcheck unavailable", 1, failure=failure)
    assert record["reason_codes"] == [code]
    assert record["reason_details"] == [{"code": code}]


def test_unrelated_tables_do_not_require_account_services():
    identity = adapter("cisco_identity")
    assert not identity.supports("junos", "interface")
    assert not identity.supports("eos", "vlan")
    assert identity.supports("ios", "local-account")


def _ios_input():
    from test_ios import FakeIos, baseline, request

    device = FakeIos("iosv")
    state = NS(platform="ios", request=request(device), snapshot_raw=baseline("iosv").encode(),
               firmware=device.firmware, device=None, ports=None, protected={}, exos_model=None, vdom=None,
               enrollment_probe=False, batch_step=False, undo=False)
    return device, state


def test_offline_digest_and_input_do_not_open_execution_services(monkeypatch):
    from netops_admin import engine_build_input, engine_digest

    device, state = _ios_input()
    plan = account_plan("local-account", USER)
    monkeypatch.setattr(plugin_host, "host", Mock(side_effect=AssertionError("unexpected execution host")))
    assert engine_digest.plan_digest(plan) == "7d046f6ac9fffd5a9bc4733123c8ab43ab00b5259bcb49ea978c421b16f23e5c"
    assert engine_build_input.read_input(state) is None
    assert state.key == device.port


@pytest.mark.parametrize("error", [api.Rejected(["unavailable"], reason_codes=["action_unsupported"]),
                                   api.AccessError("unavailable", 2)])
def test_deferred_check_converts_errors_at_the_call(monkeypatch, error):
    from netops_admin import access, engine_build_input

    _, state = _ios_input()
    check = Mock(side_effect=error)
    monkeypatch.setattr(adapter("family_cisco_build_input"), "check_operation", check)
    if isinstance(error, api.Rejected):
        with pytest.raises(errors.Rejected) as refused:
            engine_build_input.read_input(state)
        assert refused.value.reason_codes == error.reason_codes
        assert refused.value.reason_details == error.reason_details
    else:
        with pytest.raises(access.AccessError, match="unavailable") as failed:
            engine_build_input.read_input(state)
        assert failed.value.accepted_lines == 2
    check.assert_called_once_with(state)


@pytest.mark.parametrize("platform,kind,reason", [
    ("nxos", "port-bounce", "interrupted; bounce link unreadable"),
    ("iosxe", "port-bounce", "interrupted; operational return unverified"),
    ("iosxe", "poe-cycle", "interrupted; operational return unverified"),
])
def test_interrupted_cycle_read_failure_settles_and_continues(monkeypatch, platform, kind, reason):
    from contextlib import nullcontext
    from netops_admin import access, admin_accounts

    device = NS(name="edge", platform=platform)
    plan = dict(platform=platform, table=kind, key="Ethernet1/1", op="update", device="edge")
    record = dict(device="edge", kind=kind, plan=plan, safeguard={}, cycle=dict(before={}, off={}, after={}),
                  steps=[dict(step="change_start"), dict(step="confirm_start")])
    following = dict(device="edge", kind="change", plan=plan)
    store = NS(records=lambda: [], lock=lambda name: nullcontext(), blocked=lambda name: None,
               running=lambda name: [record, following])
    read = Mock(side_effect=access.AccessError("unreadable"))
    reader = NS(snapshot=lambda: "text", check_query=read, check_query_status=read)
    runtime = NS(config=NS(devices={"edge": device}), store=store, access_factory=lambda device: reader)
    finish = Mock(side_effect=lambda rt, row, result, why, **kw: (result, why))
    monkeypatch.setattr(execute, "_target_lock", lambda device: nullcontext())
    monkeypatch.setattr(execute, "_stored_plan", lambda rt, row: row["plan"])
    monkeypatch.setattr(execute, "_step", Mock())
    monkeypatch.setattr(execute, "_finish", finish)
    monkeypatch.setattr(plugin_host.host().execute, "finish", plugin_host._service(finish))
    monkeypatch.setattr(admin_accounts, "verify", lambda *args: {"result": "match"})
    monkeypatch.setattr(admin_accounts, "require_device", Mock())
    transport = execute._adapter(platform)
    assert transport is adapter("exec_nxos" if platform == "nxos" else "exec_ios")
    monkeypatch.setattr(transport, "safeguard_absent", lambda *args: True)
    assert execute.recover(runtime, "edge") == [
        ("unknown", reason), ("rejected", "interrupted before any mutation")]
    read.assert_called_once()
    assert [entry.args[1] for entry in finish.call_args_list] == [record, following]


def test_watch_reads_with_the_admin_host_and_does_not_infer_a_gap():
    from netops_core.host import current_host

    def read(query, key):
        assert current_host(Role.ADMIN).endpoint_neighbors
        raise api.AccessError("read failed")

    watch = neighbors.ReturnWatch(read, switch_plan(), 0)
    assert not watch.returned(None, True, 1)
    assert not watch.gap


@pytest.mark.parametrize("recovery", [False, True])
def test_capture_access_failure_preserves_the_journal_result(monkeypatch, recovery):
    from netops_admin import access

    host = plugin_host.host()
    finish = Mock()
    monkeypatch.setattr(host.execute, "finish", finish)
    device = NS(protected_device=False, isolated_diagnostic_ports={"port"})
    runtime = NS(config=NS(devices={"edge": device}), access_factory=Mock(side_effect=api.AccessError("read")))
    record = {"device": "edge", "plan": {}}
    if recovery:
        capture = registry.layer(Family.CISCO, "plan.cisco_capture_profiles")
        monkeypatch.setattr(capture, "capture_from_plan", lambda plan: NS(key="port"))
        monkeypatch.setattr(host.execute, "stored_plan", lambda *args: {})
        plugin_host.cisco_layer("adapter.family_cisco_recover")._recover_capture(runtime, device, record, set())
        finish.assert_called_once_with(runtime, record, "unknown", "interrupted capture cleanup could not be verified")
    else:
        reader = NS(snapshot=Mock(side_effect=access.AccessError("read")))
        plugin_host.cisco_layer("adapter.family_cisco_clear")._execute_capture(
            runtime, plugin_host.as_api(reader), record, None)
        finish.assert_called_once_with(runtime, record, "rejected", "capture preflight unavailable",
                                       reason_code="capture_scope")


def test_registered_and_legacy_nxos_grammar_are_the_same_module():
    from netops_admin.operation_host import Grammar

    assert plugin_host.family_layer("nxos", "adapter.exec_nxos") is plugin_host.cisco_layer("adapter.exec_nxos")
    assert plugin_host.host().Grammar is Grammar
    grammar = adapter("bindings").secret_syntax("cisco_nxos")
    assert grammar is adapter("exec_nxos").cisco
    assert grammar is registry.layer(Family.CISCO, "disclosure.secret_syntax_cisco")


def test_prompt_spec_uses_the_host_without_replacing_the_adapter():
    plan = dict(platform="iosxe", table="snmpv3-group")
    assert execute._adapter("iosxe") is adapter("exec_ios")
    assert execute._spec(dict(plan=plan, hostname="edge")).anchor == b"\nedge"


def test_snmp_revert_records_a_refusal_when_the_group_cannot_be_read(monkeypatch):
    from netops_admin import access, admin_accounts

    plan = dict(platform="iosxe", table="snmpv3-group", key="observe", snmp_generated_notify=True,
                predicted={"before": {}})
    record = dict(plan=plan, hostname="edge")
    query = Mock(side_effect=access.AccessError("unreadable"))
    reader = NS(snapshot=lambda: "text", check_query_status=query)
    transport = NS(revert_now=lambda *args: True)
    monkeypatch.setattr(execute, "_spec", lambda record: None)
    step = Mock()
    monkeypatch.setattr(execute, "_step", step)
    monkeypatch.setattr(execute, "_finish", Mock(return_value="settled"))
    monkeypatch.setattr(admin_accounts, "verify", lambda *args: {"result": "match", "object_matches": True})
    assert execute._revert_now(None, transport, reader, record, plan, "interrupted") == "settled"
    query.assert_called_once()
    step.assert_called_with(None, record, "revert_unverified", "Rejected")
    execute._finish.assert_called_once_with(None, record, "unknown", "interrupted")


def test_deferred_snapshot_converts_an_incomplete_ios_acl_read():
    from netops_admin.access import DeviceAccess

    query = Mock(side_effect=["ip access-list extended demo\n", "", ""])
    reader = NS(device=NS(platform="ios"), credential=object(), _query=query)
    with pytest.raises(errors.Rejected) as refused:
        DeviceAccess.snapshot(reader)
    assert refused.value.reason_codes == ["port_usage_unreadable"]
    assert refused.value.reasons == ["the running configuration is not recognised"]
    acl = registry.layer(Family.CISCO, "plan.ios_acl")
    assert query.call_args_list == [call(reader.credential, command) for command in
                                    ("show running-config", acl.LISTING_COMMANDS["ipv4"], acl.LISTING_COMMANDS["ipv6"])]
