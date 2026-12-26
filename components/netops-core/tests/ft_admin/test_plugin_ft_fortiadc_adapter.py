"""FortiADC adapter steps in the Admin runtime with simulated device sessions."""
from types import SimpleNamespace

import pytest

from ft_admin_pins import pin

from netops_admin import access, engine, execute, mcp_server
from netops_admin import fortinet_execution, plugin_host
from netops_core import api
from netops_core.plugins.ft.adapter import exec_fortiadc as adapter
from netops_core.plugins.ft.adapter import fortiadc_admin_session_scope as scope, fortiadc_maintenance as maintenance
from netops_core.plugins.ft.plan import fortiadc_ha_action as ha
from test_fortiadc_admin_runtime import Stub, make_runtime, request as change_request
from test_fortiadc_admin_session_scope import SessionCapture
from test_fortiadc_e18_actions import MaintenanceADC, maintenance_paths, operational_request, pair
from test_fortiadc_snmp_lifecycle import appliance, request as snmp_request  # noqa: F401


@pytest.fixture
def host():
    return plugin_host.host()


@pytest.mark.parametrize("command,failure", [("get system snmp sysinfo", "timeout"),
                                             ("diagnose system ps", "session-lost")])
def test_admin_distinguishes_lost_session_before_write(appliance, host, monkeypatch, command, failure):
    device, _ = appliance
    query = device.query
    failures = []

    def interrupted(read):
        if read == command:
            failures.append(read)
            raise access.AuditSessionLost(failure)
        return query(read)

    monkeypatch.setattr(device, "query", interrupted)
    result = mcp_server.admin_preview(**snmp_request("create", "lost-session"))
    assert failures == [command] and not device.writes
    assert result["result"] == "rejected"
    assert result["reason_codes"] == ["fortiadc_audit_unreadable"]
    assert result["reason_details"] == [{"code": "fortiadc_audit_unreadable", "class": failure}]


def test_measured_snapshot_and_sessions():
    pin(adapter.snapshot(Stub()))
    device = SessionCapture()
    pin(adapter.foreign_sessions(device, None))
    device.processes = device.processes.replace("@pts/1", "@pts/0")
    with pytest.raises(api.Rejected, match="ambiguous"):
        adapter.foreign_sessions(device, None)


@pytest.mark.parametrize("error,code", [(TimeoutError(), "fortiadc_profile_read_timeout"),
                                        (api.AccessError("unavailable"), "fortiadc_profile_unreadable")])
def test_profile_error_preserves_snapshot_category(error, code):
    def interrupted(command):
        raise error

    with pytest.raises(api.SnapshotRejected) as refused:
        adapter.with_profiles(SimpleNamespace(query=interrupted), "", "system health-check")
    assert refused.value.category == api.SNAPSHOT_UNREADABLE
    assert refused.value.reason_codes == [code]


def test_member_scope_and_compensation(host):
    device = SessionCapture()
    text = adapter.snapshot(device)
    plan = engine.build_plan("fortiadc", text.encode(), change_request())
    audited = device.fortiadc_audit_read()
    pin(scope.fingerprint(audited, plan))
    assert scope.target_matches(audited, plan, side="before", host=host)
    assert not scope.target_matches(audited, plan, host=host)
    assert adapter.plan_prechecks(device, SimpleNamespace(protected={}), plan, text, host=host) == []
    device.apply(plan["commands"], adapter.prompt_spec(device.hostname))
    after = adapter.snapshot(device)
    assert scope.target_matches(device.fortiadc_audit_read(), plan, host=host)
    assert scope.compensation_conflict(plan, after, [], host=host) is None
    digest = scope.target_snapshot_digest(plan, after)
    assert scope.compensation_conflict(plan, text, [], digest, host=host) == (
        "the compensation target changed after readback")


@pytest.mark.parametrize("failed", [False, True])
def test_counter_readback_never_repeats_dispatch(tmp_path, host, monkeypatch, failed):
    device = MaintenanceADC()
    device.fail_readback = failed
    runtime = make_runtime(tmp_path, device)
    change = operational_request("tls-session-counters", "vs-a")
    ready = execute.preview(runtime, "adc", change)
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=ready["plan_sha256"])
    assert record["result"] == ("unknown" if failed else "confirmed")
    if failed:
        assert record["reason"] == "FortiADC clear dispatch or readback could not be verified"
    replay = execute.apply(runtime, "adc", change, expected_plan_sha256=ready["plan_sha256"])
    assert replay["change_id"] == record["change_id"]
    assert len(device.writes) == 1


@pytest.mark.parametrize("lost", [False, True])
def test_reboot_verification_after_dispatch(tmp_path, host, monkeypatch, lost):
    device = MaintenanceADC()
    runtime = make_runtime(tmp_path, device, fortiadc_maintenance=maintenance_paths(tmp_path))
    config = runtime.config.devices["adc"]
    change = operational_request("reboot", "adc", op="execute")
    action = maintenance.target(change, config)
    before = maintenance.observe(device, config, action)
    pin(before)
    pin(maintenance.prediction(action, before))

    def interrupted(sleep):
        raise access.AuditSessionLost("timeout")

    if lost:
        monkeypatch.setattr(device, "fortiadc_reboot_return", interrupted)
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == ("unknown" if lost else "confirmed")
    if lost:
        assert runtime.store.blocked("adc") is not None
        assert record["reason_codes"] == ["fortiadc_audit_unreadable"]
        assert record["reason_details"] == host.access.fortiadc_audit_rejected("timeout").reason_details
    assert device.writes == [maintenance.REBOOT_COMMAND]


def test_lost_audit_read_uses_host_classification(host):
    device = SessionCapture()
    device.audit_failure = access.AuditSessionLost("timeout")
    with pytest.raises(api.Rejected) as refused:
        adapter.action_snapshot(plugin_host.as_api(device), host=host)
    assert refused.value.reason_details == [{"code": "fortiadc_audit_unreadable", "class": "timeout"}]
    assert device.audit_reads == 1


def test_ha_dispatch_uses_pair_readback(tmp_path, host, monkeypatch):
    local, peer = MaintenanceADC(), MaintenanceADC()
    runtime = make_runtime(tmp_path, local)
    pair(runtime, local, peer)
    change = operational_request(ha.FAILOVER, "adc", op="execute",
                                 changes={"peer": "peer", "maintenance-window": "approved"})
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    fortinet_execution.exec_fortiadc.run_device_action  # bind the real signature (cached) before the replacement
    module = plugin_host.native("admin.exec_fortiadc", "fortiadc")
    registered = module.run_device_action
    dispatched = []

    def dispatch(runtime, reader, record, target, peer, **kwargs):
        dispatched.append(list(target.commands))
        return registered(runtime, reader, record, target, peer, **kwargs)

    monkeypatch.setattr(module, "run_device_action", dispatch)
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert dispatched == [record["plan"]["commands"]]
    assert record["result"] == "confirmed"
    assert record["readback"]["after"]["local"]["role"] == "secondary"
    assert local.writes == [ha.SET] and not peer.writes


@pytest.mark.parametrize("operation", ["counter", "reboot"])
@pytest.mark.parametrize("started", [False, True])
@pytest.mark.parametrize("audit", [False, True])
def test_lost_session_during_action(tmp_path, host, monkeypatch, operation, started, audit):
    device = MaintenanceADC()
    runtime = make_runtime(tmp_path, device, fortiadc_maintenance=maintenance_paths(tmp_path))
    counter = operation == "counter"
    change = (operational_request("tls-session-counters", "vs-a") if counter else
              operational_request("reboot", "adc", op="execute"))
    name = "run_counter_action" if counter else "run_device_action"
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    calls = []

    def lost(*args):
        calls.append(True)
        raise access.AuditSessionLost("session-lost")

    # Inject a transport fault only once the registry has bound the real operation.
    # Admin caches the signature at the first lookup; that of the replacement below does not name the host.
    getattr(fortinet_execution.exec_fortiadc, name)
    module = plugin_host.native("admin.exec_fortiadc", "fortiadc")
    registered = getattr(module, name)

    def dispatch(runtime, reader, *args, **kwargs):
        assert kwargs["host"].snmp and isinstance(reader, plugin_host.PluginAccess)
        method = ("apply" if counter else "fortiadc_confirm_action") if started else (
            "with_interactive_reader" if counter else "query")
        if audit:
            read = device.fortiadc_audit_read

            def interrupted():
                if started and not device.writes:
                    return read()
                return lost()

            monkeypatch.setattr(device, "fortiadc_audit_read", interrupted)
        else:
            monkeypatch.setattr(device, method, lost)
        return registered(runtime, reader, *args, **kwargs)

    monkeypatch.setattr(module, name, dispatch)
    result = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert calls == [True] and result["result"] == ("unknown" if started else "rejected")
    assert len(device.writes) == int(started and audit)
    expected = access.fortiadc_audit_rejected("session-lost")
    assert result["reason_codes"] == expected.reason_codes
    assert result["reason_details"] == expected.reason_details


@pytest.mark.parametrize("case", ["real", "virtual", "certificate", "rollout"])
def test_runtime_checks(tmp_path, case):
    from test_fortiadc_adc_pool_members import maintenance_wire, TARGET, SMTP, POOL, Wire
    from test_fortiadc_adc_routing import setup_runtime, KEY

    def check(module):
        wire = maintenance_wire() if case == "real" else Wire()
        device = SimpleNamespace(protected={})
        plan = dict(op="update", prechecks=[], predicted=dict(before={}, after={"status": "maintain"}))
        if case == "certificate":
            wire, runtime = setup_runtime(tmp_path / module.__name__)
            device = runtime.config.devices["adc"]
            plan.update(table=module.fortiadc.CERT_MEMBER, key=KEY,
                        predicted={"before": {"local-cert": "host01"}, "after": {"local-cert": "Fortiadc_ssl"}})
        text = module.snapshot(wire)
        snapshot = module.fortiadc_plan.load(text, None)
        if case == "real":
            plan["key"] = TARGET
            module._real_server_precheck(wire, device, snapshot, plan)
        elif case == "virtual":
            plan["key"] = SMTP
            module._virtual_server_precheck(wire, device, snapshot, plan)
        elif case == "certificate":
            module._certificate_prechecks(wire, device, plan, snapshot)
        else:
            plan.update(table=module.rollout.ROLLOUT, key=SMTP, firmware=snapshot.firmware,
                        predicted=dict(before={"load-balance-pool": POOL}, after={"load-balance-pool": POOL}))
            module.rollout_postcheck(wire, device, plan, text, pytest.fail)
        assert wire.health_reads or wire.checks
        return plan, wire.health_reads, wire.checks

    pin(check(adapter))


@pytest.mark.parametrize("family", ["session", "persistence"])
def test_clear_roundtrip(tmp_path, family):
    from test_fortiadc_adc_virtual_servers import ClearWire, SMTP, SOURCE

    runtime = make_runtime(tmp_path, ClearWire(family))
    change = change_request(table="slb-" + family, key=SMTP, op="clear", changes=SOURCE)
    plan = execute.preview(runtime, "adc", change)

    def clear(module):
        wire = ClearWire(family)
        target = module.fortiadc.clear_target("slb-" + family, SMTP, SOURCE)
        spec = module.prompt_spec("adc")
        module.write_clear(wire, spec, target, plan)
        observed = module.readback_clear(wire, spec, target, plan["predicted"]["after"], pytest.fail)
        return observed, wire.writes, wire.selected

    pin(clear(adapter))
