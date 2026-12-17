"""Exercise the Fortinet adapter with Admin's maintenance transcripts and real journal."""
import sys
from types import SimpleNamespace

import pytest

from ft_admin_pins import pin

from netops_admin import gate
from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.plugins.ft.adapter import fortios_maintenance as adapter
from test_fortios_maintenance import (  # noqa: F401
    HA_AGE, UPTIME, FortiOS, bench, firmware_request, ha_age, request, secondary_restart,
)


@pytest.fixture
def resources():
    from ft_admin_host import admin_host

    operation = Operation(Role.ADMIN, "fortios", "fortios-maintenance")
    assert adapter.CAPABILITY.role == operation.role
    assert adapter.CAPABILITY.operation == operation.name
    assert adapter.CAPABILITY.kind == api.CapabilityKind.STEP_ADAPTER
    return api.PluginResources("gate", services=api.OperationContext(operation, admin_host(operation)))


def invoke(resources, bench, action, body=None, **options):
    call = adapter.MaintenanceRequest(bench.runtime, action, body, **options)
    return adapter.CAPABILITY.handler(resources, call)


@pytest.mark.parametrize(("action", "body"), [
    ("status", None), ("restart", request()), ("firmware", firmware_request()),
])
def test_matches_admin_status_and_full_plans(resources, bench, action, body):
    pin(invoke(resources, bench, action, body))
    assert bench.device.writes == []


def test_gate_refuses_preview_and_apply_with_the_same_details(resources, bench):
    with gate.use(gate.DEFAULT):
        refusal = invoke(resources, bench, "restart", request())
        pin(refusal)
        assert refusal["result"] == "refused" and "plan_sha256" not in refusal
        assert bench.runtime.store.take_preview("gate", adapter.KIND) is None
    preview = invoke(resources, bench, "restart", request())
    bench.advance(20)
    with gate.use(gate.DEFAULT), pytest.raises(api.Rejected) as caught:
        invoke(resources, bench, "restart", request(), expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reasons == refusal["reasons"]
    assert caught.value.reason_codes == refusal["reason_codes"] == [gate.CODE]
    assert caught.value.reason_details == refusal["reason_details"]
    assert bench.device.writes == []


@pytest.mark.parametrize(("failure", "result", "sent"), [
    ("before", "unknown", False), ("after", "restarting", True), ("timeout", "restarting", True),
])
def test_session_failure_and_retry_execute_only_once(resources, bench, failure, result, sent):
    bench.device.failure = failure
    digest = invoke(resources, bench, "restart", request())["plan_sha256"]

    def apply():
        return invoke(resources, bench, "restart", request(), expected_plan_sha256=digest)

    with pytest.raises(api.Rejected, match="20 seconds"):
        apply()
    assert bench.device.writes == []
    bench.advance(20)
    first = apply()
    assert (first["result"], first["restart_sent"]) == (result, sent)
    assert apply() == first
    if sent:
        target = bench.runtime.config.devices["gate"]
        with pytest.raises(api.Rejected) as pending:
            adapter.check_pending(bench.runtime, target)
        assert pending.value.reason_codes == ["operation_unfinished"]

        def verify():
            return invoke(resources, bench, "verify", change_id=first["change_id"], expected_plan_sha256=digest)

        assert verify()["result"] == "restarting"
        bench.device.transcript[UPTIME] = "Uptime: 0 days,  0 hours,  0 minutes\n"
        assert verify()["result"] == "confirmed"
        adapter.check_pending(bench.runtime, target)
        assert apply()["result"] == "confirmed"
    assert bench.device.writes == ["execute reboot"]


def test_interrupted_journal_recovery_does_not_repeat_the_write(resources, bench):
    digest = invoke(resources, bench, "restart", request())["plan_sha256"]
    bench.advance(20)
    send = bench.device.fortios_maintenance_command

    def interrupt(*args, **kwargs):
        send(*args, **kwargs)
        raise api.AuditSessionLost()

    bench.device.fortios_maintenance_command = interrupt
    with pytest.raises(api.AuditSessionLost):
        invoke(resources, bench, "restart", request(), expected_plan_sha256=digest)
    record = bench.runtime.store.operation_for_request(request()["request_id"])
    assert record["status"] == "running"
    recovered = adapter.recover(resources, bench.runtime, record)
    assert recovered["result"] == "unknown"
    repeated = invoke(resources, bench, "restart", request(), expected_plan_sha256=digest)
    assert repeated["reason_codes"] == ["fortios_maint_write_failed"]
    assert repeated["change_id"] == record["change_id"]
    assert bench.device.writes == ["execute reboot"]


def test_ha_change_after_preview_stops_before_execution(resources, secondary_restart):
    bench, primary, secondary, body = secondary_restart
    for member in (primary, secondary):
        member.transcript[HA_AGE] = ha_age(301, 0)
    preview = invoke(resources, bench, "restart", body)
    pin(preview)
    bench.advance(20)
    primary.transcript[HA_AGE] = ha_age(60, 0)
    with pytest.raises(api.Rejected) as caught:
        invoke(resources, bench, "restart", body, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert secondary.writes == primary.writes == []


@pytest.mark.parametrize(("error", "reason"), [
    (api.AccessError("timeout"), "fortios_maint_read_timeout"),
    (api.AccessError("unavailable"), "fortios_maint_unreadable"),
])
def test_read_failure_reason(resources, bench, error, reason):
    def fail(command):
        raise error

    bench.device.query_status = fail
    with pytest.raises(api.Rejected) as caught:
        invoke(resources, bench, "status")
    assert caught.value.reason_codes == [reason]
    assert bench.device.writes == []


AP = "FP231KEXAMPLE01"


def ap_request(bench):
    transcript = bench.device.transcript
    transcript[adapter.AP_STATUS] = FortiOS("primary").transcript[adapter.AP_STATUS].split("WTP: FP23J")[0]
    path = "wireless-controller wtp " + AP
    for table in (path, "wireless-controller global"):
        transcript[f"show full-configuration {table} | grep image-download"] = "    set image-download disable\n"
    transcript[f"show full-configuration {path} | grep wtp-profile"] = '    set wtp-profile "profile"\n'
    transcript["show full-configuration wireless-controller wtp-profile profile | grep vaps"] = '    set vaps "ssid"\n'
    return request(serial=AP, endpoint_impact=AP)


def execute_plan(resources, bench, action, body):
    digest = invoke(resources, bench, action, body)["plan_sha256"]
    bench.advance(20)
    return invoke(resources, bench, action, body, expected_plan_sha256=digest)


def test_missing_ap_executor_finishes_before_upload(resources, bench, monkeypatch):
    monkeypatch.setitem(sys.modules, adapter.__package__ + ".exec_fortios", None)
    body = {**firmware_request(), **ap_request(bench), "compatibility_verified": True,
            "image": "FP231K-v8-build0090.out", "target_version": "8.0.2", "target_build": 90,
            "upgrade_path": ["8.0.1-build85", "8.0.2-build90"]}

    def upload(command, *, seconds):
        bench.device.writes.append(command)
        bench.device.transcript[adapter.AP_IMAGES] = "FP231K FP231K-v8-build0090.out build0090\n"

    bench.device.fortios_maintenance_command = upload
    result = execute_plan(resources, bench, "firmware-ap", body)
    assert bench.device.writes == []
    assert result["result"] == "unknown" and not result["restart_sent"]
    assert result["reason_codes"] == ["fortios_maint_write_failed"]
    record = bench.runtime.store.operation_for_request(body["request_id"])
    assert record["status"] == "finished" and not record.get("ap_cleanup_required")
    adapter.check_pending(bench.runtime, bench.runtime.config.devices["gate"])


@pytest.mark.parametrize(("action", "verb"), [
    ("ha-failover", "set"), ("ha-clear", "unset"), ("ha-return", "unset"),
])
def test_execute_ha_on_primary(resources, secondary_restart, action, verb):
    bench, primary, secondary, body = secondary_restart
    resources = api.PluginResources("peer", services=resources.services)
    bench.runtime.config.devices["peer"].fortios_maintenance["allow_failover"] = True
    if verb == "unset":
        primary.transcript["execute ha failover status 1"] = "failover status: set\n"
    if action == "ha-return":
        body["return_to"] = "gate"
    result = execute_plan(resources, bench, action, body)
    # Both simulated members still report their pre-command roles and flags.
    assert result["result"] == "switching" and result["restart_sent"]
    assert primary.writes == [f"execute ha failover {verb} 1"]
    assert secondary.writes == []


SWITCH = "S224EEXAMPLE001"


def switch_request(bench):
    transcript = bench.device.transcript
    status = adapter.SWITCH_STATUS + " " + SWITCH
    transcript[status] = FortiOS("primary").transcript[status]
    transcript[adapter.AP_STATUS] = FortiOS("primary").transcript[adapter.AP_STATUS]
    transcript[adapter.SWITCH_STATUS] = f"FortiLink interface : fortilink\n{SWITCH} v7.6.1 Authorized/Up\n"
    transcript["execute switch-controller get-physical-conn standard fortilink"] = (
        f"FGTEXAMPLE0000001(port1) <<-->> {SWITCH}(port24)\n")
    for setting in ("firmware-provision", "firmware-provision-latest"):
        command = f"show full-configuration switch-controller managed-switch {SWITCH} | grep {setting}"
        transcript[command] = f"    set {setting} disable\n"
    transcript["diagnose switch-controller switch-info lldp neighbors-summary " + SWITCH] = "".join(
        f"    port{i} Down -\n" for i in range(1, 29))
    return request(serial=SWITCH, endpoint_impact=SWITCH)


@pytest.mark.parametrize(("action", "command"), [
    ("firmware", "execute restore image tftp FGT_60F-v7-build3800-FORTINET.out 192.0.2.19"),
    ("restart-switch", "execute switch-controller switch-action restart swtp switch-id " + SWITCH),
    ("restart-ap", "execute wireless-controller reset-wtp " + AP),
])
def test_execute_controller_and_managed_actions(resources, bench, action, command):
    if action == "firmware":
        body = firmware_request()
    elif action == "restart-switch":
        body = switch_request(bench)
    else:
        body = ap_request(bench)
    result = execute_plan(resources, bench, action, body)
    assert result["result"] == "restarting" and result["restart_sent"]
    assert bench.device.writes == [command]


@pytest.fixture(autouse=True)
def stable_clock(monkeypatch):
    import test_fortios_maintenance as simulator

    monkeypatch.setattr(simulator, "time", SimpleNamespace(time=lambda: 1797000000.0))
