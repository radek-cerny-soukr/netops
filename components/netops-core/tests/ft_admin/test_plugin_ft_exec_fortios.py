"""FortiOS plugin steps with Admin's simulators, command transcripts and real approval journal."""

from datetime import timedelta
from types import SimpleNamespace

import pytest

from ft_admin_pins import pin

from netops_admin import execute, plugin_host
from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.plugins.ft.adapter import exec_fortios as adapter
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_core.plugins.ft.plan import fortios, fortios_tab_admin
from ft_admin_host import admin_host
from test_fortios_audit_snapshot import CAPTURES, FIXTURE_SECRET
from test_fortios_management_tables import EDITABLE_PROFILE, FIRMWARE, ManagementFortiOS
from test_fortios_oneshot import BOUNCE_LINES, RESET_LINES, ReplayShell, Switch, cli_access, runtime_for
from test_fortios_scoped_actions import served  # noqa: F401
from test_fortios_unobserved_firing import BASE, FIRE_IN, Device
from test_mutation_admin_exec_fortios import GLOBAL, PROFILE, Access, device


@pytest.fixture
def host():
    return admin_host(Operation(Role.ADMIN, "fortios", "execution"))


def test_masked_capture(host):
    raw = (CAPTURES / "ha.out").read_text().replace("<redacted-secret>", FIXTURE_SECRET)
    public = fortios_redact.public_text(raw, b"x" * 32, configuration=host.configuration)
    assert FIXTURE_SECRET not in public
    pin(public)


def test_account_fingerprints_and_refusals(host):
    snapshot = GLOBAL + PROFILE
    pin(adapter.hostname(None, snapshot, host=host))
    for key in (None, b"x" * 32):
        reader = Access()
        reader.fortios_redaction_values = ()
        args = (reader, device("operator"), snapshot)
        pin(adapter.accounts_check(*args, tag_key=key, host=host))
    with pytest.raises(api.Rejected) as rejected:
        adapter.accounts_check(Access(), device("other"), snapshot, host=host)
    assert rejected.value.reason_codes == ["accounts_inventory_mismatch"]


def test_audit_uses_the_captured_input_and_refuses_a_changed_digest(host):
    raw = (CAPTURES / "ha.out").read_text().replace("<redacted-secret>", FIXTURE_SECRET)
    reader = SimpleNamespace(secret_tag_key=b"x" * 32, fortios_redaction_values=())
    public = fortios_redact.public_text(raw, reader.secret_tag_key, configuration=host.configuration)
    reader.snapshot_for_audit = lambda: (public, raw)
    assert adapter.audit_source(reader, *adapter.snapshot_for_audit(reader), host=host) is raw
    for other, kind in [(raw.replace(FIXTURE_SECRET, FIXTURE_SECRET + "-changed"), "secret attributes"),
                        (raw.replace("group-id 20", "group-id 21"), "public configuration"),
                        (public, "redaction failed")]:
        with pytest.raises(api.Rejected) as caught:
            adapter.audit_source(reader, public, other, host=host)
        assert caught.value.reason_details == [{"code": "fortios_audit_snapshot_mismatch", "class": kind}]
        assert FIXTURE_SECRET not in str(caught.value)


def test_full_profile_uses_profile_catalogue_and_only_compares_managed_fields(host):
    # Derive a full read with an unmanaged option from the existing profile inventory.
    reader = ManagementFortiOS()
    calls = []
    reader.space_fortios_login = lambda **options: calls.append(options)

    def fresh(command, *, allow_missing):
        assert allow_missing and command == f'show full-configuration system accprofile "{EDITABLE_PROFILE}"'
        return reader.own_query(command.replace("full-configuration ", "")).replace(
            "set fwgrp read", "set fwgrp read\n        set unmanaged-option disable")

    reader.fresh_fortios_query = fresh
    plan = {"table": fortios_tab_admin.PROFILE_TABLE, "key": EDITABLE_PROFILE, "platform": "fortios",
            "firmware": FIRMWARE, "predicted": {"after": {"fwgrp": "read"}}}
    assert adapter.verify_management_readback(reader, plan, 12, host=host) == plan["predicted"]["after"]
    assert calls == [{"check": True}, {"fresh": True, "deadline": 12}]
    plan["predicted"]["after"] = {"fwgrp": "read-write"}
    with pytest.raises(api.Rejected) as caught:
        adapter.verify_management_readback(reader, plan, 12, host=host)
    assert caught.value.reason_codes == [fortios_tab_admin.MANAGEMENT_READBACK]


def test_expiry_without_firing_evidence_reads_only_the_clock():
    reader = Device()
    runtime = SimpleNamespace(sleep=reader.sleep, monotonic=reader.monotonic)
    fire_at = (BASE + timedelta(seconds=FIRE_IN)).strftime(execute.FIRE_AT_FORMAT)
    record = {"change_id": "c" * 32, "safeguard": {"fire_at": fire_at}}
    # The role tests its full expiry loop in test_fortios_unobserved_firing.
    assert adapter.FIRING_OBSERVED is False and not hasattr(adapter, "safeguard_fired")
    assert adapter.clock(reader) == BASE + timedelta(seconds=1)
    assert set(reader.queries) == {fortios.QUERY_CLOCK}


@pytest.mark.parametrize("error, code", [(api.AccessError("timeout"), "fortios_clear_read_timeout"),
                                        (api.AccessError("closed"), "clear_readback_unreadable"),
                                        (api.AuditSessionLost("timeout"), None)])
def test_read_failure_retains_the_failure_class(error, code):
    def read(command):
        raise error

    with pytest.raises(api.Rejected if code else api.AuditSessionLost) as caught:
        adapter.clear_query(SimpleNamespace(query_status=read), fortios.QUERY_CLOCK)
    if code:
        assert caught.value.reason_codes == [code]
    else:
        assert caught.value is error


@pytest.mark.parametrize("lines, write", [(BOUNCE_LINES, 4), (RESET_LINES, 1)])
def test_lost_reply_never_resends_and_restores_line_guard(host, lines, write):
    for index in range(len(lines)):
        shell = ReplayShell("fw-replay", drop_reply=index)
        reader = plugin_host.as_api(cli_access(shell))
        guard = reader.line_guard
        with pytest.raises(api.NotSent if index < write else api.AccessError):
            adapter.oneshot_send(reader, lines, adapter.prompt_spec("fw-replay"), host=host)
        assert shell.sent == lines[:index + 1]
        assert reader.line_guard is guard


@pytest.mark.parametrize("action, fault", [("poe-cycle", None), ("port-bounce", None), ("port-bounce", "down")])
def test_cycle_in_admin_journal(host, tmp_path, monkeypatch, action, fault):
    switch = Switch("fg80-poe" if action == "poe-cycle" else "fg60")
    switch.ap_is_bridge = False
    runtime = runtime_for(tmp_path, switch)
    capability, = [item for item in adapter.CAPABILITIES if item.operation == action]
    assert capability.kind == api.CapabilityKind.STEP_ADAPTER and capability.role == Role.ADMIN
    operation = Operation(Role.ADMIN, "fortios", action)
    resources = api.PluginResources("lab", services=api.OperationContext(operation, host))
    req = adapter.request(action, resources.target, switch.key, "maintenance", "restart endpoint",
                          "restart-1", switch.key if action == "poe-cycle" else None, host=host)
    with pytest.raises(api.Rejected) as refused:
        capability.handler(resources, adapter.CycleCall(runtime, req, preview=False))
    assert refused.value.reason_codes == ["plan_changed"]
    ready = capability.handler(resources, adapter.CycleCall(runtime, req, preview=True))
    assert ready["result"] == "ready" and not switch.applied_blocks
    switch.write_fault = fault
    call = adapter.CycleCall(runtime, req, preview=False, expected_plan_sha256=ready["plan_sha256"])
    result = capability.handler(resources, call)
    assert switch.applied_blocks == [step["commands"] for step in ready["oneshot"]["steps"]]
    if fault:
        assert result["result"] == "unknown" and result["device_blocked"]
        assert result["reason_codes"] == ["action_effect_unverified"]
        assert switch.admin == "up"
    else:
        assert result["result"] == "confirmed"


def test_audit_policy_blocks_the_qualified_port_before_any_read(host):
    key = Switch("fg60").key
    plan = {"table": fortios.SWITCH_BOUNCE, "key": key, "oneshot": {"action": "port-bounce"}}
    target = SimpleNamespace(audit_policy={"protected_ports": [key.swapcase()]})
    with pytest.raises(api.Rejected) as rejected:
        adapter.plan_prechecks(None, target, plan, host=host)
    assert rejected.value.reason_codes == ["port_protected"]


def test_scoped_ban(served, monkeypatch):
    from ft_admin_host import admin_host
    from test_fortios_scoped_actions import CLIENT, actions, approved, request as scoped_request

    body = scoped_request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 600}, impact=False)
    result = approved(body)
    assert result["result"] == "confirmed"
    assert result["readback"]["entry"]["expires"] == "2026-12-02T09:13:00"


def test_switch_cycle_rechecks_before_write(tmp_path, monkeypatch):
    from ft_admin_host import admin_host
    from test_fortios_switch_vlans import FortiSwitchLab, KEY

    services = admin_host(Operation(Role.ADMIN, "fortios", "port-bounce"))
    switch = FortiSwitchLab()
    runtime = runtime_for(tmp_path, switch)
    plan = dict(platform="fortios", table=fortios.SWITCH_BOUNCE, key=KEY,
                predicted=dict(before={}, after={"status": "down"}), cycle_state={"admin": "up", "link": "up"})
    record = dict(plan=plan, hostname=switch.hostname,
                  safeguard={"fire_at": (switch.clock + timedelta(seconds=180)).strftime(execute.FIRE_AT_FORMAT)})
    settled = []

    def settle(runtime, access, record, plan, reason, due):
        settled.append(reason)

    monkeypatch.setattr(services.execute, "settle_after_expiry", settle)
    adapter.run_switch_cycle(runtime, plugin_host.capability("execution", "fortios"), switch, record, plan, runtime.config.devices["lab"], 180,
                             host=services)
    assert settled == ["cycle port state changed after preflight"]
    assert not switch.applied_blocks


def test_transport_timeout_is_a_typed_refusal():
    from netops_core.transport_session import SessionError

    def timeout(command):
        raise SessionError("timed out", code="timeout")

    from contextlib import nullcontext
    shell = ReplayShell("fw-replay", answer=timeout)
    reader = cli_access(shell)
    reader.device.address = "192.0.2.1"
    reader._fortinet = lambda *args: nullcontext(shell)
    with pytest.raises(api.Rejected) as caught:
        adapter.clear_query(plugin_host.as_api(reader), fortios.QUERY_CLOCK)
    assert caught.value.reason_codes == ["fortios_clear_read_timeout"]
