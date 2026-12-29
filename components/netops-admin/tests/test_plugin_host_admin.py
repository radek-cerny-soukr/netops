"""The Admin's production host reaches the Fortinet plugin through the Core registry and plans as 1.0.23.

`netops_admin.plugin_host` assembles AdminHost from the Admin modules. The plugin's FortiOS planning adapter, reached
through the Admin's process registry, renders with the role's profiles and request decoder from this host exactly
what the Admin's own 1.0.23 planner renders (the pinned commands of test_firewall_service_custom.py). Admin errors
cross the host boundary as api errors and come back as the same Admin errors.
"""
from __future__ import annotations

import subprocess
import sys

import pytest

from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.host import AdminHost, ConvertingObject, missing_members, operation_context
from netops_admin import access, errors, execute, gate, oneshot, plugin_host, profiles, request
from netops_core.plugins.ft.plan import fortios

FIRMWARE = "7.6.8 build3744"
TABLE = "firewall service custom"
PINNED_CREATE = [
    "config firewall service custom", '    edit "TCP-8443"', '        set comment "x"',
    '        set tcp-portrange "8443"', "    next", "end"]


def test_importing_admin_plugin_host_does_not_load_plugins():
    subprocess.run([sys.executable, "-B", "-c", (
        "import sys\n"
        "import netops_admin.plugin_host\n"
        "assert 'netops_core.plugins' not in sys.modules\n"
    )], check=True)


def test_host_is_complete_bound_to_the_admin_modules_and_assembled_once():
    host = plugin_host.host()
    assert missing_members(AdminHost, host) == []
    assert operation_context(Operation(Role.ADMIN, "fortios", "planning"), host).host is host
    assert host.execute.preview_plan.__wrapped__ is execute._preview
    assert host.execute.device_lock.__wrapped__ is execute._target_lock
    assert host.execute.step.__wrapped__ is execute._step
    from netops_admin import enrollment
    assert host.enrollment.verify_oneshot.__wrapped__ is enrollment.verify_oneshot
    assert host.execute.spec.__wrapped__ is execute._spec
    assert host.execute.fire_at.__wrapped__ is execute._fire_at
    assert host.execute.Deadline is execute._Deadline
    assert host.request.parse_request.__wrapped__ is request.parse_request
    assert host.access.DeviceAccess is access.DeviceAccess and host.gate.MAINTENANCE == gate.MAINTENANCE
    assert plugin_host.host() is host and plugin_host.registry() is plugin_host.registry()


def test_plan_through_the_production_host_equals_the_admin_planner():
    planning = plugin_host.capability("planning", "fortios")
    assert getattr(planning.render_create, "__wrapped__", planning.render_create).keywords["requests"] is plugin_host.host().request
    profile = plugin_host.host().profiles.find_profile("fortios", TABLE, FIRMWARE)
    assert profile == profiles.find_profile("fortios", TABLE, FIRMWARE)
    changes = {"tcp-portrange": "8443", "comment": "x"}
    assert planning.render_create(profile, "TCP-8443", changes) == PINNED_CREATE
    assert fortios.render_create(profile, "TCP-8443", changes, requests=plugin_host.host().request) == PINNED_CREATE
    assert planning.render_delete(profile, "TCP-8443") == fortios.render_delete(profile, "TCP-8443")


def test_host_services_raise_and_return_api_errors():
    with pytest.raises(api.Rejected) as refused:
        plugin_host.host().profiles.find_profile("fortios", "no such table", FIRMWARE)
    assert type(refused.value) is api.Rejected
    assert refused.value.reasons == ["no profile for fortios table 'no such table'"]
    returned = plugin_host.host().errors.redaction_changed()
    assert type(returned) is api.Rejected and returned.reason_codes == ["redaction_version_changed"]
    with pytest.raises(api.StateUnreadable):
        plugin_host.host().errors.require_current_plan({"admin_version": None})


def test_selection_errors_are_the_admin_platform_refusal():
    for name, platform in (("planning", "no-such-os"), ("no-such-operation", "fortios")):
        with pytest.raises(errors.Rejected) as refused:
            plugin_host.plugin_call(name, platform)
        assert type(refused.value) is errors.Rejected and refused.value.reasons == ["unknown platform %r" % platform]


@pytest.mark.parametrize("make", [
    lambda: errors.Rejected(["one"], reason_codes=["plan_changed"], reason_details=[{"x": 1}]),
    lambda: errors.StateUnreadable(["unread"]),
    lambda: errors.SnapshotRejected(["cut"], errors.SNAPSHOT_INCOMPLETE),
    lambda: access.AuditSessionLost("timeout"),
    lambda: access.AccessError("lost", 3),
    lambda: oneshot.NotSent("not sent"),
])
def test_admin_errors_cross_to_api_and_back_unchanged(make):
    error = make()
    crossed = plugin_host.to_api(error)
    assert isinstance(crossed, api.PluginError)
    back = plugin_host.to_role(crossed)
    assert type(back) is type(error) and str(back) == str(error)
    for field in ("reasons", "reason_codes", "reason_details", "category", "failure", "accepted_lines"):
        assert getattr(back, field, None) == getattr(error, field, None), field


def test_budget_and_busy_refusals_pass_unchanged():
    for error in (errors.BudgetExhausted(["budget"]), errors.DeviceBusy(["busy"])):
        assert plugin_host.to_api(error) is error


def test_plugin_errors_of_later_calls_on_a_returned_adapter_become_admin_errors(monkeypatch):
    """planning.render_create runs outside plugin_call; an api error of the host service it calls (the plugin
    raises api errors only) still leaves as the Admin error."""
    planning = plugin_host.capability("planning", "fortios")
    plugin_planning = getattr(planning, "_target", planning)      # the plugin's own adapter
    profile = plugin_host.host().profiles.find_profile("fortios", "firewall policy", FIRMWARE)
    attribute = next(name for name, item in profile.attributes.items() if item.type == "name-list")

    def refuse(*args, **kwargs):
        raise api.Rejected(["list refused"], reason_codes=["plan_changed"], reason_details=[{"x": 1}])

    monkeypatch.setattr(plugin_host.host().request, "list_items", refuse)
    with pytest.raises(errors.Rejected) as refused:
        planning.render_create(profile, "1", {attribute: "a b"})
    assert type(refused.value) is errors.Rejected and refused.value.reasons == ["list refused"]
    assert refused.value.reason_codes == ["plan_changed"] and refused.value.reason_details == [{"x": 1}]
    assert isinstance(refused.value.__cause__, api.Rejected)
    assert isinstance(planning, ConvertingObject) and plugin_planning is not planning
    with pytest.raises(api.Rejected):          # the plugin's own object raises the api error, as the plugin does
        plugin_planning.render_create(profile, "1", {attribute: "a b"})
    with pytest.raises(errors.StateUnreadable), plugin_host.converting():      # the same for any block of calls
        raise api.StateUnreadable(["unread"])


def test_audit_failure_returned_to_adapter_is_an_api_rejection():
    error = plugin_host.host().access.fortiadc_audit_rejected("timeout")
    assert type(error) is api.Rejected
    assert error.reason_codes == ["fortiadc_audit_unreadable"]
    assert error.reason_details == [{"code": "fortiadc_audit_unreadable", "class": "timeout"}]


def test_transport_services_are_private_to_one_operation():
    first = plugin_host.operation_host("backup", "fortios")
    first.ssh_identity = lambda: None
    assert plugin_host.operation_host("backup", "fortios").ssh_identity is None
    first = plugin_host.operation_host("execution", "fortiadc")
    second = plugin_host.operation_host("execution", "fortiadc")
    assert first is not second and first.snmp is not second.snmp


def test_session_and_snapshot_errors_retain_admin_types():
    from netops_admin import audit_gate
    from netops_core.plugins.ft.plan import fortios_secrets

    with pytest.raises(access.AccessError) as caught:
        access._step(("unknown",))
    assert isinstance(caught.value.__cause__, api.AccessError)
    refused = access.SSHConnectionRefused().rejection()
    assert type(refused) is errors.Rejected
    assert refused.reason_codes == [access.SSHConnectionRefused.default_code]
    assert fortios_secrets.SecretUnusable is plugin_host.exports("fortios_secrets").SecretUnusable
    with pytest.raises(errors.SnapshotRejected), plugin_host.converting():
        fortios.Snapshot("", requests=plugin_host.host().request)
    incomplete = plugin_host.exports("schema_runtime").Incomplete(["missing"], {"rule": "absent"})
    with pytest.raises(audit_gate.Incomplete) as caught, plugin_host.converting():
        raise incomplete
    assert caught.value.summary == incomplete.summary


@pytest.mark.parametrize("name", ["UnknownTable", "SecretUnredacted"])
def test_redaction_refusals_keep_their_type_and_details(name):
    redact = plugin_host.exports("fortios_redact")
    refusal = redact.UnknownTable() if name == "UnknownTable" else redact.SecretUnredacted(reason="withheld")
    refusal.reason_details = [{"code": refusal.reason_codes[0]}]
    with pytest.raises(errors.SnapshotRejected) as caught, plugin_host.converting():
        raise refusal
    assert type(caught.value) is getattr(plugin_host, name)
    for field in ("reasons", "category", "reason_codes", "reason_details"):
        assert getattr(caught.value, field) == getattr(refusal, field)


def test_schema_incomplete_round_trip_keeps_the_role_type_and_summary():
    from netops_admin import audit_gate
    from netops_core.host import AdminAuditGate, bind_group

    bound = plugin_host.host().audit_gate
    first = bind_group(AdminAuditGate, audit_gate)
    second = bind_group(AdminAuditGate, audit_gate)
    assert first is not second and bound is not audit_gate
    assert first.Incomplete is second.Incomplete is audit_gate.Incomplete
    assert bound.Incomplete is not audit_gate.Incomplete

    error = audit_gate.Incomplete(["missing"], {"rule": "absent"})
    crossed = plugin_host.to_api(error)
    assert type(crossed) is bound.Incomplete and crossed.audit_incomplete is True
    restored = plugin_host.to_role(crossed)
    assert type(restored) is audit_gate.Incomplete
    assert restored.summary == error.summary
    assert restored.reasons == error.reasons
    assert restored.reason_codes == error.reason_codes
    assert restored.reason_details == error.reason_details


def test_ha_regression_translates_reader_timeout():
    from netops_admin.fortinet_execution import fortiadc_ha_action

    class Reader:
        def fortiadc_ha_query(self, command):
            raise access.AccessError("timed out")

    target = fortiadc_ha_action.HAAction(fortiadc_ha_action.FAILOVER, "adc", "peer")
    with pytest.raises(errors.Rejected) as refused:
        execute._adapter("fortiadc").action_state(Reader(), None, target, Reader())
    assert refused.value.reason_codes == ["fortiadc_action_read_timeout"]


def test_plugin_access_shares_operation_state_with_the_role():
    from types import SimpleNamespace

    raw = SimpleNamespace()
    wrapped = plugin_host.as_api(raw)
    state = {"admin": "enabled"}
    wrapped.baseline = state
    assert raw.baseline is wrapped.baseline is state
    del wrapped.baseline
    assert not hasattr(raw, "baseline")


def test_plugin_access_in_role_callback():
    from netops_core.host import on_role_side, role_callback

    failure = access.AccessError("read failed")

    class Reader:
        def query(self):
            assert on_role_side()
            raise failure

    wrapped = plugin_host.as_api(Reader())

    @role_callback
    def read():
        member = wrapped.query
        with pytest.raises(access.AccessError) as caught:
            member()
        assert caught.value is failure
        return member

    with plugin_host.converting():
        member = read()
        with pytest.raises(api.AccessError) as caught:
            member()
        assert caught.value.__cause__ is failure
        assert not on_role_side()


@pytest.mark.parametrize("name", ["line_guard", "line_sent", "line_answered"])
def test_line_callbacks_cross_like_other_access_members(name):
    from types import SimpleNamespace

    from netops_core.host import on_role_side

    failure = access.AccessError("line failed")

    def fail():
        assert on_role_side()
        raise failure

    wrapped = plugin_host.as_api(SimpleNamespace(**{name: fail}))
    with plugin_host.converting():
        with pytest.raises(api.AccessError) as caught:
            getattr(wrapped, name)()
        assert caught.value.__cause__ is failure


def test_callback_regression_restores_role_access():
    class Reader:
        def query(self):
            raise access.AccessError("timed out")

    def read(reader):
        try:
            reader.query()
        except access.AccessError:
            return "unreadable"

    wrapped = plugin_host.as_api(Reader())
    with pytest.raises(api.AccessError):
        wrapped.query()
    service = plugin_host._service(read)
    assert service(wrapped) == service(reader=wrapped) == "unreadable"


@pytest.mark.parametrize("options", [None, {}])
def test_observed_regression_without_sampling(options):
    from types import SimpleNamespace

    runtime = SimpleNamespace(store=SimpleNamespace(save=lambda record: None),
                              audit=SimpleNamespace(event=lambda *args, **kwargs: None))
    record = {"plan": {"platform": "exos", "oneshot": {"action": "port-bounce"}},
              "cycle": {}, "change_id": "c" * 32, "device": "sw"}

    def wait(runtime, access, plan, baseline, side, **kwargs):
        assert kwargs == {}
        return None

    adapter = SimpleNamespace(oneshot_wait=wait)
    assert oneshot._observed(runtime, record, adapter, None, {}, "after", "restored", options=options)
    assert record["cycle"] == {"after": None}
    assert record["steps"][-1]["step"] == "restored"


def test_preview_kinds_and_fortinet_profile_manifest():
    import hashlib
    import json
    from netops_admin import enrollment, state

    assert state.PREVIEW_KINDS == ("undo", "unblock", "save", "fortiadc-enc", "poe-cycle", "fortios-maintenance",
                                   "fabric-engine-pair", "fortios-restore")
    assert set(plugin_host.exports("state").PREVIEW_KINDS) == set(state.PREVIEW_KINDS) - {
        "undo", "unblock", "save", "fabric-engine-pair"}
    manifest = enrollment.profile_manifest()
    files = list(plugin_host.profile_files())
    assert {platform for _, platform, _, _ in files} == {"fortios", "fortiadc", None}
    assert sum(platform is None for _, platform, _, _ in files) == 48 + 53 + 209
    assert sum(platform is not None for _, platform, _, _ in files) == 54
    for name, platform, table, entry in files:
        raw = entry.read_bytes()
        assert manifest[name] == hashlib.sha256(raw).hexdigest()
        if platform is None:
            assert table is None
        else:
            assert plugin_host.native("profile:" + table, platform) == json.loads(raw)


@pytest.mark.parametrize("load", [fortios.Snapshot, fortios.load])
def test_snapshot_methods_convert_late_refusals(fortios_snapshot, load):
    # Use a complete section with an invalid policy ID in the captured configuration.
    prefix = fortios_snapshot.decode().split("config firewall policy", 1)[0]
    text = prefix + "config firewall policy\n    edit invalid\n    next\nend\n"
    snapshot = plugin_host.ConvertingObject(
        load(text, None, requests=plugin_host.host().request), plugin_host.to_role)
    with pytest.raises(errors.Rejected) as refused:
        snapshot.policy_order()
    assert refused.value.reason_codes == ["fortios_policy_order_unreadable"]


def test_audit_summary_survives_the_admin_service_boundary():
    from netops_admin import audit_gate
    from netops_core import rules

    incomplete = audit_gate.Incomplete(["missing"], {"rule": "absent"})
    with pytest.raises(audit_gate.Incomplete) as caught, plugin_host.converting():
        raise plugin_host.to_api(incomplete)
    assert caught.value.summary == incomplete.summary
    assert caught.value.reason_codes == incomplete.reason_codes
    with pytest.raises(rules.CheckError, match="invalid scope"), plugin_host.converting():
        raise api.CheckError("invalid scope")


def test_unrelated_summary_does_not_make_an_audit_incomplete():
    refusal = api.Rejected(["ordinary refusal"])
    refusal.summary = "other context"
    assert type(plugin_host.to_role(refusal)) is errors.Rejected


def test_absent_callback_stays_absent():
    assert plugin_host._service(None) is None


@pytest.mark.parametrize("method,args", [
    ("references", ("firewall address", "edge")),
    ("in_use", ("edge", "firewall address")),
    ("rest_digest", ("firewall address", "edge")),
])
def test_snapshot_translates_plugin_refusals_during_lookup(fortios_snapshot, monkeypatch, method, args):
    snapshot = fortios.load(fortios_snapshot.decode(), None, requests=plugin_host.host().request)

    def refuse(*args):
        raise api.Rejected(["lookup refused"], reason_codes=["fortios_policy_order_unreadable"])

    if method == "rest_digest":
        monkeypatch.setattr(plugin_host.native("admin.fortios_tables"), "hooks", refuse)
    else:
        monkeypatch.setattr(snapshot, "_walk", refuse)
    with pytest.raises(errors.Rejected) as refused:
        getattr(plugin_host.ConvertingObject(snapshot, plugin_host.to_role), method)(*args)
    assert type(refused.value.__cause__) is api.Rejected
    assert refused.value.reason_codes == ["fortios_policy_order_unreadable"]


def test_maintenance_without_an_access_factory_reaches_inventory_check():
    from types import SimpleNamespace

    class Offline:
        config = SimpleNamespace(devices={})
        access_factory = None

        def __setattr__(self, name, value):
            if name == "access_factory":
                assert value is None
            super().__setattr__(name, value)

    with pytest.raises(errors.Rejected) as refused:
        execute.run_maintenance(Offline(), "missing", "status")
    assert refused.value.reason_codes == ["fortios_maint_request_invalid"]
    assert "inventory" in refused.value.reasons[0]


def test_batch_timeout_is_returned_as_an_admin_refusal():
    refusal = execute._adapter("fortios").batch_read_error(access.AccessError("timeout"))
    assert isinstance(refusal, errors.Rejected)
    assert refusal.reason_codes == ["fortios_batch_read_timeout"]
