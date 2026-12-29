"""Native Cisco return hooks, including the shared Admin call sites."""

import inspect
import subprocess
import sys
from contextlib import nullcontext
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import api, registry
from netops_core.api import Family, Role
from netops_core.host import current_host


def test_cold_layer_and_archive_aliases():
    script = """
import sys
from types import ModuleType
from netops_core import plugins, registry
from netops_core.api import Family

layer = registry.layer(Family.CISCO, "adapter.aback")
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES and "cs" in plugins.PACKAGE_NAMES
assert all(name.split(".")[2] == "cs" for name in sys.modules if name.startswith("netops_core.plugins."))
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert not any(name.endswith(".backup_xe") for name in sys.modules)
for name in (
    "execute_recover__recover", "execute_return___persist", "execute_return___revert_now",
    "execute_return___settle_after_expiry", "execute_unblock___unblock_check", "execute_undo___preview_undo",
    "execute_undo___profile_undo", "execute_undo___undo", "execute_undo__undo_request",
    "oneshot__OffOn_context", "oneshot__action_adapter",
):
    assert callable(getattr(layer, name)), name
archive = ModuleType(layer.__package__ + ".backup_xe")
sys.modules[archive.__name__] = archive
for member in ("MAGIC", "XE_VERSION", "_body", "_configuration", "_endpoint", "_firmware", "_read",
               "run", "status", "unseal"):
    value = object()
    setattr(archive, member, value)
    assert getattr(layer, "backup_xe__" + member) is value
assert layer.oneshot__OffOn_context({"platform": "other"}) == {}
assert not hasattr(layer, "backup_xe__unknown")
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.fixture
def flow(monkeypatch):
    # Bind audit catalogues and device access classes before replacing the host and its layers.
    from netops_admin import access, oneshot  # noqa: F401
    from netops_admin import execute, plugin_host

    layer = registry.layer(Family.CISCO, "adapter.aback")
    events = Mock()
    host = SimpleNamespace(execute=events)
    monkeypatch.setattr(plugin_host, "host", lambda: host)
    # Views first built here would keep this host for every later test.
    monkeypatch.setattr(plugin_host, "_XT_OBJECTS", dict(plugin_host._XT_OBJECTS))
    converting = plugin_host.converting
    monkeypatch.setattr(plugin_host, "converting", lambda: converting(lambda: host))

    def dependency(path, **members):
        package, name = path.split(".")
        parent = registry.layer(Family.CISCO, "adapter.aback").__package__.rsplit(".", 1)[0] + "." + package
        module = ModuleType(parent + "." + name)
        vars(module).update(members)
        monkeypatch.setitem(sys.modules, module.__name__, module)
        if parent in sys.modules:
            monkeypatch.setitem(vars(sys.modules[parent]), name, module)
        return module

    for name in ("_step", "_finish", "_spec", "_token_revocation", "_persist", "_wait_for_expiry"):
        monkeypatch.setattr(execute, name, getattr(events, name[1:]))
    events.spec.return_value = "spec"
    events.finish.return_value = "finished"
    events.persist.return_value = True
    events._exec_banner_lost.return_value = False
    events.reads_disarmed.return_value = False
    dependency("adapter.family_cisco_dispatch", IOS_ENROLLMENT_FORCED="forced", BGP_REFRESH_SENT="sent")
    dependency("plan.cisco_accounts", FIELD="slot")
    for group, methods in (
        ("return", "restores_baseline running_only require_notify_binding _exec_banner_lost _block_exec_banner_loss "
                   "unverified_return awaits_enrollment enrollment_deadline bounded_read settlement_reserve "
                   "reads_disarmed timer_absent _snmp_notify_matches"),
        ("recover", "snmp_user recover_snmp_user capture_unfinished _recover_capture refresh_sent channel_access "
                    "account_plan account_after bounce_confirmed cycle recover_bounce recover_cycle"),
        ("undo", "save_kinds refuse_checkpoint refuse_returned_capture account_password inverse_changes "
                 "created_snmp_user unblock_access compares_check_view"),
    ):
        dependency("adapter.family_cisco_" + group, **{name: getattr(events, name) for name in methods.split()})
    return SimpleNamespace(layer=layer, events=events, host=host, dependency=dependency)


def test_entry_parameters_match_admin(flow):
    from netops_admin import execute_recover, execute_return, execute_unblock, execute_undo, oneshot

    for module, names in (
        (execute_recover, "recover"), (execute_return, "_persist _revert_now _settle_after_expiry"),
        (execute_unblock, "_unblock_check"), (execute_undo, "undo_request _profile_undo _undo _preview_undo"),
        (oneshot, "action_adapter OffOn_context"),
    ):
        for name in names.split():
            role = oneshot.OffOn.context if name == "OffOn_context" else getattr(module, name)
            hook = getattr(flow.layer, module.__name__.split(".")[-1] + "__" + name)
            assert inspect.signature(hook).parameters == inspect.signature(role).parameters


@pytest.mark.parametrize("baseline,running,saved", [(True, False, False), (False, True, False),
                                                    (False, False, True), (False, False, False)])
def test_persist_order(monkeypatch, flow, baseline, running, saved):
    from netops_admin import execute_return

    e = flow.events
    e.restores_baseline.return_value = baseline
    e.running_only.return_value = running
    e.configures.return_value = False
    e.adapter.persist.return_value = saved
    monkeypatch.setattr(execute_return, "_return_extreme", lambda: e)
    record = {"plan": {}}
    assert execute_return._persist("rt", e.adapter, "access", record)
    expected = [call.restores_baseline(e.adapter, record, record["plan"])]
    if not baseline:
        expected.append(call.running_only(record["plan"]))
        if running:
            expected.append(call.step("rt", record, "running_configuration_only"))
        else:
            expected.extend([call.configures(record["plan"]), call.spec(record), call.adapter.persist("access", "spec")])
            if saved:
                expected.extend([call.step("rt", record, "configuration_saved"),
                                 call.record_save("rt", "access", record, record["plan"])])
    assert e.mock_calls == expected


def return_setup(monkeypatch, flow):
    from netops_admin import access, admin_accounts, execute, plugin_host

    e = flow.events
    verdict = {"object_matches": True, "result": "match"}
    e.verify.return_value = verdict
    e.reader.snapshot.return_value = "text"
    monkeypatch.setattr(access, "fresh_ssh_readback", e.fresh)
    monkeypatch.setattr(admin_accounts, "verify", e.verify)
    monkeypatch.setattr(admin_accounts, "is_plan", lambda plan: False)
    monkeypatch.setattr(execute, "_adapter", lambda *args: e.adapter)
    monkeypatch.setattr(execute, "_compensating", lambda adapter: False)
    monkeypatch.setattr(execute, "_returned_snapshot",
                        lambda runtime, reader, read, verify, deadline, reserve: ("text", verify(read())))
    e.ntp_plan.return_value = False
    e.checked_policy_return.return_value = None
    monkeypatch.setattr(plugin_host, "family_layer", lambda platform, name: e)
    return verdict


@pytest.mark.parametrize("enrollment,expired", [(False, False), (True, False), (True, True)])
def test_settlement_order_and_deadline_conversion(monkeypatch, flow, enrollment, expired):
    from netops_admin import errors, execute_return

    verdict = return_setup(monkeypatch, flow)
    e = flow.events
    e.awaits_enrollment.return_value = enrollment
    e.enrollment_deadline.return_value = ("deadline", None)
    e.settlement_reserve.return_value = 5
    plan = {"platform": "ios", "table": "ports"}
    record = {"plan": plan}

    def bounded(deadline, reader, query, *args):
        assert deadline == "deadline" and reader._access is e.reader
        return query(reader, *args)

    def timer_absent(read, current):
        assert current is record and current_host(Role.ADMIN) is flow.host
        try:
            return read(e.absent, record)
        except api.Rejected as exc:
            assert exc.reasons == ["expired"]
            return False

    e.bounded_read.side_effect = bounded
    e.timer_absent.side_effect = timer_absent
    e.absent.return_value = True
    if expired:
        e.absent.side_effect = errors.Rejected(["expired"])
    assert execute_return._settle_after_expiry("rt", e.reader, record, plan, "interrupted", 10) == "finished"
    names = [name for name, args, kwargs in e.mock_calls]
    assert names == [
        "ntp_plan", "schema_plan", "awaits_enrollment", "enrollment_deadline" if enrollment else "wait_for_expiry",
        "fresh", *(["settlement_reserve", "bounded_read"] if enrollment else []), "reader.snapshot", "verify",
        "require_notify_binding", "require_api_checksum", "checked_policy_return",
        *(["bounded_read"] if enrollment else []), "_exec_banner_lost", "reads_disarmed",
        *(["timer_absent", "bounded_read", "absent"] if enrollment else ["spec", "adapter.remove_safeguard"]),
        "step", "token_revocation", *([] if expired else ["persist"]), "finish",
    ]
    e.awaits_enrollment.assert_called_once_with(e.adapter, record, "interrupted")
    e.verify.assert_called_once_with("rt", plan, b"text", "before")
    e.reads_disarmed.assert_called_once_with(e.adapter, verdict, False, enrollment)
    if enrollment:
        reader = e.enrollment_deadline.call_args.args[1]
        assert reader._access is e.reader
        e.enrollment_deadline.assert_called_once_with("rt", reader, record, 10)
    if expired:
        e.step.assert_called_once_with("rt", record, "safeguard_removal_unverified")
        e.finish.assert_called_once_with("rt", record, "unknown", "safeguard cleanup unverified")


def test_immediate_return(monkeypatch, flow):
    from netops_admin import execute_return

    return_setup(monkeypatch, flow)
    e = flow.events
    record = {"plan": {}}
    assert execute_return._revert_now("rt", e.adapter, e.reader, record, record["plan"], "why",
                                      enrollment_forced=True) == "finished"
    assert [c[0] for c in e.mock_calls] == [
        "step", "spec", "adapter.revert_now", "step", "fresh", "reader.snapshot", "verify",
        "require_notify_binding", "_exec_banner_lost", "persist", "finish"]
    e.finish.assert_called_once_with("rt", record, "reverted", "why", reason_code="forced", block=True)


def test_recovery_journal_and_port_checks(monkeypatch, flow):
    from netops_admin import admin_accounts, execute, execute_recover, plugin_host

    e = flow.events
    device = SimpleNamespace(name="switch", platform="iosxe")
    plan = {"table": "ports", "platform": device.platform}
    secret = {"kind": next(iter(execute_recover.SECRET_KINDS)), "plan": plan}
    record = {"kind": "clear", "plan": plan, "steps": [{"step": "change_start"}]}
    port = {"kind": "port-bounce", "plan": plan, "safeguard": {}}
    store = SimpleNamespace(records=lambda: [], lock=lambda name: nullcontext(),
                            running=lambda name: [secret, record, port], blocked=lambda name: None)
    runtime = SimpleNamespace(config=SimpleNamespace(devices={device.name: device}), store=store,
                              access_factory=lambda device: e.reader)
    other = Mock()
    for name in ("settled_as_pair owns reboot maintenance restore individual certificate_import quarantine schema_plan "
                 "transfers_file ntp_plan api_not_started unproven_identity direct_plan another_identity cycle "
                 "recovers_blocked").split():
        getattr(other, name).return_value = False
    other.unverified_safeguard.return_value = other.unverified_passphrase.return_value = None
    other.matches_object_uuid.return_value = True
    for name in ("xt_layer", "family_layer", "lx_layer", "ru_layer"):
        monkeypatch.setattr(plugin_host, name, lambda *args: other)
    monkeypatch.setattr(execute, "_target_lock", lambda device: nullcontext())
    monkeypatch.setattr(execute, "_irreversible_kinds", lambda: ("clear",))
    monkeypatch.setattr(execute, "_stored_plan", lambda runtime, record: plan)
    monkeypatch.setattr(execute, "_adapter", lambda *args: e.adapter)
    monkeypatch.setattr(execute, "_snapshot", e.snapshot)
    monkeypatch.setattr(admin_accounts, "require_device", lambda *args: None)
    monkeypatch.setattr(admin_accounts, "is_plan", lambda plan: False)
    monkeypatch.setattr(admin_accounts, "verify", e.verify)
    e.verify.return_value = {"result": "match"}
    e.snapshot.return_value = "text"
    e.channel_access.return_value = e.reader
    e.adapter.discard_installation = None
    e.adapter.safeguard_absent.return_value = True
    e.recover_snmp_user.return_value = "secret"
    e.capture_unfinished.return_value = e.bounce_confirmed.return_value = False
    e.refresh_sent.return_value = e.snmp_user.return_value = e.account_plan.return_value = True
    e._snmp_notify_matches.return_value = e.account_after.return_value = True
    e.recover_cycle.return_value = "cycle"
    assert execute_recover.recover(runtime, device.name) == ["secret", "finished", "cycle"]
    assert [c[0] for c in e.mock_calls] == [
        "snmp_user", "recover_snmp_user", "step", "capture_unfinished", "refresh_sent", "finish", "step",
        "channel_access", "adapter.safeguard_absent", "snapshot", "verify", "verify", "_snmp_notify_matches",
        "_snmp_notify_matches", "account_plan", "account_after", "bounce_confirmed", "cycle", "recover_cycle"]
    e.finish.assert_called_once_with(runtime, record, "refresh-sent", "sent")
    e.recover_snmp_user.assert_called_once_with(runtime, device, secret)
    reader = e.account_after.call_args.args[2]
    assert reader._access is e.reader
    e.account_after.assert_called_once_with(runtime, e.adapter, reader, device, port, plan, "text", set(), False)
    e.cycle.assert_called_once_with(device, port, execute_recover.CYCLE_KINDS)
    assert e.recover_cycle.call_args.args[1]._access is e.reader


def test_recovery_short_circuits(flow):
    e = flow.events
    steps = flow.layer.execute_recover__recover("rt", "switch")
    e.capture_unfinished.return_value = e.bounce_confirmed.return_value = True
    steps.irreversible("device", {}, {}, {"started"})
    steps.port_return("adapter", "reader", "device", {}, {}, True, set(), ())
    assert steps.verify_sides("adapter", "reader", "device", {}, {}, b"", set(), False, False, False) == (False, False)
    assert e.mock_calls == [
        call.capture_unfinished({}, {"started"}), call._recover_capture("rt", "device", {}, {"started"}),
        call.bounce_confirmed("device", {}, set()), call.recover_bounce("rt", "adapter", "reader", {}, {}, True)]


@pytest.mark.parametrize("preview", [True, False])
def test_secret_refusal_precedes_undo(monkeypatch, flow, preview):
    from netops_admin import errors, execute_undo

    original = {"kind": execute_undo.SECRET_CREATE}
    monkeypatch.setattr(execute_undo, "_undo_original", lambda *args: original)
    flow.events.created_snmp_user.return_value = True
    with pytest.raises(errors.Rejected) as refused:
        if preview:
            execute_undo._preview_undo("rt", "id", "why", False, endpoint_impact=None)
        else:
            execute_undo._undo("rt", "id", "why", None, changeset_owner=None, endpoint_impact=None)
    assert refused.value.reason_codes == ["undo_not_applicable"]
    assert flow.events.mock_calls == [call.created_snmp_user(original), call.count_rejection("rt")]


def test_account_refusal_follows_record_checks(monkeypatch, flow):
    from netops_admin import engine, errors, execute, execute_undo

    e = flow.events
    e.save_kinds.return_value = ()
    e.account_password.return_value = True
    plan = {"platform": "ios", "table": "account", "op": "update"}
    record = {"kind": "update", "status": "finished", "result": "confirmed", "plan": plan}
    monkeypatch.setattr(execute, "_irreversible_kinds", lambda: ())
    monkeypatch.setattr(engine, "_read_plan", lambda value: value)
    with pytest.raises(errors.Rejected) as refused:
        execute_undo.undo_request(record, "why")
    assert refused.value.reason_codes == ["undo_not_applicable"]
    assert refused.value.reasons == ["restoring a prior local account password requires a new approved vault slot"]
    assert e.mock_calls == [call.save_kinds(), call.refuse_returned_capture(record), call.account_password(plan)]


def test_inverse_changes_stay_between_other_families(monkeypatch, flow):
    from netops_admin import execute_undo, plugin_host, profiles, request

    e = flow.events
    plan = {"platform": "ios", "table": "ports", "firmware": "image", "key": "key", "op": "update",
            "predicted": {"before": {}, "after": {}}}
    monkeypatch.setattr(profiles, "find_profile", lambda *args: "profile")
    monkeypatch.setattr(request, "inverse_profile_changes", lambda *args: ("update", {}))
    monkeypatch.setattr(request, "profile_undo_request", lambda profile, op, key, changes, **kwargs: changes)
    monkeypatch.setattr(plugin_host, "family_layer", lambda platform, name: e.ft if platform == "fortios" else e.ju)
    monkeypatch.setattr(plugin_host, "xt_layer", lambda name: e.xt)
    monkeypatch.setattr(plugin_host, "ru_layer", lambda name: e.ru)
    e.ru.inverse_changes.return_value = ("ru", None)
    e.ft.adc_snmp_undo_changes.return_value = "ft"
    e.inverse_changes.return_value = "cs"
    e.ju.inverse_changes.return_value = "ju"
    e.ft.create_undo_changes.return_value = "final"
    assert execute_undo._profile_undo({"device": "switch", "change_id": "id"}, plan, "why") == ("final", {})
    assert e.mock_calls[-4:] == [call.ft.adc_snmp_undo_changes(plan, "ru"), call.inverse_changes("profile", "ft"),
                                call.ju.inverse_changes(plan, "profile", "update", "cs"),
                                call.ft.create_undo_changes("profile", "update", "ju")]


def test_unblock_reads_before_check_view(monkeypatch, flow):
    from netops_admin import admin_accounts, engine, execute, execute_unblock, plugin_host

    e = flow.events
    device = SimpleNamespace(name="switch")
    blocked = {"change_id": "id"}
    record = {"device": device.name, "status": "finished", "result": "unknown"}
    plan = {"platform": "ios", "table": "ports", "predicted": {"after": {}}}
    store = SimpleNamespace(blocked=lambda name: blocked, operation=lambda key: record, running=lambda name: [])
    runtime = SimpleNamespace(store=store, access_factory=lambda device: e.reader)
    monkeypatch.setattr(execute, "_stored_plan", lambda *args: plan)
    monkeypatch.setattr(execute, "_adapter", lambda *args: e.adapter)
    monkeypatch.setattr(execute, "_adapter_key", lambda *args: "key")
    monkeypatch.setattr(execute, "_snapshot", e.snapshot)
    monkeypatch.setattr(plugin_host, "xt_layer", lambda name: e.xt)
    monkeypatch.setattr(plugin_host, "family_layer", lambda platform, name: e.ft)
    monkeypatch.setattr(admin_accounts, "is_plan", lambda plan: False)
    monkeypatch.setattr(admin_accounts, "observe", e.observe)
    monkeypatch.setattr(admin_accounts, "check_baseline", e.baseline)
    monkeypatch.setattr(engine, "observed_side", lambda *args: "after")
    monkeypatch.setattr(engine, "observed_state", lambda *args: "checked")
    monkeypatch.setattr(engine, "check_view", e.check_view)
    monkeypatch.setattr(execute_unblock, "unblock_digest", lambda *args: "digest")
    e.unblock_access.return_value = e.channel
    e.ft.schema_access.return_value = e.channel
    e.xt.file_access.return_value = None
    e.ft.unblock_leftovers.return_value = []
    e.ft.observe_arguments.return_value = {}
    e.check_view.return_value = "checked"
    e.compares_check_view.return_value = True
    e.snapshot.return_value = "text"
    assert execute_unblock._unblock_check(runtime, device) == (blocked, record, "after", {}, "digest")
    assert [c for c in e.mock_calls if c[0] in ("unblock_access", "ft.schema_access", "snapshot",
                                               "compares_check_view", "check_view")] == [
        call.unblock_access(e.reader, device, plan), call.ft.schema_access(e.channel, device, plan),
        call.snapshot(e.channel, e.adapter, "ports"), call.compares_check_view(device, plan), call.check_view(plan, {})]


def test_oneshot_lazy_driver_and_context(flow):
    from netops_admin import oneshot

    driver = SimpleNamespace(sample=lambda: current_host(Role.ADMIN))

    def resolve(name):
        if name == "ONESHOT_DRIVER":
            assert current_host(Role.ADMIN) is flow.host
            return driver
        raise AttributeError(name)

    flow.dependency("adapter.ios_cycle", __getattr__=resolve, oneshot_plan=lambda: current_host(Role.ADMIN))
    assert oneshot.action_adapter("ios").oneshot_plan() is flow.host
    assert oneshot.driver_for({"platform": "iosxe"}).sample() is flow.host
    assert oneshot.OffOn.context({"platform": "ios"}) == {"xe": False, "trunk": False}
    assert oneshot.OffOn.context({"platform": "iosxe", "port_impact": {"discovery_tagged": True}}) == {
        "xe": True, "trunk": True}
    assert oneshot.OffOn.context({"platform": "nxos"}) == {}
    assert oneshot.action_adapter("nxos") is None
