"""Cisco plan layers, Admin service calls and shared module identity in fresh interpreters."""

from contextlib import nullcontext
from importlib import import_module
from importlib.util import find_spec
import subprocess
import sys
from types import ModuleType, SimpleNamespace as NS
from unittest.mock import Mock, call, patch

import pytest

from netops_core import __version__, host, plugins, registry
from netops_core.api import Family
from netops_core.domain import Role

ROOT = "netops_core.plugins.cs"
EXPORTS = {
    "build_commands": """render_identity render_ios_acl render_ios_member render_ios_service
            render_ios_state render_nxos_link render_nxos_service render_nxos_state render_port_settings
            render_routing""",
    "build_document": """add_fields check_snmp_impact finish_document impact_note impact_table prechecks
            takes_impact""",
    "build_input": """EXEC_ACTIONS check_identity check_interface check_name check_operation convert
            convert_shared entries interface_table mark_snapshot own_entries plan_notify port_action
            port_object protected_codes scoped table_state""",
    "build_state": """check_recreation effective_before keeps_poe_state refuse_unsupported render_poe
            update_after""",
    "cli": """cycle_modules""",
    "dispatch": """BGP_REFRESH_SENT EXPIRY_ONLY_REASONS IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS
            IOS_ENROLLMENT_FINAL_READ_SECONDS IOS_ENROLLMENT_FORCED IOS_ENROLLMENT_RESERVE_BY_FIRMWARE
            IOS_ENROLLMENT_TIMER_WAITS SAVE_PREVIEW_REQUIRED adapters finalize_accounts ios_clear_kinds
            irreversible_kinds nxos_clear_kinds save_kinds vlan_adapter""",
    "operations": """BATCH_ONE_STEP PLATFORMS STEP_FIELDS batch_text build_cisco_action_plan
            check_batch_change check_batch_scope clear_impact clear_tables mark_batch_step refresh_impact""",
    "prepare": """_cisco_bgp_prechecks _refuse_stale_ios_enrollment action_plan blocking_change
            capture_target clear_plan clear_system clear_target clears_ios clears_runtime enrolls_ios facts
            identity_plan leftover_codes note_batch owns plans_target precheck_options preview_reason
            read_refusal read_save_diff refresh_target refuse_changeset refuse_running_enrollment
            refuse_snapshot require_same_account require_switch_margin snmp_notify snmp_user_plan target_plan
            undoes_account""",
    "profile_rules": """OPT_IN_PLATFORMS""",
    "state": """BATCH_IOS BATCH_NXOS bind_batch_step bind_capture bind_exec_action bind_ios_clear
            bind_members bind_profile bind_refresh bind_removal binds_object check_view is_capture
            is_ios_clear is_refresh is_view_mode read_only_state restores_idle_timeout stable_rows view_oids
            volatile_counters""",
}


def _layer(suffix):
    return registry.layer(Family.CISCO, "adapter.family_cisco_" + suffix)


def _isolated():
    assert not plugins._ROLES and "PACKAGES" not in vars(plugins)
    assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
    assert all(name == ROOT or name.startswith(ROOT + ".")
               for name in sys.modules if name.startswith("netops_core.plugins."))


def _import_order(import_first):
    for suffix in EXPORTS:
        name = "family_cisco_" + suffix
        path = ROOT + ".adapter." + name
        assert path not in sys.modules
        if import_first:
            direct = import_module(path)
        layer = _layer(suffix)
        if not import_first:
            direct = import_module(path)
        assert direct is layer is sys.modules[path]
        assert layer.__name__ == path
        member = next(key for key, value in vars(layer).items()
                      if not key.startswith("_") and getattr(value, "__module__", None) == path)
        with patch.object(direct, member, object()) as replacement:
            assert getattr(layer, member) is replacement
        with patch.object(layer, member, object()) as replacement:
            assert getattr(direct, member) is replacement


def _dependency(path, **values):
    """Supply only siblings absent from this checkout. Never replace a plan layer under test."""
    name = ROOT + "." + path
    if find_spec(name) is not None:
        return import_module(name)
    module = ModuleType(name)
    vars(module).update(values)
    sys.modules[name] = module
    parent, key = name.rsplit(".", 1)
    setattr(import_module(parent), key, module)
    return module


def _accounts(layers, admin, device, request):
    accounts = _dependency("plan.cisco_accounts", FIELD="cisco_account", USER="local-account")
    _dependency("plan.cisco_port_settings", PLATFORMS=("ios", "iosxe", "nxos"), TABLES=())
    _dependency("plan.cisco_snmp_profile", USER="snmpv3-user")
    _dependency("plan.cisco_snmp_vacm", OPERATIONAL_NOTIFY="snmp_generated_notify")
    identity = _dependency("adapter.cisco_identity")
    service = admin.admin_accounts
    service.supports.return_value = False
    layers.build_input.check_identity(NS(platform=device.platform, request=request))
    service.supports.assert_called_once_with(device.platform, request.table)
    facts = layers.prepare.facts(None, device, request, transaction=False, batch=False, saving=False)
    assert facts.action and not facts.identity_change
    assert service.supports.call_args_list == [call(device.platform, request.table)] * 2

    runtime = NS(config=NS(devices={device.name: device}))
    access = object()
    for undo in (None, {}):
        layers.prepare.identity_plan(runtime, access, device, request, "before", undo)
        service.plan_change.assert_called_with(runtime, access, device, request, "before", undo=undo is not None)
    plan = {"platform": device.platform, "table": "shared", accounts.FIELD: {"id": 1}}
    service.family_cisco_prepare__undoes_account.return_value = True
    assert layers.prepare.undoes_account({"table": accounts.USER})
    assert layers.prepare.undoes_account(plan)
    service.family_cisco_prepare__undoes_account.assert_called_once_with("shared")
    bound = {}
    with patch.object(identity, "supports", return_value=False, create=True):
        layers.state.bind_profile(plan, bound)
    assert bound == {accounts.FIELD: plan[accounts.FIELD]}
    service.family_cisco_state__bind_profile.assert_called_once_with(plan, bound)
    record = {"device": device.name, "plan": plan, "cisco_after": {"target": "same"}}
    service.target_tag.return_value = "same"
    layers.prepare.require_same_account(runtime, record, plan, "before")
    service.target_tag.assert_called_once_with(runtime, plan, "before")
    layers.dispatch.finalize_accounts(runtime, record, "confirmed")
    service.finalize.assert_called_once_with(runtime, device, record["cisco_after"])


def _execution(prepare, admin, device, request, ios):
    profile = object()
    admin.execute.CYCLE_KINDS = ("cycle",)
    admin.oneshot.kind.return_value = "bounce"
    for value in (profile, object()):
        admin.execute.load_profiles = Mock(return_value={(device.platform, request.table): value})
        assert prepare.precheck_options(None, ios, device, request, "cycle") == {"port_action": True}
        admin.execute.load_profiles.assert_called_once_with()
        admin.oneshot.kind.assert_called_with(value, device.platform)
    access = object()
    runtime = NS(access_factory=Mock(return_value=access))
    record = {"kind": "enrollment", "safeguard": {"verified": True}, "plan": {"platform": device.platform}}
    admin.access.AccessError = OSError
    admin.access.operation.return_value = nullcontext(access)
    with patch.object(ios, "enrollment_pending_timer", side_effect=OSError, create=True) as pending:
        prepare.refuse_running_enrollment(True, runtime, device, [record])
        pending.assert_called_once_with(access, record)
    runtime.access_factory.assert_called_once_with(device)
    admin.access.operation.assert_called_once_with(access)


def _engine(layers, admin, device, request, ios, capture, routing):
    engine = admin.engine
    profile = NS(table=ios.L3_TABLE, ops=("create",), attributes={"a": NS(default=None)})
    before = {"a": 1}
    for _ in range(2):
        engine.canonical_changes = Mock(return_value=before.copy())
        layers.build_state.check_recreation(NS(platform="ios", profile=profile, before=before))
        engine.canonical_changes.assert_called_once_with(profile, before)
        engine.check_value_requirements.assert_called_with(profile, engine.canonical_changes.return_value)
        engine.check_create_values.assert_called_with(profile, engine.canonical_changes.return_value)

    _dependency("adapter.cisco_restore", OP="checkpoint")
    plan = layers.operations.build_cisco_action_plan(device, device.firmware, request, {}, {}, [], [], "digest")
    engine.plan_digest.assert_called_once_with(plan)
    assert plan["admin_version"] == __version__ and plan["plan_sha256"] is engine.plan_digest.return_value
    assert plan["firmware_support"]["platform"] == admin.profiles.PLATFORM_NAMES[device.platform]
    bound = {}
    layers.state.bind_exec_action(plan, bound)
    assert bound["op"] == request.op

    bgp = _dependency("plan.cisco_bgp_profiles", REFRESH="bgp-neighbor-refresh")
    _dependency("plan.cisco_management_auth")
    _dependency("plan.cisco_port_auth")
    _dependency("adapter.nxos_clear")
    _dependency("adapter.exec_nxos")
    target = NS(key="peer", write="refresh")
    request.table = bgp.REFRESH
    with patch.object(bgp, "config_digest", return_value="digest", create=True):
        layers.operations.clear(device, "before", request, target, {}, device.firmware)
    engine.find_profile.assert_called_once_with(device.platform, "bgp-neighbor", device.firmware)
    engine.firmware_support.assert_called_once_with(engine.find_profile.return_value, device.firmware,
                                                    unmeasured_operation=True)
    access = object()
    observed = {"state": "established", "refresh-capable": True, "queues-empty": True}
    with (patch.object(bgp, "refresh_before", return_value="port", create=True),
          patch.object(bgp, "refresh_read", return_value=observed, create=True),
          patch.object(routing, "protected_interfaces", create=True) as protect,
          patch.object(ios_exec := layers.dispatch.adapters()["ios"], "routing_management", create=True)):
        for _ in range(2):
            adapter = Mock()
            engine.adapter_for = Mock(return_value=adapter)
            layers.prepare.target_plan(access, device, request, target, "before", "observed")
            assert engine.adapter_for.call_args_list == [call(device.platform)] * 2
            adapter.load.assert_called_once_with("before", device.firmware)
            protect.assert_called_with(adapter.load.return_value, {}, {"port"}, adapter.short_name)
            engine.build_clear_plan.assert_called_with(device, "before", request, target, observed, firmware="observed")
    with patch.object(ios_exec, "clear_prechecks", create=True) as read:
        layers.prepare.clear_plan(access, device, request, target, "before")
        engine.build_clear_plan.assert_called_with(device, "before", request, target, read.return_value)
    with patch.object(capture, "capture_prechecks", create=True) as read:
        target = Mock(spec=capture.CaptureTarget)
        layers.prepare.target_plan(access, device, request, target, "before", None)
        engine.build_clear_plan.assert_called_with(device, "before", request, target, read.return_value)


def _services():
    from netops_core.plugins.cs.plan import areq

    layers = NS(**{key: _layer(key) for key in EXPORTS})
    _isolated()
    actions = areq.profiles__CISCO_EXEC_ACTIONS
    assert layers.build_input.EXEC_ACTIONS is actions
    ios = _dependency("plan.ios", PLATFORMS=("ios", "iosxe"), L3_TABLE="l3-interface")
    routing = _dependency("plan.cisco_routing", PLATFORMS=("ios", "iosxe", "nxos"))
    edge = _dependency("plan.cisco_edge_gateway", NAT_VFR_FIELD="ios_nat_vfr")
    capture = _dependency("plan.cisco_capture_profiles", SPAN_COMPLETE="verified", CaptureTarget=type("Target", (), {}))
    ios_exec = _dependency("adapter.exec_ios")
    ios_save = _dependency("adapter.ios_save")
    admin = NS(engine=Mock(spec=host.CiscoEngine), execute=Mock(spec=host.CiscoExecution),
               profiles=NS(CISCO_EXEC_ACTIONS={"checkpoint": "action"}, PLATFORM_NAMES={"ios": "IOS"}),
               access=Mock(spec=host.CiscoAccess), oneshot=Mock(spec=host.CiscoOneshot),
               admin_accounts=Mock(spec=host.CiscoAccounts), save=Mock(spec=host.CiscoSave))
    with host.converting_errors(lambda error: error, role=Role.ADMIN, host=lambda: admin):
        for suffix, names in EXPORTS.items():
            for name in names.split():
                assert getattr(getattr(layers, suffix), name) is not None, (suffix, name)
        assert layers.cli.CYCLE_PLATFORMS == (*ios.PLATFORMS, "nxos")
        assert layers.operations.PLATFORMS == routing.PLATFORMS
        assert layers.operations.BATCH_ONE_STEP == ios.PLATFORMS
        assert layers.operations.STEP_FIELDS == ("ios_batch_step", edge.NAT_VFR_FIELD)
        assert layers.dispatch.EXPIRY_ONLY_REASONS == (capture.SPAN_COMPLETE,)
        assert layers.build_input.EXEC_ACTIONS is actions
        assert layers.operations.save_module("ios") is ios_save
        assert layers.operations.save_module("nxos") is admin.save
        assert layers.operations.saved("nxos", {}) is admin.save.parse_diff.return_value
        admin.save.parse_diff.assert_called_once_with("")
        device = NS(name="switch", platform="ios", firmware="firmware", protected={})
        request = NS(op="checkpoint", key="item", table="action", request_id="id", fingerprint=lambda: "hash",
                     reason="reason", user_request="request", endpoint_impact=None)
        _accounts(layers, admin, device, request)
        _execution(layers.prepare, admin, device, request, ios_exec)
        _engine(layers, admin, device, request, ios, capture, routing)
    assert layers.build_input.EXEC_ACTIONS is actions is areq.profiles__CISCO_EXEC_ACTIONS
    _isolated()


@pytest.mark.parametrize("case", ["services", "import-first", "registry-first"])
def test_cisco_plan(case):
    subprocess.run([sys.executable, "-B", __file__, case], check=True, timeout=120)


if __name__ == "__main__":
    if sys.argv[1] == "services":
        _services()
    else:
        _import_order(sys.argv[1] == "import-first")
