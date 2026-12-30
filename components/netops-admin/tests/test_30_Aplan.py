"""Plan steps at the native Cisco boundary."""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

import netops_admin
from netops_admin import (
    engine_build_commands, engine_build_document, engine_build_input, engine_build_state, engine_digest,
    oneshot, plugin_host, profiles,
)
from netops_admin.errors import Rejected
from netops_core import registry
from netops_core.api import Family
from netops_core.config.policy import policy_digest


def test_layer_loads_alone():
    script = """
import inspect
import sys
from netops_core import plugins, registry
from netops_core.api import Family

layer = registry.layer(Family.CISCO, "plan.aplan")
for name in ("engine_build_commands__render_commands", "engine_build_document__write_document",
             "engine_build_input__read_input", "engine_build_state__plan_state"):
    assert str(inspect.signature(getattr(layer, name))) == "(p)"
assert str(inspect.signature(layer.engine_digest__plan_digest)) == "(plan, *, legacy_adc_tls=False)"
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
    "netops_core.plugins.cs", "netops_core.plugins.cs.plan", "netops_core.plugins.cs.plan.aplan"}
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
assert "cs" in plugins.PACKAGE_NAMES
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.fixture
def steps(monkeypatch):
    """Trace the real shared functions through the layer, substituting only their collaborators."""
    from netops_core.plugins.cs import adapter

    trace = Mock()
    for part in ("build_commands", "build_document", "build_input", "build_state", "state"):
        monkeypatch.setattr(adapter, "family_cisco_" + part, trace.cs, raising=False)
    vendors = {"junos": trace.ju, "eos": trace.ar, "exos": trace.xt, "fortios": trace.ft}
    monkeypatch.setattr(plugin_host, "family_layer", lambda platform, name: vendors[platform])
    monkeypatch.setattr(plugin_host, "xt_layer", lambda name: trace.xt)
    monkeypatch.setattr(plugin_host, "ru_layer", lambda name: trace.ru)
    monkeypatch.setattr(plugin_host, "exports", Mock())
    monkeypatch.setattr(netops_admin, "engine", Mock(), raising=False)
    return trace


def order(steps):
    return [name for name, args, kwargs in steps.method_calls]


def test_commands(steps):
    p = object()
    steps.ju.own_protection.return_value = True
    engine_build_commands.render_commands(p)
    assert order(steps) == [
        "ju.render_link", "ju.own_protection", "ft.check_group", "ru.render_relay", "xt.render_membership",
        "xt.render_vlan", "ju.render_state", "cs.render_routing", "cs.render_ios_service", "cs.render_ios_state",
        "cs.render_ios_member", "xt.render_aggregation", "xt.render_routing", "xt.render_l3", "xt.render_dhcp",
        "xt.render_service", "ar.render_routing", "ar.render_bgp", "ar.render_dhcp", "cs.render_ios_acl",
        "ar.render_acl", "ar.render_l3", "ar.render_service", "ar.render_e21", "ar.render_l2",
        "cs.render_nxos_state", "cs.render_identity", "cs.render_port_settings", "cs.render_nxos_link",
        "cs.render_nxos_service",
    ]
    assert all(args == (p,) and not kwargs for _, args, kwargs in steps.cs.method_calls)


def test_document(steps, monkeypatch):
    p = Mock(platform="ios", IMPACT_PLATFORMS={"ios"}, action=False, reasons=[], checks=[], ports=None)
    p.request.reason = p.request.user_request = "change"
    p.profile.volatile, p.profile.inverse_identity_changes = (), {}
    monkeypatch.setattr(engine_build_document, "_rest_digest", lambda p, ft: "rest")
    steps.ju.engine_build_document__write_document.return_value = (False, lambda: False, None)
    steps.ar.engine_build_document__write_document.return_value = (None, None)
    steps.ju.prechecks.return_value = steps.cs.prechecks.return_value = False
    steps.cs.impact_table.return_value = steps.ju.impact_table.return_value = steps.ar.impact_table.return_value = False
    steps.cs.takes_impact.return_value = True
    steps.ft.impact_note.return_value = steps.ju.impact_note.return_value = None
    steps.cs.impact_note.return_value = "impact"
    doc, selected = engine_build_document.write_document(p)
    assert selected is p.selected and doc["prechecks"] == ["impact"]
    assert order(steps) == [
        "ft.check_commands", "xt.check_commands", "ju.prechecks", "cs.prechecks", "xt.prechecks",
        "ju.engine_build_document__write_document", "ar.engine_build_document__write_document", "ft.prechecks",
        "ft.check_plan", "xt.add_scope", "ft.add_vdom", "cs.add_fields", "ru.add_fields", "ft.add_fields",
        "ar.add_state_schema", "xt.add_state_schema", "ju.add_state_schema", "cs.impact_table", "ju.impact_table",
        "ar.impact_table", "cs.check_snmp_impact", "cs.takes_impact", "ft.impact_names_key", "ft.impact_note",
        "ju.impact_note", "cs.impact_note", "ju.finish_document", "cs.finish_document", "xt.finish_document",
        "ft.finish_document", "ru.finish_document",
    ]
    assert steps.cs.method_calls == [
        call.prechecks(p), call.add_fields(p, doc), call.impact_table(p), call.check_snmp_impact(p),
        call.takes_impact(p), call.impact_note(p), call.finish_document(p, doc, decode_snapshot=netops_admin.engine.decode_snapshot),
    ]


def test_input(steps, monkeypatch):
    engine = netops_admin.engine
    engine._adapters.return_value = {"exos": object()}
    engine.unmeasured_fields.return_value = set()
    request = SimpleNamespace(table="table", op="update", key="item", changes={})
    p = SimpleNamespace(request=request, platform="ios", ports=None, device=None, protected={}, vdom=None,
                        snapshot_raw=b"", firmware=None, policy=False, undo=False)
    selected = Mock()
    selected.profile = Mock(table="table", ops=("update",), protected_keys=())
    monkeypatch.setattr(profiles, "profile_operation", lambda *args, **kwargs: selected)
    monkeypatch.setattr(oneshot, "kind", lambda *args: None)
    steps.xt.mark_snapshot.return_value = None
    steps.cs.EXEC_ACTIONS = ("special",)
    for vendor in (steps.ar, steps.ju, steps.xt, steps.cs):
        vendor.scoped.return_value = vendor.port_action.return_value = False
    steps.ft.guarded.return_value = steps.xt.guarded.return_value = set()
    steps.cs.own_entries.return_value = True
    engine_build_input.read_input(p)
    assert p.snapshot is steps.ft.check_vdom.return_value
    steps.ft.check_vdom.assert_called_once_with(p, engine.decode_snapshot.return_value, fortios=engine.fortios)
    steps.xt.mark_snapshot.assert_called_once_with(p, observed_model=engine_build_input.firmware_warnings.observed_model)
    assert p.entries is steps.cs.entries.return_value
    assert order(steps) == [
        "ru.bind_modules", "xt.bind_modules", "ft.bind_modules", "ft.check_request", "ft.public_snapshot",
        "ft.check_vdom", "cs.mark_snapshot", "xt.mark_snapshot", "ft.check_model", "ju.check_operation",
        "cs.check_operation", "ar.check_operation", "cs.check_identity", "ft.check_operation", "ft.check_table",
        "ft.ipsec_update", "ft.table_state", "ar.table_state", "ju.table_state", "xt.table_state", "cs.table_state",
        "ar.scoped", "ju.scoped", "xt.scoped", "cs.scoped", "xt.check_key", "ft.resolve_request", "ft.guarded",
        "ju.check_interface", "cs.check_interface", "ar.check_interface", "ar.port_action", "ju.port_action",
        "cs.port_action", "cs.interface_table", "xt.port_table", "xt.guarded", "xt.check_object", "cs.check_name",
        "cs.own_entries", "cs.entries", "cs.plan_notify", "ft.check_object", "ft.convert", "cs.convert_shared",
        "ru.convert", "ju.convert", "xt.convert", "ar.convert", "cs.convert",
    ]
    steps.cs.plan_notify.assert_called_once_with(p, steps.ft.resolve_request.return_value)
    assert all(args == (p,) and not kw for name, args, kw in steps.cs.method_calls if name != "plan_notify")
    request.op = "special"
    steps.reset_mock()
    with pytest.raises(Rejected, match="needs a live preview"):
        engine_build_input.read_input(p)
    assert order(steps)[-1] == "ft.check_request"


def test_state(steps):
    p = Mock(op="update", changes={"value": "new"}, checks=[], action=False, scoped_state=False,
             exos_refs=False, restore_defaults=set())
    p.profile.isolated_update = ()
    p.profile.attributes = {"value": Mock(default=None)}
    steps.ft.plan_rename.return_value = steps.ru.renders_from_source.return_value = False
    steps.ft.moved_policy.return_value = ({"value": "old"}, [])
    steps.xt.current_state.return_value = []
    steps.xt.references.return_value = steps.ru.inverse_names.return_value = set()
    steps.ft.rendered_changes.return_value = p.changes
    engine_build_state.plan_state(p)
    assert order(steps) == [
        "ft.address_rename", "ft.plan_rename", "xt.factory_state", "ru.require_restorable", "ft.moved_policy",
        "xt.current_state", "xt.references", "cs.effective_before", "ft.update_after", "ju.update_after",
        "cs.update_after", "ru.writes_only", "ru.settle_after", "ru.rendered_changes", "ar.skips_unchanged",
        "ft.rendered_changes", "ft.unset_checks", "ru.renders_from_source", "ru.inverse_names", "ru.clear_passphrase",
        "ft.explicit_returns", "cs.render_poe", "ft.render_phase2", "ft.plan_policy",
    ]
    assert steps.cs.method_calls == [call.effective_before(p), call.update_after(p), call.render_poe(p)]
    steps.xt.current_state.return_value = ["unknown"]
    with pytest.raises(Rejected, match="outside the profile"):
        engine_build_state.plan_state(p)
    assert steps.method_calls[-1] == call.cs.refuse_unsupported(p)


def test_deferred_branches(steps):
    layer = registry.layer(Family.CISCO, "plan.aplan")
    p = Mock()
    inputs = layer.engine_build_input__read_input(p)
    state = layer.engine_build_state__plan_state(p)
    assert not steps.method_calls
    steps.cs.own_entries.return_value = False
    assert inputs.entries() is p.snapshot.entries.return_value
    p.snapshot.entries.assert_called_once_with(p.profile.table)
    inputs.port_object()
    inputs.protected_codes()
    p.profile.table = "interface"
    assert not state.cycles_poe()
    p.profile.table = "inline-power"
    steps.cs.keeps_poe_state.return_value = False
    assert state.cycles_poe()
    state.check_recreation()
    assert steps.cs.method_calls == [
        call.own_entries(p), call.port_object(p), call.protected_codes(p), call.keeps_poe_state(p), call.check_recreation(p),
    ]


def test_digest(steps):
    steps.ft.PLATFORMS = ()
    steps.ju.is_reboot.return_value = steps.ju.is_own.return_value = False
    steps.cs.is_refresh.return_value = steps.cs.is_capture.return_value = False
    steps.cs.binds_object.return_value = True
    steps.cs.stable_rows.return_value = steps.ar.stable_rows.return_value = None
    steps.cs.volatile_counters.return_value = ("counters",)
    plan = dict(platform="ios", device="switch", firmware="build", op="clear", table="port-counters",
                key="port", rest_sha256="rest", snapshot_sha256="snapshot", commands=["clear"], inverse=[],
                predicted={"before": {"link": True, "counters": 7}, "after": {}})
    expected = dict(platform="ios", device="switch", firmware="build", op="clear", table="port-counters",
                    key="port", rest_sha256="rest", snapshot_sha256="snapshot", commands=["clear"], inverse=[],
                    before={"link": True}, after={})
    assert engine_digest.plan_digest(plan, legacy_adc_tls=True) == policy_digest(expected)
    assert order(steps) == [
        "ju.bind_profile", "cs.bind_members", "ru.bind_digest", "cs.bind_batch_step", "cs.binds_object",
        "cs.bind_profile", "ar.bind_maintenance", "ju.is_reboot", "cs.is_refresh", "cs.is_capture",
        "ju.is_own", "cs.volatile_counters", "cs.stable_rows", "ar.stable_rows", "ju.is_own",
        "cs.bind_exec_action", "xt.bind_secrets", "xt.bind_policy_file", "xt.bind_save_mode",
    ]
    assert steps.cs.method_calls == [
        call.bind_members(plan, expected), call.bind_batch_step(plan, expected), call.binds_object(plan),
        call.bind_profile(plan, expected), call.is_refresh(plan), call.is_capture(plan), call.volatile_counters(plan),
        call.stable_rows(plan), call.bind_exec_action(plan, expected),
    ]
    assert plan["predicted"]["before"]["counters"] == 7


@pytest.mark.parametrize("operation", ["refresh", "capture", "ios_clear"])
def test_digest_exclusive_bindings(steps, operation):
    plan = {"table": "other"}
    bound = {}
    bindings = registry.layer(Family.CISCO, "plan.aplan").engine_digest__plan_digest(plan)
    predicates = ["refresh", "capture", "ios_clear"]
    for name in predicates:
        getattr(steps.cs, "is_" + name).return_value = operation == name
    bindings.bind_operation(bound, None)
    bindings.bind_removal(bound)
    checked = predicates[:predicates.index(operation) + 1]
    assert steps.cs.method_calls == [
        *(getattr(call, "is_" + name)(plan) for name in checked),
        getattr(call, "bind_" + operation)(plan, bound), call.bind_removal(plan, bound),
    ]
