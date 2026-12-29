"""The input of a plan by vendor: the plugins and the family_* files decide, the shared step keeps the order."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import request_bytes
import netops_admin
from netops_admin import engine, engine_build, engine_build_input, errors, family_ruckus, plugin_host
from netops_admin.request import parse_request
from netops_core import registry
from netops_core.api import Family
from test_family_plan_cteni import planning_calls
from test_ios import FakeIos, baseline, request as ios_request
from test_junos import BASELINE, FIRMWARE, request as junos_request
from test_port_inventory import FACTORY, FIRMWARE as EXOS_FIRMWARE, TWELVE, plan as exos_plan

SOURCE = Path(netops_admin.__file__).parent
SHARED = {"table_state", "convert"}
STEPS = {
    "cisco": SHARED | {"mark_snapshot", "check_operation", "check_identity", "scoped", "check_interface",
                       "interface_table", "port_action", "port_object", "protected_codes", "check_name", "own_entries",
                       "entries", "plan_notify", "convert_shared"},
    "eos": SHARED | {"check_operation", "scoped", "check_interface", "port_action", "port_object"},
    "junos": SHARED | {"check_operation", "scoped", "check_interface", "port_action"},
    "fortinet": SHARED | {"bind_modules", "check_request", "public_snapshot", "check_vdom", "check_model",
                          "check_operation", "check_table", "ipsec_update", "check_key", "resolve_request", "guarded",
                          "check_entries", "check_object"},
    "extreme": SHARED | {"bind_modules", "mark_snapshot", "scoped", "check_key", "port_table", "guarded",
                         "check_object"},
    "ruckus": {"bind_modules", "convert"},
}
# Fields that a later step of the plan reads on every platform, with their value for a plain Junos change.
UNSET = {
    "nxos_state": False, "nxos_link": False, "nxos_service": False, "nxos_physical": False, "ios_acl_state": False,
    "ios_service_state": False, "cisco_port_change": False, "cisco_identity_change": False,
    "cisco_routing_state": False, "snmp_group": False, "eos_state": False, "eos_acl_state": False,
    "eos_l2_state": False, "eos_routing_state": False, "eos_bgp_state": False, "eos_dhcp_state": False,
    "eos_service_state": False, "eos_e21_state": False, "exos_routing": False, "exos_bgp_peer": False,
    "exos_acl_binding": False, "exos_service": False, "exos_secret_table": False, "exos_refs": {},
    "exos_dhcp": False, "vlan_change": None, "registered": None, "secret_table": False, "policy": False,
    "adc_snmp": False, "admin_slots": False, "admin_rest": {}, "switch_port": False, "phase2": False,
    "position": None, "lag_capacity": None, "rstp_root": None, "junos_target": False,
}


def module(name):
    if name in ("eos", "junos"):
        return plugin_host.family_layer(name, f"adapter.family_{name}_build_input")
    if name == "cisco":
        return registry.layer(Family.CISCO, "adapter.family_cisco_build_input")
    return registry.layer(Family[name.upper()], "plan.build_input_" + name)


def shared_step():
    tree = ast.parse((SOURCE / "engine_build_input.py").read_text(encoding="utf-8"))
    return next(node for node in tree.body if isinstance(node, ast.FunctionDef))


@pytest.mark.parametrize("name", STEPS)
def test_the_steps_of_a_vendor_are_in_its_module_and_the_shared_step_asks_for_each(name):
    found = module(name)
    asked = {node.func.attr for node in ast.walk(shared_step()) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", None) == name}
    if name == "cisco":
        steps = planning_calls(shared_step(), "engine_build_input__read_input", "family_cisco_build_input", "inputs")
        assert steps == [
            "mark_snapshot", "check_operation", "check_identity", "table_state", "scoped", "check_interface",
            "port_action", "interface_table", "port_object", "protected_codes", "check_name", "entries", "own_entries",
            "plan_notify", "convert_shared", "convert"]
        asked.update(steps)
    assert asked == STEPS[name]
    assert all(getattr(found, step).__module__ == found.__name__ for step in STEPS[name])


def test_the_shared_step_compares_no_platform():
    compared = {constant.value for node in ast.walk(shared_step()) if isinstance(node, ast.Compare)
                for constant in ast.walk(node) if isinstance(constant, ast.Constant)}
    assert not compared & set(engine._adapters())
    assert not any(isinstance(node, ast.Attribute) and node.attr == "PLATFORMS" and node.value.id != "extreme"
                   for node in ast.walk(shared_step()))


@pytest.mark.parametrize("name", ["_fortios_plan_input", "_validate_fortios_undo"])
def test_the_role_keeps_only_a_call_of_a_moved_symbol(name):
    plugin = module("fortinet")
    assert getattr(plugin, name).__module__ == plugin.__name__
    tree = ast.parse(Path(engine_build.__file__).read_text(encoding="utf-8"))
    body = next(node for node in tree.body if getattr(node, "name", None) == name).body
    assert not any(isinstance(node, (ast.If, ast.Try, ast.Raise)) for part in body for node in ast.walk(part))
    assert getattr(engine, name) is getattr(engine_build, name)


def test_a_field_of_another_vendor_has_its_value_on_every_platform():
    p = SimpleNamespace(
        platform="junos", snapshot_raw=BASELINE.encode(), request=junos_request(), firmware=FIRMWARE, protected=None,
        enrollment_probe=False, ports=None, undo=False, device=None, undo_plan=None, batch_step=False,
        manual_policy_uuid=False, batch_volatile=(), trusthost_key=None, live_fortiadc_snmp=False, vdom=None,
        snmp_notify=None, exos_sysname=None, exos_model=None, defer_fortios_tagged_check=False)
    assert engine_build_input.read_input(p) is None
    assert {name: getattr(p, name) for name in UNSET} == UNSET
    # the later steps get the modules as the role sees them: plugin errors leave as Admin errors
    assert p.exos is engine._adapters()["exos"] and p.ruckus is family_ruckus.planning()
    assert p.aaa is plugin_host.xt_layer("plan.exos_aaa") and p.exos_g44 is plugin_host.xt_layer("plan.exos_g44") and p.exos_g46 is plugin_host.xt_layer("plan.exos_g46")
    assert p.exos_services is plugin_host.xt_layer("plan.exos_services") and p.membership is plugin_host.xt_layer("plan.membership")
    assert p.fortios_tables is plugin_host.exports("fortios_tables")
    assert p.fortios_redact is plugin_host.exports("fortios_redact")


@pytest.mark.parametrize(("options", "reason"), [
    ({"vdom": "root"}, "VDOM profiles require FortiOS"),
    ({"ports": ["1"]}, "a port list applies only to Extreme Switch Engine (EXOS)"),
])
def test_an_option_of_another_vendor_is_refused(options, reason):
    with pytest.raises(errors.Rejected) as refused:
        engine.build_plan("junos", BASELINE.encode(), junos_request(), firmware=FIRMWARE, **options)
    assert refused.value.reasons == [reason]


def test_a_protected_switch_engine_port_is_refused_as_a_port():
    change = parse_request(request_bytes(table="ports", op="update", key="5", changes={"display-string": "desk"}))
    with pytest.raises(errors.Rejected) as refused:
        engine.build_plan("exos", FACTORY.encode(), change, firmware=EXOS_FIRMWARE, ports=TWELVE,
                          protected={"ports": ["5"]})
    assert refused.value.reason_codes == ["port_protected"]
    assert exos_plan(FACTORY, "ports", "5", {"display-string": "desk"}, TWELVE)["key"] == "5"


def test_a_protected_interface_guards_an_ios_change():
    device = FakeIos("iosv")
    change = ios_request(device)
    with pytest.raises(errors.Rejected) as refused:
        engine.build_plan("ios", baseline("iosv").encode(), change, firmware=device.firmware,
                          protected={change.table: [change.key]})
    assert refused.value.reasons == ["object %r is protected" % change.key]


def test_a_fortios_plan_and_its_undo_check_run_in_the_plugin(fortios_snapshot):
    public = engine._fortios_plan_input(fortios_snapshot, None)
    assert isinstance(public, plugin_host.exports("fortios_redact").PublicBytes)
    assert engine._fortios_plan_input(public, None) is public
    plan = engine.build_plan("fortios", fortios_snapshot, parse_request(request_bytes()))
    profile = engine.find_profile("fortios", plan["table"], plan["firmware"])
    assert engine._validate_fortios_undo(profile, plan, public, None) is None
    changed = dict(plan, predicted=dict(plan["predicted"], before={"subnet": "192.0.2.1/32"}))
    with pytest.raises(errors.Rejected) as refused:
        engine._validate_fortios_undo(profile, changed, public, None)
    assert type(refused.value) is errors.Rejected
    assert refused.value.reasons[0].startswith("undo ")
