"""The plan verification asks each family for its own steps; the shared part names no vendor object."""

import ast
import importlib
from pathlib import Path

import pytest

import netops_admin
import test_exos_switch_rest as switch_rest
from netops_admin import engine, errors, plugin_host
from test_ios import FakeIos, baseline, request as ios_request
from test_port_inventory import FACTORY, TWELVE, plan as exos_plan

PART = Path(netops_admin.__file__).with_name("engine_verify.py")
EXTREME = ("_lag_scope", "_exos_exact_undo", "_exos_edge", "_exos_edge_markers", "_matching_digest", "_g43_rest",
           "_preserves_exos_vlan_l3", "_g43_verify")
FORTINET = ("_fortios_rest_scope",)
ROLE_STEPS = {
    "family_cisco_verify": ("require_verifiable", "batch_text", "entries", "acl_sequence", "nat_rest_digest"),
    "family_eos_verify": ("require_verifiable", "differences"),
    "family_junos_verify": ("verify_batch", "differences"),
}


def _tree():
    return ast.parse(PART.read_text(encoding="utf-8"))


def _function(name):
    return next(node for node in _tree().body if isinstance(node, ast.FunctionDef) and node.name == name)


@pytest.mark.parametrize(("platform", "layer", "name"), [
    *(("exos", "plan.verify_extreme", name) for name in EXTREME),
    *(("fortios", "plan.verify_fortinet", name) for name in FORTINET)])
def test_a_moved_function_is_only_in_the_plugin(platform, layer, name):
    assert callable(getattr(plugin_host.family_layer(platform, layer), name))
    if name != "_exos_exact_undo":
        assert not hasattr(engine, name) and name not in {getattr(node, "name", None) for node in _tree().body}
        return
    # this one hands over a field name of the role
    body = _function(name).body
    assert len(body) == 1 and isinstance(body[0], ast.Return)
    call = body[0].value.func
    assert call.attr == name and call.value.args[-1].value == layer


@pytest.mark.parametrize("module", ROLE_STEPS)
def test_a_family_without_a_plugin_has_its_steps_in_the_role(module):
    platform = module.split("_")[1]
    found = (plugin_host.family_layer(platform, "adapter." + module) if platform in ("eos", "junos")
             else importlib.import_module("netops_admin." + module))
    assert all(callable(getattr(found, name)) for name in ROLE_STEPS[module])


def test_the_shared_steps_name_no_module_and_no_platform_of_a_family():
    steps = [_function("verify"), _function("_verify")]
    nodes = [node for step in steps for node in ast.walk(step)]
    # Only the three direct lookups replacing the former imports may name these platforms.
    lookups = {}
    for step in steps:
        for statement in step.body:
            match statement:
                case ast.Assign(targets=[ast.Name(id=target)], value=ast.Call(
                    func=ast.Attribute(value=ast.Name(id="plugin_host"), attr="family_layer"),
                    args=[ast.Constant(value=platform) as key, ast.Constant(value=layer)], keywords=[],
                )) if platform in ("eos", "junos"):
                    assert target == f"family_{platform}_verify" and layer == "adapter." + target
                    lookups[key] = (step.name, platform)
    assert sorted(lookups.values()) == [("_verify", "eos"), ("_verify", "junos"), ("verify", "eos")]
    literals = {node.value for node in nodes if isinstance(node, ast.Constant) and isinstance(node.value, str)
                and node not in lookups}
    assert not literals & {"exos", "ruckus", "junos", "eos", "ios", "iosxe", "nxos", "fortiadc"}
    names = {node.id for node in nodes if isinstance(node, ast.Name)}
    assert not names & {"exos", "exos_g46", "exos_services", "junos", "junos_g140", "eos", "eos_maintenance",
                        "eos_snmp_user", "ios", "cisco_identity", "cisco_edge_gateway", "cisco_port_settings",
                        "cisco_tracking_profiles", "fortios_tab_admin", "fortios_tables", "schema_runtime"}


def _current(plan):
    return {"admin_version": netops_admin.__version__, **plan}


@pytest.mark.parametrize(("plan", "code"), [
    ({"platform": "eos", "table": "snmp-user"}, "eos"),
    ({"platform": "ios", "table": "snmp-user"}, "cisco"),
    ({"platform": "nxos", "table": "snmp-user"}, "cisco")])
def test_a_plan_that_a_configuration_cannot_show_is_refused(plan, code):
    from netops_admin import cisco_snmp_profile
    eos_snmp_user = plugin_host.family_layer("eos", "plan.eos_snmp_user")

    table, expected = ((eos_snmp_user.TABLE, eos_snmp_user.UNVERIFIED) if code == "eos"
                       else (cisco_snmp_profile.USER, "secret_readback_unverified"))
    with pytest.raises(errors.Rejected) as refused:
        engine.verify(_current({**plan, "table": table}), b"")
    assert refused.value.reason_codes == [expected]


def test_the_steps_of_the_plugins_leave_a_plan_of_another_family_alone():
    device = FakeIos("iosv")
    raw = baseline("iosv").encode()
    plan = engine.build_plan("ios", raw, ios_request(device), firmware=device.firmware)
    profile = engine.find_profile("ios", plan["table"], plan["firmware"])
    actual, wanted = {"description": "a"}, {"description": "b"}
    extreme = plugin_host.xt_layer("plan.verify_extreme")
    fortinet = plugin_host.family_layer("fortios", "plan.verify_fortinet")
    ruckus = plugin_host.ru_layer("plan.verify_ruckus")
    assert extreme.verify_vlan(plan, None, profile, {}, "after", raw) is None
    assert extreme.edge_rest_digest(plan, None, profile, "after", {}) is None
    assert extreme.legacy_port(plan, profile, actual) is False
    assert fortinet.verify_schema(plan, raw, "after", False) is None
    assert fortinet.verify_rename(plan, None, profile, {}, "after", raw) is None
    assert fortinet.moved_policy(plan, object()) is None and fortinet.policy_order(plan, None, "after") is None
    assert fortinet.policy_identity(plan, None, actual, wanted, "after") == (wanted, [], [])
    assert fortinet.rest_options(plan, profile, None) == {}
    assert ruckus.wlan_states(plan, None, profile, None, actual, wanted, "after", without_security=pytest.fail) == (
        actual, wanted, [])
    assert engine.verify(plan, raw, "before")["result"] == "match"


@pytest.mark.parametrize("platform", ["ios", "exos", "exos-rename"])
def test_a_plan_and_its_verification_do_not_assemble_the_host(monkeypatch, platform):
    """The host loads the Helper through its configuration group, which these steps never needed."""
    monkeypatch.setattr(plugin_host, "_CONFIGURATION", [lambda: pytest.fail("the step assembled the Admin host")])
    plugin_host.host.cache_clear()
    try:
        if platform == "exos":
            raw = FACTORY.encode()
            plan = exos_plan(FACTORY, "vlan-membership", "5", {"tagged": ["guest"]}, TWELVE)
        elif platform == "exos-rename":
            raw = switch_rest.config("tagged")
            plan = switch_rest.rename()
        else:
            device = FakeIos("iosv")
            raw = baseline("iosv").encode()
            plan = engine.build_plan("ios", raw, ios_request(device), firmware=device.firmware)
        assert engine.verify(plan, raw, "before")["result"] == "match"
        assert engine.verify(plan, raw)["result"] == "mismatch"
    finally:
        plugin_host.host.cache_clear()


def test_a_plugin_refusal_leaves_the_verification_as_an_admin_refusal():
    plan = exos_plan(FACTORY, "vlan-membership", "5", {"tagged": ["guest"]}, TWELVE)
    assert engine.verify(plan, FACTORY.encode(), "before")["result"] == "match"
    fortinet = plugin_host.family_layer("fortios", "plan.verify_fortinet")
    with pytest.raises(errors.Rejected, match="trusthost verification requires the local fingerprint key"):
        fortinet.admin_slots({"platform": "fortios", "table": "system admin"}, None)
    assert fortinet.admin_slots({"platform": "fortios", "table": "system admin"}, b"key") is True
