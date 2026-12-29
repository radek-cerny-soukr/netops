"""The document of a plan by vendor: the plugins and the family_* files decide, the shared step keeps the order."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import request_bytes
import netops_admin
from netops_admin import engine, engine_build_commands, engine_build_document, engine_build_input, engine_build_state, errors
from netops_admin import family_ruckus, plugin_host
from netops_admin.request import parse_request
from netops_core import registry
from netops_core.api import Family
from test_family_plan_cteni import planning_calls
from test_ios import FakeIos, baseline, request as ios_request
from test_junos import BASELINE, FIRMWARE, request as junos_request
from test_port_inventory import FACTORY, FIRMWARE as EXOS_FIRMWARE, TWELVE

SOURCE = Path(netops_admin.__file__).parent
STEPS = {
    "cisco": {"prechecks", "add_fields", "impact_table", "check_snmp_impact", "takes_impact", "impact_note",
              "finish_document"},
    "eos": {"add_state_schema", "impact_table"},
    "junos": {"prechecks", "add_state_schema", "membership", "impact_table", "default_route", "impact_note",
              "finish_document"},
    "fortinet": {"check_commands", "prechecks", "check_plan", "rest_options", "batch_options", "add_vdom", "add_fields",
                 "takes_impact", "impact_names_key", "impact_note", "finish_document"},
    "extreme": {"check_commands", "prechecks", "add_scope", "add_state_schema", "interrupts_management",
                "finish_document", "port_list"},
    "ruckus": {"precheck_options", "check_impact", "add_fields", "takes_impact", "impact_note", "finish_document"},
}


def module(name):
    if name in ("eos", "junos"):
        return plugin_host.family_layer(name, f"adapter.family_{name}_build_document")
    if name == "cisco":
        return registry.layer(Family.CISCO, "adapter.family_cisco_build_document")
    return registry.layer(Family[name.upper()], "plan.build_document_" + name)


def shared():
    return ast.parse((SOURCE / "engine_build_document.py").read_text(encoding="utf-8"))


def state(platform, snapshot, request, **options):
    """The state of a plan before its last step."""
    p = SimpleNamespace(**{**dict(
        platform=platform, snapshot_raw=snapshot, request=request, firmware=None, protected=None,
        enrollment_probe=False, ports=None, undo=False, device=None, undo_plan=None, batch_step=False,
        manual_policy_uuid=False, batch_volatile=(), trusthost_key=None, live_fortiadc_snmp=False, vdom=None,
        snmp_notify=None, exos_sysname=None, exos_model=None, defer_fortios_tagged_check=False), **options})
    assert engine_build_input.read_input(p) is None
    engine_build_state.plan_state(p)
    engine_build_commands.render_commands(p)
    return p


def refusal(call, *args, **options):
    with pytest.raises(errors.Rejected) as refused:
        call(*args, **options)
    assert type(refused.value) is errors.Rejected
    return refused.value


@pytest.mark.parametrize("name", STEPS)
def test_the_steps_of_a_vendor_are_in_its_module_and_the_shared_step_asks_for_each(name):
    found = module(name)
    tree = shared()
    asked = {node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", None) == name}
    if name == "cisco":
        asked.update(planning_calls(tree, "engine_build_document__write_document", "family_cisco_build_document",
                                    "fields"))
    if name == "junos":
        # Two predicates reach the same family module through callbacks returned by the planning layer.
        layer = registry.layer(Family.JUNIPER, "plan.aplan")
        source = ast.parse(Path(layer.__file__).read_text(encoding="utf-8"))
        hook = next(node for node in source.body if getattr(node, "name", None) == "engine_build_document__write_document")
        assignment, = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                       and isinstance(node.value, ast.Call) and getattr(node.value.func, "attr", None) == hook.name
                       and ast.unparse(node.value.func.value) == "plugin_host.family_layer('junos', 'plan.aplan')"]
        assert ast.unparse(assignment.targets[0]) == ast.unparse(hook.body[-1].value)
        deferred = {node.func.attr for node in ast.walk(hook) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", None) == name}
        assert deferred == {"membership", "default_route"} and deferred.isdisjoint(asked)
        for callback, step in (("port_table", "membership"), ("default_route", "default_route")):
            assert any(isinstance(node, ast.Call) and getattr(node.func, "id", None) == callback
                       for node in ast.walk(tree))
            predicate = next(node for node in hook.body if getattr(node, "name", None) == callback)
            assert any(isinstance(node, ast.Call) and ast.unparse(node.func) == "junos." + step
                       for node in ast.walk(predicate))
        asked.update(deferred)
    assert asked == STEPS[name]
    assert all(getattr(found, step).__module__ == found.__name__ for step in STEPS[name])


def test_the_shared_step_compares_no_platform():
    compared = {constant.value for node in ast.walk(shared()) if isinstance(node, ast.Compare)
                for constant in ast.walk(node) if isinstance(constant, ast.Constant)}
    assert not compared & set(engine._adapters())


def test_the_plan_digest_is_the_last_field_that_the_step_computes():
    body = next(node for node in shared().body if getattr(node, "name", None) == "write_document").body
    last = max(index for index, node in enumerate(body) if "finish_document" in ast.unparse(node))
    assert ast.unparse(body[last + 1]) == "document['plan_sha256'] = netops_admin.engine.plan_digest(document)"


def test_a_field_of_fortinet_has_its_value_on_every_platform():
    p = state("junos", BASELINE.encode(), junos_request(), firmware=FIRMWARE)
    document, selected = engine_build_document.write_document(p)
    assert (p.nat_object, p.switch_port_g18, p.fortios_oneshot) == (False, False, False)
    assert document["state_schema"] and selected is p.selected
    assert document == engine.build_plan("junos", BASELINE.encode(), junos_request(), firmware=FIRMWARE)


def test_the_impact_of_a_junos_port_is_noted_and_other_tables_refuse_it():
    plan = engine.build_plan("junos", BASELINE.encode(), junos_request(endpoint_impact="ge-0/0/2"), firmware=FIRMWARE)
    assert plan["endpoint_impact"] == "ge-0/0/2"
    assert plan["prechecks"][-1] == ("Explicit endpoint impact accepted for ge-0/0/2: connected clients, phones and APs"
                                     " may lose traffic")


def test_a_fortios_object_without_active_use_refuses_the_impact(fortios_snapshot):
    change = parse_request(request_bytes(endpoint_impact="new-host"))
    refused = refusal(engine.build_plan, "fortios", fortios_snapshot, change)
    assert refused.reasons == ["endpoint_impact is not supported for this platform, table or object"]
    assert refused.reason_codes == ["action_unsupported"]


def test_a_fortios_plan_binds_its_public_input(fortios_snapshot):
    plan = engine.build_plan("fortios", fortios_snapshot, parse_request(request_bytes()))
    assert plan["snapshot_input"] == plugin_host.exports("fortios_redact").SNAPSHOT_INPUT
    assert "secret_digest" in plan and "target_model" not in plan


def test_an_ios_port_keeps_its_impact():
    device = FakeIos("iosv")
    plan = engine.build_plan("ios", baseline("iosv").encode(), ios_request(device, endpoint_impact=device.port),
                             firmware=device.firmware)
    assert plan["endpoint_impact"] == device.port


def test_a_switch_engine_object_outside_the_ports_refuses_the_impact():
    change = parse_request(request_bytes(table="vlan", op="create", key="lab-stavba", changes={"tag": "77"},
                                         endpoint_impact="lab-stavba"))
    refused = refusal(engine.build_plan, "exos", FACTORY.encode(), change, firmware=EXOS_FIRMWARE, ports=TWELVE)
    assert refused.reasons[0].startswith("Switch Engine endpoint_impact applies to data port actions")


def test_a_switch_engine_port_plan_names_its_ports():
    change = parse_request(request_bytes(table="ports", op="update", key="5", changes={"display-string": "desk"}))
    plan = engine.build_plan("exos", FACTORY.encode(), change, firmware=EXOS_FIRMWARE, ports=TWELVE)
    assert plan["ports"] == TWELVE and plan["state_schema"] == engine._adapters()["exos"].PORT_STATE_SCHEMA


def test_a_refusal_of_a_plugin_step_leaves_as_an_admin_error():
    fortinet = plugin_host.family_layer("fortios", "plan.build_document_fortinet")
    refused = refusal(fortinet.check_commands, SimpleNamespace(platform="fortios", commands=["set a %%b%%"], inverse=[]))
    assert refused.reasons == ["automation placeholders cannot be restored as literal values by the timed safeguard"]


def test_the_snmp_communities_of_ruckus_need_their_tag():
    ruckus = plugin_host.ru_layer("plan.build_document_ruckus")
    p = SimpleNamespace(platform="ruckus", profile=SimpleNamespace(table=family_ruckus.planning().management.SNMP_TABLE),
                        ruckus=family_ruckus.planning(), snapshot=SimpleNamespace(management=None), op="update", changes={})
    assert "no community tag" in refusal(ruckus.add_fields, p, {}).reasons[0]


def test_an_snmp_view_of_cisco_needs_its_exact_name():
    cisco = plugin_host.cisco_layer("adapter.family_cisco_build_document")
    vacm = registry.layer(Family.CISCO, "plan.cisco_snmp_vacm")
    p = SimpleNamespace(platform="iosxe", profile=SimpleNamespace(table=vacm.VIEW), op="update",
                        key="view", snmp_group=False, request=SimpleNamespace(endpoint_impact="other"))
    assert refusal(cisco.check_snmp_impact, p).reason_codes == ["endpoint_impact_required"]
    p.request.endpoint_impact = "view"
    assert cisco.check_snmp_impact(p) is None
