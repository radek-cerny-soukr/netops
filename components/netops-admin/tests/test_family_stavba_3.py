"""The commands of a plan by vendor: the plugins and the family_* files decide, the shared step keeps the order."""

import ast
from pathlib import Path

import pytest

from conftest import request_bytes
import netops_admin
from netops_admin import engine, errors
from netops_admin.request import parse_request
from netops_core import registry
from netops_core.api import Family
from test_family_plan_cteni import cisco_hook, member_calls
from test_ios_ios_etherchannel import ACTIVE, FW as IOS_FIRMWARE, PASSIVE, plan as ios_plan
from test_ios_ios_etherchannel import request as member_request
from test_nxos_nxos_routing_admin import PORT, PORT_IP, ReplayMeasuredChanges, layer3_request
from test_port_inventory import AGGREGATED, FIRMWARE as EXOS_FIRMWARE

SOURCE = Path(netops_admin.__file__).parent
# The calls of the shared step in their order: a refusal of an earlier step comes first.
CALLS = [
    ("junos", "render_link"), ("junos", "own_protection"), ("fortinet", "port_protected"),
    ("extreme", "port_protected"), ("fortinet", "check_group"), ("ruckus", "render_relay"),
    ("extreme", "render_membership"), ("extreme", "render_vlan"), ("junos", "render_state"),
    ("cisco", "render_routing"), ("cisco", "render_ios_service"), ("cisco", "render_ios_state"),
    ("cisco", "render_ios_member"), ("extreme", "render_aggregation"), ("extreme", "render_routing"),
    ("extreme", "render_l3"), ("extreme", "render_dhcp"), ("extreme", "render_service"), ("eos", "render_routing"),
    ("eos", "render_bgp"), ("eos", "render_dhcp"), ("cisco", "render_ios_acl"), ("eos", "render_acl"),
    ("eos", "render_l3"), ("eos", "render_service"), ("eos", "render_e21"), ("eos", "render_l2"),
    ("cisco", "render_nxos_state"), ("cisco", "render_identity"), ("cisco", "render_port_settings"),
    ("cisco", "render_nxos_link"), ("cisco", "render_nxos_service"),
]
VENDORS = sorted({vendor for vendor, _ in CALLS})


def module(name):
    if name in ("eos", "junos"):
        return registry.layer(Family.ARISTA if name == "eos" else Family.JUNIPER,
                              f"adapter.family_{name}_build_commands")
    if name == "cisco":
        return registry.layer(Family.CISCO, "adapter.family_cisco_build_commands")
    return registry.layer(Family[name.upper()], "plan.build_commands_" + name)


def shared_step():
    tree = ast.parse((SOURCE / "engine_build_commands.py").read_text(encoding="utf-8"))
    return next(node for node in tree.body if isinstance(node, ast.FunctionDef))


def test_the_shared_step_asks_the_vendors_in_the_order_of_the_refusals():
    step = shared_step()
    hook = cisco_hook(step, "plan.aplan", "engine_build_commands__render_commands",
                      "family_cisco_build_commands", "render")
    groups = {node.name: member_calls(node, "cisco") for node in hook.body if isinstance(node, ast.FunctionDef)}
    unpack, = [node for node in step.body if isinstance(node, ast.Assign)
               and ast.unparse(node.value) == "map(plugin_host.converting(), render)"]
    assert ast.unparse(unpack.targets[0]) == ast.unparse(hook.body[-1].value)
    calls = [node for node in ast.walk(step) if isinstance(node, ast.Call)]
    asked = []
    for node in sorted(calls, key=lambda node: (node.lineno, node.col_offset)):
        if isinstance(node.func, ast.Name) and node.func.id in groups:
            asked.extend(("cisco", method) for method in groups[node.func.id])
        elif isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", None) in VENDORS:
            asked.append((node.func.value.id, node.func.attr))
    assert asked == CALLS


@pytest.mark.parametrize("name", VENDORS)
def test_the_steps_of_a_vendor_are_in_its_module(name):
    found = module(name)
    defined = {key for key, value in vars(found).items()
               if callable(value) and getattr(value, "__module__", None) == found.__name__}
    assert defined == {step for vendor, step in CALLS if vendor == name}


def test_the_shared_step_compares_no_platform_and_renders_nothing():
    step = shared_step()
    assert not any(isinstance(node, (ast.Compare, ast.Assign)) and "platform" in ast.unparse(node)
                   for node in ast.walk(step))
    written = {node.attr for node in ast.walk(step) if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store)}
    assert written == set()


def switch_plan(table, key, changes, protected):
    snapshot = AGGREGATED.replace('create vlan "users"', 'create vlan "guest"\nconfigure vlan guest tag 20\ncreate vlan "users"')
    change = parse_request(request_bytes(table=table, op="update", key=key, changes=changes))
    return engine.build_plan("exos", snapshot.encode(), change, firmware=EXOS_FIRMWARE, protected=protected,
                             ports=[str(number) for number in range(1, 17)])


@pytest.mark.parametrize(("table", "key", "changes", "protected", "name", "code"), [
    ("vlan-membership", "1", {"tagged": ["guest"]}, {"vlan": ["guest"]}, "guest", "port_protected"),
    ("vlan", "users", {"description": "desk"}, {"ports": ["1"]}, "1", "port_protected"),
])
def test_only_a_reference_to_a_protected_port_is_refused_as_a_port(table, key, changes, protected, name, code):
    with pytest.raises(errors.Rejected) as refused:
        switch_plan(table, key, changes, protected)
    assert type(refused.value) is errors.Rejected
    assert refused.value.reasons == ["the object holds a reference to protected object %r before or after the change" % name]
    assert refused.value.reason_codes == [code]
    assert switch_plan(table, key, changes, None)["commands"]


def test_an_undo_without_the_recorded_configuration_is_refused():
    plan = ios_plan(member_request("create", changes={"channel-group": "41", "mode": "active"}))
    del plan["member_digests"]
    with pytest.raises(errors.Rejected) as refused:
        engine.build_plan("ios", ACTIVE.encode(), member_request("delete"), firmware=IOS_FIRMWARE, undo=True,
                          undo_plan=plan)
    assert refused.value.reasons == ["the original plan did not record the port-channel and port configuration"]


def test_an_undo_of_a_changed_port_channel_is_refused():
    plan = ios_plan(member_request("create", changes={"channel-group": "41", "mode": "active"}))
    changed = dict(plan, member_digests=dict(plan["member_digests"], scope_after="0" * 64))
    with pytest.raises(errors.Rejected) as refused:
        engine.build_plan("ios", ACTIVE.encode(), member_request("delete"), firmware=IOS_FIRMWARE, undo=True,
                          undo_plan=changed)
    assert refused.value.reasons == ["the affected EtherChannel configuration differs from the original readback"]


def test_an_older_plan_still_returns_a_change_of_the_mode_alone():
    plan = ios_plan(member_request("update", changes={"mode": "passive"}), ACTIVE)
    del plan["member_digests"]
    undo = engine.build_plan("ios", PASSIVE.encode(), member_request("update", changes={"mode": "active"}),
                             firmware=IOS_FIRMWARE, undo=True, undo_plan=plan)
    assert (undo["commands"], undo["inverse"]) == (plan["inverse"], plan["commands"])


def test_a_routed_port_returned_to_a_switchport_has_no_administrative_state():
    device = ReplayMeasuredChanges()
    device._port_block("l3-after")
    back = layer3_request("l3-interface", PORT, {"mode": "switchport", "ipv4-address": None}, "update")
    plan = engine.build_plan("nxos", device.query("show running-config").encode(), back, firmware=device.firmware)
    assert plan["predicted"] == {
        "before": {"mode": "routed", "ipv4-address": PORT_IP, "admin-state": "disabled"}, "after": {}}
    assert "switchport" in plan["commands"]
