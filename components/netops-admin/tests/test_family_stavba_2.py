"""The vendor branches of the plan step that holds the state before and after a change live in the modules of their
families; the shared step asks them at the place of each former branch."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import engine_build_state, errors, plugin_host

SOURCE = Path(engine_build_state.__file__)
VENDORS = {"fortios", "fortiadc", "ruckus", "exos", "ios", "iosxe", "nxos", "eos", "junos"}


def family(name):
    if name in ("eos", "junos"):
        return plugin_host.family_layer(name, f"adapter.family_{name}_build_state")
    if name == "ft":
        return plugin_host.family_layer("fortios", "plan.build_state_fortinet")
    if name == "ru":
        return plugin_host.ru_layer("plan.build_state_ruckus")
    if name == "xt":
        return plugin_host.xt_layer("plan.build_state_extreme")
    return plugin_host.cisco_layer(f"adapter.family_{name}_build_state")


def state(platform, table, **fields):
    """The shared state of one plan as the input step leaves it."""
    profile = SimpleNamespace(table=table, action=None, attributes={}, ops=("update",), undo_ops=(),
                              **fields.pop("rules", {}))
    return SimpleNamespace(**{
        "platform": platform, "profile": profile, "key": "k", "op": "update", "changes": {}, "before": {}, "after": {},
        "checks": [], "reasons": [], "undo_plan": None, "undo": False, "entry": None, "vlan_change": None,
        "exos_dhcp": False, "policy": False, "registered": None, "switch_port": False, "phase2": False,
        "secret_table": False, "adc_snmp": False, "nxos_service": False, "junos_target": False, **fields})


def refused(call, *args, **options):
    with pytest.raises(errors.Rejected) as caught:
        call(*args, **options)
    return caught.value


def test_the_shared_step_names_no_vendor():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    compared = {ast.unparse(node) for node in ast.walk(tree) if isinstance(node, ast.Compare)
                and VENDORS & {part.value for part in ast.walk(node) if isinstance(part, ast.Constant)
                               and isinstance(part.value, str)}}
    assert compared == set()
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert not (names | attributes) & {*VENDORS, "exos_services", "fortios_tables", "fortios_tab_wifi", "junos_aaa"}


@pytest.mark.parametrize("name,platform,tables", [
    ("eos", "eos", ("vlan-membership",)), ("xt", "exos", ("ports", "poe-cycle")),
])
def test_a_port_table_skips_the_values_in_effect(name, platform, tables):
    asked = family(name)
    ports = {"PORT_TABLES": ("ports", "poe-cycle")}
    for table in tables:
        assert asked.skips_unchanged(state(platform, table, **ports))
    assert not asked.skips_unchanged(state(platform, "vlan", **ports))
    assert not asked.skips_unchanged(state("junos", tables[0], **ports))


def test_the_branches_of_a_family_leave_the_state_of_the_others():
    ft, ru, xt = family("ft"), family("ru"), family("xt")
    cisco, junos = family("cisco"), family("junos")
    p = state("eos", "interface", before={"a": "1"}, after={"a": "2"}, changes={"a": "2"}, PORT_TABLES=())
    p.restore, assign, clear = {}, {"a": "2"}, {"a"}
    before = {name: repr(value) for name, value in vars(p).items()}
    for call in (ft.create_after, ft.predict_interface_subnet, ft.update_after, ft.refuse_poe_cycle, ft.action_after,
                 ft.render_phase2, ft.delete_prechecks, ru.create_defaults, ru.without_reference, ru.require_restorable,
                 ru.settle_after, cisco.refuse_unsupported, cisco.effective_before, cisco.update_after,
                 cisco.render_poe, cisco.check_recreation, junos.create_after, junos.update_after):
        assert call(p) is None
    for call, value in ((ft.refuse_used_vlan_id, assign), (ft.assign_snmp_slots, assign), (ru.create_security, assign),
                        (ft.unset_checks, ["a"]), (ft.explicit_returns, clear), (ru.clear_passphrase, clear)):
        assert call(p, value) is None
    assert ft.name_scope(p) == () and ft.moved_policy(p, normalize=None) is None
    assert ft.reference_codes(p) == ["object_in_use"]
    assert ft.rendered_changes(p, assign, unmeasured_fields=None) is assign and ru.rendered_changes(p, assign) is assign
    assert ru.inverse_names(p) == set() and not ru.writes_only(p) and not ru.renders_from_source(p)
    assert xt.factory_state(p) is None and xt.current_state(p, None, ["x"]) == ["x"]
    assert xt.references(p, ["r"]) == ["r"] and not xt.deletes_ports(p) and not xt.cycles_poe(p)
    assert not ru.render_recreation(p, canonical_changes=None, check_create_values=None)
    assert {name: repr(value) for name, value in vars(p).items()} == before
    assert assign == {"a": "2"} and clear == {"a"}


def test_the_uuid_of_a_policy_is_decided_for_every_plan():
    p = state("eos", "vlan")
    family("ft").plan_policy(p, None, canonical_changes=None, list_items=None)
    assert p.generated_uuid is None


def test_a_name_is_searched_in_its_fortios_table():
    ft = family("ft")
    assert ft.name_scope(state("fortios", "firewall address")) == ("firewall address",)
    assert ft.name_scope(state("fortiadc", "firewall address")) == ()


def test_a_poe_cycle_of_a_port_without_poe_is_refused():
    p = state("fortios", "poe-cycle")
    p.profile.action = "poe-cycle"
    error = refused(family("ft").refuse_poe_cycle, p)
    assert error.reasons == ["the FortiSwitch port has PoE disabled"] and error.reason_codes == ["poe_disabled"]
    p.profile.action = "port-bounce"
    family("ft").refuse_poe_cycle(p)


def test_unreadable_dhcp_settings_of_a_vlan_are_refused():
    p = state("exos", "dhcp-server", exos_dhcp=True)
    error = refused(family("xt").current_state, p, None, ["x"])
    assert type(error) is errors.Rejected and error.reason_codes == ["exos_dhcp_readback_unreadable"]
    assert family("xt").current_state(p, None, []) == []


def test_a_delete_with_ports_names_exactly_the_current_ports():
    xt = family("xt")
    p = state("exos", "vlan", vlan_change="ports", before={"tagged-ports": "1"}, changes={"tagged-ports": "1"})
    assert xt.deletes_ports(p)
    for changes in ({"tagged-ports": "2"}, {"tagged-ports": "1", "tag": "5"}):
        p.changes = changes
        assert refused(xt.deletes_ports, p).reasons == [
            "a delete that names ports must name exactly the current ports of the VLAN"]


def test_an_ios_interface_is_deleted_only_when_its_state_can_be_created_again(monkeypatch):
    from netops_core.plugins.cs.plan import ios

    check = family("cisco").check_recreation
    p = state("ios", ios.L3_TABLE, before={"description": "x"},
              rules={"value_requires": None, "create_values": None})
    assert refused(check, p).reasons == ["operation create is not enabled in the profile"]
    p.profile.undo_ops = ("create",)
    p.profile.attributes = {"description": SimpleNamespace(default=None, required_on_create=False)}
    monkeypatch.setattr(plugin_host.host().engine, "canonical_changes", lambda profile, values: dict(values))
    check(p)
    monkeypatch.setattr(plugin_host.host().engine, "canonical_changes", lambda profile, values: {"description": "y"})
    assert refused(check, p).reasons == ["object 'k' cannot be recreated with the same values by the inverse"]


def test_the_vault_reference_of_a_ruckus_object_returns_with_its_recreation():
    ru = family("ru")
    management = plugin_host.ru_layer("plan.ruckus_management_profiles")
    table, reference = next(iter(management.CREATED_WITH_REFERENCE.items()))
    p = state("ruckus", table, op="delete")
    assert not ru.recreates_without(p, [reference])
    p.undo_plan = {"commands": []}
    assert ru.recreates_without(p, [reference]) and not ru.recreates_without(p, [reference, "other"])
    p.op, p.after = "create", {reference: "R", "name": "x"}
    ru.without_reference(p)
    assert p.after == {"name": "x"}
