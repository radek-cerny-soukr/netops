"""Firewall routing admin (FG-08..FG-11): Admin FortiOS system interface (alias/description, admin up/down, VLAN create/delete)
and router static (create/update/disable/delete) on the measured FortiGate-60F 7.6.8 build3744 (verification).

The device is FakeFortiOSNet: the real anonymised interface and route tables of the lab 60F plus the measured
behaviour of that build (fixtures/fortios_7_6_8_net/README.md)."""
from __future__ import annotations

import pytest
from fake_fortios_net import FakeFortiOSNet, fixture, parse_table
from test_execute import make_runtime, request

from netops_admin import plugin_host
from netops_admin import config, engine, execute, profiles
from netops_core.plugins.ft.plan import fortios
from netops_admin.config import _device
from netops_admin.errors import Rejected
from netops_core.plugins.ft.identity import fortios as l1_fortios
from approved_apply import approved_apply

IF = "system interface"
RT = "router static"
FIRMWARE = "7.6.8 build3744"
VLAN = {"vdom": "root", "interface": "internal", "vlanid": 3439, "ip": "198.51.100.137/29", "allowaccess": "ping",
        "alias": "netops 439", "description": "NetOps FIREWALL-ROUTING-ADMIN test"}
ROUTE = {"dst": "198.51.100.192/26", "gateway": "198.51.100.138", "device": "n439-v", "distance": 20,
         "comment": "NetOps FIREWALL-ROUTING-ADMIN test"}
# host01 is the anonymised PVE-MGMT (VLAN 100 on fortilink, the path to the lab hosts); wan1 the uplink
PROTECTED = {"system interface": ["host01", "wan1"]}


# The lab capture shows the protected wan1 with mode dhcp: no read of Admin shows its subnet, so Admin changes no route
# there (test_no_route_changes_while_a_protected_interface_gets_its_ipv4_address_dynamically). The other tests give
# wan1 a static address disjoint from the VLANs used here and by the MCP undo tests that share runtime().
STATIC_UPLINK = "198.51.100.154 255.255.255.248"


def static_uplink(device):
    entry = device.net[IF]["wan1"]
    if entry["attrs"].get("mode") == "dhcp":
        entry["attrs"].pop("mode")
        device._set(IF, entry, "ip", STATIC_UPLINK)


def runtime(tmp_path, device, uplink="static", **fields):
    if uplink == "static":
        static_uplink(device)
    fields.setdefault("opt_in", (IF, RT))
    fields.setdefault("protected", PROTECTED)
    return make_runtime(tmp_path, device, **fields)


def ask(table, key, op="create", changes=None, request_id="req-firewall-routing-admin-0001"):
    return request(table=table, key=key, op=op, changes=changes if changes is not None else {}, request_id=request_id)


def rejected(rt, req):
    with pytest.raises(Rejected) as caught:
        approved_apply(rt, "lab", req)
    return " ".join(caught.value.reasons)


def created(tmp_path):
    device = FakeFortiOSNet()
    rt = runtime(tmp_path, device)
    record = approved_apply(rt, "lab", ask(IF, "n439-v", changes=dict(VLAN)))
    assert record["result"] == "confirmed", record
    return device, rt, record


def shown(text, table, key):
    return fortios.shown_object(text, table, key, requests=plugin_host.host().request)


# --- profiles, configuration and the measured readbacks ---------------------------------------------------------

def test_profiles_are_exact_opt_in_and_need_the_protected_management_path():
    interface = profiles.find_profile("fortios", IF, FIRMWARE)
    route = profiles.find_profile("fortios", RT, FIRMWARE)
    for profile in (interface, route):
        assert profile.versions == (FIRMWARE,) and profile.exact_versions and profile.measured
        assert profile.ops == ("create", "update", "delete")
        assert profile.table in config.OPT_IN_TABLES
        assert "MEASUREMENT-PENDING" not in profile.rollback_evidence
    assert interface.isolated_update == ("alias", "description", "status")
    assert interface.fixed == {}
    assert interface.attributes["role"].default == "undefined" and interface.attributes["role"].undo_to_default
    assert interface.attributes["device-identification"].default == "disable"
    assert interface.volatile == ("snmp-index",)
    assert route.table_scoped_key and route.attributes["distance"].default == "10"
    data = {"platform": "fortios", "address": "192.0.2.1", "port": 22, "host_key_fingerprint": "SHA256:" + "A" * 43,
            "vault": "/x", "credential": "rw", "check_credential": "ro"}
    for table in (IF, RT):
        with pytest.raises(Rejected) as caught:
            _device("lab", dict(data, opt_in=[table]))
        assert "%s changes need protected system interface" % table in " ".join(caught.value.reasons)
        assert _device("lab", dict(data, opt_in=[table], protected=PROTECTED)).opt_in == (table,)
    # STARTUP-1: another build is untested (warning), not refused
    assert profiles.firmware_support(interface, "7.6.9 build3800")["status"] == "untested"


def test_measured_readbacks_normalize_inside_the_profile():
    interface = profiles.find_profile("fortios", IF, FIRMWARE)
    route = profiles.find_profile("fortios", RT, FIRMWARE)
    created_vlan = shown(fixture("show-system-interface-n439-v__created-role-undefined.txt"), IF, "n439-v")
    assert engine.normalize(interface, created_vlan) == ({
        "vdom": "root", "ip": "198.51.100.1 255.255.255.248", "allowaccess": "ping", "description": "NetOps FIREWALL-ROUTING-ADMIN test",
        "alias": "netops 439", "interface": "internal", "vlanid": "3439", "device-identification": "enable"}, [])
    inherited = shown(fixture("show-system-interface-n439-v__status-down-inherited-role-lan.txt"), IF, "n439-v")
    state, unknown = engine.normalize(interface, inherited)
    assert unknown == [] and state["status"] == "down" and state["role"] == "lan"
    assert engine.normalize(route, shown(fixture("show-router-static-439__created.txt"), RT, "439")) == ({
        "dst": "203.0.113.0 255.255.255.0", "gateway": "198.51.100.2", "distance": "20", "device": "n439-v",
        "comment": "NetOps FIREWALL-ROUTING-ADMIN test"}, [])
    assert engine.normalize(route, shown(fixture("show-router-static-439__disabled.txt"), RT, "439"))[0]["status"] \
        == "disable"
    assert engine.normalize(route, shown(fixture("show-router-static-439__dynamic-gateway.txt"), RT, "439")) == ({
        "dst": "203.0.113.0 255.255.255.0", "device": "wan2", "comment": "NetOps FIREWALL-ROUTING-ADMIN test",
        "dynamic-gateway": "enable"}, [])
    assert shown(fixture("show-router-static-439__not-found.txt"), RT, "439") is None
    assert fortios.cli_error(fixture("delete-system-interface__referenced.txt"))


def test_create_renders_the_measured_command_order_with_role_undefined():
    interface = profiles.find_profile("fortios", IF, FIRMWARE)
    route = profiles.find_profile("fortios", RT, FIRMWARE)
    lines = fortios.render_create(interface, "n439-v", {
        "alias": "netops 439", "allowaccess": "ping", "description": "NetOps FIREWALL-ROUTING-ADMIN test", "interface": "internal",
        "ip": "198.51.100.1 255.255.255.248", "vdom": "root", "vlanid": "3439"},
                requests=plugin_host.host().request)
    # the order and spelling sent to the lab 60F in verification (private measurement record)
    assert [line.strip() for line in lines] == [
        "config system interface", 'edit "n439-v"', 'set alias "netops 439"', 'set allowaccess "ping"',
        'set description "NetOps FIREWALL-ROUTING-ADMIN test"', 'set interface "internal"', "set ip 198.51.100.1 255.255.255.248",
        'set role "undefined"', 'set vdom "root"', "set vlanid 3439", "next", "end"]
    assert [line.strip() for line in fortios.render_create(route, "439", {
        "comment": "NetOps FIREWALL-ROUTING-ADMIN test", "device": "n439-v", "distance": "20", "dst": "203.0.113.0 255.255.255.0",
        "gateway": "198.51.100.2"}, requests=plugin_host.host().request)] == [
        "config router static", 'edit "439"', 'set comment "NetOps FIREWALL-ROUTING-ADMIN test"', 'set device "n439-v"',
        "set distance 20", "set dst 203.0.113.0 255.255.255.0", "set gateway 198.51.100.2", "next", "end"]


# --- preview, apply, readback and undo ------------------------------------------------------------------------

def test_preview_writes_nothing(tmp_path):
    device = FakeFortiOSNet()
    rt = runtime(tmp_path, device)
    before = device.snapshot()
    result = execute.preview(rt, "lab", ask(IF, "n439-v", changes=dict(VLAN)))
    assert result["result"] == "ready", result
    assert 'set role "undefined"' in "\n".join(result["commands"])
    assert result["firmware_support"]["status"] == "tested"
    assert not device.applied_blocks and device.snapshot() == before


def test_vlan_create_alias_status_and_undo(tmp_path):
    device, rt, record = created(tmp_path)
    vlan = device.net[IF]["n439-v"]["attrs"]
    assert vlan["device-identification"] == "enable" and "role" not in vlan and vlan["vlanid"] == "3439"
    assert "n439-v address" not in device.addresses
    assert not device.stitches and not device.triggers and not device.actions
    alias = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"alias": "lab test"}, "req-firewall-routing-admin-0002"))
    assert alias["result"] == "confirmed" and vlan is not None
    assert device.net[IF]["n439-v"]["attrs"]["alias"] == "lab test"
    down = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"status": "down"}, "req-firewall-routing-admin-0003"))
    assert down["result"] == "confirmed" and device.net[IF]["n439-v"]["attrs"]["status"] == "down"
    assert execute.undo(rt, down["change_id"], "back up")["result"] == "confirmed"
    assert "status" not in device.net[IF]["n439-v"]["attrs"]
    assert execute.undo(rt, alias["change_id"], "back")["result"] == "confirmed"
    assert device.net[IF]["n439-v"]["attrs"]["alias"] == "netops 439"
    assert execute.undo(rt, record["change_id"], "remove the test VLAN")["result"] == "confirmed"
    assert "n439-v" not in device.net[IF]


def test_delete_of_a_vlan_and_its_undo_recreate_it(tmp_path):
    device, rt, _record = created(tmp_path)
    shown_before = device.show(IF, "n439-v")
    gone = approved_apply(rt, "lab", ask(IF, "n439-v", "delete", {}, "req-firewall-routing-admin-0004"))
    assert gone["result"] == "confirmed" and "n439-v" not in device.net[IF]
    assert 'set role "undefined"' in "\n".join(gone["plan"]["inverse"])
    back = execute.undo(rt, gone["change_id"], "restore")
    assert back["result"] == "confirmed"
    assert device.show(IF, "n439-v").replace("snmp-index 29", "snmp-index 28") == shown_before


def test_isolated_update_of_an_existing_physical_port(tmp_path):
    device = FakeFortiOSNet()
    rt = runtime(tmp_path, device)
    record = approved_apply(rt, "lab", ask(IF, "internal5", "update", {"description": "spare port"}))
    assert record["result"] == "confirmed"
    assert device.net[IF]["internal5"]["attrs"] == {"vdom": "root", "type": "physical", "description": "spare port",
                                                    "snmp-index": "8"}
    assert execute.undo(rt, record["change_id"], "back")["result"] == "confirmed"
    assert device.net[IF]["internal5"]["attrs"] == {"vdom": "root", "type": "physical", "snmp-index": "8"}


def test_route_create_disable_undo_and_delete(tmp_path):
    device, rt, _record = created(tmp_path)
    record = approved_apply(rt, "lab", ask(RT, "439", changes=dict(ROUTE), request_id="req-firewall-routing-admin-0010"))
    assert record["result"] == "confirmed", record
    assert device.net[RT]["439"]["attrs"] == {"dst": "198.51.100.192 255.255.255.192", "gateway": "198.51.100.138",
                                             "distance": "20", "device": "n439-v", "comment": "NetOps FIREWALL-ROUTING-ADMIN test"}
    off = approved_apply(rt, "lab", ask(RT, "439", "update", {"status": "disable"}, "req-firewall-routing-admin-0011"))
    assert off["result"] == "confirmed" and device.net[RT]["439"]["attrs"]["status"] == "disable"
    assert execute.undo(rt, off["change_id"], "enable again")["result"] == "confirmed"
    assert "status" not in device.net[RT]["439"]["attrs"]
    # the VLAN is named by the route: its delete is refused before any write
    reasons = rejected(rt, ask(IF, "n439-v", "delete", {}, "req-firewall-routing-admin-0012"))
    assert "referenced" in reasons
    gone = approved_apply(rt, "lab", ask(RT, "439", "delete", {}, "req-firewall-routing-admin-0013"))
    assert gone["result"] == "confirmed" and "439" not in device.net[RT]
    assert execute.undo(rt, gone["change_id"], "restore")["result"] == "confirmed"
    assert device.net[RT]["439"]["attrs"]["distance"] == "20"


def test_firing_reverts_a_route_create_when_the_check_account_is_lost(tmp_path):
    device, rt, _record = created(tmp_path)
    device.on_apply = lambda fake, block: setattr(
        fake, "check_unreadable", fake.check_unreadable or block[0] == "config " + RT)
    record = approved_apply(rt, "lab", ask(RT, "439", changes=dict(ROUTE), request_id="req-firewall-routing-admin-0020"))
    assert record["result"] == "reverted" and "439" not in device.net[RT]


def test_device_refusal_of_a_referenced_interface_delete_is_not_a_change(tmp_path):
    device, rt, _record = created(tmp_path)
    # a reference the snapshot does not show (measured: the role-lan address blocks the delete with -23)
    device.addresses["n439-v address"] = {"uuid": device._uuid(), "subnet": "198.51.100.136 255.255.255.248"}
    original = device._users
    device._users = lambda name: ["hidden"] if name == "n439-v" else original(name)
    record = approved_apply(rt, "lab", ask(IF, "n439-v", "delete", {}, "req-firewall-routing-admin-0030"))
    assert record["result"] != "confirmed"
    assert "n439-v" in device.net[IF]


# --- refusals: management path and values ---------------------------------------------------------------------

@pytest.mark.parametrize(("table", "key", "op", "changes", "fragment"), [
    (IF, "host01", "update", {"alias": "x"}, "object 'host01' is protected"),
    (IF, "wan1", "update", {"status": "down"}, "object 'wan1' is protected"),
    (IF, "fortilink", "update", {"status": "down"}, "carries the protected interfaces host01"),
    (IF, "dmz", "update", {"description": "x"}, "allows administrative access (fabric https)"),
    (IF, "internal", "update", {"status": "down"}, "allows administrative access (fabric https ssh)"),
    (IF, "n439-w", "create", dict(VLAN, interface="host01"), "parent interface host01 is on the management path"),
    (IF, "n439-w", "create", dict(VLAN, interface="nonexistent"), "parent interface nonexistent is missing"),
    (IF, "n439-w", "create", dict(VLAN, ip="203.0.113.77/29"), "overlaps the subnet of interface"),
    (IF, "n439-w", "create", dict(VLAN, allowaccess="ssh"), "must match ^(ping|snmp|ping snmp)$"),
    (IF, "n439-w", "create", dict(VLAN, ip="198.51.100.136/29"), "usable host address"),
    (IF, "n439-w", "create", dict(VLAN, role="lan"), "a VLAN is created with role undefined"),
    (IF, "n439-w", "create", {k: v for k, v in VLAN.items() if k != "vlanid"}, "create needs vlanid"),
    (IF, "quarantine", "delete", {}, "outside the profile"),
    (IF, "internal5", "update", {"vlanid": 5}, "outside the profile: type"),
    (RT, "21", "update", {"comment": "x"}, "leaves through interface wan1 on the management path"),
    (RT, "22", "create", dict(ROUTE, dst="0.0.0.0/0"), "never changes a default route"),
    (RT, "22", "create", dict(ROUTE, dst="203.0.113.0/25", device="internal5"), "overlaps the subnet of protected"),
    (RT, "22", "create", dict(ROUTE, dst="192.0.2.0/25", device="internal5"), "overlaps route 21"),
    (RT, "22", "create", dict(ROUTE, device="host01"), "leaves through interface host01"),
    (RT, "22", "create", dict(ROUTE, device="nonexistent"), "names an interface missing"),
])
def test_management_path_and_invalid_values_are_refused_before_any_write(tmp_path, table, key, op, changes, fragment):
    device = FakeFortiOSNet()
    rt = runtime(tmp_path, device)
    before = device.snapshot()
    reasons = rejected(rt, ask(table, key, op, changes))
    assert fragment in reasons
    assert not device.applied_blocks and device.snapshot() == before


def test_opt_in_and_protected_interfaces_are_required(tmp_path):
    device = FakeFortiOSNet()
    assert "not enabled" in rejected(runtime(tmp_path, device, opt_in=()), ask(IF, "n439-v", changes=dict(VLAN)))
    assert "need protected system interface" in rejected(
        runtime(tmp_path / "b", device, protected={}), ask(IF, "n439-v", changes=dict(VLAN)))
    assert "protected interface port9 is missing" in rejected(
        runtime(tmp_path / "c", device, protected={"system interface": ["port9"]}), ask(IF, "n439-v", changes=dict(VLAN)))
    assert not device.applied_blocks


def test_webhook_firmware_has_no_rest_inverse_for_these_tables():
    for table in (IF, RT):
        profile = profiles.find_profile("fortios", table, "8.0.2 build0251")
        assert "technical limit, not an untested version" in fortios.webhook_refusal(profile, "8.0.2 build0251")
        assert fortios.webhook_refusal(profile, FIRMWARE) is None


@pytest.mark.parametrize("path", ["system interface", "router static", "router/static"])
def test_schema_transactions_cannot_bypass_the_profiles(path):
    from netops_core.plugins.ft.plan.schema_request import Transaction
    device = _device("lab", {"platform": "fortios", "address": "192.0.2.1", "port": 22,
                             "host_key_fingerprint": "SHA256:" + "A" * 43, "vault": "/x", "credential": "rw",
                             "check_credential": "ro", "opt_in": [IF, RT], "protected": PROTECTED})
    transaction = Transaction(device="lab", operations=[{"path": path, "scope": "root", "owners": ["1"], "op": "update",
                                                         "changes": {"comment": "x"}}],
                              reason="r", user_request="u", request_id="req-firewall-routing-admin-schema")
    with pytest.raises(Rejected) as caught:
        execute._opt_in(device, transaction)
    assert "changes need the" in " ".join(caught.value.reasons)


def test_fixture_tables_parse():
    interfaces = parse_table(fixture("show-system-interface__baseline.txt"))
    assert len(interfaces) == 27 and interfaces["host01"]["attrs"]["vlanid"] == "100"
    assert interfaces["wan1"]["nested"][0].strip() == "config ipv6"
    root = l1_fortios.parse(fixture("show-system-interface__baseline.txt"))
    assert set(root.sub["system interface"].entries) == set(interfaces)


# --- verification: blocking findings of the review ---------------------------------------------------------

def test_static_default_route_through_wan_does_not_refuse_other_routes(tmp_path):
    """Review finding 1: the usual static default route through the protected wan1 (no dst) stays protected itself,
    but its 0.0.0.0/0 does not refuse every other destination."""
    device, rt, _record = created(tmp_path)
    # show router static of a default route on 7.6.8: dst 0.0.0.0 0.0.0.0 is omitted (fixture route 21 for format)
    device.net[RT] = parse_table(fixture("show-router-static__baseline.txt").replace(
        "config router static\n", 'config router static\n    edit 1\n        set gateway 203.0.113.254\n'
        '        set device "wan1"\n    next\n', 1))
    assert device.net[RT]["1"]["attrs"] == {"gateway": "203.0.113.254", "device": "wan1"}
    record = approved_apply(rt, "lab", ask(RT, "439", changes=dict(ROUTE), request_id="req-firewall-routing-admin-r2-01"))
    assert record["result"] == "confirmed", record
    changed = approved_apply(rt, "lab", ask(RT, "439", "update", {"comment": "r2"}, "req-firewall-routing-admin-r2-02"))
    assert changed["result"] == "confirmed"
    gone = approved_apply(rt, "lab", ask(RT, "439", "delete", {}, "req-firewall-routing-admin-r2-03"))
    assert gone["result"] == "confirmed" and "439" not in device.net[RT]
    # the default route itself, a new default route and a route into route 21 stay refused before any write
    before = device.snapshot()
    blocks = len(device.applied_blocks)
    assert "leaves through interface wan1" in rejected(rt, ask(RT, "1", "update", {"comment": "x"}, "req-firewall-routing-admin-r2-04"))
    assert "cannot be recreated by the inverse: it has no dst" in rejected(rt, ask(RT, "1", "delete", {}, "req-firewall-routing-admin-r2-05"))
    assert "never changes a default route" in rejected(
        rt, ask(RT, "22", changes=dict(ROUTE, dst="0.0.0.0/0"), request_id="req-firewall-routing-admin-r2-06"))
    assert "overlaps route 21" in rejected(
        rt, ask(RT, "22", changes=dict(ROUTE, dst="192.0.2.0/25"), request_id="req-firewall-routing-admin-r2-07"))
    assert len(device.applied_blocks) == blocks and device.snapshot() == before


def test_undo_removes_an_added_interface_address(tmp_path):
    """Review finding 2: an unprotected VLAN without references and without an address gets ip; its undo unsets it."""
    device = FakeFortiOSNet()
    rt = runtime(tmp_path, device)
    bare = {name: value for name, value in VLAN.items() if name != "ip"}
    assert approved_apply(rt, "lab", ask(IF, "n439-v", changes=bare))["result"] == "confirmed"
    shown_before = device.show(IF, "n439-v")
    assert "set ip" not in shown_before
    added = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"ip": "198.51.100.137/29"}, "req-firewall-routing-admin-r2-11"))
    assert added["result"] == "confirmed"
    assert device.net[IF]["n439-v"]["attrs"]["ip"] == "198.51.100.137 255.255.255.248"
    assert "        unset ip" in added["plan"]["inverse"]
    back = execute.undo(rt, added["change_id"], "remove the address again")
    assert back["result"] == "confirmed", back
    assert device.show(IF, "n439-v") == shown_before


def test_undo_removes_an_added_route_gateway(tmp_path):
    """Review finding 2: a route through an Ethernet port without a gateway gets one; its undo unsets it."""
    device = FakeFortiOSNet()
    rt = runtime(tmp_path, device)
    plain = {"dst": "198.51.100.192/26", "device": "internal5", "comment": "NetOps FIREWALL-ROUTING-ADMIN test"}
    assert approved_apply(rt, "lab", ask(RT, "439", changes=plain))["result"] == "confirmed"
    shown_before = device.show(RT, "439")
    assert "gateway" not in shown_before
    added = approved_apply(rt, "lab", ask(RT, "439", "update", {"gateway": "198.51.100.194"}, "req-firewall-routing-admin-r2-21"))
    assert added["result"] == "confirmed" and device.net[RT]["439"]["attrs"]["gateway"] == "198.51.100.194"
    back = execute.undo(rt, added["change_id"], "remove the gateway again")
    assert back["result"] == "confirmed", back
    assert device.show(RT, "439") == shown_before


def test_isolated_update_of_a_vlan_with_role_lan(tmp_path):
    """Review finding 3: an existing unprotected VLAN with role lan (measured readback) gets an alias change and its
    undo; role lan is kept in the predicted state and compared unchanged by the check account."""
    device = FakeFortiOSNet()
    vlan = parse_table(fixture("show-system-interface-n439-v__status-down-inherited-role-lan.txt"))["n439-v"]
    device.net[IF]["n439-v"] = vlan
    address = parse_table(fixture("show-firewall-address-n439-v-address__auto-created-by-role-lan.txt"))
    device.addresses["n439-v address"] = {name: value.strip('"') for name, value in
                                          address["n439-v address"]["attrs"].items()}
    shown_before = device.show(IF, "n439-v")
    rt = runtime(tmp_path, device)
    preview = execute.preview(rt, "lab", ask(IF, "n439-v", "update", {"alias": "netops r2"}, "req-firewall-routing-admin-r2-30"))
    assert preview["result"] == "ready", preview
    assert not device.applied_blocks
    record = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"alias": "netops r2"}, "req-firewall-routing-admin-r2-31"))
    assert record["result"] == "confirmed", record
    assert record["plan"]["predicted"]["before"]["role"] == "lan"
    assert record["plan"]["predicted"]["after"]["role"] == "lan"
    assert device.net[IF]["n439-v"]["attrs"]["alias"] == "netops r2"
    assert device.net[IF]["n439-v"]["attrs"]["role"] == "lan"
    back = execute.undo(rt, record["change_id"], "back")
    assert back["result"] == "confirmed", back
    assert device.show(IF, "n439-v") == shown_before
    # a change of the same VLAN beyond alias, description and status still refuses role lan before any write
    blocks = len(device.applied_blocks)
    assert "has role lan; Admin changes only its alias, description and status" in rejected(
        rt, ask(IF, "n439-v", "update", {"ip": "198.51.100.137/29"}, "req-firewall-routing-admin-r2-32"))
    assert len(device.applied_blocks) == blocks


def test_isolated_readback_compares_a_changed_role():
    """Review finding 3: the readback of an isolated plan sees a role that changed against the prediction."""
    profile = profiles.find_profile("fortios", IF, FIRMWARE)
    attributes = shown(fixture("show-system-interface-n439-v__status-down-inherited-role-lan.txt"), IF, "n439-v")
    state = engine.full_state(profile, attributes)
    assert state["role"] == "lan" and "snmp-index" not in state and state["device-identification"] == "enable"
    plan = {"op": "update", "predicted": {"before": state, "after": dict(state, alias="x")}}
    # FOS-15: role and device-identification are profile attributes, so an alias change of this VLAN is a plan of the
    # whole state; an attribute outside the profile still makes it an isolated one
    assert not engine.is_isolated_plan(profile, plan)
    assert engine.is_isolated_plan(profile, {"op": "update", "predicted": {
        "before": dict(state, **{"secondary-IP": "enable"}), "after": dict(state, alias="x")}})
    assert "role" not in engine.full_state(profile, dict(attributes, role="undefined"))


# --- default routes and routes through the management path: further variants --------------------------------------

SDWAN = ["config system sdwan", "    set status enable", "    config zone", '        edit "virtual-wan-link"',
         "        next", "    end", "    config members", "        edit 1", '            set interface "wan1"',
         '            set zone "virtual-wan-link"', "        next", "    end", "end"]


def _route(fake, seq, **attrs):
    fake.net[RT][seq] = {"attrs": dict(attrs), "nested": []}


def _refused_without_write(rt, device, request_):
    before, blocks = device.snapshot(), len(device.applied_blocks)
    reasons = rejected(rt, request_)
    assert len(device.applied_blocks) == blocks and device.snapshot() == before
    return reasons


def test_a_default_route_through_the_management_path_shown_with_its_dst_stays_protected(tmp_path):
    """The default route through wan1 printed with an explicit dst 0.0.0.0 0.0.0.0 is the same protected route as the
    one show prints without dst: it is never changed, and it does not refuse the other routes."""
    device, rt, _record = created(tmp_path)
    _route(device, "1", dst="0.0.0.0 0.0.0.0", gateway="203.0.113.254", device="wan1")
    assert approved_apply(rt, "lab", ask(RT, "439", changes=dict(ROUTE),
                                         request_id="req-n23-v4-01"))["result"] == "confirmed"
    assert "leaves through interface wan1" in _refused_without_write(
        rt, device, ask(RT, "1", "update", {"comment": "x"}, "req-n23-v4-02"))
    assert "leaves through interface wan1" in _refused_without_write(
        rt, device, ask(RT, "1", "update", {"status": "disable"}, "req-n23-v4-03"))


def test_a_default_route_through_another_interface_is_never_changed(tmp_path):
    """A default route that does not leave through the management path is still a default route: no update, no
    disable and no delete (with or without the dst shown)."""
    device, rt, _record = created(tmp_path)
    _route(device, "2", gateway="198.51.100.138", device="n439-v", distance="50")
    _route(device, "3", dst="0.0.0.0 0.0.0.0", gateway="198.51.100.138", device="n439-v", distance="60")
    for seq, number in (("2", 4), ("3", 7)):
        assert "never changes a default route" in _refused_without_write(
            rt, device, ask(RT, seq, "update", {"comment": "x"}, "req-n23-v4-%02d" % number))
        assert "never changes a default route" in _refused_without_write(
            rt, device, ask(RT, seq, "update", {"status": "disable"}, "req-n23-v4-%02d" % (number + 1)))
        assert _refused_without_write(rt, device, ask(RT, seq, "delete", {}, "req-n23-v4-%02d" % (number + 2)))


@pytest.mark.parametrize("dst", ["0.0.0.0/0", "0.0.0.0 0.0.0.0", "0.0.0.0/0.0.0.0"])
def test_a_new_default_route_in_any_spelling_is_refused(tmp_path, dst):
    device, rt, _record = created(tmp_path)
    reasons = _refused_without_write(rt, device, ask(RT, "22", changes=dict(ROUTE, dst=dst),
                                                     request_id="req-n23-v4-10"))
    assert "never changes a default route" in reasons or "dst" in reasons, reasons


def test_a_route_moved_to_the_default_destination_is_refused(tmp_path):
    device, rt, _record = created(tmp_path)
    assert approved_apply(rt, "lab", ask(RT, "439", changes=dict(ROUTE),
                                         request_id="req-n23-v4-11"))["result"] == "confirmed"
    assert "never changes a default route" in _refused_without_write(
        rt, device, ask(RT, "439", "update", {"dst": "0.0.0.0/0"}, "req-n23-v4-12"))


def test_a_route_through_an_sdwan_zone_of_the_management_path_refuses_overlaps(tmp_path):
    """A route that leaves through the SD-WAN zone whose member is the protected wan1 carries the management path like
    a route through wan1 itself: a more specific route into its destination is refused before any write."""
    device, rt, _record = created(tmp_path)
    device.snapshot_extra = list(SDWAN)
    _route(device, "23", dst="198.51.100.160 255.255.255.240", **{"sdwan-zone": "virtual-wan-link"})
    assert "overlaps route 23" in _refused_without_write(
        rt, device, ask(RT, "439", changes=dict(ROUTE, dst="198.51.100.160/29"), request_id="req-n23-v4-13"))
    # a destination beside it is still planned
    assert approved_apply(rt, "lab", ask(RT, "439", changes=dict(ROUTE),
                                         request_id="req-n23-v4-14"))["result"] == "confirmed"


def test_a_route_to_a_named_address_through_the_management_path_refuses_overlaps(tmp_path):
    """A route through wan1 whose destination is a firewall address (dstaddr, no dst) is not a default route: a more
    specific route into the subnet of that address is refused; a destination Admin cannot resolve refuses every route
    change (fail-closed)."""
    device, rt, _record = created(tmp_path)
    # FortiOS takes a firewall address as the destination of a static route only with allow-routing enable
    device.addresses["mgmt-net"] = {"uuid": device._uuid(), "subnet": "198.51.100.160 255.255.255.240",
                                   "allow-routing": "enable"}
    _route(device, "24", dstaddr="mgmt-net", gateway="203.0.113.254", device="wan1")
    assert "overlaps route 24" in _refused_without_write(
        rt, device, ask(RT, "439", changes=dict(ROUTE, dst="198.51.100.160/29"), request_id="req-n23-v4-15"))
    assert approved_apply(rt, "lab", ask(RT, "439", changes=dict(ROUTE),
                                         request_id="req-n23-v4-16"))["result"] == "confirmed"
    _route(device, "25", dstaddr="mgmt-fqdn", gateway="203.0.113.254", device="wan1")
    assert "route 25" in _refused_without_write(
        rt, device, ask(RT, "440", changes=dict(ROUTE, dst="198.51.100.176/28"), request_id="req-n23-v4-17"))


@pytest.mark.parametrize("attribute, value", [
    ("internet-service-fortiguard", "Fortinet-FortiGuard"),
    ("internet-service", "65646"),
    ("internet-service-custom", "netops-isdb"),
    ("internet-service-id", "65646"),  # the name of older builds
])
def test_a_route_to_an_internet_service_through_the_management_path_refuses_every_route_change(tmp_path, attribute,
                                                                                               value):
    """FortiOS 7.6 and 8.0 (CLI reference, config router static) give the destination of a route also as an entry of an
    Internet Service database: internet-service (id), internet-service-custom and internet-service-fortiguard, with dst
    omitted. Such a route through wan1 is no default route but a destination Admin cannot resolve: every route change
    is refused before any write (it was taken for a default route and left out of the checks before)."""
    device, rt, _record = created(tmp_path)
    _route(device, "26", gateway="198.51.100.153", device="wan1", **{attribute: value})
    reasons = _refused_without_write(rt, device, ask(RT, "440", changes=dict(ROUTE, dst="198.51.100.176/28"),
                                                     request_id="req-n23-v4-20"))
    assert "route 26 leaves through the management path to a destination Admin cannot resolve" in reasons, reasons
    assert "never changes a default route" not in reasons


@pytest.mark.parametrize("mode", ["dhcp", "pppoe"])
def test_no_route_changes_while_a_protected_interface_gets_its_ipv4_address_dynamically(tmp_path, mode):
    """The protected wan1 of the capture gets its address by DHCP (or PPPoE):
    its subnet is not in the configuration and no read of Admin shows it, so a route into it (the network Admin may
    reach the device from) cannot be checked. Fail-closed: every router static change is refused before any write,
    while system interface stays managed."""
    device = FakeFortiOSNet()
    rt = runtime(tmp_path, device, uplink="capture")
    wan1 = device.net[IF]["wan1"]["attrs"]
    assert wan1["mode"] == "dhcp" and "ip" not in wan1
    wan1["mode"] = mode
    assert approved_apply(rt, "lab", ask(IF, "n439-v", changes=dict(VLAN)))["result"] == "confirmed"
    expected = "protected interface wan1 (mode %s) gets its IPv4 address dynamically" % mode
    for number, changes in enumerate((dict(ROUTE), dict(ROUTE, dst="198.51.100.160/27"))):
        reasons = _refused_without_write(rt, device, ask(RT, "439", changes=changes,
                                                         request_id="req-n23-dyn-%s-%d" % (mode, number)))
        assert expected in reasons, reasons
    assert "n439-v" in device.net[IF] and "439" not in device.net[RT]


def test_a_route_is_not_changed_or_undone_once_the_protected_interface_gets_its_address_by_dhcp(tmp_path):
    """A route Admin created while wan1 had a static address: after wan1 turns to DHCP (the earlier ip still shown
    beside mode dhcp is not the address in use), its update, delete and undo are refused before any write."""
    device, rt, _record = created(tmp_path)
    record = approved_apply(rt, "lab", ask(RT, "439", changes=dict(ROUTE), request_id="req-n23-dyn-10"))
    assert record["result"] == "confirmed"
    entry = device.net[IF]["wan1"]
    device._set(IF, entry, "mode", "dhcp")
    assert entry["attrs"]["ip"] == STATIC_UPLINK and list(entry["attrs"])[:3] == ["vdom", "mode", "ip"]
    expected = "protected interface wan1 (mode dhcp) gets its IPv4 address dynamically"
    assert expected in _refused_without_write(rt, device, ask(RT, "439", "update", {"comment": "x"}, "req-n23-dyn-11"))
    assert expected in _refused_without_write(rt, device, ask(RT, "439", "delete", {}, "req-n23-dyn-12"))
    before, blocks = device.snapshot(), len(device.applied_blocks)
    with pytest.raises(Rejected) as caught:
        execute.undo(rt, record["change_id"], "remove the route again")
    assert expected in " ".join(caught.value.reasons), caught.value.reasons
    assert len(device.applied_blocks) == blocks and device.snapshot() == before and "439" in device.net[RT]


def test_snmp_polling_access_of_a_vlan_is_added_and_undone(tmp_path):
    """FOS-15: a VLAN of the profile takes SNMP polling access next to ping; each access type is quoted on its own
    (one quoted "ping snmp" is a single word for FortiOS)."""
    device, rt, record = created(tmp_path)
    profile = profiles.find_profile("fortios", IF, FIRMWARE)
    assert fortios._value(profile, "allowaccess", "ping snmp", requests=plugin_host.host().request) == '"ping" "snmp"'
    assert fortios._value(profile, "allowaccess", "ping", requests=plugin_host.host().request) == '"ping"'
    snmp = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"allowaccess": "ping snmp"},
                                         "req-firewall-routing-admin-0021"))
    assert snmp["result"] == "confirmed", snmp
    assert device.net[IF]["n439-v"]["attrs"]["allowaccess"] == "ping snmp"
    only = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"allowaccess": "snmp"},
                                         "req-firewall-routing-admin-0022"))
    assert only["result"] == "confirmed", only
    assert execute.undo(rt, only["change_id"], "back")["result"] == "confirmed"
    assert execute.undo(rt, snmp["change_id"], "back")["result"] == "confirmed"
    assert device.net[IF]["n439-v"]["attrs"]["allowaccess"] == "ping"
    assert execute.undo(rt, record["change_id"], "remove the test VLAN")["result"] == "confirmed"


@pytest.mark.parametrize("access", ["ping https", "snmp ssh", "ping snmp http", "snmp ping"])
def test_management_access_stays_outside_the_interface_profile(tmp_path, access):
    device, rt, record = created(tmp_path)
    reasons = rejected(rt, ask(IF, "n439-v", "update", {"allowaccess": access}, "req-firewall-routing-admin-0023"))
    assert "must match ^(ping|snmp|ping snmp)$" in reasons or "longer than 9 characters" in reasons
    assert device.net[IF]["n439-v"]["attrs"]["allowaccess"] == "ping"


def test_an_interface_with_snmp_and_management_access_is_never_changed(tmp_path):
    device, rt, record = created(tmp_path)
    device._set(IF, device.net[IF]["n439-v"], "allowaccess", "ping https snmp")
    reasons = rejected(rt, ask(IF, "n439-v", "update", {"alias": "x"}, "req-firewall-routing-admin-0024"))
    assert "allows administrative access (https snmp)" in reasons


@pytest.mark.parametrize("changes, reason", [
    ({"status": "down"}, "interface a allows administrative access (snmp)"),
    ({"alias": "x"}, "interface a allows administrative access (snmp)"),
    # ip and allowaccess are no isolated updates: the type of a physical interface refuses them first
    ({"ip": "198.51.100.209/29"}, "refused"),
    ({"allowaccess": "ping"}, "refused")])
def test_snmp_marks_an_existing_physical_interface_as_management(tmp_path, changes, reason):
    """r2 blocking 1: the SNMP exception of FOS-15 belongs to the VLANs of the profile only. An existing unprotected
    physical interface with ping snmp stays a management interface: no status, ip, alias or allowaccess change."""
    device = FakeFortiOSNet()
    rt = runtime(tmp_path, device)
    device._set(IF, device.net[IF]["a"], "allowaccess", "ping snmp")
    before = dict(device.net[IF]["a"]["attrs"])
    reasons = rejected(rt, ask(IF, "a", "update", changes, "req-firewall-routing-admin-0025"))
    assert reason == "refused" or reason in reasons
    assert device.net[IF]["a"]["attrs"] == before


def test_snmp_on_a_profile_vlan_allows_only_its_allowaccess_change_and_delete(tmp_path):
    """r2 blocking 1: a VLAN of the profile with ping snmp takes a change of allowaccess and its delete; a status or
    ip change of it stays refused like on any interface with SNMP access."""
    device, rt, record = created(tmp_path)
    snmp = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"allowaccess": "ping snmp"},
                                         "req-firewall-routing-admin-0026"))
    assert snmp["result"] == "confirmed", snmp
    for number, changes in enumerate(({"status": "down"}, {"ip": "198.51.100.209/29"},
                                      {"allowaccess": "snmp", "description": "x"}), start=27):
        reasons = rejected(rt, ask(IF, "n439-v", "update", changes, "req-firewall-routing-admin-%04d" % number))
        assert "interface n439-v allows administrative access (snmp)" in reasons, changes
    assert device.net[IF]["n439-v"]["attrs"]["allowaccess"] == "ping snmp"
    deleted = approved_apply(rt, "lab", ask(IF, "n439-v", "delete", {}, "req-firewall-routing-admin-0030"))
    assert deleted["result"] == "confirmed", deleted
    assert "n439-v" not in device.net[IF]
    assert execute.undo(rt, deleted["change_id"], "back")["result"] == "confirmed"
    assert device.net[IF]["n439-v"]["attrs"]["allowaccess"] == "ping snmp"


ROLE_FIXTURES = __import__("pathlib").Path(__file__).parent / "fixtures" / "fortios_7_6_8_interface_role"


def test_role_lan_is_never_set_and_an_interface_with_role_lan_keeps_it(tmp_path):
    """FOS-15: role lan creates the firewall address "<name> address" (interface-subnet), which stays after any later
    role and blocks the delete (-23, measured r2): Admin never sets role lan, also not on the create."""
    sessions = (ROLE_FIXTURES / "role-lan-address.txt").read_text()
    assert "Command fail. Return code -23" in sessions
    device, rt, record = created(tmp_path)
    before = dict(device.net[IF]["n439-v"]["attrs"])
    with pytest.raises(Rejected, match="role lan makes FortiOS create the firewall address"):
        approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"role": "lan"}, "req-firewall-routing-admin-0031"))
    with pytest.raises(Rejected, match="device-identification follows the role"):
        approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"device-identification": "disable"},
                                      "req-firewall-routing-admin-0032"))
    assert device.net[IF]["n439-v"]["attrs"] == before


@pytest.mark.parametrize("role", ["dmz", "wan"])
def test_a_role_change_of_a_vlan_returns_exactly_in_two_edits(tmp_path, role):
    """FOS-15 (r3, measured): roles dmz and wan create no address; the change away from undefined drops
    device-identification enable (predicted), and the undo returns role undefined in one edit and
    device-identification enable with unset device-user-identification in a second edit, which restores the show
    exactly (one edit with both drops it again)."""
    two = (ROLE_FIXTURES / "role-two-block-inverse.txt").read_text()
    assert two.count("set device-identification enable\n") >= 3  # the created VLAN and both returns show it
    device, rt, record = created(tmp_path)
    shown_before = device.show(IF, "n439-v")
    changed = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"role": role}, "req-firewall-routing-admin-0033"))
    assert changed["result"] == "confirmed", changed
    assert changed["plan"]["commands"] == [
        "config system interface", '    edit "n439-v"', '        set role "%s"' % role, "    next", "end"]
    assert changed["plan"]["predicted"]["after"]["role"] == role
    assert "device-identification" not in changed["plan"]["predicted"]["after"]
    assert changed["plan"]["inverse"] == [
        "config system interface", '    edit "n439-v"', '        set role "undefined"', "    next",
        '    edit "n439-v"', "        set device-identification enable", "        unset device-user-identification",
        "    next", "end"]
    assert "device-identification" not in device.net[IF]["n439-v"]["attrs"]
    back = execute.undo(rt, changed["change_id"], "back")
    assert back["result"] == "confirmed", back
    assert device.show(IF, "n439-v") == shown_before
    assert "device-user-identification" not in device.show(IF, "n439-v")


def test_a_role_change_of_a_physical_interface_is_refused(tmp_path):
    device, rt, record = created(tmp_path)
    parent = VLAN["interface"]
    blocks = len(device.applied_blocks)
    with pytest.raises(Rejected):
        approved_apply(rt, "lab", ask(IF, parent, "update", {"role": "wan"}, "req-firewall-routing-admin-0034"))
    assert len(device.applied_blocks) == blocks


@pytest.mark.parametrize("role", ["dmz", "wan"])
def test_a_vlan_with_a_role_other_than_undefined_is_not_deleted(tmp_path, role):
    """E14 r6 blocking 1: the inverse of a delete recreates a VLAN with role undefined only (and the undo of the delete
    as a create of role dmz would be refused), so a delete of a VLAN with role dmz or wan is refused before any write;
    after the role returns to undefined the delete and its undo restore the VLAN."""
    device, rt, record = created(tmp_path)
    shown_before = device.show(IF, "n439-v")
    changed = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"role": role}, "req-firewall-routing-admin-0040"))
    assert changed["result"] == "confirmed", changed
    blocks, state = len(device.applied_blocks), dict(device.net[IF]["n439-v"]["attrs"])
    with pytest.raises(Rejected) as caught:
        approved_apply(rt, "lab", ask(IF, "n439-v", "delete", {}, "req-firewall-routing-admin-0041"))
    assert caught.value.reason_codes == ["fortios_interface_role_delete_refused"]
    assert "has role %s" % role in " ".join(caught.value.reasons)
    assert "return its role to undefined first" in " ".join(caught.value.reasons)
    preview = execute.preview(rt, "lab", ask(IF, "n439-v", "delete", {}, "req-firewall-routing-admin-0042"))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["fortios_interface_role_delete_refused"]
    assert len(device.applied_blocks) == blocks and device.net[IF]["n439-v"]["attrs"] == state
    assert execute.undo(rt, changed["change_id"], "role back")["result"] == "confirmed"
    gone = approved_apply(rt, "lab", ask(IF, "n439-v", "delete", {}, "req-firewall-routing-admin-0043"))
    assert gone["result"] == "confirmed" and "n439-v" not in device.net[IF]
    assert execute.undo(rt, gone["change_id"], "restore")["result"] == "confirmed"
    assert device.show(IF, "n439-v").replace("snmp-index 29", "snmp-index 28") == shown_before


def test_a_vlan_with_role_lan_is_not_deleted(tmp_path):
    """E14 r6 blocking 1: a VLAN with role lan (set by hand) is refused the same way before any write; its inverse
    could recreate neither the role nor its "<name> address"."""
    device, rt, record = created(tmp_path)
    device._set(IF, device.net[IF]["n439-v"], "role", "lan")
    blocks, state = len(device.applied_blocks), dict(device.net[IF]["n439-v"]["attrs"])
    with pytest.raises(Rejected) as caught:
        approved_apply(rt, "lab", ask(IF, "n439-v", "delete", {}, "req-firewall-routing-admin-0044"))
    assert caught.value.reason_codes == ["fortios_interface_role_delete_refused"]
    assert "has role lan" in " ".join(caught.value.reasons)
    assert len(device.applied_blocks) == blocks and device.net[IF]["n439-v"]["attrs"] == state


def test_a_foreign_vlan_with_role_dmz_takes_an_ip_change_within_the_profile(tmp_path):
    """E14 r6 note to blocking 1 (CHANGELOG): the role is an attribute of the profile, so a VLAN with role dmz takes a
    change of ip within the profile and returns exactly by its undo."""
    device, rt, record = created(tmp_path)
    changed = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"role": "dmz"}, "req-firewall-routing-admin-0045"))
    assert changed["result"] == "confirmed", changed
    shown_before = device.show(IF, "n439-v")
    ip = approved_apply(rt, "lab", ask(IF, "n439-v", "update", {"ip": "198.51.100.209/29"},
                                      "req-firewall-routing-admin-0046"))
    assert ip["result"] == "confirmed", ip
    assert execute.undo(rt, ip["change_id"], "back")["result"] == "confirmed"
    assert device.show(IF, "n439-v") == shown_before
