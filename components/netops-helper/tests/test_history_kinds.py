"""Snapshot kinds: the plan follows the real switch_read dispatcher of each profile, one step per unit."""

import pytest

from netops_core.plugins.ft.read import history as fortinet_history
from netops_helper import registry, tables
from netops_helper.history import kinds
from netops_helper.overview.model import Scope

SERIALS = ("S108ENTQ00000001", "S108ENTQ00000002")


def scope(platform, enabled=(), inventory=None, types=("switch",)):
    return Scope(platform, tuple(enabled), inventory or {}, tuple(types))


def planned(found):
    return {(kind, serial): reason for kind, serial, reason in found}


def test_default_kinds_and_the_default_alias():
    assert kinds.DEFAULT_KINDS == ("interface", "counters", "mac", "arp4", "nd6", "bgp4", "bgp6", "ospf4", "ospf6",
                                   "lldp", "dhcp_binding")
    assert kinds.requested({}) == list(kinds.DEFAULT_KINDS)
    # `default` expands in place, the explicit kinds keep plan order.
    assert kinds.requested({"kinds": ["port_vlan", "default", "lag"]}) == [
        *kinds.DEFAULT_KINDS[:10], "lag", "port_vlan", "dhcp_binding"]
    # A store-backed call without kinds admits every kind.
    assert kinds.requested({}, every=True) == list(kinds.KINDS)
    with pytest.raises(registry.PlanArgumentError) as refused:
        kinds.requested({"kinds": ["errors"]})
    assert refused.value.field == "kinds"


def test_exos_units_follow_the_dispatcher():
    found = planned(kinds.units(scope("exos"), {"kinds": [*kinds.KINDS]}))
    available = {key for key, reason in found.items() if reason is None}
    assert available == {("interface", None), ("counters", None), ("mac", None), ("arp4", None), ("nd6", None), ("route4", None),
                         ("bgp4", None), ("ospf4", None), ("ospf6", None),
                         ("lldp", None), ("lag", None), ("port_vlan", None)}
    assert found[("route6", None)] == "unsupported_platform"
    assert found[("dhcp_binding", None)] == "unsupported_platform"
    assert found[("bgp6", None)] == "unsupported_platform"
    assert found[("poe", None)] == found[("redundancy", None)] == "source_limit"


def test_fortigate_local_and_fortilink_units():
    inventory = {"managed_switches": list(SERIALS)}
    found = planned(kinds.units(scope("fortinet", inventory=inventory, types=("firewall",)),
                                {"kinds": [*kinds.KINDS]}))
    # FortiGate-local counters and LAG need one interface or aggregate per read: not a whole-table unit.
    assert found[("counters", None)] == found[("lag", None)] == "source_limit"
    # Without an enrolled software switch the FortiGate has no local MAC table to store.
    assert found[("mac", None)] == "unsupported_platform"
    for serial in SERIALS:
        for name in ("interface", "counters", "mac", "lldp", "port_vlan"):
            assert found[(name, serial)] is None, (name, serial)
        assert (("arp4", serial) not in found) and (("route4", serial) not in found)
    # FortiLink units follow the local unit of the same kind, serial by serial.
    order = [key for key in found if key[0] == "counters"]
    assert order == [("counters", None), ("counters", SERIALS[0]), ("counters", SERIALS[1])]


def test_managed_switches_narrow_and_never_add_a_serial():
    inventory = {"managed_switches": [SERIALS[0]]}
    found = planned(kinds.units(scope("fortinet", inventory=inventory), {
        "kinds": ["counters"], "managed_switches": [SERIALS[1], SERIALS[0]]}))
    assert found[("counters", SERIALS[0])] is None
    assert found[("counters", SERIALS[1])] == "policy_scope"


def test_fortigate_local_mac_needs_its_query_and_a_switch():
    inventory = {"switches": ["lan"]}
    without = planned(kinds.units(scope("fortinet", inventory=inventory), {"kinds": ["mac"]}))
    assert without[("mac", None)] == "policy_scope"
    enabled = planned(kinds.units(scope("fortinet", ["bridge_mac_table"], inventory), {"kinds": ["mac"]}))
    assert enabled[("mac", None)] is None


@pytest.mark.parametrize("platform", ["cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos"])
def test_cisco_family_and_eos_plan(platform):
    found = planned(kinds.units(scope(platform), {"kinds": [*kinds.KINDS]}))
    for name in ("interface", "counters", "mac", "arp4", "lldp"):
        assert found[(name, None)] is None, name
    expected_dhcp = None if platform != "arista_eos" else "unsupported_platform"
    assert found[("dhcp_binding", None)] == expected_dhcp
    assert found[("dhcp", None)] == "unsupported_platform"


def test_plan_lists_one_switch_read_step_per_available_unit():
    steps = kinds.plan(scope("fortinet", inventory={"managed_switches": [SERIALS[0]]}), {"kinds": ["counters"]})
    assert steps == [{"id": "counters@" + SERIALS[0], "tool": "switch_read",
                      "arguments": {"table": "interface_errors", "managed_switch": SERIALS[0]}}]
    every = kinds.plan(scope("exos"), {"since": "1d"})
    assert [step["id"] for step in every] == ["interface", "counters", "mac", "arp4", "nd6", "route4", "bgp4", "ospf4",
                                              "ospf6", "lldp", "lag", "port_vlan"]
    assert kinds.parse_step_id("counters@" + SERIALS[0]) == ("counters", SERIALS[0])
    for step in every:
        # Every step is a public switch_read call the proxy can authorize.
        assert step["arguments"]["table"] in tables.FIELDS or step["arguments"]["table"] == "interface_errors"


def test_projection_keeps_zero_and_unmeasured_apart():
    """Finding 7: the normalized counter names of port_errors (octets, link speed) are stored, measured or None."""
    rows = kinds.project(kinds.KINDS["counters"], [
        {"port": "2", "rx_errors": None, "tx_errors": 0, "crc": 0},
        {"port": "1", "rx_errors": 3, "tx_errors": 0, "crc": None, "rx_octets": 12, "tx_octets": 34,
         "link_speed_bps": 1_000_000_000}])
    assert rows == [
        {"port": "1", "rx_errors": 3, "tx_errors": 0, "crc": None, "discards_in": None, "discards_out": None,
         "rx_octets": 12, "tx_octets": 34, "link_speed_bps": 1_000_000_000},
        {"port": "2", "rx_errors": None, "tx_errors": 0, "crc": 0, "discards_in": None, "discards_out": None,
         "rx_octets": None, "tx_octets": None, "link_speed_bps": None}]


@pytest.mark.parametrize("project", [kinds.project, fortinet_history.project], ids=["helper", "fortinet"])
def test_untagged_vlans_keep_numeric_order_and_unknown_separate_from_empty(project):
    rows = project(kinds.KINDS["port_vlan"], [
        {"port": "port1", "untagged_vlans": [4093, 100, 2]},
        {"port": "port2", "untagged_vlans": []},
        {"port": "port3", "untagged_vlans": None},
        {"port": "port4"},
    ])
    assert [row["untagged_vlans"] for row in rows] == [[2, 100, 4093], [], None, None]


def test_managed_switches_select_exactly_local_or_serials():
    """Omitted = local and every enrolled serial, [] = local only, [serial] = that serial."""
    inventory = {"managed_switches": list(SERIALS)}
    fortigate = scope("fortinet", inventory=inventory, types=("firewall",))
    every = [(kind, serial) for kind, serial, _ in kinds.units(fortigate, {"kinds": ["lldp"]})]
    assert every == [("lldp", None), ("lldp", SERIALS[0]), ("lldp", SERIALS[1])]
    local = [(kind, serial) for kind, serial, _ in kinds.units(fortigate, {"kinds": ["lldp"], "managed_switches": []})]
    assert local == [("lldp", None)]
    one = [(kind, serial) for kind, serial, _ in kinds.units(fortigate, {"kinds": ["lldp"],
                                                                         "managed_switches": [SERIALS[1]]})]
    assert one == [("lldp", SERIALS[1])]
    # The plan follows the same selection, so the proxy's filtered steps and the tool's own plan agree.
    assert [step["id"] for step in kinds.plan(fortigate, {"kinds": ["lldp"], "managed_switches": []})] == ["lldp"]


def test_explicit_kinds_exclude_the_default_alias():
    assert kinds.explicit({"kinds": ["default", "poe", "mac"]}) == {"poe", "mac"}
    assert kinds.explicit({}) == frozenset()


@pytest.mark.parametrize("arguments, field", [
    ({"since": "2025-02-30T12:00:00Z"}, "since"),
    ({"since": "1h", "until": "2025-02-30T12:00:00Z"}, "until"),
    ({"since": "1h", "until": "2026-13-01T00:00:00Z"}, "until"),
])
def test_an_impossible_calendar_time_is_an_argument_error(arguments, field):
    """Finding 9: an RFC 3339 shaped but non-existent date refuses the call as an argument, never -32603."""
    # The proxy's format check refuses it too (before any target is planned, also for an empty selection).
    assert not registry.valid_utc("2025-02-30T12:00:00Z") and not registry.valid_since("2025-02-30T12:00:00Z")
    assert registry.valid_since("90d") and registry.valid_utc("2024-02-29T00:00:00Z")
    with pytest.raises(registry.PlanArgumentError) as refused:
        kinds.window(arguments, 1_800_000_000.0)
    assert refused.value.field == field


def test_until_after_now_has_no_tolerance():
    """Finding 9: an until one second in the future is refused (the guide calls a future until an error)."""
    from netops_helper.history import store
    now = 1_800_000_000.0
    with pytest.raises(registry.PlanArgumentError) as refused:
        kinds.window({"since": "1h", "until": store.utc_text(now + 1)}, now)
    assert refused.value.field == "until"
    assert kinds.window({"since": "1h", "until": store.utc_text(now)}, now) == (now - 3600, now)
    # Exactly 90 days is accepted, both relative and absolute.
    assert kinds.window({"since": "90d"}, now) == (now - 90 * 86400, now)
    assert kinds.window({"since": store.utc_text(now - 90 * 86400)}, now) == (now - 90 * 86400, now)


def test_completeness_follows_the_kind_keys_and_its_joins():
    """Finding 3: unresolved joins, unmeasured keys and redacted keys are never a complete snapshot."""
    port_vlan, mac, interface = kinds.KINDS["port_vlan"], kinds.KINDS["mac"], kinds.KINDS["interface"]
    fortilink = {"status": "ok", "warnings": ["vlan_name_not_resolved"],
                 "coverage": {"complete": False, "missing_fields": ["oper_status"]}}
    assert kinds.incomplete(port_vlan, fortilink, [{"port": "port1"}]) == "incomplete"
    # FortiLink membership is configuration: its missing link state is not a field port_vlan stores.
    resolved = {**fortilink, "warnings": []}
    assert kinds.incomplete(port_vlan, resolved, [{"port": "port1"}]) is None
    # A Junos ELS MAC table without its VLAN join has no vlan_id: the key is not measured.
    junos = {"status": "ok", "warnings": ["vlan_tag_join_not_enabled"], "coverage": {"complete": True}}
    assert kinds.incomplete(mac, junos, []) == "incomplete"
    assert kinds.incomplete(mac, {"status": "ok", "coverage": {}},
                            kinds.project(mac, [{"mac": "00:00:5e:00:53:01", "vlan_id": None}])) == "unmeasured_key"
    # A warning about a field the kind does not store (EXOS interface trunk membership) does not count.
    exos = {"status": "ok", "warnings": ["interface_vlan_join_not_enabled"],
            "coverage": {"complete": False, "missing_fields": ["vlan_id"]}}
    assert kinds.incomplete(interface, exos, [{"name": "1"}]) is None
    assert kinds.incomplete(interface, {"status": "ok", "unparsed": [{"line": "x"}]}, []) == "unparsed"
    # Two different keys that redaction makes equal are not comparable.
    before = kinds.project(mac, [{"mac": "00:00:5e:00:53:01", "vlan_id": 1}, {"mac": "00:00:5e:00:53:02",
                                                                              "vlan_id": 1}])
    after = [{**row, "mac": "[REDACTED]"} for row in before]
    assert kinds.redacted_keys(mac, before, after) and not kinds.redacted_keys(mac, before, before)


def test_set_valued_and_repeated_keys_are_compared_as_a_whole():
    route = kinds.KINDS["route4"]
    rows = kinds.project(route, [
        {"prefix": "0.0.0.0/0", "next_hop": "192.0.2.1", "interface": "a", "vrf": None},
        {"prefix": "0.0.0.0/0", "next_hop": "192.0.2.2", "interface": "b", "vrf": None}])
    keyed = kinds.keyed(route, rows)
    assert kinds.comparable(route, keyed[("default", "0.0.0.0/0")]) == [["192.0.2.1", "a"], ["192.0.2.2", "b"]]
    neighbor = kinds.KINDS["arp4"]
    rows = kinds.project(neighbor, [{"ip": "192.0.2.9", "mac": "00:00:5e:00:53:01", "interface": "a", "vrf": "red"},
                                    {"ip": "192.0.2.9", "mac": "00:00:5e:00:53:02", "interface": "b", "vrf": "red"},
                                    {"ip": "192.0.2.9", "mac": "00:00:5e:00:53:01", "interface": "a", "vrf": None}])
    keyed = kinds.keyed(neighbor, rows)
    # The same address in two VRFs are two keys; one key with two answers keeps both variants.
    assert set(keyed) == {("red", "192.0.2.9"), ("default", "192.0.2.9")}
    assert len(kinds.comparable(neighbor, keyed[("red", "192.0.2.9")])) == 2


def test_an_unmeasured_compared_value_is_never_a_complete_snapshot():
    """H2-r2 finding 3 (RED: ok): interface keyed by name with coverage.complete false and oper_status missing."""
    interface, lldp = kinds.KINDS["interface"], kinds.KINDS["lldp"]
    result = {"status": "ok", "coverage": {"complete": False, "missing_fields": ["oper_status"]}}
    rows = kinds.project(interface, [{"name": "1", "admin_status": "up", "oper_status": None}])
    assert kinds.incomplete(interface, result, rows) == "incomplete"
    for field in ("admin_status", "speed", "duplex", "mtu"):
        assert kinds.incomplete(interface, {**result, "coverage": {"complete": False, "missing_fields": [field]}},
                                rows) == "incomplete", field
    # Every compared value of a kind counts, also the optional-looking ones of LLDP ...
    assert kinds.incomplete(lldp, {"status": "ok", "coverage": {"complete": False,
                                                                "missing_fields": ["management_ip"]}},
                            []) == "incomplete"
    # ... unless the source never prints it (FortiLink neighbors-summary has no management address column).
    fortilink = {"status": "ok", "profile": "fortinet", "sources": [{"query": "managed_switch_lldp"}],
                 "coverage": {"complete": False, "missing_fields": ["management_ip"]}}
    assert kinds.incomplete(lldp, fortilink, []) is None
    assert kinds.incomplete(lldp, {**fortilink, "coverage": {"complete": False, "missing_fields": [
        "management_ip", "neighbor_port"]}}, []) == "incomplete"
    assert kinds.incomplete(lldp, {**fortilink, "sources": [{"query": "lldp_neighbors_detail"}]},
                            []) == "incomplete"
    assert set(kinds.compared(interface)) == {"name", "admin_status", "oper_status", "speed", "duplex", "mtu"}


@pytest.mark.parametrize("name", ["route4", "route6"])
def test_route_state_does_not_change_shared_route_kinds(name):
    kind = kinds.KINDS[name]
    assert kind.multi == ("next_hop", "interface")
    prefix = "0.0.0.0/0" if name == "route4" else "::/0"
    rows = kinds.project(kind, [dict(prefix=prefix, interface="eth0", metric=m, linkdown=True, dead=False)
                                for m in (None, 0)])
    assert rows == [dict(prefix=prefix, scope="default", next_hop=None, interface="eth0")] * 2
    assert kinds.comparable(kind, kinds.keyed(kind, rows)[("default", prefix)]) == [[None, "eth0"]]


def test_linux_route4_projection_distinguishes_paths_with_the_same_gateway():
    kind = kinds.for_platform("route4", "linux")
    assert kinds.for_platform("route6", "linux") is kinds.KINDS["route6"]
    assert kinds.for_platform("route4", "fortiadc") is kinds.KINDS["route4"]
    rows = kinds.project(kind, [dict(prefix="0.0.0.0/0", interface="eth0", metric=m, linkdown=False, dead=False)
                                for m in (None, 0, 0)])
    entry = kinds.keyed(kind, rows)[("default", "0.0.0.0/0")]
    assert kinds.comparable(kind, entry) == [[None, "eth0", 0, False, False], [None, "eth0", None, False, False]]


@pytest.mark.parametrize("platform", [
    "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "exos", "fabric_engine",
    "juniper_junos", "juniper_junos_els", "fortinet",
])
@pytest.mark.parametrize(("name", "prefix"), [("route4", "0.0.0.0/0"), ("route6", "::/0")])
def test_route_projection_has_uniform_paths_only_in_history(platform, name, prefix):
    kind = kinds.for_platform(name, platform)
    assert kinds.for_platform("interface", platform) is kinds.KINDS["interface"]
    record = dict(prefix=prefix, interface="a", vdom="root")
    measured = dict(record, vrf="blue", preference=0, metric=0, best=False)
    if platform.startswith("juniper_"):
        measured["selected"] = False
    rows = kinds.project(kind, [record, measured])
    assert rows == [
        dict(scope="blue", prefix=prefix, interface="a", next_hop=None, preference=0, metric=0, best=False,
             selected=measured.get("selected")),
        dict(scope="root", prefix=prefix, interface="a", next_hop=None, preference=None, metric=None, best=None,
             selected=None),
    ]
    assert type(rows[0]["metric"]) is type(rows[0]["preference"]) is int and rows[0]["best"] is False
    assert rows[0]["selected"] is measured.get("selected")
    assert "metric" not in record and kinds.incomplete(kind, {"status": "ok"}, rows) is None
    missing = {"coverage": {"complete": False, "missing_fields": ["metric"]}}
    assert kinds.incomplete(kind, missing, rows) == "incomplete"
