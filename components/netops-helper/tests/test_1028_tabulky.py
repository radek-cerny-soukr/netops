"""Switch Engine and Fortinet table parsers, Extreme and Linux table hooks: the plugin holds the rule, the role asks it."""

import ast
from pathlib import Path

import pytest

from netops_core import registry
from netops_core.api import Family
from netops_helper import tables, tables_families
from netops_helper.normalization import normalize_mac

SOURCE = Path(tables.__file__).resolve().parent
MAC = "00:00:5e:00:53:01"
MOVED = {
    (Family.EXTREME, "read.tables_exos"): (
        "EXOS_ROUTING_QUERIES", "exos_routing_query", "EXOS_PORT_STATE", "EXOS_ORIGIN", "exos_lldp", "exos_lacp",
        "exos_sharing", "exos", "exos_routes", "_EXOS_LEGEND", "EXOS_HEADINGS", "neighbor_interface"),
    (Family.FORTINET, "read.tables_fortinet"): (
        "fortinet", "_fortiadc_ipv6_neighbors", "bgp_neighbor_total", "BGP_STYLES"),
    (Family.EXTREME, "read.tables_hooks_extreme"): (
        "claim", "vr_applies", "address_family_served", "lease_request", "port_tables", "scoped_query",
        "routing_query", "vr_query", "parse_state", "late_answer", "parser_for", "rows_fixup", "scope_checks",
        "optional", "result_early"),
    (Family.LINUX, "read.tables_hooks_linux"): ("table_request", "interface_namer", "query_override"),
}
GONE = ("EXOS_PORT_STATE", "EXOS_ORIGIN", "exos_lacp", "exos_sharing", "exos_routes", "_EXOS_LEGEND", "exos_lldp",
        "_fortiadc_ipv6_neighbors")
LINKS = ("exos_routing_query", "exos", "fortinet")


def tree(module):
    return ast.parse((SOURCE / module).read_text(encoding="utf-8"))


def texts(node):
    return {item.value for item in ast.walk(node) if isinstance(item, ast.Constant) and isinstance(item.value, str)}


def function(name):
    found = [node for node in tree("tables.py").body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(found) == 1
    return found[0]


@pytest.mark.parametrize(("layer", "name"), [(layer, name) for layer, names in MOVED.items() for name in names])
def test_the_plugin_holds_the_rule(layer, name):
    assert hasattr(registry.layer(*layer), name)


@pytest.mark.parametrize("name", GONE)
def test_the_role_no_longer_has_the_symbol(name):
    assert not hasattr(tables, name)


@pytest.mark.parametrize("name", LINKS)
def test_a_name_kept_in_the_role_only_calls_the_plugin(name):
    body = function(name).body
    assert len(body) == 1 and isinstance(body[0], ast.Return)


def test_the_kept_constants_are_those_of_the_plugin():
    plugin = registry.layer(Family.EXTREME, "read.tables_exos")
    assert tables.EXOS_HEADINGS is plugin.EXOS_HEADINGS
    assert tables.EXOS_ROUTING_QUERIES is plugin.EXOS_ROUTING_QUERIES


def test_the_shared_steps_name_no_moved_platform():
    moved = {"exos", "fabric_engine", "linux", "fortinet"}
    adapter = next(node for node in tree("tables_families.py").body if isinstance(node, ast.ClassDef))
    assert adapter.name == tables_families.OtherFamilies.__name__
    for node in (adapter, function("neighbor_line"), function("bgp_peers")):
        assert not texts(node) & moved


@pytest.mark.parametrize(("arguments", "expected"), [
    (dict(profile="exos", table="mac_entry", mac=MAC), ("mac_address", {"mac": MAC}, {"mac": MAC})),
    (dict(profile="exos", table="mac_entry", vlan_id="5"), ("mac_vlan", {"vlan_id": "5"}, {"vlan_id": 5})),
    (dict(profile="exos", table="neighbor_l3", vlan_id="5"), ("arp_vlan", {"vlan_id": "5"}, {"vlan_id": 5})),
    (dict(profile="exos", table="neighbor_l3", vr="VR-Mgmt"), ("arp_table_vr", {"vr": "VR-Mgmt"}, {})),
    (dict(profile="exos", table="ospf_neighbor", address_family="ipv6"), ("ospfv3_neighbors", {}, {})),
    (dict(profile="exos", table="bgp_peer"), ("bgp_summary", {}, {})),
    (dict(profile="exos", table="poe_budget"), ("inline_power", {}, {})),
    (dict(profile="exos", table="poe_port", interface="1:2"), ("inline_power_port", {"interface": "1:2"}, {})),
    (dict(profile="exos", table="dhcp_binding", interface="users", ip="192.0.2.4"),
     ("dhcp_server", {"vlan": "users"}, {"ip": "192.0.2.4"})),
    (dict(profile="linux", table="interface", interface="eth0"), ("interface_link", {"interface": "eth0"}, {})),
])
def test_requests(arguments, expected):
    assert tables.request(**arguments) == expected


def test_the_enrolled_linux_link_read_replaces_the_brief_one():
    name = tables.services().linux_tables.LINK_JSON
    assert tables.request("linux", "interface", enabled_queries=frozenset({name}))[0] == name
    assert tables.request("linux", "interface", enabled_queries=frozenset())[0] != name


@pytest.mark.parametrize(("arguments", "message"), [
    (dict(profile="exos", table="bgp_peer", address_family="ipv6"), "address_family must be ipv4 or ipv6"),
    (dict(profile="exos", table="mac_entry", vr="VR-Default"), "vr only selects Switch Engine"),
    (dict(profile="exos", table="dhcp_binding", vlan_id="5"), "enrolled local VLAN names"),
    (dict(profile="linux", table="dhcp_binding"), "dhcp_binding requires a local IOS"),
    (dict(profile="exos", table="poe_budget", interface="1"), "does not apply to the switch power budget"),
    (dict(profile="exos", table="poe_port"), "interface is required for this Switch Engine port table"),
    (dict(profile="linux", table="interface", interface="eth0", vlan_id="5"), "filter does not apply"),
])
def test_refused_requests(arguments, message):
    with pytest.raises(ValueError, match=message):
        tables.request(**arguments)


def test_a_route_row_takes_the_requested_virtual_router():
    text = "#s   Default Route      192.0.2.1       1    UG---S-um--f- users        0d:1h:2m:3s\n"
    result = tables.parse("exos", "route", "route_table_vr", text, command="show iproute vr VR-Mgmt")
    assert [(row["prefix"], row["next_hop"], row["vrf"]) for row in result["records"]] == [
        ("0.0.0.0/0", "192.0.2.1", "VR-Mgmt")]


@pytest.mark.parametrize(("rc", "status"), [(250, "empty"), (0, "unparsed")])
def test_only_the_measured_blank_ospf_answer_is_empty(rc, status):
    result = tables.parse("exos", "ospf_neighbor", "ospf_neighbors", "\n", rc=rc, status="empty")
    assert result["status"] == status
    assert result.get("reason") == (None if status == "empty" else "source_limit")


def test_neighbor_rows_keep_their_layouts():
    line = f"192.0.2.4 0 {MAC} port1"
    expected = tables.record("neighbor_l3", ip="192.0.2.4", mac=normalize_mac(MAC), interface="port1")
    assert tables.neighbor_line(line, "exos") == tables.neighbor_line(line, "fortinet") == expected


def test_the_fortios_summary_lines_belong_to_fortios():
    text = ("VRF 0 BGP router identifier 192.0.2.1, local AS number 65001\n"
            "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd\n"
            "192.0.2.2 4 65002 10 11 1 0 0 00:10:00 7\n"
            "Total number of neighbors 1\n")
    rows, unknown = tables.bgp_peers(text, "fortinet")
    assert unknown == []
    assert [(row["neighbor"], row["state"], row["prefixes"], row["vrf"]) for row in rows] == [
        ("192.0.2.2", "Established", 7, "default")]
    # The common "local AS number" heading covers line 1; only the closing count is FortiOS alone.
    cisco = registry.layer(Family.CISCO, "read.tables")
    assert [item["line"] for item in cisco.tables__bgp_peers(text, "ios")[1]] == [4]


def test_the_fortiadc_neighbor_table():
    text = f"Address Age(min) Hardware Addr Interface\nfe80::1%port1 3 {MAC} port1\n"
    rows, unknown = tables.QUERY_PARSERS["fortiadc", "neighbor_l3", "ipv6_neighbors"]("neighbor_l3", text)
    assert unknown == []
    assert [(row["ip"], row["interface"], row["age_minutes"]) for row in rows] == [("fe80::1", "port1", 3)]
