"""triage_routing of Fabric Engine through HelperBridge, proxy and engine on recorded replies; only the ACLI session is replaced.

Real as recorded: `routing_a` and `routing_b` (one OSPF and one eBGP neighbor), `routing_isis` (one IS-IS route),
`routing_empty_a` and the two hardware switches without IPv4 routing. Identity and software come from `node_a` of the
same virtual switch. The boot flags are refused as to every read-only account. Every test with `derived` in its name or comment changes a recorded reply."""

import json

import pytest

from netops_core import session
from netops_core.plugins.xt.identity import fabric_engine_ssh
from test_exos_triage_routing import ask, reasons, rules  # noqa: F401
from test_fabric_engine_public import CATALOG, FIXTURES, PLATFORM, TRIAGE, VM
from test_fabric_engine_triage_health import HW_4220, HW_5320, NODE_A, VERIFIED, Sessions

A, B, EMPTY, FABRIC = (f"triage_9.3.1/routing_{name}" for name in ("a", "b", "empty_a", "isis"))
RECORDS = {**TRIAGE, **{name: json.loads((FIXTURES / name / "index.json").read_text()) for name in (A, B, EMPTY, FABRIC)}}
# The switch with the IS-IS route had no OSPF or BGP neighbor.
RECORDS[FABRIC] = {**RECORDS[EMPTY], **RECORDS[FABRIC]}
READS = ("route_table", "ip_interfaces", "arp", "ospf_neighbors", "bgp_summary")
QUERIES = ("version", *READS)
COMMANDS = {query: CATALOG.QUERIES[query].command for query in (*QUERIES, "software")}
OSPF, BGP, UNKNOWN = "203.0.113.2", "198.51.100.9", "192.0.2.200"
REFUSED = "% Invalid input detected at '^' marker.\n"


def replies(node, **changed):
    identity = node if node in TRIAGE else NODE_A
    found = {query: RECORDS[node][query]["text"] for query in READS}
    found.update({query: RECORDS[identity][query]["text"] for query in ("version", "software")})
    found["boot_flags"] = VM["boot_flags_readonly"]["text"]
    for query, change in changed.items():
        if isinstance(change, tuple):
            assert change[0] in found[query], (query, change)
            change = found[query].replace(*change, 1)
        found[query] = change
    return {CATALOG.QUERIES[query].command: text for query, text in found.items()}


@pytest.fixture
def triage(ask, monkeypatch):  # noqa: F811
    def run(node, address, *, queries=QUERIES, addresses=None, arguments=None, **changed):
        wire = Sessions(output=replies(node, **changed))
        monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
        return ask(PLATFORM, address, queries, addresses, **(arguments or {})), wire

    return run


def cut(text):
    return fabric_engine_ssh.Result(2, text.encode(), "", "t0", "t1", complete=False)


def test_a_connected_network_is_read_in_one_session(triage):
    result, wire = triage(A, "198.51.100.6")
    assert wire.opened == 1 and wire.commands == [*VERIFIED, *(COMMANDS[query] for query in READS)]
    assert result["ok"] and result["missing"] == [] and result["findings"] == [] and result["hypotheses"] == []
    assert result["verdict"] == "no_fault_in_checked_data" and result["unavailable"] == []
    assert result["table"] == "GlobalRouter" and result["platform"] == "fabric_engine"
    assert result["identity"]["model"] and result["firmware_support"]
    assert result["checked"] == list(QUERIES) and set(result["sources"]) == set(READS)
    chain = result["chain"]
    assert chain["routes"] == [{"prefix": "198.51.100.4/30", "next_hop": None, "interface": "3929",
                                "protocol": "connected", "metric": 1, "preference": 0}]
    assert chain["interfaces"] == [{"interface": "Vlan3929", "ip": "198.51.100.5", "prefix_length": 30,
                                    "admin_status": "up", "oper_status": "up"}]
    assert "GlobalRouter" in result["vantage"]["sees"]
    assert "security mode" in result["vantage"]["does_not_see"] and len(result["warnings"]) == 1


@pytest.mark.parametrize("node, address, protocol, prefix, hop", [
    (A, OSPF, "ospf", "203.0.113.2/32", "192.0.2.2"), (A, BGP, "bgp", "198.51.100.8/30", "192.0.2.2"),
    (B, "203.0.113.1", "ospf", "203.0.113.1/32", "192.0.2.1"), (B, "198.51.100.5", "bgp", "198.51.100.4/30", "192.0.2.1"),
])
def test_a_learned_route_with_its_next_hop_and_neighbor(triage, node, address, protocol, prefix, hop):
    result, _ = triage(node, address)
    [route] = result["chain"]["routes"]
    assert (route["prefix"], route["protocol"], route["next_hop"]) == (prefix, protocol, hop)
    assert result["chain"]["gateways"] == [{"next_hop": hop, "interface": "Vlan3928", "arp": "complete"}]
    assert result["chain"]["interfaces"][0]["interface"] == "Vlan3928"
    assert result["chain"]["ospf_neighbors"][0]["state"] == "Full"
    assert result["chain"]["bgp_summary"][0]["state"] == "Established"
    assert result["missing"] == [] and result["findings"] == [] and result["unavailable"] == []
    assert result["verdict"] == "no_fault_in_checked_data"


def test_the_loopback_of_the_switch_itself(triage):
    result, _ = triage(A, "203.0.113.1")
    assert result["chain"]["interfaces"][0]["interface"] == "Clip1" and result["findings"] == []


@pytest.mark.parametrize("node", [A, EMPTY, HW_4220, HW_5320])
def test_no_route_in_a_complete_table(triage, node):
    result, _ = triage(node, UNKNOWN)
    assert rules(result) == ["no_active_route"] and result["missing"] == []
    assert result["findings"][0]["fact"] == {"address": UNKNOWN} and result["chain"]["routes"] == []
    assert result["verdict"] == "fault_found"


@pytest.mark.parametrize("node", [EMPTY, HW_4220])
def test_a_switch_without_a_routing_protocol(triage, node):
    result, _ = triage(node, UNKNOWN)
    assert result["chain"]["ospf_neighbors"] == [] == result["chain"]["bgp_summary"]
    assert result["unavailable"] == [] and result["missing"] == []


ROW = "0.0.0.0         0.0.0.0         {:<15} {:<16} 1      {:<8} STAT 0   {:<6} 5  \n"
FIRST = "192.0.2.0       255.255.255.252 "


def with_routes(node, *rows):
    """Derived: static default routes in the recorded layout, with the printed counts to match."""
    text, count = RECORDS[node]["route_table"]["text"], 5 + len(rows)
    assert FIRST in text and "5 out of 5 Total" in text
    return text.replace(FIRST, "".join(rows) + FIRST, 1).replace("5 out of 5 Total", f"{count} out of {count} Total")


def test_a_derived_default_route_serves_only_what_no_longer_prefix_covers(triage):
    table = with_routes(A, ROW.format("192.0.2.2", "GlobalRouter", "3928", "IB"))
    result, _ = triage(A, UNKNOWN, route_table=table)
    assert result["chain"]["routes"] == [{"prefix": "0.0.0.0/0", "next_hop": "192.0.2.2", "interface": "3928",
                                          "protocol": "static", "metric": 1, "preference": 5}]
    assert result["findings"] == [] and result["missing"] == []
    assert triage(A, OSPF, route_table=table)[0]["chain"]["routes"][0]["protocol"] == "ospf"


@pytest.mark.parametrize("place, field", [("{:<7}3928     OSPF 0   IB     20 ", "metric"),
                                          ("20     3928     OSPF {:<4}IB     20 ", None),
                                          ("20     3928     OSPF 0   IB     {:<3}", "preference")])
def test_a_number_of_a_route_is_read_with_any_count_of_digits(triage, place, field):
    """Derived: the recorded OSPF route with one number replaced in the measured layout of its cell."""
    recorded = "20     3928     OSPF 0   IB     20 "
    for number in (0, 7, 42, 100):
        result, _ = triage(A, OSPF, route_table=(recorded, place.format(number)))
        [route] = result["chain"]["routes"]
        assert result["missing"] == [] and result["findings"] == [], number
        assert (route["metric"], route["preference"]) == (
            number if field == "metric" else 20, number if field == "preference" else 20)


def test_all_derived_equal_routes_are_returned_and_the_alternative_is_not(triage):
    result, _ = triage(A, UNKNOWN, route_table=with_routes(
        A, ROW.format("192.0.2.2", "GlobalRouter", "3928", "IBE"), ROW.format("198.51.100.6", "GlobalRouter", "3929", "IBE"),
        ROW.format("192.0.2.1", "GlobalRouter", "3928", "IA")))
    chain = result["chain"]
    assert [route["next_hop"] for route in chain["routes"]] == ["192.0.2.2", "198.51.100.6"]
    assert [route["next_hop"] for route in chain["inactive_routes"]] == ["192.0.2.1"]
    assert [item["arp"] for item in chain["gateways"]] == ["complete", "absent"]
    [hypothesis] = result["hypotheses"]
    assert hypothesis["id"] == "H-NEXTHOP-NO-ARP" and "198.51.100.6" in hypothesis["text"]
    assert result["findings"] == [] and result["verdict"] == "no_fault_in_checked_data"


@pytest.mark.parametrize("hop, router, kind, found, missing", [
    ("255.255.255.255", "-", "IB", ["discarding_route"], {}),
    ("192.0.2.2", "GlobalRouter", "IBU", ["no_active_route"], {}),
    ("192.0.2.2", "red", "IBV", [], {"egress_interface": "not_resolved"}),
])
def test_a_derived_route_that_the_global_router_does_not_forward_itself(triage, hop, router, kind, found, missing):
    result, _ = triage(A, UNKNOWN, route_table=with_routes(A, ROW.format(hop, router, "0", kind)))
    assert rules(result) == found and reasons(result) == missing
    assert result["verdict"] == ("incomplete" if missing else "fault_found")


@pytest.mark.parametrize("state, found, verdict", [
    ("up  ", [], "no_fault_in_checked_data"), ("down", ["interface_down"], "fault_found")])
def test_a_derived_recursive_route_has_the_interface_of_its_vlan(triage, state, found, verdict):
    # The next hop is in no connected network; the route table names the interface by its VLAN only.
    result, _ = triage(A, UNKNOWN, route_table=with_routes(A, ROW.format("192.0.2.250", "GlobalRouter", "3929", "IB")),
                       ip_interfaces=("255.255.255.252  enable     up       3929", f"255.255.255.252  enable     {state}     3929"))
    assert [item["interface"] for item in result["chain"]["interfaces"]] == ["Vlan3929"]
    assert rules(result) == found and result["missing"] == [] and result["verdict"] == verdict
    assert result["chain"]["gateways"] == [{"next_hop": "192.0.2.250", "interface": "Vlan3929", "arp": "unknown"}]
    assert result["unavailable"] == ["next_hop_arp"]


def test_an_isis_route_through_a_backbone_vlan_without_an_ip_interface(triage):
    # IP Shortcuts: the next hop is the system name of the other switch and the interface is the B-VLAN.
    result, _ = triage(FABRIC, "203.0.113.2")
    assert result["chain"]["routes"] == [{"prefix": "203.0.113.2/32", "next_hop": "switch-b", "interface": "4051",
                                          "protocol": "isis", "metric": 1000, "preference": 7}]
    assert result["missing"] == [] and result["unavailable"] == ["egress_interface", "next_hop_arp"]
    assert result["chain"]["gateways"] == [{"next_hop": "switch-b", "interface": None, "arp": "unknown"}]
    assert result["chain"]["interfaces"] == [] == result["findings"] == result["hypotheses"]
    assert result["verdict"] == "no_fault_in_checked_data"


# Derived: rows in the layout of the recorded IS-IS route with another next hop, router or interface.
ISIS = "192.0.2.128     255.255.255.128 {:<20} {:<16} 10     {:<8} ISIS 0   {:<6} 7  \n"


@pytest.mark.parametrize("state, found, verdict", [
    ("up  ", [], "no_fault_in_checked_data"), ("down", ["interface_down"], "fault_found")])
def test_a_derived_isis_route_through_an_interface_in_the_list_is_checked(triage, state, found, verdict):
    result, _ = triage(A, UNKNOWN, route_table=with_routes(A, ISIS.format("BEB-2", "GlobalRouter", "3929", "IBS")),
                       ip_interfaces=("255.255.255.252  enable     up       3929", f"255.255.255.252  enable     {state}     3929"))
    assert [item["interface"] for item in result["chain"]["interfaces"]] == ["Vlan3929"]
    assert rules(result) == found and result["missing"] == [] and result["verdict"] == verdict
    assert result["unavailable"] == ["next_hop_arp"]


@pytest.mark.parametrize("row", [
    ISIS.format("BEB-2", "red", "4051", "IBSV"),  # through another VRF
    ISIS.format("192.0.2.250", "GlobalRouter", "4051", "IB"),  # an address as the next hop
    ROW.format("192.0.2.250", "GlobalRouter", "4051", "IB"),  # not from IS-IS
])
def test_a_derived_route_whose_interface_is_not_known_leaves_the_path_open(triage, row):
    result, _ = triage(A, UNKNOWN, route_table=with_routes(A, row))
    assert reasons(result) == {"egress_interface": "not_resolved"} and result["verdict"] == "incomplete"
    assert "egress_interface" not in result["unavailable"] and result["findings"] == []


def test_an_isis_route_without_the_interface_list_is_not_healthy(triage):
    result, _ = triage(FABRIC, "203.0.113.2", ip_interfaces=REFUSED)
    assert reasons(result) == {"ip_interfaces": "unsupported"} and result["verdict"] == "incomplete"


def test_a_next_hop_without_an_arp_entry(triage):
    # Derived: the recorded table without the row of the next hop.
    text = RECORDS[A]["arp"]["text"]
    [row] = [line + "\n" for line in text.splitlines() if line.startswith("192.0.2.2 ")]
    result, _ = triage(A, OSPF, arp=text.replace(row, "").replace("6 out of 9", "5 out of 8"))
    assert result["chain"]["gateways"][0]["arp"] == "absent" and [
        item["id"] for item in result["hypotheses"]] == ["H-NEXTHOP-NO-ARP"]
    assert result["findings"] == [] and result["verdict"] == "no_fault_in_checked_data"


@pytest.mark.parametrize("query, change, rule", [
    ("ip_interfaces", ("255.255.255.252  enable     up       3928", "255.255.255.252  enable     down     3928"),
     "interface_down"),
    ("ospf_neighbors", ("1       Full ", "1       Init "), "ospf_adjacency_incomplete"),
])
def test_a_derived_fault_on_the_path_of_an_ospf_route(triage, query, change, rule):
    result, _ = triage(A, OSPF, **{query: change})
    assert rules(result) == [rule] and result["missing"] == [] and result["verdict"] == "fault_found"
    assert query in [item["query"] for item in result["findings"][0]["sources"]]


def test_a_derived_bgp_neighbor_that_is_down_matters_only_for_its_route(triage):
    change = ("Established", "Active     ")
    assert rules(triage(A, BGP, bgp_summary=change)[0]) == ["bgp_peer_down"]
    assert rules(triage(A, OSPF, bgp_summary=change)[0]) == []


@pytest.mark.parametrize("query", READS)
def test_a_cut_table_gives_neither_a_missing_route_nor_a_healthy_verdict(triage, query):
    text = RECORDS[A][query]["text"]
    end = {"route_table": "203.0.113.1 ", "ip_interfaces": "Vlan3929", "arp": "203.0.113.1 ",
           "ospf_neighbors": "Total ospf", "bgp_summary": "Total bgp"}[query]
    for reply in (cut(text[:text.index(end)]), text[:text.index(end)]):
        result, wire = triage(A, OSPF, **{query: reply})
        assert reasons(result) == {query: "unparsed"} and result["verdict"] == "incomplete"
        assert result["findings"] == [] == result["hypotheses"] and wire.opened == 1
        assert (result["chain"]["routes"] is None) is (query == "route_table")


def test_an_unfinished_reply_with_all_its_rows_is_not_complete(triage):
    for query in ("route_table", "ip_interfaces", "ospf_neighbors", "bgp_summary"):
        result, _ = triage(A, UNKNOWN, **{query: cut(RECORDS[A][query]["text"])})
        assert reasons(result) == {query: "unparsed"} and result["verdict"] == "incomplete", query
    # Also when the reply counts "6 out of 9" and has all six rows.
    for node, address in ((HW_4220, UNKNOWN), (A, OSPF)):
        result, _ = triage(node, address, arp=cut(RECORDS[node]["arp"]["text"]))
        assert reasons(result) == {"arp": "unparsed"} and result["verdict"] == "incomplete"
        assert result["hypotheses"] == [] and all(item["arp"] == "unknown" for item in result["chain"]["gateways"])


@pytest.mark.parametrize("query, change", [
    ("route_table", ("OSPF 0   IB     20", "OSPF 0   ?? 20")), ("ip_interfaces", ("--    false", "?     false")),
    ("arp", ("DYNAMIC 2159", "DYNAMIC ?")), ("arp", ("6 out of 9", "7 out of 9")),
])
def test_a_derived_unknown_row_or_count_is_not_skipped(triage, query, change):
    result, _ = triage(A, OSPF, **{query: change})
    assert reasons(result) == {query: "unparsed"} and result["verdict"] == "incomplete"


def test_a_refused_protocol_command_matters_only_for_a_route_of_that_protocol(triage):
    result, _ = triage(A, BGP, ospf_neighbors=REFUSED)
    assert result["unavailable"] == ["ospf_neighbors"] and result["missing"] == []
    assert result["verdict"] == "no_fault_in_checked_data"
    result, _ = triage(A, OSPF, ospf_neighbors=REFUSED)
    assert reasons(result) == {"ospf_neighbors": "unsupported"} and result["verdict"] == "incomplete"


@pytest.mark.parametrize("query", READS[:3])
def test_a_refused_table_does_not_stop_the_others(triage, query):
    result, wire = triage(A, OSPF, **{query: REFUSED})
    assert reasons(result) == {query: "unsupported"} and result["verdict"] == "incomplete"
    assert result["findings"] == [] and wire.commands[-1] == COMMANDS["bgp_summary"]


def test_a_lost_session_leaves_the_rest_unread(triage):
    result, wire = triage(A, OSPF, arp=session.SessionError("withheld transport text", code="disconnected"))
    assert wire.opened == 1 and wire.commands[-1] == COMMANDS["arp"]
    assert reasons(result) == dict.fromkeys(READS[2:], "transport_error")
    assert result["failed_step"] == "arp" and result["verdict"] == "incomplete" and "withheld" not in repr(result)
    assert result["chain"]["routes"][0]["prefix"] == "203.0.113.2/32" and result["findings"] == []


def test_a_query_that_the_target_does_not_enable_is_not_sent(triage):
    result, wire = triage(A, OSPF, queries=("version", "route_table"))
    assert wire.commands == [*VERIFIED, COMMANDS["route_table"]]
    assert reasons(result) == dict.fromkeys(READS[1:], "permission_denied") and result["findings"] == []


def test_an_account_of_another_role_reads_nothing_more(triage):
    result, wire = triage(A, OSPF, boot_flags="flags enhancedsecure-mode jitc\n")
    assert wire.commands == VERIFIED and result["chain"]["routes"] is None and result["findings"] == []
    assert reasons(result) == dict.fromkeys(("account", *READS), "unsupported") and result["verdict"] == "incomplete"


@pytest.mark.parametrize("arguments, addresses, queries, field", [
    ({}, ("192.0.2.130",), QUERIES, "addresses"), ({}, None, ("version",), "enabled_queries"),
    ({"vrf": "red"}, None, QUERIES, "apply to Cisco triage_routing"),
    ({"sla_id": 1}, None, QUERIES, "apply to Cisco triage_routing"),
])
def test_the_proxy_refuses_before_any_login(triage, arguments, addresses, queries, field):
    result, wire = triage(A, OSPF, addresses=addresses, queries=queries, arguments=arguments)
    assert wire.opened == 0 and field in json.dumps(result)


def test_a_session_lost_at_the_logout_is_only_a_warning(triage, monkeypatch):
    whole, _ = triage(A, OSPF)

    def lost(self, *_):
        raise session.SessionError("withheld transport text", code="disconnected")

    monkeypatch.setattr(Sessions, "__exit__", lost)
    result, _ = triage(A, OSPF)
    assert result.pop("warnings") == [*whole.pop("warnings"), "logout_source_transport_error"]
    for item in (result, whole):
        item.pop("captured_at", None)
        for source in item["sources"].values():
            del source["captured_at"]
    assert result == whole
