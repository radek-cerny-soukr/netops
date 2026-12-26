"""triage_routing of Switch Engine through HelperBridge, proxy and engine on recorded replies; only the SSH client is replaced.

Real as recorded: `routing_a` and `routing_b` (one OSPF and one eBGP neighbor), `routing_empty_a` (no protocol), the X440
with a default route (blank OSPF reply with exit status 250) and the X435, which refuses the OSPF and BGP commands with
exit status 254. Every test with `derived` in its name or comment changes one value or row of such a reply."""

import asyncio
import json
from pathlib import Path
import re

import pytest

from netops import worker
from netops_core import ssh
from netops_helper import engine, plugin_host, proxy, server
from netops_helper.query_catalog import READ_QUERIES
from test_fabric_engine_public import HOST_KEY, PIN
from test_proxy_contracts import _device, _egress, _inventory, _write

REAL = Path(__file__).parent / "fixtures" / "real"
VM = REAL / "exos" / "triage_33.6.1.14"
A, B, EMPTY = VM / "routing_a", VM / "routing_b", VM / "routing_empty_a"
X440 = REAL / "exos" / "triage_33.7.1.6" / "hw_x440g2"
X435 = REAL / "switch_routing_exos_20261117" / "x435"
READS = ("route_table", "ipconfig", "arp_table", "ospf_neighbors", "bgp_summary")
QUERIES = ("version", *READS)
COMMANDS = {query: READ_QUERIES["exos"][query].command for query in QUERIES}
NO_ROUTE = "203.0.113.9"


@pytest.fixture
def ask(tmp_path, monkeypatch):
    """`call(platform, address, ...)`: the MCP tool of the Helper for one enrolled switch."""
    private = tmp_path / "helper"
    private.mkdir()
    _write(private / "vault.json", {"version": 2, "credentials": {
        "device-a-account": {"kind": "password", "login": "observer", "value": "fixture-password"}}}, 0o600)
    monkeypatch.setattr(worker, "STATE", tmp_path)
    monkeypatch.setattr(proxy, "INVENTORY", tmp_path / "inventory.json")
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    bridge = worker.HelperBridge()

    def call(platform, address, queries, addresses=None, **arguments):
        section = {
            "account_role": "read-only", "ssh_platform": platform, "device_types": ["switch"],
            "enabled_queries": list(queries), "read_inventory": {"addresses": list(addresses or (address,))},
            "egress": {**_egress(), "tcp_ports": [22]}, "rate_limit": {"requests": 60, "window_seconds": 60}}
        device = _device(section, platform)
        device.update(host_key_fingerprint=PIN, host_key=HOST_KEY)
        _write(tmp_path / "inventory.json", _inventory(device))
        result = asyncio.run(bridge.call(server.mcp, "triage_routing", {"target": "device-a", "address": address, **arguments}))
        return result.get("structuredContent", result)

    return call


class Client:
    """The SSH client: `sessions` are the connections it was given, `commands` the exec requests."""

    def __init__(self, replies):
        self.replies, self.commands, self.sessions = replies, [], []

    def __call__(self, host, port, login, credential, host_key_line, command, *, session=None, **options):
        self.commands.append(command)
        if session is None or session not in self.sessions:
            self.sessions.append(session)
        reply = self.replies[command]
        if isinstance(reply, Exception):
            raise reply
        rc, text = reply
        return ssh.Result(rc, text.encode(), "", "t0", "t1")


def recorded(node, query):
    if node == X435:
        name = {"route_table": "routes", "arp_table": "arp", "ospf_neighbors": "ospf", "bgp_summary": "bgp"}.get(query, query)
        return (json.loads((X435.parent / "capture-manifest.json").read_text())["x435"][name]["rc"],
                (X435 / f"{name}.out").read_text())
    index = json.loads((node / "index.json").read_text())
    return index[query]["rc"], (node / f"{query}.txt").read_text()


def replies(node, **changed):
    version = {A: VM / "node_a", B: VM / "node_a", EMPTY: VM / "node_a"}.get(node, node)
    found = {query: recorded(version if query == "version" else node, query) for query in QUERIES}
    for query, change in changed.items():
        if isinstance(change, tuple) and isinstance(change[0], str):
            assert change[0] in found[query][1], (query, change)
            change = found[query][0], found[query][1].replace(*change, 1)
        found[query] = change
    return {COMMANDS[query]: reply for query, reply in found.items()}


@pytest.fixture
def triage(ask, monkeypatch):
    def run(node, address, *, queries=QUERIES, addresses=None, arguments=None, **changed):
        client = Client(replies(node, **changed))
        monkeypatch.setattr(ssh, "run_command", client)
        return ask("exos", address, queries, addresses, **(arguments or {})), client

    return run


def reasons(result):
    return {item["step"]: item["reason"] for item in result["missing"]}


def rules(result):
    return [item["rule"] for item in result["findings"]]


def routes_with(node, *rows, without=()):
    """Derived: the recorded route table with other rows and the printed total to match."""
    text = recorded(node, "route_table")[1]
    for row in without:
        assert row in text
        text = text.replace(row, "")
    head, _, rest = text.partition("Duration\n")
    text = head + "Duration\n" + "".join(row + "\n" for row in rows) + rest
    return 0, re.sub(r"Total number of routes = (\d+)",
                     lambda found: f"Total number of routes = {int(found[1]) + len(rows) - len(without)}", text)


def test_a_connected_network_is_read_over_one_login(triage):
    result, client = triage(A, "198.51.100.77")
    assert len(client.sessions) == 1 and client.sessions[0] is not None
    assert client.commands == list(COMMANDS.values())
    assert result["ok"] and result["missing"] == [] and result["findings"] == [] and result["hypotheses"] == []
    assert result["verdict"] == "no_fault_in_checked_data" and result["unavailable"] == []
    assert result["table"] == "VR-Default" and result["platform"] == "exos" and result["address"] == "198.51.100.77"
    assert result["identity"]["os_version"] == "33.6.1.14" and result["firmware_support"]["status"] == "tested"
    assert result["checked"] == list(QUERIES) and set(result["sources"]) == set(READS)
    chain = result["chain"]
    assert chain["routes"] == [{"prefix": "198.51.100.0/24", "next_hop": None, "interface": "V10",
                                "protocol": "connected", "metric": 1}]
    assert chain["interfaces"] == [{"interface": "V10", "ip": "198.51.100.4", "prefix_length": 24,
                                    "admin_status": "up", "oper_status": "up"}]
    assert chain["gateways"] == [] and chain["inactive_routes"] == []
    assert "VR-Default" in result["vantage"]["sees"] and result["vantage"]["packets_sent"] is False


def test_an_ospf_route_wins_by_the_longest_prefix_and_an_absent_arp_entry_is_only_a_hypothesis(triage):
    # Recorded: the adjacency is Full and the switch has no ARP entry for the next hop yet.
    result, _ = triage(A, "192.0.2.129")
    chain = result["chain"]
    assert chain["routes"] == [{"prefix": "192.0.2.128/30", "next_hop": "192.0.2.98", "interface": "V-ROUTED",
                                "protocol": "ospf", "metric": 15}]
    assert chain["gateways"] == [{"next_hop": "192.0.2.98", "interface": "V-ROUTED", "arp": "absent"}]
    [neighbor] = chain["ospf_neighbors"]
    assert (neighbor["address"], neighbor["state"]) == ("192.0.2.98", "full")
    [hypothesis] = result["hypotheses"]
    assert hypothesis["id"] == "H-NEXTHOP-NO-ARP" and "192.0.2.98" in hypothesis["text"]
    assert [item["query"] for item in hypothesis["basis"]] == ["route_table", "arp_table"]
    assert result["findings"] == [] and result["verdict"] == "no_fault_in_checked_data"


def test_a_bgp_route_with_a_resolved_next_hop(triage):
    result, _ = triage(B, "203.0.113.9")
    chain = result["chain"]
    assert chain["routes"] == [{"prefix": "203.0.113.0/24", "next_hop": "192.0.2.33", "interface": "V-KEEP",
                                "protocol": "bgp", "metric": 1}]
    assert chain["gateways"] == [{"next_hop": "192.0.2.33", "interface": "V-KEEP", "arp": "complete"}]
    assert chain["bgp_summary"][0]["state"] == "Established"
    assert result["findings"] == [] == result["hypotheses"] and result["verdict"] == "no_fault_in_checked_data"


def test_the_route_that_the_switch_prefers_is_taken_among_equal_prefixes(triage):
    chain = triage(B, "192.0.2.66")[0]["chain"]
    assert [route["protocol"] for route in chain["routes"]] == ["connected"]
    assert [(route["prefix"], route["protocol"]) for route in chain["inactive_routes"]] == [("192.0.2.64/30", "bgp")]


def test_a_default_route_on_a_switch_without_ospf_and_bgp(triage):
    result, _ = triage(X440, NO_ROUTE)
    chain = result["chain"]
    assert chain["routes"] == [{"prefix": "0.0.0.0/0", "next_hop": "198.51.100.1", "interface": "Default",
                                "protocol": "bootp", "metric": 1}]
    assert chain["gateways"][0]["arp"] == "complete"
    assert chain["ospf_neighbors"] == [] == chain["bgp_summary"]
    assert result["missing"] == [] and result["verdict"] == "no_fault_in_checked_data"


def test_a_switch_that_does_not_have_the_protocol_commands_is_no_fault(triage):
    result, client = triage(X435, "203.0.113.200")
    assert client.replies[COMMANDS["ospf_neighbors"]][0] == client.replies[COMMANDS["bgp_summary"]][0] == 254
    assert result["chain"]["routes"][0]["prefix"] == "0.0.0.0/0"
    assert result["unavailable"] == ["ospf_neighbors", "bgp_summary"]
    assert result["missing"] == [] and result["findings"] == [] and result["verdict"] == "no_fault_in_checked_data"


@pytest.mark.parametrize("node, address, query", [
    (A, "192.0.2.129", "ospf_neighbors"), (B, "203.0.113.9", "bgp_summary")])
def test_a_refused_protocol_command_matters_for_a_route_of_that_protocol(triage, node, address, query):
    result, _ = triage(node, address, **{query: recorded(X435, query)})
    assert reasons(result) == {query: "unsupported"} and result["unavailable"] == []
    assert result["verdict"] == "incomplete"


DIRECT_V20 = "#d   203.0.113.0/24     203.0.113.4     1    U------um--f- V20        0d:0h:1m:17s\n"


def test_no_route_in_a_complete_table(triage):
    # Derived: the recorded table without its row for the network of the address.
    result, _ = triage(EMPTY, NO_ROUTE, route_table=routes_with(EMPTY, without=(DIRECT_V20,)))
    [finding] = result["findings"]
    assert finding["rule"] == "no_active_route" and finding["fact"] == {"address": NO_ROUTE}
    assert finding["sources"][0]["query"] == "route_table"
    assert result["chain"]["routes"] == [] and result["missing"] == [] and result["verdict"] == "fault_found"


def test_a_derived_route_that_is_not_in_use_does_not_reach_the_address(triage):
    result, _ = triage(EMPTY, NO_ROUTE, route_table=("#d   203.0.113.0/24 ", " d   203.0.113.0/24 "))
    assert rules(result) == ["no_active_route"]
    assert [route["prefix"] for route in result["chain"]["inactive_routes"]] == ["203.0.113.0/24"]


def test_a_multicast_only_mark_is_no_unicast_route(triage):
    result, _ = triage(EMPTY, NO_ROUTE, route_table=("#d   203.0.113.0/24 ", "@d   203.0.113.0/24 "))  # derived
    assert rules(result) == ["no_active_route"]


def test_the_connected_network_of_a_vlan_without_link(triage):
    # Derived: the VLAN lost its link, so the switch took its route out.
    result, _ = triage(EMPTY, NO_ROUTE, route_table=routes_with(EMPTY, without=(DIRECT_V20,)),
                       ipconfig=("203.0.113.4     /24 EU---", "203.0.113.4     /24 E----"))
    assert rules(result) == ["no_active_route", "interface_down"]
    assert result["findings"][1]["fact"]["interface"] == "V20"


def test_a_derived_egress_interface_that_is_down(triage):
    result, _ = triage(B, "203.0.113.9", ipconfig=("192.0.2.34      /30 EU", "192.0.2.34      /30 E-"))
    assert rules(result) == ["interface_down"] and result["verdict"] == "fault_found"
    assert result["findings"][0]["fact"]["interface"] == "V-KEEP"


def test_all_derived_equal_routes_are_returned(triage):
    row = "#s   Default Route      {}       1    UG---S-um--f- {}   0d:0h:4m:6s"
    result, _ = triage(EMPTY, NO_ROUTE, route_table=routes_with(
        EMPTY, row.format("192.0.2.66", "V-ISC-1"), row.format("192.0.2.34", "V-KEEP "), without=(DIRECT_V20,)))
    assert [route["next_hop"] for route in result["chain"]["routes"]] == ["192.0.2.66", "192.0.2.34"]
    assert [item["arp"] for item in result["chain"]["gateways"]] == ["complete", "complete"]
    assert result["findings"] == [] and result["verdict"] == "no_fault_in_checked_data"


def test_a_derived_blackhole_route_discards_the_traffic(triage):
    row = "#b   203.0.113.0/28     192.0.2.1       1    U----B-um--f- V-KEEP     0d:0h:4m:6s"
    result, _ = triage(EMPTY, NO_ROUTE, route_table=routes_with(EMPTY, row))
    assert rules(result) == ["discarding_route"] and result["findings"][0]["fact"]["prefix"] == "203.0.113.0/28"


RECURSIVE = ("203.0.113.0/24     192.0.2.33 ", "203.0.113.0/24     192.0.2.250")


def test_a_derived_next_hop_outside_every_connected_network_has_the_interface_of_the_route(triage):
    result, _ = triage(B, "203.0.113.9", route_table=RECURSIVE)
    assert result["chain"]["interfaces"][0]["interface"] == "V-KEEP"
    assert result["chain"]["gateways"] == [{"next_hop": "192.0.2.250", "interface": "V-KEEP", "arp": "unknown"}]
    assert result["unavailable"] == ["next_hop_arp", "route_source_neighbor"] and result["missing"] == []
    assert result["findings"] == [] == result["hypotheses"] and result["verdict"] == "no_fault_in_checked_data"


def test_a_derived_interface_of_a_recursive_route_that_is_down(triage):
    result, _ = triage(B, "203.0.113.9", route_table=RECURSIVE,
                       ipconfig=("192.0.2.34      /30 EU", "192.0.2.34      /30 E-"))
    assert rules(result) == ["interface_down"] and result["findings"][0]["fact"] == {
        "interface": "V-KEEP", "ip": "192.0.2.34", "prefix_length": 30, "admin_status": "up", "oper_status": "down"}
    assert result["missing"] == [] and result["verdict"] == "fault_found"


def test_the_derived_interface_of_the_route_comes_before_the_subnet_of_the_next_hop(triage):
    # The next hop is in the subnet of V-KEEP, but the switch sends through V-ROUTED, which is down.
    result, _ = triage(B, "203.0.113.9", route_table=(
        "192.0.2.33      1    UG-D---um--f- V-KEEP     0d:0h:1m:2s\n#d   192.0.2.64",
        "192.0.2.33      1    UG-D---um--f- V-ROUTED   0d:0h:1m:2s\n#d   192.0.2.64"),
        ipconfig=("192.0.2.98      /30 EU", "192.0.2.98      /30 E-"))
    assert [item["fact"]["interface"] for item in result["findings"]] == ["V-ROUTED"]
    assert result["chain"]["gateways"][0]["arp"] == "complete"


def test_a_derived_route_through_an_interface_that_is_not_known_leaves_the_path_open(triage):
    result, _ = triage(B, "203.0.113.9", route_table=(
        "192.0.2.33      1    UG-D---um--f- V-KEEP     0d:0h:1m:2s\n#d   192.0.2.64",
        "192.0.2.250     1    UG-D---um--f- V-OTHER    0d:0h:1m:2s\n#d   192.0.2.64"))
    assert reasons(result) == {"egress_interface": "not_resolved"} and result["verdict"] == "incomplete"
    assert result["chain"]["interfaces"] == [] == result["findings"]


def test_a_derived_arp_entry_without_an_answer_is_a_finding(triage):
    text = recorded(B, "arp_table")[1].replace("192.0.2.33       00:00:5e:00:53:01", "192.0.2.33       (incomplete)     ")
    text = text.replace("Dynamic Entries  :           2", "Dynamic Entries  :           1")
    result, _ = triage(B, "203.0.113.9", arp_table=(0, text))
    assert rules(result) == ["F-NEXTHOP-ARP-INCOMPLETE"] and result["hypotheses"] == []
    assert result["findings"][0]["fact"] == {"next_hop": "192.0.2.33"} and result["verdict"] == "fault_found"


@pytest.mark.parametrize("state, found", [("INIT     ", True), ("EXSTART  ", True), ("2WAY     ", False)])
def test_the_derived_state_of_the_ospf_neighbor_of_the_route(triage, state, found):
    text = recorded(A, "ospf_neighbors")[1].replace("FULL     ", state).replace(" (All neighbors in Full state)", "")
    result, _ = triage(A, "192.0.2.129", ospf_neighbors=(0, text))
    assert rules(result) == ["ospf_adjacency_incomplete"] * found and result["missing"] == []


def test_a_derived_bgp_neighbor_that_is_down_matters_only_for_its_route(triage):
    change = ("ESTABLISHED", "ACTIVE     ")
    result, _ = triage(B, "203.0.113.9", bgp_summary=change)
    assert rules(result) == ["bgp_peer_down"] and result["findings"][0]["fact"]["neighbor"] == "192.0.2.33"
    result, _ = triage(B, "192.0.2.66", bgp_summary=change)
    assert result["findings"] == [] and result["chain"]["bgp_summary"][0]["state"] == "Active"


CUTS = {"route_table": "#d   192.0.2.96/30", "ipconfig": "V-CLIENTS ", "arp_table": "VR-Default    192.0.2.34",
        "ospf_neighbors": "Total number", "bgp_summary": "Flags:"}


@pytest.mark.parametrize("query", READS)
@pytest.mark.parametrize("address", ["192.0.2.129", "198.51.100.77"])
def test_a_cut_table_gives_neither_a_missing_route_nor_a_healthy_verdict(triage, query, address):
    text = recorded(A, query)[1]
    result, client = triage(A, address, **{query: (0, text[:text.index(CUTS[query])])})
    assert reasons(result) == {query: "unparsed"} and result["verdict"] == "incomplete"
    assert result["findings"] == [] and client.commands == list(COMMANDS.values())
    assert (result["chain"]["routes"] is None) is (query == "route_table")
    if query == "arp_table":
        assert result["hypotheses"] == []


def test_a_derived_unknown_row_of_the_route_table_is_not_skipped(triage):
    result, _ = triage(A, "192.0.2.129", route_table=("#oa  192.0.2.128/30", "#oa  192.0.2.128-30"))
    assert reasons(result) == {"route_table": "unparsed"} and result["findings"] == []


def short_prefix(line):
    """Derived: the recorded table with a /8 route instead of a connected /24, and `line` for it in the mask distribution.

    No recorded switch has an IPv4 route with a one-digit prefix length. The padded form comes from the recorded
    `show iproute ipv6` of the same switch, which prints `2 routes at length  64`."""
    row = "#s   203.0.113.0/8      192.0.2.66      1    UG---S-um--f- V-ISC-1    0d:0h:4m:6s"
    rc, text = routes_with(EMPTY, row, without=(DIRECT_V20,))
    recorded_line = "     3 routes at length 24           2 routes at length 30\n"
    assert text.count(recorded_line) == 1
    return rc, text.replace(recorded_line, f"{line}\n     2 routes at length 24           2 routes at length 30\n")


@pytest.mark.parametrize("line", ["     1 routes at length  8", "     1 routes at length 8"])
def test_a_derived_one_digit_prefix_length_is_read_with_and_without_padding(triage, line):
    result, _ = triage(EMPTY, NO_ROUTE, route_table=short_prefix(line))
    [route] = result["chain"]["routes"]
    assert route["prefix"].endswith("/8") and route["next_hop"] == "192.0.2.66" and route["protocol"] == "static"
    assert result["missing"] == [] and result["verdict"] == "no_fault_in_checked_data"


@pytest.mark.parametrize("line", ["     1 routes at", "     1 routes at length", "     1 routes at length  ",
                                  "     1 routes at length  x"])
def test_a_derived_cut_line_of_the_mask_distribution_stays_incomplete(triage, line):
    result, _ = triage(EMPTY, NO_ROUTE, route_table=short_prefix(line))
    assert reasons(result) == {"route_table": "unparsed"} and result["verdict"] == "incomplete"
    assert result["chain"]["routes"] is None and result["findings"] == []


def test_a_derived_table_cut_anywhere_from_the_padded_line_to_its_total_is_incomplete():
    module, tables = plugin_host.xt_layer("read.triage_routing_exos"), plugin_host.host().tables
    text = short_prefix("     1 routes at length  8")[1]
    total = re.search(r"Total number of routes = \d+", text).end()
    assert module._parse("routes", text[:total], tables)
    for end in range(text.index("1 routes at length  8"), total):
        assert module._parse("routes", text[:end], tables) is None, end


def test_a_blank_route_table_is_not_an_empty_one(triage):
    result, _ = triage(A, "192.0.2.129", route_table=(0, "\n"))
    assert reasons(result) == {"route_table": "unparsed"} and result["verdict"] == "incomplete"


@pytest.mark.parametrize("query, node, address", [("arp_table", B, "203.0.113.9"), ("ospf_neighbors", A, "192.0.2.129")])
def test_a_blank_reply_is_not_an_empty_table(triage, query, node, address):
    result, _ = triage(node, address, **{query: (0, "\n")})
    assert reasons(result) == {query: "unparsed"} and result["verdict"] == "incomplete" and result["findings"] == []
    if query == "arp_table":
        assert result["chain"]["gateways"][0]["arp"] == "unknown" and result["hypotheses"] == []


def test_an_arp_table_with_a_zero_total_is_empty(triage):
    # Recorded on a switch of the same build without ARP entries.
    empty = (REAL / "exos" / "exosvm_33.6.1.14" / "arp_table.txt").read_text()
    result, _ = triage(B, "203.0.113.9", arp_table=(0, empty))
    assert result["chain"]["gateways"][0]["arp"] == "absent" and result["missing"] == []
    assert [item["id"] for item in result["hypotheses"]] == ["H-NEXTHOP-NO-ARP"]
    # Derived: the same reply without its totals.
    result, _ = triage(B, "203.0.113.9", arp_table=(0, empty.replace("Dynamic Entries", "Entries")))
    assert reasons(result) == {"arp_table": "unparsed"} and result["hypotheses"] == []


def test_a_query_that_the_target_does_not_enable_is_not_sent(triage):
    result, client = triage(A, "192.0.2.129", queries=("version", "route_table"))
    assert client.commands == [COMMANDS["version"], COMMANDS["route_table"]]
    assert reasons(result) == dict.fromkeys(READS[1:], "permission_denied") and result["verdict"] == "incomplete"
    assert result["chain"]["routes"][0]["next_hop"] == "192.0.2.98" and result["findings"] == []


def test_a_lost_session_sends_nothing_more(triage):
    lost = ssh.SshError("withheld transport text", 255, final="Connection closed")
    result, client = triage(A, "192.0.2.129", arp_table=lost)
    assert client.commands == [COMMANDS[query] for query in ("version", "route_table", "ipconfig", "arp_table")]
    assert len(client.sessions) == 1 and set(reasons(result)) == {"arp_table", "ospf_neighbors", "bgp_summary"}
    assert result["verdict"] == "incomplete" and result["failed_step"] == "arp_table" and result["findings"] == []
    assert result["chain"]["routes"][0]["prefix"] == "192.0.2.128/30" and "withheld" not in repr(result)


def test_a_failed_login_is_a_failed_identity_read(triage):
    result, client = triage(A, "192.0.2.129", version=ssh.SshError("withheld", 255, final="Permission denied"))
    assert client.commands == [COMMANDS["version"]] and result["ok"] is False
    assert result["failed_step"] == "version" and result["verdict"] == "incomplete" and set(reasons(result)) == {"version"}


@pytest.mark.parametrize("arguments, address, addresses, queries, field", [
    ({}, "192.0.2.129", ("192.0.2.130",), QUERIES, "addresses"),
    ({}, "192.0.2.129", None, ("version",), "enabled_queries"),
    ({}, "192.0.2.129", None, READS, "enabled_queries"),
    ({"vrf": "blue"}, "192.0.2.129", None, QUERIES, "apply to Cisco triage_routing"),
    ({"sla_id": 1}, "192.0.2.129", None, QUERIES, "apply to Cisco triage_routing"),
])
def test_the_proxy_refuses_before_any_login(triage, arguments, address, addresses, queries, field):
    result, client = triage(A, address, addresses=addresses, queries=queries, arguments=arguments)
    assert client.commands == [] and field in json.dumps(result)


@pytest.mark.parametrize("part, names", [
    ("routes", ("route_table.txt", "routes.out")), ("interfaces", ("ipconfig.txt", "ipconfig.out")),
    ("arp", ("arp_table.txt", "arp.out"))])
def test_every_recorded_table_is_complete(part, names):
    module = plugin_host.xt_layer("read.triage_routing_exos")
    found = [path for name in names for path in REAL.rglob(name) if "exos" in str(path)]
    assert len(found) >= 5
    for path in found:
        records = module._parse(part, path.read_text(), plugin_host.host().tables)
        assert records if part != "arp" else records is not None, path
