"""H4 replays through the real Helper with captured device output at the transport boundary."""

from contextlib import contextmanager
from dataclasses import replace
import asyncio
import json
from pathlib import Path
import time

import pytest

from netops_helper import engine, plugin_host, server, sources, tables
from netops_helper.auth import TargetAuth
from netops_helper.history import store
from netops_helper.topology import graph, snapshot_kind
from netops_helper.topology.collect import Evidence, Node
from test_history_store import disk  # noqa: F401
from test_network_overview import SECRET, device, setup  # noqa: F401
from test_network_overview_fortinet import Device, capture, controller

edp = plugin_host.xt_layer("read.edp")

REAL = Path(__file__).parent / "fixtures/real"
FORTI = REAL / "fortinet/fortigate80f_8.0.2_build0251"
EXOS = REAL / "exos/exosvm_33.6.1.14"
SERIALS = ("S000SSSS00000001", "S000SSSS00000002")
PORTS = "diagnose switch-controller switch-info port-stats"
LLDP = "diagnose switch-controller switch-info lldp neighbors-summary"
FORTI_QUERIES = ("system_status", "managed_switch_lldp", "managed_switch_port_stats")
DEVICE_SCOPE = {"vdom_mode": "disable", "vdom": "root", "data_scope": "device"}


def topology(setup, **arguments):
    result = asyncio.run(setup.bridge.call(server.mcp, "topology", arguments))
    assert not result["isError"], result
    public = result["structuredContent"]
    assert json.loads(result["content"][0]["text"]) == public
    assert public["device_output_trust"] == "untrusted"
    return public


def forti_options(serials=SERIALS, *, enabled=FORTI_QUERIES, vdoms=()):
    inventory = {"managed_switches": list(serials)}
    if vdoms:
        inventory["diagnostic_vdoms"] = list(vdoms)
    return controller(enabled=enabled, rest=False, read_inventory=inventory)


def forti_answers():
    return {
        "get system status": capture("system_status", "80f_ha_primary"),
        f"{LLDP} {SERIALS[0]}": (FORTI / "managed_switch_lldp_1.txt").read_text(),
        f"{LLDP} {SERIALS[1]}": (FORTI / "managed_switch_lldp_2.txt").read_text(),
        **{f"{PORTS} {serial}": capture("managed_switch_port_stats", f"switch{index}_full")
           .replace(f"S000SSSS0000000{index + 2}", serial) for index, serial in enumerate(SERIALS, 1)},
    }


def test_fortilink_live_confirms_parallel_ports_in_one_held_session(setup, monkeypatch):
    setup.configure(forti_options())
    answers = forti_answers()
    answers[f"{LLDP} {SERIALS[0]}"] = answers[f"{LLDP} {SERIALS[0]}"].replace("host03", SECRET, 1)
    fake = Device(monkeypatch, answers=answers)
    result = topology(setup, source="live", targets=["controller"])
    assert SECRET not in json.dumps(result)
    assert fake.events.count("connect") == fake.events.count("close") == 1, fake.events
    assert len(fake.commands) <= 10
    assert sum(read["sessions"] for node in result["nodes"] for read in node["reads"]) == 1
    assert sum(read["commands_reserved"] for node in result["nodes"] for read in node["reads"]) <= 10
    confirmed = [edge for edge in result["edges"] if edge["status"] == "confirmed"]
    assert [(edge["from"], edge["to"]) for edge in confirmed] == [
        ({"node": f"controller/{SERIALS[0]}", "port": port},
         {"node": f"controller/{SERIALS[1]}", "port": port})
        for port in ("port13", "port14")
    ], json.dumps(result, indent=2)
    assert all(edge["protocols"] == ["lldp"] and len(edge["port_sources"]) == 2 for edge in confirmed)
    assert all({"check": "lacp", "status": "not_compared", "reason": "source_limit"} in edge["comparisons"]
               for edge in confirmed)
    assert any(item["reason"] == "unknown_neighbor" for item in result["edges"])
    assert "port1" in {item["local_port"] for item in result["unknown_neighbors"]}


@pytest.mark.parametrize("marker,wrong,reason", [
    (SERIALS[0], SERIALS[1], "identity_unverified"),
    ("Vdom: root", "Vdom: elsewhere", "policy_scope"),
])
def test_fortilink_live_withholds_wrong_reply_scope(setup, monkeypatch, marker, wrong, reason):
    setup.configure(forti_options(SERIALS[:1]))
    answers = forti_answers()
    query = f"{LLDP} {SERIALS[0]}"
    answers[query] = answers[query].replace(marker, wrong)
    Device(monkeypatch, answers=answers)
    graph = topology(setup, source="live")
    assert graph["edges"] == []
    child = next(node for node in graph["nodes"] if node["managed_switch"])
    assert any(item["kind"] == "lldp" and item["reason"] == reason for item in child["missing"])


def test_real_exos_path_reports_settings_only_edp_and_unresolved_peers(setup):
    entry = device("switch-a", 23, enabled=("version", "ports", "lldp_neighbors_detail", "edp_neighbors"))
    entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
    setup.configure(entry)
    files = {"show version": "version.txt", "show ports no-refresh": "ports.txt",
             "show lldp neighbors detailed": "lldp_neighbors_detail.txt", "show edp": "edp_neighbors.txt"}
    setup.handlers["192.0.2.23"] = lambda command, _: (EXOS / files[command]).read_text()
    result = topology(setup, source="live")
    reads = result["nodes"][0]["reads"]
    assert len(reads) >= 2 and {read["sessions"] for read in reads} == {1}, reads
    assert len(setup.calls) > len(reads)
    assert result["edges"], json.dumps(result, indent=2)
    assert {item["reason"] for item in result["edges"]} == {"unknown_neighbor"}
    assert any(item["kind"] == "edp" and item["reason"] == "source_limit"
               for item in result["nodes"][0]["missing"])
    assert all("show edp" not in name or name == "show edp" for _, name in setup.calls)


def test_topology_keeps_the_engine_command_ceiling_for_an_underreserved_step(setup, monkeypatch):
    setup.configure(forti_options(SERIALS[:1]))
    fake = Device(monkeypatch, answers=forti_answers())
    commands = sources.commands

    # Simulate an underestimated cost. The real engine must refuse the second command.
    monkeypatch.setattr(sources, "commands", lambda item, inventory:
                        0 if item["query"] == "system_status" else commands(item, inventory))
    result = topology(setup, source="live", targets=["controller"])
    child = next(node for node in result["nodes"] if node["managed_switch"])
    assert result["edges"] == []
    assert str(SERIALS[0]) not in " ".join(fake.commands)
    assert {item["reason"] for item in child["missing"] if item["kind"] in {"interface", "lldp"}} == {"source_limit"}
    assert {read["commands_reserved"] for read in child["reads"]} == {1}


def test_edp_recognizes_only_qualified_output():
    settings = (EXOS / "edp_neighbors.txt").read_text()
    assert edp.parse(settings) == ([], "source_limit")
    # Derived from the vendor's published table format. It is not a live capture.
    header = "Port Neighbor Neighbor-ID Remote Age Num\n  Port Vlans\n====\n"
    row = "1:1 peer-a 00:00:00:00:5e:00:53:01 3:1 30 1\n"
    assert edp.parse(header + row + "====") == (
        [{"local_port": "1:1", "neighbor": "peer-a", "neighbor_port": "3:1"}], None)
    assert edp.parse(header + row + "--More--") == ([], "unparsed")


@pytest.mark.parametrize(("model", "expected_ports"), [("exos-vm", {"3", "4", "mgmt"}), ("x440g2", {"1", "7"})])
def test_exos_edp_ports_runs_through_the_live_topology_path(setup, model, expected_ports):
    entry = device("switch-a", 23, enabled=("version", "ports", "edp_neighbors", "edp_ports"))
    entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
    setup.configure(entry)
    edp_capture = REAL / "exos/history-topology-20261127" / f"{model}-edp.out"
    replies = {
        "show version": (EXOS / "version.txt").read_text(),
        "show ports no-refresh": (EXOS / "ports.txt").read_text(),
        "show edp ports all": (250, edp_capture.read_text()),
    }
    setup.handlers["192.0.2.23"] = lambda command, _: replies[command]

    result = topology(setup, source="live")

    assert ("192.0.2.23", "show edp ports all") in setup.calls
    assert ("192.0.2.23", "show edp") not in setup.calls
    assert len(result["edges"]) == len(expected_ports)
    assert all(edge["protocols"] == ["edp"] and edge["status"] == "one_sided" for edge in result["edges"])
    assert {neighbor["local_port"] for neighbor in result["unknown_neighbors"]} == expected_ports


@pytest.mark.parametrize("requests, expected_commands", [(60, 27), (10, 10)])
def test_exos_topology_reserves_vlan_lag_and_mlag_within_the_enrolled_limit(setup, requests, expected_commands):
    fixtures = {
        "version": ("show version", "version.txt"),
        "ports": ("show ports no-refresh", "ports.txt"),
        "ports_description": ("show ports description", "ports_description.txt"),
        "lldp_neighbors_detail": ("show lldp neighbors detailed", "lldp_neighbors_detail.txt"),
        "vlan_detail": ("show vlan detail", "vlan_details.txt"),
        "vlan_summary": ("show vlan", "vlan_summary.txt"),
        "mlag_peer": ("show mlag peer", "mlag_peer.txt"),
        "mlag_ports": ("show mlag ports", "mlag_ports.txt"),
        "stacking": ("show stacking", "stacking.txt"),
        "stacking_support": ("show stacking-support", "stacking_support.txt"),
    }
    entry = device("switch-a", 23, requests=requests, enabled=(*fixtures, "edp_ports", "lag_summary"))
    entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
    setup.configure(entry)
    replies = {command: (EXOS / name).read_text() for command, name in fixtures.values()}
    captures = REAL / "exos/history-topology-20261127"
    replies["show edp ports all"] = (250, (captures / "exos-vm-edp.out").read_text())
    replies["show sharing"] = (250, (captures / "exos-vm-peer-sharing.out").read_text())
    replies["show vlan detail"] = (250, (captures / "exos-vm-vlan-ipv6.out").read_text())
    setup.handlers["192.0.2.23"] = lambda command, _: replies[command]

    node, = topology(setup, source="live")["nodes"]

    assert sum(read["commands_reserved"] for read in node["reads"]) == expected_commands
    assert len(setup.calls) == expected_commands
    required = {"port_vlan", "vlan", "lag", "redundancy:mlag_peer", "redundancy:mlag_ports"}
    if requests == 60:
        assert required <= {read["id"] for read in node["reads"] if read["status"] == "ok"}
        assert not any(item["reason"] == "read_limit" for item in node["missing"])
    else:
        assert required <= {item["read_id"] for item in node["missing"] if item["reason"] == "read_limit"}


def disk_plan(setup):
    request = {"jsonrpc": "2.0", "id": "prepare", "method": "tools/call",
               "params": {"name": "topology", "arguments": {"source": "snapshot"}}}
    planned = json.loads(setup.bridge.proxy.request(json.dumps(request).encode()))
    setup.bridge.proxy._clear_pending("prepare")
    row, = planned["params"]["arguments"]["overview_plan"]["rows"]
    return TargetAuth.decode(row["target"], row["context"]), {
        item["spec"]["id"]: item["spec"] for item in row["steps"] if item["reason"] is None}


def archive(auth, spec, rows, *, captured=None, proof=DEVICE_SCOPE, status="ok"):
    kind, serial = snapshot_kind(spec)
    when = store.utc_text(captured if captured is not None else time.time() - 2)
    planned = {key: spec[key] for key in ("id", "tool", "arguments")}
    source_scope = [sources.session_scope(item) for item in spec["sources"] if item["required"]]
    for item in source_scope:
        if sources._fortinet().needs_fortios_scope(item):
            item["data_scope"] = proof
    record = store.build_record(auth, auth.ssh_platform, kind=kind, managed_switch=serial, started_at=when,
                                captured_at=when, status=status, step=planned, source_scope=source_scope,
                                reads=[], missing=[], rows=rows)
    store.write_snapshot(auth, record)


def test_snapshot_replays_fortilink_units_written_by_history_capture(setup, disk, monkeypatch):
    setup.configure(forti_options())
    fake = Device(monkeypatch, answers=forti_answers())
    capture = asyncio.run(setup.bridge.call(server.mcp, "history_capture", {
        "targets": ["controller"], "kinds": ["interface", "lldp"], "managed_switches": list(SERIALS),
    }))
    assert not capture["isError"], capture
    captured, = capture["structuredContent"]["devices"]
    assert len(captured["units"]) == 4, captured
    assert {unit["status"] for unit in captured["units"]} == {"ok"}, captured
    events = list(fake.events)

    result = topology(setup, source="snapshot", targets=["controller"])
    confirmed = [edge for edge in result["edges"] if edge["status"] == "confirmed"]
    assert [edge["from"]["port"] for edge in confirmed] == ["port13", "port14"], result
    assert set(read["id"] for node in result["nodes"] for read in node["reads"]) == {
        f"{kind}@{serial}" for serial in SERIALS for kind in ("interface", "lldp")
    }
    assert all(read["sessions"] == 0 for node in result["nodes"] for read in node["reads"])
    assert fake.events == events


@pytest.mark.parametrize("subtype, expected", [("ifName (5)", "confirmed"), ("local (7)", "one_sided")])
def test_exos_snapshot_preserves_lldp_interface_name(setup, disk, subtype, expected):
    switches = [("switch-a", 21, "switch-b", 22), ("switch-b", 22, "switch-a", 21)]
    entries = []
    for alias, address, peer, peer_address in switches:
        entry = device(alias, address, enabled=("version", "ports", "lldp_neighbors_detail"))
        entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
        entries.append(entry)
        replies = {
            "show version": (EXOS / "version.txt").read_text(),
            "show ports no-refresh": (EXOS / "ports.txt").read_text(),
            "show lldp neighbors detailed": (
                'LLDP Port 4 detected 1 neighbor\n'
                '  Neighbor: name, age 1 second\n'
                f'    - Port ID type: {subtype}\n'
                '      Port ID     : "4"\n'
                f'    - System Name: "{peer}"\n'
                '    - System Capabilities\n'
                '      Enabled Capabilities: "Bridge"\n'
                '    - Management Address\n'
                f'      Management Address : 192.0.2.{peer_address}\n'
            ),
        }
        setup.handlers[f"192.0.2.{address}"] = lambda command, _, replies=replies: replies[command]
    setup.configure(*entries)

    captured = asyncio.run(setup.bridge.call(server.mcp, "history_capture", {"kinds": ["interface", "lldp"]}))
    assert not captured["isError"], captured
    assert [unit["status"] for item in captured["structuredContent"]["devices"] for unit in item["units"]] == ["ok"] * 4
    calls = list(setup.calls)

    result = topology(setup, source="snapshot")
    assert setup.calls == calls
    assert result["edges"], result
    assert {edge["status"] for edge in result["edges"]} == {expected}
    if expected == "confirmed":
        edge, = result["edges"]
        assert edge["from"]["port"] == edge["to"]["port"] == "4"
        assert edge["protocols"] == ["lldp"]


def test_snapshot_has_zero_accounting_and_reauthorizes_serial_and_output_scope(setup, disk, monkeypatch):
    setup.configure(forti_options(vdoms=("root",)))
    auth, allowed = disk_plan(setup)
    for serial, peer in ((SERIALS[0], SERIALS[1]), (SERIALS[1], SERIALS[0])):
        # Both snapshots claim the same login VDOM; only one carries the allowed output scope.
        verified = {"vdom_mode": "multiple", "vdom": "root", "data_scope": "vdom"}
        unverified = {**verified, "data_scope": "all_vdoms"}
        archive(auth, allowed[f"lldp@{serial}"], [
            {"local_port": "port1", "neighbor": peer, "neighbor_port": "port1", "vdom": "root"}
        ], proof=verified if serial == SERIALS[0] else unverified)
        archive(auth, allowed[f"interface@{serial}"], [{"name": "port1", "vdom": "root"}], proof=verified)
    proxy = setup.bridge.proxy
    # Saturate the ordinary and triage windows. Disk still answers without a reservation.
    proxy._consume_rate_limit("controller", {"requests": 60, "window_seconds": 60}, 60, triage=True)
    accounting = {key: list(value) for key, value in proxy.rate_history.items()}
    result = topology(setup, source="snapshot")
    assert accounting == {key: list(value) for key, value in proxy.rate_history.items()}
    assert setup.calls == []
    assert all(edge["status"] == "one_sided" for edge in result["edges"])
    second = next(node for node in result["nodes"] if node["managed_switch"] == SERIALS[1])
    assert {"kind": "lldp", "reason": "policy_scope"} in second["missing"], result
    setup.configure(forti_options(SERIALS[:1], vdoms=("root",)))
    narrowed = topology(setup)
    assert not any(node["managed_switch"] == SERIALS[1] for node in narrowed["nodes"])
    assert all(edge["status"] == "one_sided" for edge in narrowed["edges"])


def test_snapshot_stale_new_failure_and_rotated_secret(setup, disk):
    setup.configure(forti_options(SERIALS[:1]))
    auth, specs = disk_plan(setup)
    serial = SERIALS[0]
    when = time.time()
    lldp = specs[f"lldp@{serial}"]
    iface = specs[f"interface@{serial}"]
    archive(auth, lldp, [{"local_port": "port1", "neighbor": "rotated-test-credential", "neighbor_port": "port1"}],
            captured=when - 120)
    archive(auth, iface, [{"name": "port1"}], captured=when - 4)
    archive(auth, iface, [], captured=when - 2, status="failed")
    result = topology(setup, max_age_seconds=60)
    node = next(node for node in result["nodes"] if node["managed_switch"] == serial)
    assert {"kind": "lldp", "reason": "stale_snapshot"} in node["missing"], result
    assert {"kind": "interface", "reason": "incomplete"} in node["missing"]
    entry = forti_options(SERIALS[:1])
    setup.configure(entry, extra_credentials={
        entry["credential"]: {"kind": "password", "login": "reader", "value": "rotated-test-credential"}})
    result = topology(setup)
    assert "rotated-test-credential" not in json.dumps(result)
    node = next(node for node in result["nodes"] if node["managed_switch"] == serial)
    assert {"kind": "lldp", "reason": "redaction_changed"} in node["missing"], result


def test_graph_reports_unresolved_peers_even_with_both_targets_selected():
    left = Node("left", "cisco_ios", host="192.0.2.10")
    right = Node("right", "cisco_ios", host="192.0.2.11")
    for node, name, address in ((left, "device-b", "198.51.100.11"),
                                (right, "device-a", "198.51.100.10")):
        node.evidence["lldp"] = Evidence("lldp", "2026-11-25T09:00:00Z", [
            {"local_port": "Gi0/1", "neighbor": name, "management_ip": address, "neighbor_port": "Gi0/1"},
        ], [])

    nodes, edges, unknown, _ = graph([left, right])
    assert {item["id"] for item in nodes} == {"left", "right"}
    assert len(edges) == len(unknown) == 2
    assert all(edge["status"] == "one_sided" and edge["reason"] == "unknown_neighbor"
               and edge["to"]["node"] is None for edge in edges)
    assert {item["reason"] for item in unknown} == {"unknown_neighbor"}


def test_graph_aliases_do_not_pair_crossed_parallel_links_and_merge_protocols():
    def evidence(kind, rows, at="2026-11-25T09:00:00Z"):
        return Evidence(kind, at, rows, [])

    def node(alias, peer, ports, *, at="2026-11-25T09:00:00Z", speed="1G"):
        out = Node(alias, "cisco_ios")
        out.evidence["interface"] = evidence("interface", [
            {"name": f"GigabitEthernet0/{port}", "speed": speed, "mtu": 1500} for port in (1, 2)
        ], at)
        out.evidence["lldp"] = evidence("lldp", [
            {"local_port": f"Gi0/{local}", "neighbor": peer, "neighbor_port": f"Gi0/{remote}"}
            for local, remote in ports
        ], at)
        return out

    left = node("left", "right", [(1, 1), (2, 2)])
    right = node("right", "left", [(1, 1), (2, 2)], speed="100M")
    left.evidence["cdp"] = replace(left.evidence["lldp"], kind="cdp")
    _, links, _, _ = graph([left, right])
    assert len(links) == 2 and all(edge["status"] == "confirmed" for edge in links)
    assert all(edge["protocols"] == ["cdp", "lldp"] for edge in links)
    assert {comparison["check"]: comparison["status"] for comparison in links[0]["comparisons"]} == {
        "vlan_native": "not_compared", "vlan_allowed": "not_compared", "speed": "mismatch",
        "mtu": "match", "lacp": "not_compared", "duplex": "not_compared",
    }
    for endpoint, native, tagged, protocol in ((left, 10, [20], "LACP"), (right, 20, [10, 30], "Static")):
        endpoint.evidence["port_vlan"] = evidence("port_vlan", [
            {"port": "Gi0/1", "mode": "trunk", "native_vlan": native, "tagged_vlans": tagged}
        ])
        endpoint.evidence["lag"] = evidence("lag", [
            {"name": "Port-channel1", "protocol": protocol, "members": [{"port": "Gi0/1"}]}
        ])
    first = graph([left, right])[1][0]
    mismatch = {item["check"]: item for item in first["comparisons"] if item["status"] == "mismatch"}
    assert mismatch["vlan_native"]["values"] == [10, 20]
    assert mismatch["vlan_allowed"]["values"] == [[10, 20], [10, 20, 30]]
    assert mismatch["lacp"]["values"] == ["lacp", "static"]
    assert all(len(item["sources"]) == 2 for item in mismatch.values())
    # Complete LAG tables also prove that a port has no aggregate membership.
    right.evidence["lag"] = evidence("lag", [])
    first = graph([left, right])[1][0]
    lacp = next(item for item in first["comparisons"] if item["check"] == "lacp")
    assert (lacp["status"], lacp["values"]) == ("mismatch", ["lacp", "none"])
    assert len(lacp["sources"]) == 2
    right.evidence["lag"] = evidence("lag", [
        {"name": "Port-channel1", "protocol": "static", "members": [{"port": "10101"}]},
    ])
    right.evidence["port_vlan"] = evidence("port_vlan", [
        {"port": "Gi0/1", "mode": "trunk", "tagged_vlans": [20]},
    ])
    first = graph([left, right])[1][0]
    checks = {item["check"]: item["status"] for item in first["comparisons"]}
    assert checks["lacp"] == checks["vlan_allowed"] == "not_compared"
    crossed = node("right", "left", [(1, 2), (2, 1)])
    _, links, _, _ = graph([left, crossed])
    assert len(links) == 4 and {edge["status"] for edge in links} == {"conflict"}
    late = node("right", "left", [(1, 1), (2, 2)], at="2026-11-25T09:16:00Z")
    assert {edge["reason"] for edge in graph([left, late])[1]} == {"time_skew"}
    duplicate = Node("duplicate", "cisco_ios", host="right")
    _, links, unknown, _ = graph([left, right, duplicate])
    assert not any(edge["status"] == "confirmed" for edge in links)
    assert {row["reason"] for row in unknown} == {"ambiguous"}


@pytest.mark.parametrize("subtype, confirmed", [("ifName (5)", True), ("local (7)", False)])
def test_exos_lldp_ifname_and_edp_implicit_slot_agree(subtype, confirmed):
    observed = "2026-11-25T09:00:00Z"
    left, right = (Node(alias, "exos") for alias in ("left", "right"))
    for node, peer in ((left, "right"), (right, "left")):
        rows, unparsed = plugin_host.xt_layer("read.tables_exos").exos_lldp(
            f'LLDP Port 4 detected 1 neighbor\n'
            f'  Neighbor: name, age 1 second\n'
            f'    - Port ID type: {subtype}\n'
            f'      Port ID     : "4"\n'
            f'    - System Name: "{peer}"\n',
            tables=tables)
        assert not unparsed
        node.evidence["lldp"] = Evidence("lldp", observed, rows, [])
        node.evidence["edp"] = Evidence("edp", observed, [
            {"local_port": "4", "neighbor": peer, "neighbor_port": "1:4"},
        ], [])
        node.evidence["interface"] = Evidence("interface", observed, [{"name": "4"}], [])
        node.evidence["port_vlan"] = Evidence("port_vlan", observed, [
            {"port": "4", "mode": "access", "access_vlan": 20, "tagged_vlans": []},
        ], [])

    links = [edge for edge in graph([left, right])[1] if edge["status"] == "confirmed"]
    assert bool(links) is confirmed
    if confirmed:
        link, = links
        assert link["protocols"] == ["edp", "lldp"]
        assert {"vlan_native", "vlan_allowed"} <= {
            item["check"] for item in link["comparisons"] if item["status"] == "match"
        }


def test_graph_omits_unselected_tail_and_rejects_graph_cursor(setup):
    setup.configure(device("switch-a", 10), device("switch-b", 11))
    result = topology(setup, limit=1)
    assert result["selection"]["remaining"] == 1 and result["selection"]["next_after"] is None
    assert result["status"] == "partial" and {"reason": "selection_limit"} in result["missing"]
    bad = asyncio.run(setup.bridge.call(server.mcp, "topology", {"after": "switch-a"}))
    assert bad["isError"]
    assert setup.calls == []


@pytest.mark.parametrize("known", [False, True])
def test_graph_does_not_confirm_a_recent_contradiction_on_the_right(known):
    left, right, other = (Node(alias, "cisco_ios") for alias in ("alpha", "bravo", "charlie"))
    for node, at in ((left, "09:00"), (right, "09:14"), (other, "09:28")):
        node.evidence["interface"] = Evidence("interface", f"2026-11-25T{at}:00Z", [{"name": "Gi0/1"}], [])
    for node, peer, kind, at in (
        (left, "bravo", "lldp", "09:00"),
        (right, "alpha", "lldp", "09:14"),
        (right, "charlie" if known else "unresolved", "cdp", "09:28"),
    ):
        node.evidence[kind] = Evidence(kind, f"2026-11-25T{at}:00Z", [
            {"local_port": "Gi0/1", "neighbor": peer, "neighbor_port": "Gi0/1"},
        ], [])
    _, edges, _, _ = graph([left, right, other])
    edge = next(edge for edge in edges if edge["from"]["node"] == "alpha")
    assert edge["status"] == ("conflict" if known else "one_sided")


def test_snapshot_marks_sources_without_capture_units_unmeasured(setup, disk):
    entry = device("switch-a", 23, enabled=("version", "ports", "lldp_neighbors_detail", "edp_ports"))
    entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
    setup.configure(entry)
    result = topology(setup, source="snapshot")
    node, = result["nodes"]
    assert {"kind": "edp", "reason": "unmeasured"} in node["missing"]
    assert setup.calls == []


def test_live_reciprocal_link_with_a_second_unresolved_advertisement_stays_unconfirmed(setup, monkeypatch):
    setup.configure(forti_options())
    answers = forti_answers()
    key = f"{LLDP} {SERIALS[0]}"
    row = next(line for line in answers[key].splitlines()
               if line.lstrip().startswith("port13 ") and SERIALS[1] in line)
    unknown = row.replace(SERIALS[1], "switch-unlisted")
    answers[key] = answers[key].replace(row, row + "\n" + unknown)
    wire = Device(monkeypatch, answers=answers)
    result = topology(setup, source="live", targets=["controller"])
    assert key in wire.commands
    edges = [edge for edge in result["edges"]
             if edge["from"] == {"node": f"controller/{SERIALS[0]}", "port": "port13"}]
    assert {edge["reason"] for edge in edges} == {"unknown_neighbor", "peer_evidence_unresolved"}
