"""H4 replays through the real Helper with captured device output at the transport boundary."""

from contextlib import contextmanager
from dataclasses import replace
import asyncio
import itertools
import json
from pathlib import Path
import re
import time

import pytest

from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_helper import engine, overview, plugin_host, query_catalog, registry, server, sources, tables
from netops_core import tools
from netops_helper.auth import TargetAuth
from netops_helper.history import changes, kinds, store
from netops_helper.history.capture import completion_id
from netops_helper.overview import ADAPTERS, adapter
from netops_helper.overview.model import Scope, with_identity
from netops_helper.overview.runner import _skipped
from netops_helper.topology import graph, snapshot_kind
from netops_helper.topology.collect import Evidence, Node
from netops_helper.topology.plan import plan, redundancy_specs, table_step, unavailable
from test_fabric_engine_public import HOST_KEY, PIN, PLATFORM as FABRIC, VM as FABRIC_VM, Wire
from test_history_store import disk  # noqa: F401
from test_network_overview import SECRET, device, setup  # noqa: F401
from test_network_overview_cisco import CAPTURES as CISCO_CAPTURES, IOLXE, IOSVL2, NXOS
from test_network_overview_eos import EOS_COMMANDS, eos_output
from test_network_overview_fortiadc import adc
from test_network_overview_fortinet import Device, capture, commands as forti_commands, controller
from test_network_overview_linux import BASE_QUERIES, h5, linux_ssh, overview_device  # noqa: F401
from test_network_overview_ruckus import setup as ruckus

edp = plugin_host.xt_layer("read.edp")

LINUX_LOADER = overview._LOADERS["linux"]
REAL = Path(__file__).parent / "fixtures/real"
FORTI = REAL / "fortinet/fortigate80f_8.0.2_build0251"
EXOS = REAL / "exos/exosvm_33.6.1.14"
SERIALS = ("S000SSSS00000001", "S000SSSS00000002")
PORTS = "diagnose switch-controller switch-info port-stats"
LLDP = "diagnose switch-controller switch-info lldp neighbors-summary"
FORTI_QUERIES = ("system_status", "managed_switch_lldp", "managed_switch_port_stats")
VLAN_QUERIES = (*FORTI_QUERIES, "managed_switch_port_vlans", "interface_vlan_ids")
DEVICE_SCOPE = {"vdom_mode": "disable", "vdom": "root", "data_scope": "device"}


def topology(setup, **arguments):
    result = asyncio.run(setup.bridge.call(server.mcp, "topology", arguments))
    assert not result["isError"], result
    public = result["structuredContent"]
    assert json.loads(result["content"][0]["text"]) == public
    assert public["device_output_trust"] == "untrusted"
    return public


@pytest.fixture
def topology_plans(setup, monkeypatch):
    """Observe the actual bridge request once, without a second reservation or a copy of the auth context."""
    # The overview harness substitutes an adapter for Linux. Exercise its production loader here.
    monkeypatch.setitem(overview._LOADERS, "linux", LINUX_LOADER)
    proxy = setup.bridge.proxy
    request = proxy.request
    plans = {}

    def observe(message):
        call = json.loads(message)
        assert call["method"] == "tools/call" and call["params"]["name"] == "topology"
        live = call["params"]["arguments"]["source"] == "live"
        histories = (proxy.rate_history, proxy.triage_history)
        before = [{name: len(items) for name, items in history.items()} for history in histories]
        forwarded = request(message)
        plans.clear()
        for row in json.loads(forwarded)["params"]["arguments"]["overview_plan"]["rows"]:
            assert row["reason"] is None, row["reason"]
            name = row["target"]
            plans[name] = steps = row["steps"]
            cost = sum(step["spec"]["cost"] for step in steps if live and step["reason"] is None)
            for history, counts in zip(histories, before):
                assert len(history.get(name, ())) - counts.get(name, 0) == cost
        return forwarded

    monkeypatch.setattr(proxy, "request", observe)
    return plans


def reserved_steps(plans, node):
    """Match the proxy's ordered reservations and omissions to the public reads of this node."""
    specs = []
    for step in plans[node["target"]]:
        spec = step["spec"]
        kind, serial = snapshot_kind(spec)
        if serial != node["managed_switch"]:
            continue
        if step["reason"] is None:
            specs.append(spec)
        else:
            gap = {"kind": kind, "reason": step["reason"], "read_id": spec["id"]}
            if step["reason"] == "rate_limited":
                assert step["retry_after_seconds"] > 0
                gap["retry_after_seconds"] = step["retry_after_seconds"]
            assert gap in node["missing"]
    assert [(read["id"], read["commands_reserved"]) for read in node["reads"]] == [
        (spec["id"], spec["cost"]) for spec in specs]
    return specs


def checked_commands(platform, specs):
    """An exec join verifies identity before each query. A standalone identity costs one command."""
    identity = sources.identity_query(platform)
    catalogue = query_catalog.READ_QUERIES[platform]

    def command(query):
        if query == "non_els_srx_vlans":
            return "show vlans | no-more"
        return catalogue[query].command

    expected = []
    for spec in specs:
        queries = [item["query"] for item in spec["sources"]]
        assert queries[-1] == identity and queries.count(identity) == 1
        lines = [command(name) for query in queries[:-1] for name in (identity, query)] or [command(identity)]
        assert len(lines) == spec["cost"], spec["id"]
        expected.extend(lines)
    return expected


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


def test_topology_keeps_the_engine_command_ceiling_for_an_underreserved_step(setup, monkeypatch, topology_plans):
    setup.configure(forti_options(SERIALS[:1]))
    fake = Device(monkeypatch, answers=forti_answers())
    commands = sources.commands

    # Simulate an underestimated cost. The real engine must refuse the second command.
    monkeypatch.setattr(sources, "commands", lambda item, inventory:
                        0 if item["query"] == "system_status" else commands(item, inventory))
    result = topology(setup, source="live", targets=["controller"])
    child = next(node for node in result["nodes"] if node["managed_switch"])
    assert result["edges"] == []
    assert fake.commands == ["get system status", "get system status"]
    assert [spec["id"] for spec in reserved_steps(topology_plans, child)] == [
        f"lldp@{SERIALS[0]}", f"interface@{SERIALS[0]}"]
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
def test_exos_topology_reserves_vlan_lag_and_mlag_within_the_enrolled_limit(
        setup, topology_plans, requests, expected_commands):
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
    assert [cmd for _, cmd in setup.calls] == checked_commands("exos", reserved_steps(topology_plans, node))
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


def archive(auth, spec, rows, *, captured=None, proof=DEVICE_SCOPE, status="ok", snapshot_id=None):
    kind, serial = snapshot_kind(spec)
    when = store.utc_text(captured if captured is not None else time.time() - 2)
    planned = {key: spec[key] for key in ("id", "tool", "arguments")}
    source_scope = [sources.session_scope(item) for item in spec["sources"] if item["required"]]
    for item in source_scope:
        if sources._fortinet().needs_fortios_scope(item):
            item["data_scope"] = proof
    record = store.build_record(auth, auth.ssh_platform, kind=kind, managed_switch=serial, started_at=when,
                                captured_at=when, status=status, step=planned, source_scope=source_scope,
                                reads=[], missing=[], rows=rows, snapshot_id=snapshot_id)
    store.write_snapshot(auth, record)


def vlan_report(setup, since):
    result = asyncio.run(setup.bridge.call(server.mcp, "history_changes", {
        "targets": ["controller"], "kinds": ["port_vlan"], "since": store.utc_text(since),
    }))
    assert not result["isError"], result
    return result["structuredContent"]


def vlan_checks(setup):
    return {edge["from"]["port"]: {item["check"]: item for item in edge["comparisons"]}
            for edge in topology(setup, source="snapshot")["edges"] if edge["status"] == "confirmed"}


@pytest.mark.parametrize("changed", [0, 1, 2])
def test_untagged_vlans_through_capture_history_and_topology(setup, disk, monkeypatch, changed):
    setup.configure(forti_options(enabled=VLAN_QUERIES))
    auth, allowed = disk_plan(setup)
    start = time.time() - 120
    answers = forti_answers()
    # Synthetic configuration for the two parallel links in the captured LLDP and interface tables.
    answers["show system interface"] = "config system interface\n" + "".join(
        f"edit v{vlan}\nset vlanid {vlan}\nnext\n" for vlan in (1, 20, 4091, 4093)) + "end\n"
    for index, serial in enumerate(SERIALS):
        baseline = [{"port": port, "mode": "trunk", "native_vlan": 1, "tagged_vlans": [20],
                     "untagged_vlans": [1, 4093]} for port in ("port13", "port14")]
        archive(auth, allowed[f"port_vlan@{serial}"], kinds.project(kinds.KINDS["port_vlan"], baseline),
                captured=start)
        extra = 4091 if index < changed else 4093
        answers[f"show switch-controller managed-switch {serial}"] = (
            f"config switch-controller managed-switch\nedit {serial}\nconfig ports\n"
            f"edit port13\nset vlan v1\nset allowed-vlans v20 v{extra}\nset untagged-vlans v{extra}\nnext\n"
            "edit port14\nset vlan v1\nset allowed-vlans v20 v4093\nset untagged-vlans v4093\nnext\n"
            "end\nnext\nend\n")
    fake = Device(monkeypatch, answers=answers)
    result = asyncio.run(setup.bridge.call(server.mcp, "history_capture", {
        "targets": ["controller"], "kinds": ["interface", "lldp", "port_vlan"], "managed_switches": list(SERIALS),
    }))
    assert not result["isError"], result
    units = result["structuredContent"]["devices"][0]["units"]
    assert len(units) == 6 and all(item["status"] == "ok" for item in units), units
    events = list(fake.events)
    report = vlan_report(setup, start)
    checks = vlan_checks(setup)
    assert fake.events == events
    assert report["total"] == changed
    assert {item["managed_switch"] for item in report["coverage"]} >= set(SERIALS)
    assert [item["managed_switch"] for item in report["changes"]] == list(SERIALS[:changed])
    for item in report["changes"]:
        assert item["key"] == {"port": "port13"} and item["change"] == "changed"
        assert item["before"]["untagged_vlans"] == [1, 4093]
        assert item["after"] == {**item["before"], "untagged_vlans": [1, 4091]}
    assert checks["port13"]["vlan_allowed"]["status"] == ("mismatch" if changed == 1 else "match")
    assert checks["port13"]["vlan_allowed"]["values"] == [
        [1, 20, 4091 if index < changed else 4093] for index in range(2)]
    assert checks["port14"]["vlan_allowed"]["status"] == "match"
    assert checks["port14"]["vlan_allowed"]["values"] == [[1, 20, 4093]] * 2


@pytest.mark.parametrize("first, middle, last, expected", [
    ({}, None, {"untagged_vlans": []}, "match"),
    ({"untagged_vlans": []}, None, {}, "not_compared"),
    ({}, None, {"untagged_vlans": [1, 4093]}, "mismatch"),
    ({"untagged_vlans": [1, 4093]}, None, {}, "not_compared"),
    ({"untagged_vlans": []}, None, {"untagged_vlans": None}, "not_compared"),
    ({"untagged_vlans": []}, {}, {"untagged_vlans": []}, "match"),
])
def test_untagged_vlans_scope_includes_old_intermediate_snapshots(
        setup, disk, monkeypatch, first, middle, last, expected):
    setup.configure(forti_options(enabled=VLAN_QUERIES))
    auth, allowed = disk_plan(setup)
    start = time.time() - 122
    row = {"mode": "trunk", "native_vlan": 1, "tagged_vlans": [20]}
    empty = {"untagged_vlans": []}
    for serial, peer in zip(SERIALS, reversed(SERIALS)):
        archive(auth, allowed[f"interface@{serial}"], [{"name": "port13"}])
        archive(auth, allowed[f"lldp@{serial}"], [
            {"local_port": "port13", "neighbor": peer, "neighbor_port": "port13"}])
        for index, fields in enumerate((first, middle, last)):
            if fields is None:
                continue
            membership = fields if serial == SERIALS[0] else empty
            archive(auth, allowed[f"port_vlan@{serial}"], [
                {**row, "port": port, **membership} for port in ("port13", "port14")
            ], captured=start + index * 60)
    checks = vlan_checks(setup)["port13"]
    assert checks["vlan_native"]["status"] == "match"
    assert checks["vlan_allowed"]["status"] == expected
    # Even when intermediate rows are discarded for dating, their scope still matters.
    monkeypatch.setattr(changes, "MAX_INTERMEDIATE", 0)
    report = vlan_report(setup, start)
    assert report["total"] == 0
    assert [(item["managed_switch"], item["reason"]) for item in report["unknown"]
            if item["managed_switch"]] == [(SERIALS[0], "scope_changed")]
    assert [(item["managed_switch"], item["state"]) for item in report["coverage"]
            if item["managed_switch"]] == [(SERIALS[1], "unchanged")]


@pytest.mark.parametrize("before, after", [(20, 30), (30, 20)])
def test_legacy_port_vlan_snapshots_still_compare_measured_fields(setup, disk, before, after):
    setup.configure(forti_options(SERIALS[:1], enabled=VLAN_QUERIES))
    auth, allowed = disk_plan(setup)
    start = time.time() - 62
    for index, tagged in enumerate((before, after)):
        archive(auth, allowed[f"port_vlan@{SERIALS[0]}"], [
            {"port": "port13", "mode": "trunk", "native_vlan": 1, "tagged_vlans": [tagged]},
            {"port": "port14", "mode": "trunk", "native_vlan": 1, "tagged_vlans": [20]},
        ], captured=start + index * 60)

    report = vlan_report(setup, start)
    assert not any(item["managed_switch"] == SERIALS[0] for item in report["unknown"])
    assert report["total"] == 1
    change, = report["changes"]
    assert change["key"] == {"port": "port13"} and change["change"] == "changed"
    assert change["before"]["untagged_vlans"] is change["after"]["untagged_vlans"] is None
    assert change["before"]["tagged_vlans"] == [before]
    assert change["after"] == {**change["before"], "tagged_vlans": [after]}


@pytest.mark.parametrize("limit", [0, 1])
def test_untagged_scope_checks_every_port_of_an_intermediate_snapshot(setup, disk, monkeypatch, limit):
    setup.configure(forti_options(SERIALS[:1], enabled=VLAN_QUERIES))
    auth, allowed = disk_plan(setup)
    start = time.time() - 122
    for index in range(3):
        rows = [{"port": port, "mode": "trunk", "native_vlan": 1, "tagged_vlans": [20],
                 "untagged_vlans": [1, 4093]} for port in ("port13", "port14")]
        if index == 1:
            del rows[1]["untagged_vlans"]
        archive(auth, allowed[f"port_vlan@{SERIALS[0]}"], rows, captured=start + index * 60)
    monkeypatch.setattr(changes, "MAX_INTERMEDIATE", limit)
    report = vlan_report(setup, start)
    assert report["total"] == 0
    assert [(item["managed_switch"], item["reason"]) for item in report["unknown"]
            if item["managed_switch"]] == [(SERIALS[0], "scope_changed")]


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


def exos_pair(setup, subtype, sharing=None):
    switches = [("switch-a", 21, "switch-b", 22), ("switch-b", 22, "switch-a", 21)]
    entries = []
    for alias, address, peer, peer_address in switches:
        enabled = ("version", "ports", "lldp_neighbors_detail")
        entry = device(alias, address, enabled=enabled + (("lag_summary",) if sharing else ()))
        entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
        entries.append(entry)
        replies = {
            "show version": (EXOS / "version.txt").read_text(),
            "show ports no-refresh": (EXOS / "ports.txt").read_text(),
            "show lldp neighbors detailed": "".join(
                f'LLDP Port {port} detected 1 neighbor\n'
                '  Neighbor: name, age 1 second\n'
                f'    - Port ID type: {subtype}\n'
                f'      Port ID     : "{port}"\n'
                f'    - System Name: "{peer}"\n'
                '    - System Capabilities\n'
                '      Enabled Capabilities: "Bridge"\n'
                '    - Management Address\n'
                f'      Management Address : 192.0.2.{peer_address}\n'
                for port in ((3, 4) if sharing else (4,))
            ),
        }
        if sharing:
            replies["show sharing"] = (250, sharing[alias])
        setup.handlers[f"192.0.2.{address}"] = lambda command, _, replies=replies: replies[command]
    setup.configure(*entries)


@pytest.mark.parametrize("subtype, expected", [("ifName (5)", "confirmed"), ("local (7)", "one_sided")])
def test_exos_snapshot_preserves_lldp_interface_name(setup, disk, subtype, expected):
    exos_pair(setup, subtype)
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


@pytest.mark.parametrize("peer, expected", [("lacp", "match"), ("static", "mismatch")])
def test_lag_protocol_through_live_capture_and_snapshot(setup, disk, peer, expected):
    # Derived EXOS groups: 5 is the master, only 4 is a member. Port 3 is independent.
    template = (REAL / "exos/history-topology-20261127/exos-vm-peer-sharing.out").read_text()
    sharing = {alias: template.replace("5            LACP       1              A     5",
                                       f"5 5 {protocol} 1 L2 A 4")
               for alias, protocol in (("switch-a", "lacp"), ("switch-b", peer))}
    exos_pair(setup, "ifName (5)", sharing)

    def check(source):
        result = topology(setup, source=source)
        checks = {edge["from"]["port"]: item for edge in result["edges"] if edge["status"] == "confirmed"
                  for item in edge["comparisons"] if item["check"] == "lacp"}
        assert checks["4"]["status"] == expected
        assert checks["4"]["values"] == ["lacp", peer]
        assert checks["3"]["status"] == "match" and checks["3"]["values"] == ["none", "none"]
        assert len(checks["4"]["sources"]) == 2
        assert all(("snapshot_id" in ref) == (source == "snapshot") for ref in checks["4"]["sources"])

    check("live")
    captured = asyncio.run(setup.bridge.call(server.mcp, "history_capture", {"kinds": ["interface", "lldp", "lag"]}))
    assert not captured["isError"], captured
    assert [unit["status"] for item in captured["structuredContent"]["devices"] for unit in item["units"]] == ["ok"] * 6
    calls = list(setup.calls)
    check("snapshot")
    assert setup.calls == calls


@pytest.mark.parametrize("persisted", [False, True])
@pytest.mark.parametrize("members, expected", [
    ([{"port": "Gi0/1"}], "match"),
    ([{"port": "Gi0/1", "state": None}], "match"),
    ([], "mismatch"),
    (None, "not_compared"),
    ([{"port": "10101"}], "not_compared"),
    (["{'port': 'Gi0/1', 'state': "], "not_compared"),
    (["{'port': 'Gi0/2', 'port': 'Gi0/1'}"], "not_compared"),
    ([{"port": "Gi0/1"}, {"state": "bundled"}], "not_compared"),
])
def test_lag_membership_evidence(persisted, members, expected):
    nodes = [Node("left", "cisco_ios"), Node("right", "cisco_ios")]
    when = "2026-11-25T09:00:00Z"
    for node, peer in zip(nodes, reversed(nodes)):
        node.evidence["interface"] = Evidence("interface", when, [{"name": "GigabitEthernet0/1"}], [])
        node.evidence["lldp"] = Evidence("lldp", when, [
            {"local_port": "Gi0/1", "neighbor": peer.id, "neighbor_port": "Gi0/1"}], [])
        rows = [{"name": "Po1", "protocol": "LACP",
                 "members": members if node.id == "right" else [{"port": "Gi0/1"}]}]
        if persisted:
            rows = json.loads(json.dumps(kinds.project(kinds.KINDS["lag"], rows)))
        node.evidence["lag"] = Evidence("lag", when, rows, [])
    edge, = graph(nodes)[1]
    check = next(item for item in edge["comparisons"] if item["check"] == "lacp")
    assert check["status"] == expected
    if expected == "not_compared":
        assert check == {"check": "lacp", "status": expected, "reason": "source_limit"}
    else:
        assert check["values"] == ["lacp", "lacp" if members else "none"]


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


def capture_lldp(setup):
    result = asyncio.run(setup.bridge.call(server.mcp, "history_capture", {
        "targets": ["controller"], "kinds": ["lldp"], "managed_switches": [SERIALS[0]],
    }))
    assert not result["isError"], result
    unit, = result["structuredContent"]["devices"][0]["units"]
    return unit


def test_snapshot_unrecorded_attempt_breaks_confirmation_until_next_success(setup, disk, monkeypatch):
    setup.configure(forti_options())
    fake = Device(monkeypatch, answers=forti_answers())
    auth, specs = disk_plan(setup)
    for serial, peer in zip(SERIALS, reversed(SERIALS)):
        archive(auth, specs[f"interface@{serial}"], [{"name": "port13"}])
        archive(auth, specs[f"lldp@{serial}"], [
            {"local_port": "port13", "neighbor": peer, "neighbor_port": "port13"}])
    edge, = topology(setup, source="snapshot")["edges"]
    assert edge["status"] == "confirmed"

    def refuse_write(auth, record):
        raise store.StoreError("history_capacity")

    with monkeypatch.context() as patch:
        patch.setattr(store, "write_snapshot", refuse_write)
        refused = capture_lldp(setup)
    assert refused["reason"] == "history_capacity" and refused["reads"] == []
    result = topology(setup, source="snapshot")
    first = next(node for node in result["nodes"] if node["managed_switch"] == SERIALS[0])
    assert {"kind": "lldp", "reason": "attempt_unrecorded"} in first["missing"]
    edge, = result["edges"]
    assert edge["status"] == "one_sided"
    assert [ref["node"] for ref in edge["sources"]] == [f"controller/{SERIALS[1]}"]
    assert len(edge["port_sources"]) == 2
    assert not fake.events

    fresh = capture_lldp(setup)
    assert fresh["status"] == "ok"
    events = list(fake.events)
    edge, = [item for item in topology(setup, source="snapshot")["edges"] if item["status"] == "confirmed"]
    assert fresh["snapshot_id"] in {ref["snapshot_id"] for ref in edge["sources"]}
    assert fake.events == events


@pytest.mark.parametrize("marker,reason", [
    ("older", None), ("equal", None), ("discarded", "attempt_unrecorded"), ("broken", "store_unreadable"),
])
def test_snapshot_attempt_marker_on_disk(setup, disk, marker, reason):
    setup.configure(forti_options(SERIALS[:1]))
    auth, specs = disk_plan(setup)
    serial = SERIALS[0]
    when = time.time() - 10
    archive(auth, specs[f"lldp@{serial}"], [{"local_port": "port13", "neighbor": "peer"}], captured=when)
    entry, = store.entries(auth, auth.ssh_platform, "lldp", serial)
    moment = store.utc_text(when if marker == "equal" else when - 1)
    cutoff = store.utc_text(when + 1) if marker == "discarded" else moment
    path = entry.path.parent / store.UNRECORDED_FILE
    path.write_text("{" if marker == "broken" else json.dumps(
        {"version": 2, "attempts": [] if marker == "discarded" else [moment], "discarded_through": cutoff}))
    path.chmod(0o600)
    result = topology(setup, source="snapshot")
    node = next(node for node in result["nodes"] if node["managed_switch"] == serial)
    assert [item["reason"] for item in node["missing"] if item["kind"] == "lldp"] == ([reason] if reason else [])
    assert bool(result["edges"]) == (reason is None)
    assert not setup.calls


@pytest.mark.parametrize("digit,offset,outcome", [
    ("0", 0, "ok"), ("f", 0, "ok"), ("f", 2, "ok"), ("f", -2, "ok"),
    ("f", 0, "lost_ack"), ("f", 0, "lost_write"), ("f", 3600, "future"),
])
def test_snapshot_attempt_completion_matches_history(setup, disk, monkeypatch, digit, offset, outcome):
    setup.configure(forti_options(SERIALS[:1]))
    fake = Device(monkeypatch, answers=forti_answers())
    auth, specs = disk_plan(setup)
    serial = SERIALS[0]
    start = time.time() - 10
    archive(auth, specs[f"lldp@{serial}"], [], status="empty", captured=start - 60)
    intent = "hs_" + digit * 32
    done = completion_id(intent)
    write = store.write_snapshot

    def timed_write(auth, record):
        # Pin the two times and the random intent ID. Capture still derives the completion ID.
        if not record["reads"]:
            return write(auth, dict(record, snapshot_id=intent, started_at=store.utc_text(start),
                                    captured_at=store.utc_text(start)))
        if outcome == "lost_write":
            raise OSError("completion not stored")
        receipt = write(auth, dict(record, started_at=store.utc_text(start),
                                   captured_at=store.utc_text(start + offset)))
        if outcome == "lost_ack":
            raise OSError("receipt lost after storage")
        return receipt

    monkeypatch.setattr(store, "write_snapshot", timed_write)
    unit = capture_lldp(setup)
    assert unit["snapshot_id"] == (None if outcome in ("lost_ack", "lost_write") else done)
    events = list(fake.events)
    result = topology(setup, source="snapshot")
    node = next(node for node in result["nodes"] if node["managed_switch"] == serial)
    if outcome in ("future", "lost_write"):
        # A FortiOS intent alone has no proof of the output scope.
        reason = "store_unreadable" if outcome == "future" else "policy_scope"
        assert {"kind": "lldp", "reason": reason} in node["missing"]
        assert not result["edges"]
    else:
        report = asyncio.run(setup.bridge.call(server.mcp, "history_changes", {
            "targets": ["controller"], "kinds": ["lldp"], "since": store.utc_text(start - 30),
        }))
        assert not report["isError"], report
        assert {item["end_snapshot_id"] for item in report["structuredContent"]["changes"]} == {done}
        assert [item["snapshot_id"] for item in node["reads"] if item["kind"] == "lldp"] == [done], node
        assert {ref["snapshot_id"] for edge in result["edges"] for ref in edge["sources"]} == {done}
    assert fake.events == events


@pytest.mark.parametrize("status", ["failed", "partial"])
def test_clock_rollback_during_failed_read_invalidates_old_edge(setup, disk, status):
    setup.configure(forti_options())
    auth, specs = disk_plan(setup)
    spec = specs[f"lldp@{SERIALS[0]}"]
    start = time.time() - 30
    rows = [{"local_port": "port1", "neighbor": "peer"}]
    archive(auth, spec, rows, captured=start - 5)
    intent = "hs_" + "f" * 32
    archive(auth, spec, [], status="failed", captured=start, snapshot_id=intent)
    archive(auth, spec, [], status=status, captured=start - 15, snapshot_id=completion_id(intent))
    result = topology(setup, source="snapshot")
    assert not result["edges"]
    node = next(node for node in result["nodes"] if node["managed_switch"] == SERIALS[0])
    assert {"kind": "lldp", "reason": "incomplete"} in node["missing"]
    assert [read["snapshot_id"] for read in node["reads"] if read["kind"] == "lldp"] == [completion_id(intent)]

    def report(since=start - 3, **page):
        arguments = {"targets": ["controller"], "kinds": ["lldp"], "since": store.utc_text(since),
                     "until": store.utc_text(start + 4), "limit": 1}
        response = asyncio.run(setup.bridge.call(server.mcp, "history_changes", {**arguments, **page}))
        assert not response["isError"]
        return response["structuredContent"]

    # A different unit supplies two real changes so the incomplete result must survive paging.
    other = specs[f"lldp@{SERIALS[1]}"]
    archive(auth, other, [], status="empty", captured=start - 5)
    archive(auth, other, rows + [{"local_port": "port2", "neighbor": "peer"}], captured=start + 1)
    first = report()
    failure, = [item for item in first["unknown"] if item["managed_switch"] == SERIALS[0]]
    assert failure["reason"] == "end_not_measured" and failure["last_status"] == status
    assert failure["last_attempt"] == store.utc_text(start - 15)
    assert first["total"] == 2 and first["next_offset"] == 1
    page = dict(until=first["as_of"], offset=1, selection_sha256=first["selection_sha256"])
    second = report(**page)
    assert first["status"] == second["status"] == "partial" and second["next_offset"] is None
    assert [change["managed_switch"] for change in first["changes"] + second["changes"]] == [SERIALS[1]] * 2
    assert any(item["managed_switch"] == SERIALS[0] and item["reason"] == "start_not_measured"
               for item in report(since=start + 1)["unknown"])
    archive(auth, spec, rows, captured=start + 2)
    assert any(edge["from"]["node"] == f"controller/{SERIALS[0]}"
               for edge in topology(setup, source="snapshot")["edges"])
    assert report(**page)["reason"] == "page_selection_changed"
    recovered, = [item for item in report()["coverage"] if item["managed_switch"] == SERIALS[0]]
    assert recovered["state"] == "unchanged"
    assert recovered["gaps"] == [{"captured_at": store.utc_text(start - 15), "status": status}]
    assert not setup.calls


@pytest.mark.parametrize("completed", [False, True])
def test_snapshot_attempt_failure_is_local_to_one_switch(setup, disk, completed):
    setup.configure(forti_options())
    auth, specs = disk_plan(setup)
    first, second = (specs[f"lldp@{serial}"] for serial in SERIALS)
    when = time.time() - 10
    intent = "hs_" + "f" * 32
    rows = [{"local_port": "port1", "neighbor": "peer"}]
    archive(auth, first, rows, captured=when - 2)
    archive(auth, first, [], status="failed", captured=when, snapshot_id=intent)
    archive(auth, second, rows, captured=when, snapshot_id=None if completed else completion_id(intent))
    if completed:
        archive(auth, first, [], status="failed", captured=when, snapshot_id=completion_id(intent))
    result = topology(setup, source="snapshot")
    node = next(node for node in result["nodes"] if node["managed_switch"] == SERIALS[0])
    assert {"kind": "lldp", "reason": "incomplete"} in node["missing"]
    read, = [item for item in node["reads"] if item["kind"] == "lldp"]
    assert read["snapshot_id"] == (completion_id(intent) if completed else intent)
    assert [edge["from"]["node"] for edge in result["edges"]] == [f"controller/{SERIALS[1]}"]
    assert not setup.calls


def test_native_only_sources_keep_comparing_tagged_vlans_after_projection():
    observed = "2026-11-25T09:00:00Z"
    left, right = (Node(alias, "cisco_ios") for alias in ("left", "right"))
    for node, peer, tagged in ((left, right, [20]), (right, left, [30])):
        node.evidence["interface"] = Evidence("interface", observed, [{"name": "Gi0/1"}], [])
        node.evidence["lldp"] = Evidence("lldp", observed, [
            {"local_port": "Gi0/1", "neighbor": peer.id, "neighbor_port": "Gi0/1"}], [])
        rows = [{"port": "Gi0/1", "mode": "trunk", "native_vlan": 1, "tagged_vlans": tagged}]
        if node is right:
            rows = kinds.project(kinds.KINDS["port_vlan"], rows)
        node.evidence["port_vlan"] = Evidence("port_vlan", observed, rows, [])
    link, = graph([left, right])[1]
    allowed = next(item for item in link["comparisons"] if item["check"] == "vlan_allowed")
    assert allowed["status"] == "mismatch" and allowed["values"] == [[1, 20], [1, 30]]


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


JUNOS_REAL = REAL / "juniper_junos_els/vjunosswitch_26.2R1.7"
JUNOS_DOC = Path(__file__).parent / "fixtures/docs/juniper_junos"
JUNOS_LINKS = ("version", "interfaces", "lldp_neighbors_detail")
CLUSTER_READ = "chassis_cluster_status"
VC_READS = ("virtual_chassis", "virtual_chassis_ports")
NO_CLUSTER = "error: Chassis cluster is not enabled.\n"


def junos_replies():
    return {
        **{query: (JUNOS_REAL / f"{query}.txt").read_text() for query in JUNOS_LINKS},
        CLUSTER_READ: (JUNOS_DOC / "junos-security/chassis_cluster_status.out").read_text(),
        "virtual_chassis": (JUNOS_DOC / "overview-redundancy/virtual-chassis.out").read_text(),
        "virtual_chassis_ports": (JUNOS_DOC / "overview-redundancy/virtual-chassis-ports.out").read_text(),
    }


def junos_names(platform):
    return {query.command.removesuffix(" | no-more"): name
            for name, query in query_catalog.READ_QUERIES[platform].items()}


def junos(setup, platform, queries, **replies):
    entry = device("switch-a", 23, types=("firewall",) if platform == "juniper_junos" else ("switch",),
                   enabled=(*JUNOS_LINKS, *queries))
    entry["platform"] = entry["helper"]["ssh_platform"] = platform
    setup.configure(entry)
    names, table = junos_names(platform), junos_replies() | replies
    setup.handlers["192.0.2.23"] = lambda command, _: table[names[command.removesuffix(" | no-more")]]


def junos_graph(setup, platform, queries, **replies):
    """The live graph of one replayed Junos device, whose neighbors and ports must always be there."""
    junos(setup, platform, queries, **replies)
    result = topology(setup, source="live")
    node, = result["nodes"]
    assert not [item for item in node["missing"] if item["reason"] == "internal_error"], node["missing"]
    assert {read["id"]: read["status"] for read in node["reads"]}.items() >= {"lldp": "ok", "interface": "ok"}.items()
    assert result["edges"] and result["unknown_neighbors"]
    return node


def redundancy_states(node):
    return [(item["fact"]["kind"], item["fact"]["state"]) for item in node["redundancy"]]


@pytest.mark.parametrize("platform, queries, replies, expected", [
    ("juniper_junos", (CLUSTER_READ,), {}, [("ha", "ok"), ("ha", "ok")]),
    ("juniper_junos", (CLUSTER_READ,), {CLUSTER_READ: NO_CLUSTER}, [("ha", "standalone")]),
    ("juniper_junos", (CLUSTER_READ,), {CLUSTER_READ: (1, NO_CLUSTER)}, [("ha", "standalone")]),
    ("juniper_junos", (), {}, []),
    ("juniper_junos_els", VC_READS, {}, [("virtual_chassis", "ok")]),
    # Without its port table a stack is neither healthy nor standalone.
    ("juniper_junos_els", VC_READS[:1], {}, [("virtual_chassis", "unknown")]),
    ("juniper_junos_els", VC_READS[1:], {}, []),
    ("juniper_junos_els", (), {}, []),
])
def test_live_junos_keeps_links_when_overview_reads_are_not_planned(setup, platform, queries, replies, expected):
    node = junos_graph(setup, platform, queries, **replies)
    assert redundancy_states(node) == expected
    assert any(item["kind"] == "redundancy" for item in node["missing"]) == (not expected)


def redundancy_reads(node):
    return {read["id"].removeprefix("redundancy:"): read["status"] for read in node["reads"]
            if read["id"].startswith("redundancy:")}


def redundancy_gaps(node):
    return [(item["kind"], item["reason"], item.get("read_id")) for item in node["missing"]
            if item["kind"].startswith("red")]


def test_live_junos_accepts_the_recognized_standalone_answer_with_exit_status_1(setup):
    node = junos_graph(setup, "juniper_junos", (CLUSTER_READ,), **{CLUSTER_READ: (1, NO_CLUSTER)})
    item, = node["redundancy"]
    assert item["fact"] == {"kind": "ha", "state": "standalone", "read_ids": [CLUSTER_READ]}
    assert CLUSTER_READ in [source["query"] for source in item["sources"][0]["sources"]]
    assert redundancy_reads(node)[CLUSTER_READ] == "empty"
    assert redundancy_gaps(node) == []


@pytest.mark.parametrize("answer", [
    "error: Chassis cluster is not enabled on this node.\n",
    NO_CLUSTER + "error: could not reach the peer\n",
    "error: syntax error, expecting <command>\n",
    "",
])
def test_live_junos_exit_status_1_alone_never_means_standalone(setup, answer):
    node = junos_graph(setup, "juniper_junos", (CLUSTER_READ,), **{CLUSTER_READ: (1, answer)})
    assert node["redundancy"] == []
    assert redundancy_reads(node)[CLUSTER_READ] == "incomplete"
    gaps = redundancy_gaps(node)
    assert ("redundancy", "source_limit", None) in gaps
    assert [read_id for kind, _, read_id in gaps if kind == f"red_{CLUSTER_READ}"] == [f"redundancy:{CLUSTER_READ}"]


def test_live_junos_admits_a_virtual_chassis_port_table_cut_before_the_second_member(setup):
    ports = junos_replies()["virtual_chassis_ports"].split("fpc1:")[0]
    node = junos_graph(setup, "juniper_junos_els", VC_READS, virtual_chassis_ports=ports)
    assert redundancy_states(node) == [("virtual_chassis", "unknown")]
    assert {port["member"] for port in node["redundancy"][0]["fact"]["ports"]} == {"0"}
    assert redundancy_reads(node) == {"virtual_chassis": "ok", "virtual_chassis_ports": "incomplete", "version": "ok"}
    assert redundancy_gaps(node) == [
        ("red_virtual_chassis_ports", "unparsed", "redundancy:virtual_chassis_ports")]


NO_VC = "error: the virtual-chassis-control subsystem is not running"


def vjunos_without_virtual_chassis(setup, *, status=0, version=lambda text: text, queries=VC_READS):
    replies = {name: (JUNOS_REAL / f"{name}.txt").read_text() for name in VC_READS}
    assert {text.strip() for text in replies.values()} == {NO_VC}
    replies["virtual_chassis"] = status, replies["virtual_chassis"]
    return junos_graph(setup, "juniper_junos_els", queries, **replies,
                       version=version((JUNOS_REAL / "version.txt").read_text()))


def redundancy_reasons(node):
    return {read["id"].removeprefix("redundancy:"): read["reason"] for read in node["reads"] if "reason" in read}


def test_live_vjunos_without_virtual_chassis_has_no_redundancy_gap(setup):
    node = vjunos_without_virtual_chassis(setup)
    assert node["redundancy"] == [] and redundancy_gaps(node) == []
    assert redundancy_reads(node) == {"virtual_chassis": "empty", "virtual_chassis_ports": "empty", "version": "ok"}
    # Both commands returned the measured answer for a standalone virtual switch.
    assert redundancy_reasons(node) == dict.fromkeys(VC_READS, "not_applicable")


@pytest.mark.parametrize("case", [
    {"status": 1},
    # A stopped process of a physical switch can hide a configured stack.
    {"version": lambda text: "\n".join(line for line in text.splitlines() if not line.startswith("JUNOS Simulation"))},
], ids=["exit-status", "physical"])
def test_live_junos_unrecognized_virtual_chassis_refusal_stays_unparsed(setup, case):
    node = vjunos_without_virtual_chassis(setup, **case)
    assert redundancy_reads(node) == {**dict.fromkeys(VC_READS, "incomplete"), "version": "ok"}
    assert redundancy_reasons(node) == {}
    assert sorted(redundancy_gaps(node), key=str) == sorted([
        ("redundancy", "source_limit", None),
        *((f"red_{name}", "unparsed", f"redundancy:{name}") for name in VC_READS)], key=str)


JUNOS_SWITCHING = REAL / "juniper_junos_els/junos_switching_vjunosswitch_26.2R1.7"
LACP_OFF = (JUNOS_SWITCHING / "lacp.out").read_text()
VJUNOS_PLAN = ["lldp", "interface", "port_vlan", "lag", "vlan", "redundancy:virtual_chassis",
               "redundancy:virtual_chassis_ports", "redundancy:version"]


def whole_reads(platform):
    """Every query that a target can enable without an enrolled object or `config_access`."""
    return tuple(name for name, query in query_catalog.READ_QUERIES[platform].items()
                 if not query.slots and not getattr(query, "config_access", False))


def vjunos(setup, *, requests=30, **replies):
    """A vJunos-switch 26.2R1.7 as in the live test of 1.0.29: no LLDP neighbor, no aggregate, no Virtual Chassis."""
    entry = device("switch-a", 23, requests=requests, enabled=whole_reads("juniper_junos_els"))
    entry["platform"] = entry["helper"]["ssh_platform"] = "juniper_junos_els"
    setup.configure(entry)
    names = junos_names("juniper_junos_els")
    table = {"lldp_neighbors_detail": "", "lacp_interfaces": LACP_OFF, **replies}

    def answer(command, _):
        name = names[command.removesuffix(" | no-more")]
        reply = table[name] if name in table else (JUNOS_REAL / f"{name}.txt").read_text()
        return reply() if callable(reply) else reply

    setup.handlers["192.0.2.23"] = answer


def test_live_vjunos_with_every_query_enabled_is_complete(setup, topology_plans):
    vjunos(setup)
    result = topology(setup, source="live")
    node, = result["nodes"]
    assert [cmd for _, cmd in setup.calls] == checked_commands(node["platform"], reserved_steps(topology_plans, node))
    assert node["missing"] == [] and result["status"] == "complete"
    assert [read["id"] for read in node["reads"]] == VJUNOS_PLAN
    status = {read["id"]: (read["status"], read.get("reason")) for read in node["reads"]}
    absent = ("empty", "not_applicable")
    assert status == {**dict.fromkeys(VJUNOS_PLAN, ("ok", None)), "lldp": ("empty", None), "lag": absent,
                      "redundancy:virtual_chassis": absent, "redundancy:virtual_chassis_ports": absent}
    assert len(setup.calls) == sum(read["commands_reserved"] for read in node["reads"]) == 15
    names = junos_names("juniper_junos_els")
    assert [names[command.removesuffix(" | no-more")] for _, command in setup.calls] == [
        "version", "lldp_neighbors_detail", "version", "interfaces", "version", "ethernet_switching_interfaces",
        "version", "lacp_interfaces", "version", "vlans", "version", "virtual_chassis",
        "version", "virtual_chassis_ports", "version"]


@pytest.mark.parametrize("reply", [(0, "error: syntax error, expecting <command>\n"), (1, NO_VC)],
                         ids=["syntax-error", "exit-status"])
def test_live_vjunos_without_virtual_chassis_keeps_a_failed_port_read(setup, reply):
    vjunos(setup, virtual_chassis_ports=reply)
    result = topology(setup, source="live")
    node, = result["nodes"]
    assert result["status"] == "partial" and node["redundancy"] == []
    assert redundancy_reads(node) == {"virtual_chassis": "empty", "virtual_chassis_ports": "incomplete",
                                      "version": "ok"}
    assert redundancy_reasons(node) == {"lag": "not_applicable", "virtual_chassis": "not_applicable"}
    assert node["missing"] == [{"kind": "red_virtual_chassis_ports", "reason": "unparsed",
                                "read_id": "redundancy:virtual_chassis_ports"}]


def test_live_vjunos_with_a_lower_rate_limit_keeps_the_same_first_reads(setup):
    vjunos(setup, requests=10)
    node, = topology(setup, source="live")["nodes"]
    assert [read["id"] for read in node["reads"]] == VJUNOS_PLAN[:5]
    assert {(item["read_id"], item["reason"]) for item in node["missing"]} == {
        (read_id, "read_limit") for read_id in VJUNOS_PLAN[5:]}
    assert len(setup.calls) == 10


def test_live_vjunos_keeps_its_links_when_the_target_time_runs_out(setup, monkeypatch):
    monkeypatch.setattr("netops_helper.topology.collect.model.TARGET_SECONDS", 3)

    def late():
        time.sleep(3.2)
        return (JUNOS_REAL / "virtual_chassis.txt").read_text()

    vjunos(setup, virtual_chassis=late)
    node, = topology(setup, source="live")["nodes"]
    states = {read["id"]: read["status"] for read in node["reads"]}
    assert [states[name] for name in VJUNOS_PLAN[:5]] == ["empty", "ok", "ok", "empty", "ok"]
    assert {item["read_id"] for item in node["missing"] if item["reason"] == "timeout"} >= set(VJUNOS_PLAN[6:])
    assert not {item.get("read_id") for item in node["missing"]} & set(VJUNOS_PLAN[:5])


@pytest.mark.parametrize("platform", ["juniper_junos", "juniper_junos_els"])
def test_the_junos_cap_is_the_cost_of_the_longest_full_plan(setup, platform):
    # A target can also enroll one VLAN source that the public catalogue does not list, by its model.
    private = sorted(tables.PRIVATE_BINDINGS.get((platform, "vlan"), ()))
    assert private == (["non_els_mx_vlans", "non_els_srx_vlans"] if platform == "juniper_junos" else [])
    request = {"jsonrpc": "2.0", "id": "prepare", "method": "tools/call",
               "params": {"name": "topology", "arguments": {"source": "live"}}}
    costs = []
    kinds_of_device = itertools.product((("switch",), ("router",), ("firewall",), ("switch", "router", "firewall")),
                                        (None, *private))
    for number, (types, source) in enumerate(kinds_of_device, 23):
        # The plan over the whole catalogue names the reads; the proxy then prices them as in a real call.
        enabled = frozenset(query_catalog.READ_QUERIES[platform]) | ({source} if source else frozenset())
        scope = Scope(platform, enabled, {}, types, False)
        steps = plan(scope, {})
        assert not source or "vlan" in {step["id"] for step in steps}
        needed = [item["query"] for step in steps
                  for item in sources.step_sources(scope, step["tool"], step["arguments"])]
        entry = device(f"unit-{number}", number, types=types, enabled=dict.fromkeys(("version", *needed)))
        entry["platform"] = entry["helper"]["ssh_platform"] = platform
        setup.configure(entry)
        planned = json.loads(setup.bridge.proxy.request(json.dumps(request).encode()))
        setup.bridge.proxy._clear_pending("prepare")
        row, = planned["params"]["arguments"]["overview_plan"]["rows"]
        assert [step["spec"]["id"] for step in row["steps"]] == [step["id"] for step in steps]
        assert all(step["reason"] is None for step in row["steps"]), row["steps"]
        costs.append(sum(step["spec"]["cost"] for step in row["steps"]))
    assert max(costs) == registry.multi_target_command_cap("topology", platform)
    assert max(costs) >= tools.MULTI_TARGET["topology"]


@pytest.mark.parametrize("requests", [10, 30])
def test_live_srx240_reads_its_private_vlans_and_its_cluster(setup, topology_plans, requests):
    entry = device("switch-a", 23, types=("firewall",), requests=requests,
                   enabled=(*JUNOS_LINKS, "lacp_interfaces", "non_els_srx_vlans", CLUSTER_READ))
    entry["platform"] = entry["helper"]["ssh_platform"] = "juniper_junos"
    setup.configure(entry)
    # Derived: the replies of the other Junos tests under the model whose VLAN source is enrolled.
    replies = junos_replies() | {"version": "Hostname: switch-a\nModel: srx240h2\nJunos: 12.3X48-D105.4\n",
                                 "lacp_interfaces": (JUNOS_DOC / "lacp_interfaces.txt").read_text()}
    names = junos_names("juniper_junos")
    vlans = "Name Tag Interfaces\nbranch 10 ge-0/0/1.0*\n"
    setup.handlers["192.0.2.23"] = lambda command, _: (
        vlans if command == "show vlans | no-more" else replies[names[command.removesuffix(" | no-more")]])
    node, = topology(setup, source="live")["nodes"]
    assert [cmd for _, cmd in setup.calls] == checked_commands(node["platform"], reserved_steps(topology_plans, node))
    reads = {read["id"]: read["status"] for read in node["reads"]}
    late = {item.get("read_id"): item["reason"] for item in node["missing"] if item["reason"] == "read_limit"}
    if requests == 10:
        assert reads == dict.fromkeys(("lldp", "interface", "lag", "vlan", f"redundancy:{CLUSTER_READ}"), "ok")
        assert late == {"redundancy:version": "read_limit"} and len(setup.calls) == 10
    else:
        assert reads == dict.fromkeys(
            ("lldp", "interface", "lag", "vlan", f"redundancy:{CLUSTER_READ}", "redundancy:version"), "ok")
        assert not late and len(setup.calls) == 11
        assert redundancy_states(node) == [("ha", "ok"), ("ha", "ok")]


@pytest.mark.parametrize("answer", [
    LACP_OFF + "error: could not reach the peer\n",
    LACP_OFF.replace("lacp", "l2-learning"),
    LACP_OFF.replace("not needed by configuration.", "restarting"),
    "error: the lacp subsystem is not running\n",
    (1, LACP_OFF),
    (0, LACP_OFF, "error: permission denied: show\n"),
], ids=["more-text", "other-subsystem", "other-warning", "error", "exit-status", "stderr"])
def test_another_lacp_answer_stays_incomplete(setup, disk, answer):
    vjunos(setup, lacp_interfaces=answer)
    result = topology(setup, source="live")
    node, = result["nodes"]
    assert [item["read_id"] for item in node["missing"]] == ["lag"] and result["status"] == "partial"
    unit = junos_capture(setup, "lag")
    assert unit["status"] in {"partial", "failed"}


@pytest.mark.parametrize("rows, expected", [
    ([], "not_compared"),
    ([{"name": "ae1", "protocol": "LACP", "members": [{"port": "ge-0/0/5"}]}], "not_compared"),
    ([{"name": "ae0", "protocol": "LACP", "members": [{"port": "ge-0/0/1"}]}], "match"),
], ids=["lacp-off", "another-aggregate", "member"])
def test_a_junos_port_without_a_lacp_row_is_not_reported_as_unaggregated(rows, expected):
    """`show lacp interfaces` does not list a static aggregate."""
    when = "2026-11-25T09:00:00Z"
    nodes = [Node("left", "juniper_junos_els"), Node("right", "cisco_ios")]
    ports = {"left": "ge-0/0/1", "right": "Gi0/1"}
    lag = {"left": rows, "right": [{"name": "Po1", "protocol": "LACP", "members": [{"port": "Gi0/1"}]}]}
    for node, peer in zip(nodes, reversed(nodes)):
        node.evidence["interface"] = Evidence("interface", when, [{"name": ports[node.id]}], [])
        node.evidence["lldp"] = Evidence("lldp", when, [
            {"local_port": ports[node.id], "neighbor": peer.id, "neighbor_port": ports[peer.id]}], [])
        node.evidence["lag"] = Evidence("lag", when, lag[node.id], [])
    edge, = graph(nodes)[1]
    assert edge["status"] == "confirmed"
    check, = [item for item in edge["comparisons"] if item["check"] == "lacp"]
    assert check["status"] == expected
    assert expected == "match" or check == {"check": "lacp", "status": "not_compared", "reason": "source_limit"}


def test_a_lag_that_leaves_lacp_is_removed_with_the_limit_of_the_source(setup, disk):
    replies = {"lacp_interfaces": (JUNOS_DOC / "lacp_interfaces.txt").read_text()}
    vjunos(setup, lacp_interfaces=lambda: replies["lacp_interfaces"])
    assert junos_capture(setup, "lag")["status"] == "ok"
    since = time.time()
    replies["lacp_interfaces"] = LACP_OFF
    assert junos_capture(setup, "lag")["status"] == "empty"
    report = junos_changes(setup, "lag", since)
    assert [item["change"] for item in report["changes"]] == ["removed", "removed"]
    # The aggregate itself can go on without LACP.
    assert [item["not_compared"] for item in report["coverage"]] == [["static_aggregates"]]


def junos_capture(setup, kind):
    result = asyncio.run(setup.bridge.call(server.mcp, "history_capture", {"kinds": [kind]}))
    assert not result["isError"], result
    unit, = result["structuredContent"]["devices"][0]["units"]
    return unit


def junos_changes(setup, kind, since):
    result = asyncio.run(setup.bridge.call(server.mcp, "history_changes", {
        "targets": ["switch-a"], "kinds": [kind], "since": store.utc_text(since)}))
    assert not result["isError"], result
    return result["structuredContent"]


@pytest.mark.parametrize("kind, query, reply", [
    ("lag", "lacp_interfaces", LACP_OFF),
    ("ospf4", "ospf_neighbors", (JUNOS_REAL / "ospfv3_neighbors.txt").read_text()),
    ("ospf6", "ospfv3_neighbors", (JUNOS_REAL / "ospfv3_neighbors.txt").read_text()),
    ("bgp4", "bgp_summary", (JUNOS_REAL / "bgp_summary.txt").read_text()),
])
def test_junos_history_stores_a_function_that_is_not_configured_as_empty(setup, disk, kind, query, reply):
    vjunos(setup, **{query: reply})
    first = junos_capture(setup, kind)
    since = time.time()
    second = junos_capture(setup, kind)
    for unit in (first, second):
        assert (unit["status"], unit["row_count"]) == ("empty", 0) and "reason" not in unit
    report = junos_changes(setup, kind, since)
    assert report["status"] == "complete" and report["changes"] == [] and report["unknown"] == []
    assert [item["state"] for item in report["coverage"]] == ["unchanged"]


def test_older_partial_lag_snapshots_never_become_a_change(setup, disk, monkeypatch):
    vjunos(setup)
    with monkeypatch.context() as older:  # 1.0.28 did not recognize the reply as a complete answer.
        older.setattr(tables.services(), "confirmed_not_configured", lambda *args: False)
        unit = junos_capture(setup, "lag")
        assert (unit["status"], unit["reason"]) == ("partial", "incomplete")
    before = time.time()
    assert junos_capture(setup, "lag")["status"] == "empty"
    between = time.time()
    report = junos_changes(setup, "lag", before)
    assert report["total"] == 0 and report["changes"] == []
    assert [item["reason"] for item in report["unknown"]] == ["no_baseline"]
    assert junos_capture(setup, "lag")["status"] == "empty"
    report = junos_changes(setup, "lag", between)
    assert report["status"] == "complete" and report["changes"] == []


EXOS_REDUNDANCY = ("stacking", "stacking_support", "mlag_peer", "mlag_ports")


# Derived: none of the captured `show version` replies names the model, which the identity parser accepts here.
VM_MODEL = "System Type: EXOS-VM\n"


def exos_redundancy(setup, *, model=VM_MODEL, **replies):
    """The live graph of the captured EXOS-VM, whose stacking reads end with exit status 250 and 254."""
    links = ("version", "ports", "lldp_neighbors_detail")
    index = json.loads((EXOS / "index.json").read_text())
    # `switch` is enrolled to show that topology does not spend commands on it.
    entry = device("switch-a", 23, requests=60, enabled=(*links, "switch", *EXOS_REDUNDANCY))
    entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
    setup.configure(entry)
    table = {query_catalog.READ_QUERIES["exos"][name].command: replies.get(
        name, (index[name]["rc"], (EXOS / f"{name}.txt").read_text()))
        for name in (*links, *EXOS_REDUNDANCY)}
    rc, version = table["show version"]
    table["show version"] = rc, version + model
    setup.handlers["192.0.2.23"] = lambda command, _: table[command]
    result = topology(setup, source="live")
    assert result["edges"]
    node, = result["nodes"]
    return node


def test_live_exos_with_a_known_virtual_model_has_no_redundancy_gap(setup):
    node = exos_redundancy(setup)
    assert node["redundancy"] == [] and redundancy_gaps(node) == []
    assert redundancy_reads(node) == {"stacking": "empty", "stacking_support": "empty", "mlag_peer": "ok",
                                      "mlag_ports": "ok", "version": "ok"}
    assert redundancy_reasons(node) == dict.fromkeys(("stacking", "stacking_support"), "not_applicable")


@pytest.mark.parametrize("case, unparsed", [
    ({"model": "System Type: X440G2-12p-10G4\n"}, ("stacking", "stacking_support")),
    # The real EXOS-VM reply: without the model the refusal cannot be told from that of a physical switch.
    ({"model": ""}, ("stacking", "stacking_support")),
    ({"stacking": (250, "Method is not implemented on this platform yet.\n")}, ("stacking", "stacking_support")),
    ({"stacking_support": (1, (EXOS / "stacking_support.txt").read_text())}, ("stacking_support",)),
    # An inapplicable stack says nothing about an MLAG answer that was not read completely.
    ({"mlag_ports": (0, "unexpected line\n")}, ("mlag_peer", "mlag_ports")),
], ids=["physical", "model-unknown", "other-text", "exit-status", "mlag"])
def test_live_exos_unrecognized_redundancy_answer_stays_unparsed(setup, case, unparsed):
    node = exos_redundancy(setup, **case)
    gaps = redundancy_gaps(node)
    assert {name for name, status in redundancy_reads(node).items() if status == "incomplete"} >= set(unparsed)
    assert {(f"red_{name}", "unparsed", f"redundancy:{name}") for name in unparsed} <= set(gaps)
    assert not set(unparsed) & set(redundancy_reasons(node))


# Derived from the row format that the stacking parser accepts; no capture of a configured stack exists.
EXOS_STACK = """Stack Topology is a Ring
Active Topology is a Ring
Node MAC Address    Slot  Stack State  Role     Flags
------------------  ----  -----------  -------  ---
*00:00:5e:00:53:01  1     Active       Master   CA-
 00:00:5e:00:53:02  2     Active       Backup   CA-
* - Indicates this node
"""


@pytest.mark.parametrize("stacked, fact", [
    (False, {"kind": "stack", "state": "standalone", "read_ids": ["stacking", "stacking_support"]}),
    (True, {"kind": "stack", "state": "ok", "members": 2, "role": "master", "read_ids": ["stacking"]}),
], ids=["standalone", "stack"])
def test_live_physical_exos_is_complete_within_27_commands(setup, stacked, fact):
    physical = REAL / "exos/x440g2-12p-10g4_33.7.1.6"
    files = {"version": "version", "ports": "ports", "ports_description": "ports_description",
             "vlan_detail": "vlan_details", "vlan_summary": "vlan_summary",
             **{name: name for name in EXOS_REDUNDANCY}}
    index = json.loads((physical / "index.json").read_text())
    replies = {name: (index[file]["rc"], (physical / f"{file}.txt").read_text()) for name, file in files.items()}
    # No neighbors: an advertisement of a switch outside the selection would leave its edge one-sided.
    edp = (REAL / "exos/history-topology-20261127/x440g2-edp.out").read_text()
    replies |= {"lldp_neighbors_detail": (0, ""),
                "lag_summary": (0, (physical / "captures_20261110_final/lag_summary.txt").read_text()),
                "edp_ports": (0, "".join(line for line in edp.splitlines(True) if "00:00:00:00:" not in line))}
    if stacked:
        rc, support = replies["stacking_support"]
        disabled = "Disabled           Disabled"
        assert disabled in support
        replies |= {"stacking": (0, EXOS_STACK),
                    "stacking_support": (rc, support.replace(disabled, "Enabled            Enabled "))}
    entry = device("switch-a", 23, requests=27, enabled=(*replies, "switch"))
    entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
    setup.configure(entry)
    table = {query_catalog.READ_QUERIES["exos"][name].command: reply for name, reply in replies.items()}
    setup.handlers["192.0.2.23"] = lambda command, _: table[command]
    result = topology(setup, source="live")
    node, = result["nodes"]
    assert node["missing"] == [] and result["status"] == "complete"
    assert [item["fact"] for item in node["redundancy"]] == [fact]
    assert len(setup.calls) == sum(read["commands_reserved"] for read in node["reads"]) == 27
    assert "show switch" not in {command for _, command in setup.calls}


NO_VPC = {command: (16, CISCO_CAPTURES[f"cisco_nxos/{query}/live_nexus9300v_9.3.12_feature_off"])
          for command, query in (("show vpc brief", "vpc_status"),
                                 ("show vpc peer-keepalive", "vpc_peer_keepalive"))}


def nxos_node(setup, replies):
    _, links, _ = topology_queries("cisco_nxos")
    entry = device("switch-a", 23, enabled=dict.fromkeys(("version", links[0], "vpc_status", "redundancy_status",
                                                          "vpc_peer_keepalive")))
    entry["platform"] = entry["helper"]["ssh_platform"] = "cisco_nxos"
    setup.configure(entry)
    table = {**NXOS, **replies}
    setup.handlers["192.0.2.23"] = lambda command, _: table.get(command, (1, "% Invalid input\n"))
    node, = topology(setup, source="live")["nodes"]
    # The supervisor state is evidence of its own, whatever the vPC reads say.
    assert redundancy_states(node) == [("ha", "standalone")]
    return node


def test_live_nxos_without_vpc_has_no_redundancy_gap(setup):
    node = nxos_node(setup, NO_VPC)
    assert redundancy_gaps(node) == []
    assert redundancy_reads(node) == {"vpc_status": "empty", "vpc_peer_keepalive": "empty",
                                      "redundancy_status": "ok", "version": "ok"}
    assert redundancy_reasons(node) == dict.fromkeys(("vpc_status", "vpc_peer_keepalive"), "not_applicable")


@pytest.mark.parametrize("reply", [NO_VPC["show vpc brief"], (1, NO_VPC["show vpc peer-keepalive"][1])],
                         ids=["wrong-command", "exit-status"])
def test_live_nxos_without_vpc_keeps_a_failed_keepalive_read(setup, reply):
    node = nxos_node(setup, NO_VPC | {"show vpc peer-keepalive": reply})
    assert redundancy_reasons(node) == {"vpc_status": "not_applicable"}
    assert redundancy_reads(node)["vpc_peer_keepalive"] == "incomplete"
    assert redundancy_gaps(node) == [("red_vpc_peer_keepalive", "unparsed", "redundancy:vpc_peer_keepalive")]


@pytest.mark.parametrize("replies", [
    {"show vpc brief": (1, NO_VPC["show vpc brief"][1])},
    {"show version": "\n".join(line for line in NXOS["show version"].splitlines()
                               if "Nexus 9000v is a demo version" not in line) + "\n"},
], ids=["exit-status", "physical"])
def test_live_nxos_unrecognized_vpc_refusal_stays_unparsed(setup, replies):
    node = nxos_node(setup, NO_VPC | replies)
    vpc = ("vpc_status", "vpc_peer_keepalive")
    assert redundancy_reads(node).items() >= dict.fromkeys(vpc, "incomplete").items()
    assert redundancy_reasons(node) == {}
    assert sorted(redundancy_gaps(node)) == sorted((f"red_{name}", "unparsed", f"redundancy:{name}") for name in vpc)


@pytest.mark.parametrize("members, active, reads, gaps", [
    (True, 1, {"mlag_detail": "ok", "mlag_interfaces": "ok"}, []),
    (True, 2, {"mlag_detail": "ok", "mlag_interfaces": "incomplete"},
     [("red_mlag_interfaces", "unparsed", "redundancy:mlag_interfaces")]),
    (False, 1, {"mlag_detail": "ok"}, [("redundancy", "source_limit", "redundancy:mlag_detail")]),
])
def test_live_eos_admits_mlag_members_it_did_not_establish(setup, members, active, reads, gaps):
    types, links, _ = topology_queries("arista_eos")
    queries = ("version", *links, "mlag_detail", *(("mlag_interfaces",) if members else ()))
    entry = device("switch-a", 23, types=types, enabled=dict.fromkeys(queries))
    entry["platform"] = entry["helper"]["ssh_platform"] = "arista_eos"
    setup.configure(entry)
    count = "Active-full                        :                   "
    detail = eos_output("show mlag detail", pair=True)
    assert count + "1" in detail
    replay = exec_replies("arista_eos")
    setup.handlers["192.0.2.23"] = lambda command, port: (
        detail.replace(count + "1", f"{count}{active}") if command == "show mlag detail" else replay(command, port))
    node, = topology(setup, source="live")["nodes"]
    assert redundancy_states(node) == [("mlag", "ok")]
    assert [row["name"] for row in node["redundancy"][0]["fact"].get("members", ())] == (
        ["Port-channel128"] if members else [])
    assert redundancy_reads(node).items() >= reads.items()
    assert redundancy_gaps(node) == gaps


def test_live_ruckus_keeps_an_unparsed_uptime_out_of_redundancy(h5, monkeypatch):
    def graph_node(text):
        replies, _ = ruckus(monkeypatch)
        replies["show sysinfo"] = text(replies["show sysinfo"])
        _, links, queries = topology_queries("ruckus_unleashed")
        entry = overview_device("ruckus_unleashed", tuple(dict.fromkeys((*links, *queries))), role="admin-bounded")
        result = h5(entry, tool="topology", arguments={"source": "live"})
        assert not result["isError"], result
        node, = result["structuredContent"]["nodes"]
        return node

    def without_uptime(text):
        changed = re.sub(r"(?m)^(\s*Uptime\s*=).*$", r"\1 unknown", text)
        assert changed != text
        return changed

    node = graph_node(without_uptime)
    assert redundancy_reads(node)["system_info"] == "ok"
    # The adapter states that this controller output does not establish the peer; that is the only gap.
    assert redundancy_gaps(node) == redundancy_gaps(graph_node(lambda text: text)) == [
        ("redundancy", "source_limit", "redundancy:system_info")]


def test_live_redundancy_failure_keeps_the_links_and_stays_incomplete(setup, monkeypatch):
    from netops_helper.topology import collect

    junos(setup, "juniper_junos", (CLUSTER_READ,))

    def broken(scope, reads):
        raise RuntimeError("synthetic adapter failure")

    real = adapter("juniper_junos")
    monkeypatch.setattr(collect, "adapter", lambda platform: type(real)(plan=real.plan, assemble=broken))
    result = topology(setup, source="live")
    node, = result["nodes"]
    assert result["status"] == "partial" and result["edges"]
    assert node["redundancy"] == []
    assert {"kind": "redundancy", "reason": "internal_error"} in node["missing"]
    assert not [item for item in node["missing"] if item["kind"] == "target"]


def topology_queries(platform):
    """The queries of the neighbor and port tables, and those of the redundancy reads, of one platform."""
    types = ("firewall",) if platform in {"juniper_junos", "fortios", "fortiadc"} else ("switch",)
    profile = "fortinet" if platform == "fortios" else platform
    scope = Scope(profile, frozenset(query_catalog.READ_QUERIES[profile]), {}, types, False)
    links = []
    for kind, table in (("lldp", "lldp_neighbor"), ("interface", "interface")):
        try:
            links += [item["query"] for item in sources.switch_sources(scope, table_step(kind, table)["arguments"])
                      if item["required"]]
        except ValueError:
            continue
    return types, tuple(dict.fromkeys(links)), tuple(spec.query for spec in redundancy_specs(scope).values())


def selections(platform):
    """All redundancy reads, each alone, all but one and none; the proxy refuses a target without its identity query."""
    _, _, queries = topology_queries(platform)
    identity = sources.identity_query("fortinet" if platform == "fortios" else platform)
    assert not queries or identity in queries
    others = tuple(query for query in queries if query != identity)
    picks = [others, (), *((query,) for query in others),
             *(tuple(item for item in others if item != query) for query in others)]
    return [(identity, *pick) for pick in dict.fromkeys(picks)]


def assert_evaluated(result, selected, *, applicable=True):
    assert not result["isError"], result
    node, = result["structuredContent"]["nodes"]
    reasons = {item["reason"] for item in node["missing"]}
    assert "internal_error" not in reasons, (selected, node["missing"])
    done = {read["id"] for read in node["reads"]}
    assert done, (selected, node["missing"])
    if not applicable:
        assert node["redundancy"] == [] and redundancy_gaps(node) == []
    elif not node["redundancy"]:
        assert any(item["kind"] == "redundancy" or item["kind"].startswith("red_") for item in node["missing"])
    return node


def exec_replies(platform):
    refused = (1, "% Invalid input\n")
    if platform.startswith("juniper"):
        names, table = junos_names(platform), junos_replies()
        return lambda command, _: table.get(names.get(command.removesuffix(" | no-more")), refused)
    if platform == "arista_eos":
        return lambda command, _: (eos_output(command, pair=True)
                                   if command in {*EOS_COMMANDS, "show mlag interfaces"} else refused)
    table = {"cisco_ios": IOSVL2, "cisco_xe": IOLXE, "cisco_nxos": NXOS, "exos": {
        "show version": (EXOS / "version.txt").read_text(), "show ports no-refresh": (EXOS / "ports.txt").read_text(),
        **{command: (EXOS / f"{name}.txt").read_text() for command, name in (
            ("show stacking", "stacking"), ("show stacking-support", "stacking_support"),
            ("show mlag peer", "mlag_peer"), ("show mlag ports", "mlag_ports"))},
    }}.get(platform, {})
    return lambda command, _: table.get(command, refused)


@pytest.mark.parametrize("platform", ["arista_eos", "juniper_junos", "juniper_junos_els", "exos", "cisco_ios",
                                      "cisco_xe", "cisco_nxos", "linux"])
def test_live_topology_of_exec_families_survives_every_selection_of_reads(setup, topology_plans, platform):
    types, links, _ = topology_queries(platform)
    assert links
    for number, selected in enumerate(selections(platform), 30):
        entry = device(f"unit-{number}", number, types=types, enabled=dict.fromkeys((*links, *selected)))
        entry["platform"] = entry["helper"]["ssh_platform"] = platform
        setup.configure(entry)
        if platform != "linux":  # The harness itself answers the Linux reads.
            setup.handlers[f"192.0.2.{number}"] = exec_replies(platform)
        result = asyncio.run(setup.bridge.call(server.mcp, "topology", {"source": "live"}))
        node = assert_evaluated(result, selected, applicable=platform != "linux")
        specs = reserved_steps(topology_plans, node)
        assert [cmd for host, cmd in setup.calls if host == entry["address"]] == checked_commands(platform, specs)


@pytest.mark.parametrize("platform", ["fortios", "fortiadc", "ruckus_unleashed"])
def test_live_topology_of_terminal_families_survives_every_selection_of_reads(
        setup, topology_plans, monkeypatch, platform):
    if platform == "fortios":
        wire = Device(monkeypatch, answers=forti_commands())
    else:
        _, sent = (adc if platform == "fortiadc" else ruckus)(monkeypatch)
    for number, selected in enumerate(selections(platform), 30):
        if platform == "fortios":
            entry = controller(enabled=selected, rest=False, read_inventory={"interfaces": ["wan1"]})
            entry["name"] = f"unit-{number}"
        else:
            entry = overview_device(platform, selected, name=f"unit-{number}", number=number,
                                    role="admin-bounded" if platform == "ruckus_unleashed" else "read-only")
        setup.configure(entry)
        result = asyncio.run(setup.bridge.call(server.mcp, "topology", {"source": "live"}))
        node = assert_evaluated(result, selected)
        specs = reserved_steps(topology_plans, node)
        if platform == "fortios":
            commands = wire.commands
            wire.events.clear()
        elif platform == "fortiadc":
            commands = [command for command, _ in sent if command not in ("open", "close")]
            sent.clear()
        else:
            commands = sent.copy()
            sent.clear()
        assert commands == checked_commands(node["platform"], specs)


def test_live_topology_of_fabric_engine_has_no_redundancy_read_to_evaluate(setup, monkeypatch):
    _, links, queries = topology_queries(FABRIC)
    assert queries == ()
    entry = device("unit-10", 10, enabled=dict.fromkeys(("version", *links)))
    entry["platform"] = entry["helper"]["ssh_platform"] = FABRIC
    entry.update(host_key=HOST_KEY, host_key_fingerprint=PIN)
    setup.configure(entry, extra_credentials={
        entry["credential"]: {"kind": "password", "login": "observer", "value": "fixture-password"}})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={
        FABRIC_VM[query]["command"]: FABRIC_VM[query]["text"] for query in links if query in FABRIC_VM}))
    result = asyncio.run(setup.bridge.call(server.mcp, "topology", {"source": "live"}))
    node = assert_evaluated(result, ("version",))
    assert redundancy_gaps(node) == [("redundancy", "source_limit", None)]


def test_live_linux_has_no_redundancy_gap(h5, linux_ssh):
    """The real Linux adapter: topology agrees with the overview and sends only its interface read."""
    _, calls = linux_ssh
    entry = overview_device("linux", BASE_QUERIES)
    row, = h5(entry)
    assert [gap["reason"] for gap in row["missing"] if gap["field"] == "redundancy"] == ["not_applicable"]
    calls.clear()
    node, = h5(entry, tool="topology", arguments={"source": "live"})["structuredContent"]["nodes"]
    assert [read["id"] for read in node["reads"]] == ["interface"]
    assert len(calls) == node["reads"][0]["commands_reserved"]
    # No Linux read supplies neighbors, which is a real gap of the graph.
    assert node["redundancy"] == [] and node["missing"] == [{"kind": "lldp", "reason": "source_limit"}]


@pytest.mark.parametrize("types", [("switch",), ("router",), ("firewall",)], ids=lambda types: types[0])
@pytest.mark.parametrize("platform", sorted(ADAPTERS))
def test_redundancy_without_a_read_is_missing_unless_the_overview_calls_it_inapplicable(platform, types):
    """A platform without a redundancy read is judged as in `network_overview`, whose reads all stay unanswered here."""
    scope = Scope(platform, frozenset(query_catalog.READ_QUERIES[platform]), {}, types, False)
    unread = ("redundancy", None) in unavailable(scope, [])
    if redundancy_specs(scope):
        assert unread
        return
    module = adapter(platform)
    reads = {spec.id: _skipped(spec, "source_limit") for spec in with_identity(scope, module.plan(scope))}
    reasons = {gap["reason"] for gap in module.assemble(scope, reads).missing if gap["field"] == "redundancy"}
    assert reasons == ({"source_limit"} if unread else {"not_applicable"})
    assert unread == (platform != "linux")
