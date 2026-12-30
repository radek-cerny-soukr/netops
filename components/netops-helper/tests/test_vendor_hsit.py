"""Client and topology decisions at the boundary between the planner and the readers."""

from contextlib import nullcontext
from datetime import datetime, timezone
from importlib import import_module
from threading import Event
from types import SimpleNamespace

import pytest

from netops_helper import sources
from netops_helper.clients import capture, report
from netops_helper.overview.model import ReadSpec, Scope
from netops_helper.topology import collect
from test_network_overview import setup  # noqa: F401
from test_network_overview_eos import enrolled
from test_topology_budget import prepare

graph = import_module("netops_helper.topology.graph")
planner = import_module("netops_helper.topology.plan")


@pytest.mark.parametrize("platform,device,stored,keep", [
    ("fortinet", "firewall", False, True),
    ("fortinet", "switch", True, True),
    ("linux", "switch", False, True),
    ("linux", "server", True, True),
    ("linux", "server", False, False),
])
def test_unsupported_local_mac_keeps_enrolled_or_historical_evidence(monkeypatch, platform, device, stored, keep):
    scope = Scope(platform, (), {}, (device,), False)
    reason = "unsupported_platform"
    units = [("lldp", None, None), ("mac", None, reason), ("mac", "child", reason), ("arp4", None, reason)]
    monkeypatch.setattr(report.kinds, "units", lambda scope, args: units)
    found = list(report._units(SimpleNamespace(alias="a"), scope, report.SOURCE_KINDS, {("mac", None)} if stored else set()))
    expected = [({"target": "a", "kind": "lldp"}, None)]
    if keep:
        expected.append(({"target": "a", "kind": "mac"}, reason))
    expected.append(({"target": "a", "kind": "mac", "managed_switch": "child"}, reason))
    assert found == expected


@pytest.mark.parametrize("platform,value,remote,protocol,ifname,expected", [
    ("exos", "7", False, "lldp", False, "7"),
    ("exos", "7", True, "lldp", False, None),
    ("exos", "7", True, "lldp", True, "7"),
    ("exos", "7", True, "edp", False, "7"),
    ("exos", "2:7", True, "lldp", False, "2:7"),
    ("cisco_ios", "7", True, "edp", True, None),
    ("cisco_ios", "Gi0/1", True, "lldp", False, "GigabitEthernet0/1"),
])
def test_port_identity(platform, value, remote, protocol, ifname, expected):
    node = collect.Node("a", platform)
    assert graph._port(node, value, remote=remote, protocol=protocol, ifname=ifname) == expected


@pytest.mark.parametrize("platform,neighbor,query", [("cisco_ios", "cdp", "cdp_neighbors"),
                                                    ("exos", "edp", "edp_neighbors")])
@pytest.mark.parametrize("allowed", [True, False])
def test_neighbor_order_and_reservation(setup, platform, neighbor, query, allowed):
    lldp = "lldp_neighbors" if neighbor == "cdp" else "lldp_neighbors_detail"
    queries = ("version", lldp, query) if allowed else ("version", lldp)
    entry = enrolled("unit-10", 10, platform, queries)
    setup.configure(entry)
    steps = prepare(setup)
    assert [step["spec"]["id"] for step in steps[:3]] == ["lldp", "interface", neighbor]
    step = steps[2]
    assert step["reason"] == (None if allowed else "policy_scope")
    if allowed:
        assert step["spec"]["cost"] == 2
        assert [s["query"] for s in step["spec"]["sources"]] == [query, "version"]
    reserved = sum(s["spec"]["cost"] for s in steps if s["reason"] is None)
    assert len(setup.bridge.proxy.rate_history[entry["name"]]) == reserved


@pytest.mark.parametrize("platform,slot", [("fortinet", "interface"), ("exos", "vlan")])
def test_lease_selector_order_and_partial_read(monkeypatch, platform, slot):
    now = datetime(2026, 1, 2, tzinfo=timezone.utc)
    monkeypatch.setattr("datetime.datetime", SimpleNamespace(now=lambda tz: now))
    inventory = {"interfaces": ("port2", "port1"), "vlans": ("blue", "red")}
    auth = SimpleNamespace(ssh_platform=platform, read_inventory=inventory)
    first, last = inventory[slot + "s"]
    seen = []

    def read(selector):
        seen.append(selector)
        return {"sources": [selector], "records": [], "status": "empty" if selector[slot] == first else "failed"}

    result = capture.read_leases(auth, None, read)
    assert result["sources"] == seen == [{slot: first}, {slot: last}]
    assert result["status"] == "incomplete" and not result["coverage"]["complete"]
    assert result["captured_at"] == now.isoformat()
    seen.clear()
    assert capture.read_leases(auth, first, read)["status"] == "empty"
    assert capture.read_leases(auth, "absent", read)["status"] == "incomplete"
    assert seen == [{slot: first}]


@pytest.mark.parametrize("kind,text,mode,status", [
    ("user_devices", "", "disable", "empty"),
    ("user_devices", "unexpected", "disable", "incomplete"),
    ("user_devices", "", "multiple", "vdom_unverified"),
    ("wifi_clients", "Current Active Clients:", None, "empty"),
    ("wifi_clients", "unexpected", None, "incomplete"),
])
def test_client_status_and_refusal(kind, text, mode, status):
    answer = capture.cli_rows(kind, {"ok": True, "text": text, "vdom_mode": mode})
    assert list(answer) == ["ok", "status", "records"]
    assert answer == {"ok": status == "empty", "status": status, "records": []}
    refusal = {"ok": False, "error_code": "policy_scope", "reason": "denied", "status": "failed"}
    assert capture.cli_rows(kind, refusal) == {**refusal, "status": "policy_scope"}


@pytest.mark.parametrize("suffix,status", [("", "ok"), ("\n    unreadable", "incomplete")])
def test_wireless_projection_preserves_rows_and_alias_order(suffix, status):
    text = ("Current Active Clients:\n  Clients:\n    Mac Address= 00:00:5e:00:53:01\n"
            "    Access Point= 00:00:5e:00:53:02\n    WLAN= guest")
    answer = capture.cli_rows("wifi_clients", {"ok": True, "text": text + suffix})
    assert answer["status"] == status and answer["ok"] is (status == "ok")
    row, = answer["records"]
    assert list(row)[-2:] == ["ap", "ssid"]
    assert row["ap"] == row["ap_mac"] == "00:00:5e:00:53:02"
    assert row["ssid"] == row["wlan"] == "guest"


@pytest.mark.parametrize("source", ["live", "snapshot"])
@pytest.mark.parametrize("platform,children", [("fortinet", ["a", "b"]), ("exos", [])])
def test_child_order_is_independent_of_read_order(monkeypatch, source, platform, children):
    scope = Scope(platform, (), {"managed_switches": ("b", "a")}, ("switch",), False)
    seen = []

    def record(node, auth, spec, kind, *args):
        seen.append((node.serial, kind))

    monkeypatch.setattr(sources, "scope_for", lambda auth: scope)
    monkeypatch.setattr(collect, "_alias_lane", lambda *args: nullcontext(True))
    monkeypatch.setattr(collect.engine, "planned_reads", lambda *args: nullcontext())
    monkeypatch.setattr(collect, "_live_read" if source == "live" else "_snapshot_read", record)
    order = [*reversed(children), None]
    steps = [{"spec": planner.table_step("lldp", "lldp_neighbor", s), "reason": None} for s in order]
    row = {"target": "device", "reason": None, "steps": steps, "platform": platform}
    nodes = collect._target(row, SimpleNamespace(host="device"), source, Event(), float("inf"), None, 1000, 60)
    assert [node.serial for node in nodes] == [None, *children]
    assert seen == [(s, "lldp") for s in order]


@pytest.mark.parametrize("platform,missing,unparsed,complete", [
    ("exos", ["ports"], [], True), ("exos", ["ports", "tag"], [], False),
    ("exos", ["ports"], [1], False), ("cisco_ios", ["ports"], [], False),
])
def test_only_summary_membership_is_optional(platform, missing, unparsed, complete):
    result = {"profile": platform, "coverage": {"complete": False, "missing_fields": missing}, "unparsed": unparsed}
    assert collect._complete_table("vlan", result) is complete


@pytest.mark.parametrize("identity", [None, "system_status", "other"])
def test_redundancy_reuses_identity_and_keeps_cost(monkeypatch, identity):
    extra = ReadSpec("ha", "ha_status", ("redundancy",), cost=2)
    monkeypatch.setattr(planner, "adapter", lambda platform: SimpleNamespace(plan=lambda scope: (extra,)))
    monkeypatch.setattr(sources, "identity_query", lambda platform: identity)
    specs = planner.redundancy_specs(Scope("fortinet", (), {}, ("firewall",), False))
    expected = [("system_status", ("redundancy",), 1), ("ha", ("redundancy",), 2)]
    if identity == "other":
        expected.append(("other", ("identity",), 1))
    assert [(key, spec.fields, spec.cost) for key, spec in specs.items()] == expected
