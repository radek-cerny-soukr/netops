"""Fabric Engine history_capture through the bridge, proxy, server, engine and snapshot store.

Only the ACLI session is replaced. It answers the captured output of the 9.3.1 VM.
"""

import gzip
import json
import time
from threading import Event

import pytest

from history_support import history, structured  # noqa: F401 (pytest fixture)
from netops_core import session as core_session
from netops_core.plugins.xt.identity import fabric_engine, fabric_engine_ssh
from netops_helper import engine
from netops_helper.auth import PolicyScopeError, TargetAuth
from netops_helper.history import store
from test_fabric_engine_public import DERIVED, HOST_KEY, PIN, PLATFORM, VM, Switch
from test_network_overview_eos import enrolled

# The catalogue query of every kind that one whole-table read of Fabric Engine serves.
KINDS = {"interface": "port_state", "mac": "mac_table", "arp4": "arp", "route4": "route_table",
         "route6": "ipv6_routes", "bgp4": "bgp_summary", "ospf4": "ospf_neighbors", "ospf6": "ospfv3_neighbors",
         "lldp": "lldp_neighbors", "lag": "lag"}
ACCOUNT = "show cli username reader"
MLT = DERIVED["mlt_peers"]["text"]


def scope(*queries):
    return [{"profile": PLATFORM, "query": query, "parameters": {}, "transport": "ssh"} for query in queries]


@pytest.fixture
def switch(history, monkeypatch):  # noqa: F811
    """Enroll the switch with exactly `queries` and replay its session."""
    wire = Switch(login="reader", output={
        **{VM[query]["command"]: VM[query]["text"] for query in KINDS.values()},
        ACCOUNT: VM["account_self"]["text"].replace("observer", "reader  "),
    })
    monkeypatch.setattr(fabric_engine_ssh, "_Terminal", wire.terminal)

    def configure(*queries, requests=60):
        target = enrolled("fabric", 10, PLATFORM, queries, requests=requests)
        target.update(host_key=HOST_KEY, host_key_fingerprint=PIN)
        history.configure(target)

    history.enroll, history.wire = configure, wire
    return history


def capture(switch, *kinds):
    result = structured(switch.call("history_capture", {"targets": ["fabric"], "kinds": list(kinds)}))
    device, = result["devices"]
    return result["status"], device


def stored(switch, kind):
    """The snapshot records of one kind on disk, oldest first (an intent precedes its completed record)."""
    records = [json.loads(gzip.decompress(path.read_bytes()))
               for path in switch.store.glob(f"targets/*/{kind}/*.json.gz")]
    return sorted(records, key=lambda record: (record["captured_at"], record["status"] != "failed"))


@pytest.mark.parametrize("kind", KINDS)
def test_a_fully_allowed_kind_is_a_complete_snapshot(switch, kind):
    switch.enroll("version", KINDS[kind])
    status, device = capture(switch, kind)
    unit, = device["units"]
    assert unit["status"] in store.COMPLETE, unit
    assert status == device["status"] == "complete" and not device["missing"]
    read, = unit["reads"]
    assert (read["sessions"], read["commands"]) == (1, 7) == (1, len(switch.wire.commands))
    assert switch.wire.commands[1] == "enable" and switch.wire.commands[-1] == "logout"
    snapshot = stored(switch, kind)[-1]
    assert snapshot["status"] == unit["status"] and len(snapshot["rows"]) == unit["row_count"]
    # The evidence names both reads that the plan requires, in the order in which the reader claims them.
    assert snapshot["source_scope"] == scope(KINDS[kind], "version")


def test_two_kinds_of_one_call_fit_the_cap_of_the_target(switch):
    switch.enroll("version", "lag", "arp")
    status, device = capture(switch, "lag", "arp4")
    assert status == "complete" and [unit["reads"][0]["commands"] for unit in device["units"]] == [7, 7]
    assert len(switch.wire.commands) == 14


@pytest.mark.parametrize(("requests", "sent"), [(6, 0), (7, 7)])
def test_the_rate_window_must_hold_the_whole_session(switch, requests, sent):
    switch.enroll("version", "lag", requests=requests)
    status, _ = capture(switch, "lag")
    assert (status, len(switch.wire.commands)) == ("complete" if sent else "partial", sent)


def test_a_privileged_login_sends_no_enable(switch):
    switch.wire.marker = "#"
    switch.enroll("version", "lag")
    status, device = capture(switch, "lag")
    read, = device["units"][0]["reads"]
    assert status == "complete" and "enable" not in switch.wire.commands
    assert (read["sessions"], read["commands"]) == (1, 6) == (1, len(switch.wire.commands))


@pytest.mark.parametrize(("marker", "lost", "sent"), [
    ("#", fabric_engine.BOOT_FLAGS, 2), (">", fabric_engine.BOOT_FLAGS, 3), (">", fabric_engine.SYS_INFO, 1)])
def test_a_lost_session_sends_and_reports_no_logout(switch, marker, lost, sent):
    switch.wire.marker, switch.wire.lost = marker, lost
    switch.enroll("version", "lag")
    _, device = capture(switch, "lag")
    unit, = device["units"]
    read, = unit["reads"]
    assert unit["status"] == "failed" and "logout" not in switch.wire.commands
    assert (read["sessions"], read["commands"]) == (1, sent) == (1, len(switch.wire.commands))


@pytest.mark.parametrize("kind", KINDS)
def test_a_kind_without_the_version_read_is_refused_before_the_session(switch, kind):
    switch.enroll(KINDS[kind])
    status, device = capture(switch, kind)
    assert status == "partial" and device["units"] == []
    assert device["missing"] == [{"kind": kind, "reason": "policy_scope", "required": True}]
    assert switch.wire.commands == [] and stored(switch, kind) == []


def test_the_reader_refuses_a_plan_without_the_version_read(switch):
    switch.enroll("version", "lag")
    request = {"jsonrpc": "2.0", "id": "prepare", "method": "tools/call",
               "params": {"name": "history_capture", "arguments": {"targets": ["fabric"], "kinds": ["lag"]}}}
    planned = json.loads(switch.bridge.proxy.request(json.dumps(request).encode()))
    switch.bridge.proxy._clear_pending("prepare")
    row, = planned["params"]["arguments"]["overview_plan"]["rows"]
    step, = row["steps"]
    auth, spec = TargetAuth.decode("fabric", row["context"]), step["spec"]
    assert [item["query"] for item in spec["sources"]] == ["lag", "version"]
    narrowed = {**spec, "sources": [item for item in spec["sources"] if item["query"] != "version"]}
    with pytest.raises(PolicyScopeError):
        engine.read_planned_step(auth, narrowed, Event(), time.monotonic() + 30)
    assert switch.wire.commands == []
    result = engine.read_planned_step(auth, spec, Event(), time.monotonic() + 30)
    assert result["ok"] and result["source_scope"] == scope("lag", "version")


def refused_login(*_args, **_options):
    raise core_session.SessionError("Fabric Engine refused the SSH credential", code="credential_refused")


def lost_session():
    return core_session.SessionError("Fabric Engine SSH reached its command timeout", code="timeout")


@pytest.mark.parametrize("failure, commands, used", [
    ("login", 0, ("lag",)), ("version", 1, ("lag",)), ("lag", 5, ("lag", "version"))])
def test_a_failed_read_names_the_version_read_only_after_the_switch_answered_it(
        switch, monkeypatch, failure, commands, used):
    switch.enroll("version", "lag")
    if failure == "login":
        monkeypatch.setattr(fabric_engine_ssh, "open_session", refused_login)
    else:
        switch.wire.output[fabric_engine.SYS_INFO if failure == "version" else VM["lag"]["command"]] = lost_session()
    status, device = capture(switch, "lag")
    unit, = device["units"]
    assert status == "partial" and unit["status"] == "failed"
    read, = unit["reads"]
    assert (read["sessions"], read["commands"]) == (0 if failure == "login" else 1, commands)
    assert [record["status"] for record in stored(switch, "lag")] == ["failed", "failed"]
    # The intent names the plan; the finished attempt names what the reader used.
    assert sorted((record["source_scope"] for record in stored(switch, "lag")), key=len) == sorted(
        [scope(*used), scope("lag", "version")], key=len)


def test_history_changes_compares_two_captured_mlt_snapshots(switch):
    switch.enroll("version", "lag")
    start = switch.clock.now
    for ports in ("1/5", "1/5", "1/5-1/7"):
        switch.wire.output[VM["lag"]["command"]] = MLT.replace("1/5          100", ports + "  100")
        assert capture(switch, "lag")[0] == "complete"
        switch.clock.advance(600)
    snapshots = [record for record in stored(switch, "lag") if record["status"] == "ok"]
    assert [record["rows"][0]["members"] for record in snapshots] == [["1/5"], ["1/5"], ["1/5", "1/6", "1/7"]]

    def report(until):
        return structured(switch.call("history_changes", {
            "targets": ["fabric"], "kinds": ["lag"], "since": store.utc_text(start), "until": store.utc_text(until)}))

    same = report(start + 900)
    assert same["status"] == "complete" and same["changes"] == [] and same["unknown"] == []
    assert same["coverage"][0]["state"] == "unchanged"
    changed = report(start + 1500)
    assert changed["status"] == "complete" and changed["unknown"] == []
    change, = changed["changes"]
    assert change["change"] == "changed" and change["key"] == {"name": "Pair44"}
    assert change["before"]["members"] == ["1/5"] and change["after"]["members"] == ["1/5", "1/6", "1/7"]


def test_client_inventory_uses_the_captured_snapshots(switch):
    switch.enroll("version", *KINDS.values())
    switch.wire.output[VM["lag"]["command"]] = MLT
    # One call reserves at most 16 commands of a target, which is two kinds.
    for kinds in (("mac", "arp4"), ("lldp", "lag")):
        assert capture(switch, *kinds)[0] == "complete"
    report = structured(switch.call("client_inventory", {"as_of": store.utc_text(switch.clock.now)}))
    assert report["status"] == "complete" and report["clients"]
    assert {item["kind"]: item["state"] for item in report["coverage"]} == {"mac": "used", "lldp": "used", "lag": "used"}


def test_live_topology_reads_the_switch(switch):
    switch.enroll("version", *KINDS.values(), "vlan_summary")
    switch.wire.output[VM["vlan_summary"]["command"]] = VM["vlan_summary"]["text"]
    report = structured(switch.call("topology", {"targets": ["fabric"], "source": "live"}))
    node, = report["nodes"]
    read, = [item for item in node["reads"] if item["kind"] == "lldp"]
    assert read["status"] == "ok" and read["commands_reserved"] == 7
    assert "policy_scope" not in {item["reason"] for item in node["missing"]}
    assert {json.dumps(source["sources"]) for edge in report["edges"] for source in edge["sources"]} == {
        json.dumps(scope("lldp_neighbors", "version"))}
