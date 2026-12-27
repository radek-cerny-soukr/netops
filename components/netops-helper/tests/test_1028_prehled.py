"""Overview, topology, history, backups, clients and planned sources by vendor: the plugin decides, the role keeps the
order of the steps."""

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import registry
from netops_core.api import Family
from netops_core.history_kinds import KINDS
import netops_helper
from netops_helper import registry as tools, sources
from netops_helper.backup import ledger
from netops_helper.clients import capture
from netops_helper.history import kinds
from netops_helper.overview import model, runner
from netops_helper.topology import collect

# The package offers functions of the same names.
graph = importlib.import_module("netops_helper.topology.graph")
plan = importlib.import_module("netops_helper.topology.plan")
SOURCE = Path(netops_helper.__file__).resolve().parent
HOOKS = {
    ("fortinet", "overview_run_fortinet"): ("confirm_scope", "rest_refused", "session_lost"),
    ("fortinet", "sources_fortinet"): ("managed_sources", "add_local_mac", "add_vlan_joins", "add_membership",
                                       "needs_fortios_scope"),
    ("fortinet", "topology_fortinet"): (
        "history_availability", "history_step", "history_units", "history_plan", "topology_plan",
        "topology_unavailable", "outside_scope", "scope_gap", "membership_source"),
    ("extreme", "overview_run_extreme"): ("read_fabric_engine", "optical_read"),
    ("extreme", "sources_extreme"): ("add_error_joins", "add_table_joins", "command_count"),
    ("extreme", "topology_exos"): ("ledger_operation", "kind_unavailable", "command_cap", "edp_steps",
                                   "edp_remote_port", "port_speed"),
    ("ruckus", "history_ruckus"): ("wifi_clients_step",),
}
MOVED = {"backup/ledger.py": "_EXOS_OPERATIONS", "clients/capture.py": "_EXOS_SCOPE", "topology/graph.py": "_EXOS_PORT"}
# The platforms that a shared step still names: rules of Cisco, EOS and Junos (1.0.29 and 1.0.30), the adapter of the
# FortiADC archive key and the profile check of the Ruckus client kind.
PLATFORMS = {"fortinet", "fortiadc", "exos", "fabric_engine", "ruckus_unleashed"}
LEFT = {
    ("backup/backup.py", "capture"): {"fortiadc"}, ("backup/ledger.py", "_intervals"): set(),
    ("clients/capture.py", "lease_selectors"): set(), ("clients/report.py", "_collect"): set(),
    ("clients/report.py", "_units"): set(), ("history/kinds.py", "availability"): {"ruckus_unleashed"},
    ("history/kinds.py", "step"): set(), ("history/kinds.py", "units"): set(), ("history/kinds.py", "plan"): set(),
    ("overview/runner.py", "_run_reads"): set(), ("overview/runner.py", "_target"): set(),
    ("registry.py", "multi_target_command_cap"): set(), ("sources.py", "switch_sources"): set(),
    ("sources.py", "commands"): set(), ("sources.py", "step_sources"): set(), ("sources.py", "identity_query"): set(),
    ("topology/collect.py", "_complete_table"): set(), ("topology/collect.py", "_target"): set(),
    ("topology/graph.py", "_port"): set(), ("topology/graph.py", "_observations"): set(),
    ("topology/graph.py", "_speed"): set(), ("topology/plan.py", "plan"): set(),
}


def layer(family, name):
    return registry.layer(Family[family.upper()], "read." + name)


def scope(platform, queries=(), inventory=None, types=("switch",)):
    return model.Scope(platform, tuple(queries), inventory or {}, types, False)


def tree(name):
    return ast.parse((SOURCE / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize(("family", "name", "hook"),
                         [(*where, hook) for where, hooks in HOOKS.items() for hook in hooks])
def test_the_plugin_answers_for_its_part(family, name, hook):
    assert callable(getattr(layer(family, name), hook))


@pytest.mark.parametrize("name", MOVED)
def test_a_moved_constant_is_defined_only_in_the_plugin(name):
    assert hasattr(layer("extreme", "topology_exos"), MOVED[name])
    assert MOVED[name] not in {target.id for node in tree(name).body if isinstance(node, ast.Assign)
                               for target in node.targets if isinstance(target, ast.Name)}


@pytest.mark.parametrize(("name", "function"), LEFT)
def test_the_shared_step_names_no_other_platform(name, function):
    found = [node for node in tree(name).body if isinstance(node, ast.FunctionDef) and node.name == function]
    assert len(found) == 1
    named = {node.value for node in ast.walk(found[0]) if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    assert named & PLATFORMS == LEFT[name, function]


def test_the_role_keeps_no_copy_of_the_lease_parser():
    assert not hasattr(capture, "parse_leases")
    assert capture.lease_scopes() == {"fortinet": ("interfaces", "interface"), "exos": ("vlans", "vlan")}
    assert capture.lease_selectors("exos", {"vlans": ("a", "b")}, "b") == ({"vlan": "b"},)


@pytest.mark.parametrize(("args", "queries", "expected"), [
    ({"table": "interface_errors"}, ("ports_tx_errors",), ["ports_tx_errors", "ports_rx_errors"]),
    ({"table": "interface"}, ("ports_description", "vlan_detail"), ["ports", "ports_description", "vlan_detail"]),
    ({"table": "port_vlan"}, ("ports",), ["vlan_detail", "ports"]),
])
def test_the_joins_of_exos_keep_their_order(args, queries, expected):
    found = [item["query"] for item in sources.switch_sources(scope("exos", queries), args)]
    assert found == expected


def test_the_local_mac_table_reads_every_enrolled_software_switch():
    inventory = {"switches": ("lan", "dmz")}
    found = sources.switch_sources(scope("fortinet", ("bridge_mac_table",), inventory, ("firewall",)),
                                   {"table": "mac_entry"})
    assert [(item["query"], item["parameters"]) for item in found] == [
        ("bridge_mac_table", {"switch": "lan"}), ("bridge_mac_table", {"switch": "dmz"})]


@pytest.mark.parametrize(("profile", "query"), [
    ("fortinet", "system_status"), ("fortiadc", "system_status"), ("ruckus_unleashed", "system_info"),
    ("exos", "version"), ("linux", "kernel"), ("fabric_engine", "version"),
    ("ruckus_zoneflex", None)])
def test_the_identity_query_of_a_planned_read(profile, query):
    assert sources.identity_query(profile) == query


@pytest.mark.parametrize(("profile", "query", "count"), [
    ("fabric_engine", "version", 3), ("fabric_engine", "lag", 7), ("exos", "version", 1), ("fortinet", "system_status", 1)])
def test_the_command_count_of_a_read(profile, query, count):
    assert sources.commands(sources.source(profile, query), {}) == count


@pytest.mark.parametrize(("tool", "platform", "cap"), [
    ("topology", "exos", 27), ("topology", "fortinet", tools.MULTI_TARGET["topology"]),
    ("topology", "juniper_junos", 11), ("topology", "juniper_junos_els", 15),
    ("history_capture", "juniper_junos_els", tools.MULTI_TARGET["history_capture"]),
    ("history_capture", "exos", tools.MULTI_TARGET["history_capture"])])
def test_the_command_cap_of_one_target(tool, platform, cap):
    assert tools.multi_target_command_cap(tool, platform) == cap


def test_the_snapshot_kinds_by_platform():
    assert kinds.availability(KINDS["dhcp_binding"], scope("exos")) == "unsupported_platform"
    assert kinds.availability(KINDS["user_devices"], scope("fortinet")) is None
    assert kinds.availability(KINDS["user_devices"], scope("exos")) == "unsupported_platform"
    assert kinds.step(KINDS["wifi_clients"], profile="ruckus_unleashed") == {
        "id": "wifi_clients", "tool": "ssh_read", "arguments": {"platform": "ruckus_unleashed", "query": "clients"}}
    assert kinds.step(KINDS["wifi_clients"], profile="fortinet")["tool"] == "wifi_clients"
    assert kinds.step(KINDS["mac"], "S1", profile="fortinet")["arguments"]["managed_switch"] == "S1"


def test_the_topology_plan_of_exos_asks_edp_after_the_ports():
    for queries, query in (((), "edp_neighbors"), (("edp_ports",), "edp_ports")):
        steps = plan.plan(scope("exos", queries), {})
        assert [step["arguments"]["query"] for step in steps if step["id"] == "edp"] == [query]
    assert "edp" not in {step["id"] for step in plan.plan(scope("arista_eos"), {})}


def node(name, platform, **evidence):
    found = collect.Node(name, platform)
    for kind, rows in evidence.items():
        found.evidence[kind] = collect.Evidence(kind, "2026-12-25T00:00:00Z", rows, [])
    return found


def test_a_standalone_exos_peer_is_found_by_its_implicit_slot():
    first = node("a", "exos", interface=[{"name": "1"}],
                 edp=[{"local_port": "1", "neighbor": "b", "neighbor_port": "1:2"}])
    second = node("b", "exos", interface=[{"name": "2"}])
    (found,) = graph._observations({"a": first, "b": second}, lambda: None)
    assert (found.remote_end, found.reason) == (graph.Endpoint("b", "2"), None)


@pytest.mark.parametrize(("value", "platform", "speed"), [
    ("1000", "exos", 1000), ("1000", "cisco_ios", None), ("10 G", "exos", 10000.0), (None, "exos", None)])
def test_the_speed_of_a_port(value, platform, speed):
    assert graph._speed(value, platform) == speed


@pytest.mark.parametrize(("platform", "port"), [("exos", "7"), ("cisco_ios", None), (None, None)])
def test_a_bare_number_names_a_port_only_on_exos(platform, port):
    assert graph._port(SimpleNamespace(platform=platform), "7") == port


def test_a_row_of_another_vdom_is_outside_the_proved_scope():
    outside = layer("fortinet", "topology_fortinet").outside_scope
    assert outside(("multiple", "root"), [{"vdom": "root"}, {"vdom": "lab"}]) is True
    assert outside(("multiple", "root"), [{"vdom": "root"}]) is False
    assert outside(("disable", "root"), [{"vdom": "lab"}]) is False
    assert outside((), [{}]) is False


def event(at, kind, **fields):
    return {"event": kind, "at": f"2026-12-25T00:00:{at:02d}Z", "device": "a", "change_id": "0" * 32, **fields}


def test_an_exos_operation_is_one_interval_of_the_ledger():
    started = event(1, "exos-restore", action="restore", status="started")
    ended = event(5, "exos-restore", action="restore", status="confirmed")
    end = ledger._timestamp("2026-12-25T00:00:09Z")
    (finished, boundaries), reason = ledger._intervals([started, ended], end)
    assert reason is None
    assert finished == [(end - 8, end - 4, None)] and boundaries == [end - 8, end - 4]
    assert ledger._intervals([started], end) == (None, "operation_unfinished")
    assert ledger._intervals([{**started, "status": "other"}], end) == (None, "audit_unreadable")


def test_the_vdom_scope_of_a_fortigate_is_confirmed_once():
    confirm = layer("fortinet", "overview_run_fortinet").confirm_scope
    asked = []

    def call(name, platform, request):
        asked.append((name, platform))
        if name == "vdom.require":
            raise refused("vdom_unverified")
        return {}

    from netops_core.plugins.ft.read.fortios_vdom import VdomRefused as refused
    found = {}
    confirm(SimpleNamespace(ssh_platform="fortinet", read_inventory={}), "text", {"model": "X"}, found, call=call)
    assert asked == [("vdom.scope", "fortinet"), ("vdom.require", "fortinet")]
    assert found == {"identity": {"model": "X"}, "refused": True}
    other = {}
    confirm(SimpleNamespace(ssh_platform="exos"), "text", {}, other, call=call)
    assert other == {}


def test_a_fabric_engine_read_is_marked_before_the_device_is_asked(monkeypatch):
    seen = []
    capture_data = {"status": "incomplete", "identity": {"model": "X"}, "coverage": {"complete": False}}
    monkeypatch.setattr(runner.engine, "_ssh_read_state", lambda *args: (None, "show version", None))
    monkeypatch.setattr(runner.engine, "_fabric_engine_capture",
                        lambda *args: seen.append(args[2]) or (None, 0, [], None, capture_data, None))
    spec = model.ReadSpec("identity", "version", ("identity",))
    budget = SimpleNamespace(remaining=lambda: 1)
    auth = SimpleNamespace(ssh_platform="fabric_engine")
    first = runner._read(auth, spec, budget, {}, identity=True)
    assert (first.reason, first.reachability, first.rc) == (None, "reachable", 0)
    assert runner._read(auth, spec, budget, {}).reason == "source_limit"
    assert seen == ["show version", "show version"]


def test_a_live_row_of_another_vdom_is_refused(monkeypatch):
    monkeypatch.setattr(collect.engine, "read_planned_step", lambda *args: {
        "ok": True, "status": "ok", "source_scope": [], "coverage": {"complete": True}, "records": [{"vdom": "lab"}]})
    monkeypatch.setattr(collect, "_scope", lambda auth, proof: ("multiple", "root"))
    found = collect.Node("a", "fortinet")
    collect._live_read(found, None, {"id": "interface", "cost": 1}, "interface", None, 0,
                       SimpleNamespace(sessions=0), {})
    assert [item["reason"] for item in found.missing] == ["policy_scope"] and not found.evidence
