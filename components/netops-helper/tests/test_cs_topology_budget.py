"""Per-target command accounting from the topology request to the transport."""

import time
from types import SimpleNamespace

import pytest

from netops_core import tools
from netops_core.plugins.ft.identity import dialog as fortinet_dialog
from netops_core.read import overview as core_overview
from netops_helper import engine, plugin_host, query_catalog, registry, sources
from netops_helper.overview.model import Scope
from netops_helper.topology.plan import plan
from test_cisco_qualification import body
from test_fabric_engine_public import PLATFORM as FABRIC, VM, Switch
from test_fabric_engine_triage_health import VERIFIED
from test_firewall_routing_r2 import LIVE
from test_fortigate_tables import fixture as fortigate_capture
from test_fortios_multivdom import Device as VdomDevice, LLDP_DMZ, LLDP_WAN1, VD1, VD1_STATUS
from test_history_store import disk  # noqa: F401
from test_locate_lab_budget import LAB, answers
from test_network_overview import OTHER_SECRET, SECRET, setup  # noqa: F401
from test_network_overview_eos import BASE, PROFILE as EOS, enrolled, eos_output
from test_network_overview_fortinet import Device, capture
from test_topology import (EXOS, FORTI_QUERIES, LLDP, PORTS, REAL, SERIALS, checked_commands, exec_replies,
                           forti_answers, forti_options, reserved_steps, topology, topology_plans)  # noqa: F401
from test_topology_budget import CAPS as OTHER_CAPS, full_plan

IOS, XE, NX = "cisco_ios", "cisco_xe", "cisco_nxos"
CAPS = {IOS: 21, XE: 25, NX: 21}
MODELS = {IOS: "iosvl2", XE: "iolxe", NX: "nxos"}
SWITCH = ("switch",)
ROUTER = ("router",)
STATUS = "get system status"
NEIGHBORS = "diagnose lldp rx neighbor summary"
MEMBERSHIP = "show system interface"


def cisco_device(platform, types=SWITCH, *, number=10, requests=60):
    """Select all reads available to this type, including the optional joins and HA details."""
    scope = Scope(platform, tuple(query_catalog.READ_QUERIES[platform]), {}, types, False)
    queries = [item["query"] for step in plan(scope, {})
               for item in sources.step_sources(scope, step["tool"], step["arguments"])]
    return enrolled(f"unit-{number}", number, platform, dict.fromkeys(("version", *queries)),
                    types=types, requests=requests)


def replay(setup, entry, overrides=None):
    platform = entry["platform"]
    _, directories, _ = LAB[MODELS[platform]]
    replies = answers(platform, directories)
    if platform == XE:
        controller = REAL / "c9800_wireless_controller"
        replies.update({"show vlan brief": body("iol-l2-xe-vlan"),
                        "show interfaces trunk": body("iol-l2-xe-trunk"),
                        "show interfaces status": body("iol-l2-xe-interface-status"),
                        "show redundancy": (controller / "redundancy.out").read_text(),
                        "show chassis rmi": (controller / "chassis_rmi.out").read_text()})
    replies.update(overrides or {})
    fallback = exec_replies(platform)
    setup.handlers[entry["address"]] = lambda cmd, timeout: (
        replies[cmd] if cmd in replies else fallback(cmd, timeout))


def cisco_queries(platform, types):
    """Expected device queries in execution order, before adding the identity of each read."""
    reads = {
        "lldp": ["lldp_neighbors"],
        "interface": ["ip_interfaces" if platform != NX and types == ROUTER else "interfaces"],
        "cdp": ["cdp_neighbors"],
        "port_vlan": ["interfaces_trunk", "interfaces"],
        "lag": ["lag_summary"],
        "vlan": ["vlans"] if platform == NX else ["vlans", "interfaces_trunk"],
    }
    redundancy = []
    if platform == NX:
        redundancy.extend(("vpc_status", "redundancy_status", "vpc_peer_keepalive"))
    elif "switch" in types:
        redundancy.extend(("stack_members", "stack_ports"))
    if platform == XE:
        redundancy.extend(("c9800_redundancy", "c9800_chassis_rmi"))
    if redundancy:
        reads.update({f"redundancy:{query}": [query] for query in redundancy})
        reads["redundancy:version"] = []
    return {name: [*queries, "version"] for name, queries in reads.items()}


def sent(setup, entry):
    return [command for host, command in setup.calls if host == entry["address"]]


@pytest.mark.parametrize("platform,cap", CAPS.items())
@pytest.mark.parametrize("types", [ROUTER, SWITCH, SWITCH + ROUTER], ids=["router", "switch", "both"])
def test_cisco_catalogue_to_wire(setup, topology_plans, platform, cap, types):
    entry = cisco_device(platform, types)
    setup.configure(entry)
    replay(setup, entry)
    node, = topology(setup, source="live")["nodes"]
    specs = reserved_steps(topology_plans, node)
    assert [(s["id"], [item["query"] for item in s["sources"]]) for s in specs] == list(
        cisco_queries(platform, types).items())
    assert sent(setup, entry) == checked_commands(platform, specs)
    assert registry.multi_target_command_cap("topology", platform) == cap
    expected = {IOS: 16, XE: 21, NX: 21}[platform] if types == ROUTER else cap
    assert len(setup.calls) == expected
    assert not any(gap["reason"] == "internal_error" for gap in node["missing"])
    if platform == NX:
        assert node["reads"][0]["status"] == "ok"


def test_only_cisco_topology_uses_the_cisco_limit():
    layer = plugin_host.family_layer(IOS, "read.proxy")
    for platform in (*CAPS, *OTHER_CAPS, "linux", "ruckus_unleashed", "fortiadc", "unknown"):
        for tool, default in tools.MULTI_TARGET.items():
            cap = CAPS.get(platform) if tool == "topology" else None
            assert layer.command_cap(tool, platform) == cap
            expected = OTHER_CAPS.get(platform, default) if tool == "topology" else default
            assert registry.multi_target_command_cap(tool, platform) == (cap or expected)


@pytest.mark.parametrize("platform", [*CAPS, EOS, "exos", "juniper_junos", "juniper_junos_els", "fortinet"])
def test_identity_and_lldp_only(setup, topology_plans, monkeypatch, platform):
    identity = sources.identity_query(platform)
    lldp = "lldp_neighbors" if platform in CAPS else "lldp_neighbors_detail"
    if platform == "fortinet":
        entry = forti_options((), enabled=(identity, "lldp_summary"))
        wire = Device(monkeypatch, answers={**forti_answers(), NEIGHBORS: fortigate_capture("lldp")})
    else:
        types = ("firewall",) if platform == "juniper_junos" else SWITCH
        entry = enrolled("unit-10", 10, platform, (identity, lldp), types=types)
        if platform in CAPS:
            replay(setup, entry)
        elif platform in (EOS, "exos"):
            replies = answers(platform, [BASE if platform == EOS else EXOS])
            setup.handlers[entry["address"]] = lambda cmd, _: replies[cmd]
        else:
            setup.handlers[entry["address"]] = exec_replies(platform)
    setup.configure(entry)
    node, = topology(setup, source="live")["nodes"]
    specs = reserved_steps(topology_plans, node)
    assert [s["id"] for s in specs] == ["lldp", f"redundancy:{identity}"]
    commands = wire.commands if platform == "fortinet" else sent(setup, entry)
    assert commands == checked_commands(platform, specs)
    assert len(commands) == 3


def test_separate_accounts_exact_limit_one_short_exhaustion_and_snapshot(setup, topology_plans, monkeypatch, disk):
    first = cisco_device(XE, requests=25)
    second = cisco_device(NX, number=11, requests=20)
    accounts = {first["address"]: "reader-a", second["address"]: "reader-b"}
    setup.configure(first, second, extra_credentials={
        entry["credential"]: {"kind": "password", "login": accounts[entry["address"]], "value": value}
        for entry, value in ((first, SECRET), (second, OTHER_SECRET))})
    logins = []
    transport = engine.core_ssh.run_command

    def observe(host, port, login, *args, **kwargs):
        logins.append((host, login))
        return transport(host, port, login, *args, **kwargs)

    monkeypatch.setattr(engine.core_ssh, "run_command", observe)
    for entry in (first, second):
        replay(setup, entry)
    result = topology(setup, source="live")
    left, right = result["nodes"]
    assert set(logins) == set(accounts.items())
    for entry, node, count in ((first, left, 25), (second, right, 20)):
        assert node["target"] == entry["name"]
        assert sent(setup, entry) == checked_commands(entry["platform"], reserved_steps(topology_plans, node))
        assert len(sent(setup, entry)) == count
    assert [(s["spec"]["id"], s["reason"]) for s in topology_plans[right["target"]] if s["reason"]] == [
        ("redundancy:version", "read_limit")]
    assert result["edges"]
    setup.calls.clear()
    for node in topology(setup, source="live")["nodes"]:
        assert not reserved_steps(topology_plans, node)
        assert {step["reason"] for step in topology_plans[node["target"]]} == {"rate_limited"}
    assert not setup.calls
    for node in topology(setup, source="snapshot")["nodes"]:
        assert not node["reads"]
        assert all(step["reason"] is None for step in topology_plans[node["target"]])
    assert not setup.calls


@pytest.mark.parametrize("requests,reason", [(3, "source_limit"), (9, "read_limit")])
def test_never_split_a_join_or_fill_the_tail_with_a_cheaper_step(setup, topology_plans, requests, reason):
    entry = cisco_device(NX, requests=requests)
    setup.configure(entry)
    replay(setup, entry)
    result = topology(setup, source="live")
    node, = result["nodes"]
    specs = reserved_steps(topology_plans, node)
    assert [s["id"] for s in specs] == (["lldp"] if requests == 3 else ["lldp", "interface", "cdp"])
    assert sent(setup, entry) == checked_commands(NX, specs)
    denied = {s["spec"]["id"]: s["reason"] for s in topology_plans[entry["name"]] if s["reason"]}
    assert denied.pop("port_vlan") == reason
    assert set(denied.values()) == {"read_limit"}
    assert result["edges"] and result["status"] == "partial"


def test_read_outside_policy_in_the_middle_does_not_consume_quota(setup, topology_plans):
    entry = cisco_device(NX, requests=19)
    entry["helper"]["enabled_queries"].remove("cdp_neighbors")
    setup.configure(entry)
    replay(setup, entry)
    node, = topology(setup, source="live")["nodes"]
    specs = reserved_steps(topology_plans, node)
    assert [(s["spec"]["id"], s["reason"]) for s in topology_plans[entry["name"]] if s["reason"]] == [
        ("cdp", "policy_scope")]
    assert [spec["id"] for spec in specs] == [name for name in cisco_queries(NX, SWITCH) if name != "cdp"]
    assert sent(setup, entry) == checked_commands(NX, specs)
    assert len(setup.calls) == 19


def test_target_deadline_preserves_earlier_evidence(setup, topology_plans, monkeypatch):
    entry = cisco_device(NX)
    setup.configure(entry)
    replay(setup, entry)
    respond = setup.handlers[entry["address"]]
    elapsed = 0
    monkeypatch.setattr(core_overview, "time", SimpleNamespace(monotonic=lambda: time.monotonic() + elapsed))

    def advance(command, timeout):
        nonlocal elapsed
        elapsed += 4.5
        return respond(command, timeout)

    setup.handlers[entry["address"]] = advance
    result = topology(setup, source="live", timeout_seconds=45)
    node, = result["nodes"]
    specs = reserved_steps(topology_plans, node)
    assert elapsed == 31.5
    assert sent(setup, entry) == checked_commands(NX, specs)[:7]
    assert {gap["read_id"] for gap in node["missing"] if gap["reason"] == "timeout"} == {
        spec["id"] for spec in specs[3:]}
    assert result["edges"] and node["reads"][0]["status"] == "ok"


@pytest.mark.parametrize("refused", [True, False], ids=["refused", "unparsed"])
def test_failed_xe_vlan_skips_only_the_dependent_join(setup, topology_plans, refused):
    entry = cisco_device(XE)
    setup.configure(entry)
    # The router refused the switch command. A damaged copy of the switch reply has no usable rows either.
    reply = (answers(XE, LAB["iolxe"][1])["show vlan brief"] if refused
             else body("iol-l2-xe-vlan").splitlines()[2][:10])
    replay(setup, entry, {"show vlan brief": reply})
    node, = topology(setup, source="live")["nodes"]
    specs = reserved_steps(topology_plans, node)
    assert [s["cost"] for s in specs if s["id"] == "vlan"] == [4]
    expected = checked_commands(XE, specs)
    start = expected.index("show vlan brief") + 1
    assert expected[start:start + 2] == ["show version", "show interfaces trunk"]
    assert sent(setup, entry) == expected[:start] + expected[start + 2:]
    reason = "permission_denied" if refused else "unparsed"
    assert [gap["reason"] for gap in node["missing"] if gap.get("read_id") == "vlan"] == [reason]
    assert node["reads"][-1]["status"] == "ok"


def test_remaining_quota_cuts_the_prefix_even_if_a_later_step_would_fit(setup, topology_plans):
    entry = cisco_device(NX, requests=30)
    setup.configure(entry)
    replay(setup, entry)
    first, = topology(setup, source="live")["nodes"]
    assert len(checked_commands(NX, reserved_steps(topology_plans, first))) == len(setup.calls) == 21
    setup.calls.clear()
    result = topology(setup, source="live")
    node, = result["nodes"]
    specs = reserved_steps(topology_plans, node)
    assert [s["id"] for s in specs] == ["lldp", "interface", "cdp"]
    assert sent(setup, entry) == checked_commands(NX, specs)
    assert [step["reason"] for step in topology_plans[entry["name"]]] == [None] * 3 + ["rate_limited"] * 7
    assert result["edges"]


@pytest.mark.parametrize("short", [True, False])
def test_eos_trunk_join_with_and_without_status(setup, topology_plans, short):
    entry, _ = full_plan(EOS)
    if short:
        entry["helper"]["enabled_queries"].remove("interfaces")
    setup.configure(entry)
    replies = answers(EOS, [BASE])
    setup.handlers[entry["address"]] = lambda cmd, _: (
        eos_output(cmd, pair=True) if cmd.startswith("show mlag") else replies[cmd])
    node, = topology(setup, source="live")["nodes"]
    specs = reserved_steps(topology_plans, node)
    assert sent(setup, entry) == checked_commands(EOS, specs)
    assert len(setup.calls) == (13 if short else 17)
    assert [s["cost"] for s in specs if s["id"] == "port_vlan"] == [2 if short else 4]
    assert node["reads"][0]["status"] == "ok"


@pytest.mark.parametrize("short", [True, False])
def test_fabric_identity_and_logout_on_every_session(setup, topology_plans, monkeypatch, short):
    entry, _ = full_plan(FABRIC)
    queries = ["lldp_neighbors"] if short else ["lldp_neighbors", "port_state", "lag", "vlan_summary"]
    if short:
        entry["helper"]["enabled_queries"] = ["version", *queries]
    setup.configure(entry, extra_credentials={
        entry["credential"]: {"kind": "password", "login": "observer", "value": SECRET}})
    wire = Switch(output={VM[q]["command"]: VM[q]["text"] for q in queries})
    monkeypatch.setattr(plugin_host.xt_layer("identity.fabric_engine_ssh"), "_Terminal", wire.terminal)
    node, = topology(setup, source="live")["nodes"]
    specs = reserved_steps(topology_plans, node)
    assert [([item["query"] for item in s["sources"]], s["cost"]) for s in specs] == [
        ([q, "version"], 7) for q in queries]
    assert wire.commands == [line for q in queries
                             for line in (*VERIFIED[:-1], VM[q]["command"], VERIFIED[-1], "logout")]
    assert len(wire.commands) == (7 if short else 28)


def fortigate_entry(children=(), vdoms=()):
    entry, _ = full_plan("fortinet")
    enabled = dict.fromkeys((*entry["helper"]["enabled_queries"], *FORTI_QUERIES))
    return forti_options(children, enabled=enabled, vdoms=vdoms)


@pytest.mark.parametrize("children", [(), SERIALS], ids=["local", "fortilink"])
def test_fortilink_shares_the_controllers_prefix(setup, topology_plans, monkeypatch, children):
    setup.configure(fortigate_entry(children))
    wire = Device(monkeypatch, answers={
        **forti_answers(), NEIGHBORS: fortigate_capture("lldp"),
        "get system interface physical": fortigate_capture("physical"),
        "show system virtual-switch": LIVE["60f"]["virtual-switch"],
        "get system interface": LIVE["60f"]["switch-interfaces"],
        MEMBERSHIP: fortigate_capture("vlans"), "get system ha status": capture("ha_status", "80f_active_passive")})
    result = topology(setup, source="live")
    for node in result["nodes"]:
        reserved_steps(topology_plans, node)
    expected = []
    for serial in children:
        expected.extend([(f"lldp@{serial}", 2, [STATUS, f"{LLDP} {serial}"]),
                         (f"interface@{serial}", 2, [STATUS, f"{PORTS} {serial}"])])
    # Optional membership checks are reserved but unnecessary in single-VDOM mode.
    expected.extend([("lldp", 4, [STATUS, NEIGHBORS]), ("interface", 4, [STATUS, "get system interface physical"])])
    steps = topology_plans["controller"]
    if children:
        assert [s["spec"]["id"] for s in steps if s["reason"] == "read_limit"] == [
            "port_vlan", "vlan", "redundancy:system_status", "redundancy:ha_status"]
        assert any(edge["status"] == "confirmed" for edge in result["edges"])
    else:
        expected.extend([
            ("port_vlan", 4, [STATUS, "show system virtual-switch", STATUS, "get system interface"]),
            ("vlan", 2, [STATUS, MEMBERSHIP]), ("redundancy:system_status", 1, [STATUS]),
            ("redundancy:ha_status", 2, [STATUS, "get system ha status"])])
    assert [(s["spec"]["id"], s["spec"]["cost"]) for s in steps if s["reason"] is None] == [
        (name, cost) for name, cost, _ in expected]
    assert wire.commands == [cmd for _, _, commands in expected for cmd in commands]
    assert len(setup.bridge.proxy.rate_history["controller"]) == (16 if children else 17)


def test_multiple_vdoms_reserve_the_scope_and_stop_before_the_second_table(setup, topology_plans, monkeypatch):
    setup.configure(fortigate_entry(vdoms=("root", VD1)))
    prompt = f"FortiGate-60F ({VD1}) # "
    wire = VdomDevice("521-A-vd1-arp", "523-A-vd1-intfshow", override={
        (prompt, NEIGHBORS): (LLDP_DMZ + "\n" + LLDP_WAN1, prompt)})
    terminal = wire.session()

    def run(command, **options):
        wire.sent.append(command)
        assert command == STATUS
        return fortinet_dialog.FortinetResult(0, VD1_STATUS.encode(), "", "", "")

    terminal.run = run
    monkeypatch.setattr(engine.core_session, "fortinet_session", lambda *args, **kwargs: terminal)
    result = topology(setup, source="live")
    node, = result["nodes"]
    spec, = reserved_steps(topology_plans, node)
    assert (spec["id"], spec["cost"]) == ("lldp", 10)
    assert [item["query"] for item in spec["sources"]] == ["lldp_summary", "interface_vlan_ids", "system_status"]
    assert [s["reason"] for s in topology_plans["controller"]] == [None] + ["read_limit"] * 5
    assert wire.sent == [STATUS, "config vdom", f"edit {VD1}", NEIGHBORS, MEMBERSHIP, "end"]
    assert not wire.unexpected
    assert {item["local_port"] for item in result["unknown_neighbors"]} == {"dmz"}
