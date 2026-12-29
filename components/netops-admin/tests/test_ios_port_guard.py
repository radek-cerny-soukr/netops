"""Port check of a one-shot action on Cisco IOS and IOS XE in admin_gate=enforce (NetOps 1.0.19, ios_port_guard).

The answers of the management path (show tcp brief -> show ip route -> show ip arp -> show mac address-table address)
and of show spanning-tree root are real captures of the GNS3 lab nodes IOSvL2 15.2(20200924:215240) and IOL-L2 XE
17.18.2 (fixtures/port_guard/ios, PROVENANCE.md). The preview and apply run the real path (ios_cycle, execute,
exec_ios prechecks, port_guard) against FakeIos; an answer that the lab could not produce is derived from a capture and
says so. Scenarios S1-S9 of the 1.0.19 design, section (c), as far as they apply to IOS."""

import json
import re
from pathlib import Path

import pytest

from netops_admin import gate, plugin_host, port_guard
from netops_core.plugins.cs.adapter.ios_port_guard import Unreadable
from oneshot_endpoint_replay import capture, replay
from test_ios_ios_port_maintenance import PORT as IOS_PORT, codes, cycle, device_with, runtime_for
from test_ios_xe_port_maintenance import Switch, make_runtime as xe_runtime
from test_port_guard import enforcing, recorded

ios_cycle = plugin_host.cisco_layer("adapter.ios_cycle")
ios_port_guard = plugin_host.cisco_layer("adapter.ios_port_guard")

CAPTURES = Path(__file__).parent / "fixtures" / "port_guard" / "ios"
NODES = {"ios": "iosvl2-15.2", "iosxe": "iol-l2-xe-17.18.2"}
UPLINK = {"ios": "Gi0/0", "iosxe": "Et0/0"}
PEER = "198.51.100.36"
GATEWAY = "203.0.113.1"
GATEWAY_MAC = "0000.5e00.5301"
NEW_COMMANDS = ("show ip route", "show ip arp", "show mac address-table address", "show spanning-tree")
# IOSvL2 15.2 with "no ip routing" and "ip default-gateway" (real captures; IOL-L2 XE 17.18.2 drops its SSH sessions
# after "no ip routing" in the lab, so its routing-less answers could not be read and the IOSvL2 ones stand for both)
NO_ROUTING = CAPTURES / "iosvl2-15.2-no-ip-routing"
CLIENT = "203.0.113.53"
CLIENT_MAC = "0000.5e00.5305"


def real(platform, command):
    """The captured answer of one command on the lab node of the platform."""
    commands = json.loads((CAPTURES / NODES[platform] / "commands.json").read_text(encoding="utf-8"))
    name, = [name for name, shown in commands.items() if shown == command]
    return (CAPTURES / NODES[platform] / name).read_text(encoding="utf-8")


def fake_addresses(text, fake_peer):
    """The captures carry the anonymized management subnet 203.0.113.0/24 and SSH peer 198.51.100.36; the fake
    devices hold the management SVI in 192.0.2.0/24 and their own SSH peer."""
    return text.replace("203.0.113.", "192.0.2.").replace(PEER, fake_peer)


def path_answers(platform, fake_peer):
    """The real management path of the lab: the peer is only behind the default route (% Network not in table), the
    static default route names the gateway without an interface, its connected route is on Vlan99, its ARP entry and
    its FDB entry on the uplink port."""
    commands = ("show ip route %s" % PEER, "show ip route 0.0.0.0", "show ip route %s" % GATEWAY,
                "show ip arp %s" % GATEWAY, "show mac address-table address %s vlan 99" % GATEWAY_MAC,
                "show spanning-tree root")
    return {fake_addresses(command, fake_peer): fake_addresses(real(platform, command), fake_peer)
            for command in commands}


def without_routing(command):
    """The captured answer of one command on IOSvL2 15.2 without ip routing."""
    commands = json.loads((NO_ROUTING / "commands.json").read_text(encoding="utf-8"))
    name, = [name for name, shown in commands.items() if shown == command]
    return (NO_ROUTING / name).read_text(encoding="utf-8")


def setup(platform, tmp_path, monkeypatch, *, neighbors=False, tagged=False):
    if platform == "iosxe":
        device = Switch(poe=True)
        port, make_runtime = device.port, xe_runtime
    else:
        device = device_with("switchport mode access", poe={"device": True})
        port, make_runtime = IOS_PORT, runtime_for
    peer = re.search(r"\s([0-9.]+)\.[0-9]+\s+ESTAB", device.query("show tcp brief")).group(1)
    answers = {"show lldp neighbors": capture(f"{platform}-lldp-summary" + ("" if neighbors else "-empty")),
               "show cdp neighbors": capture(f"{platform}-cdp-summary-empty")}
    if neighbors:
        answers["show lldp neighbors detail"] = capture(f"{platform}-lldp-ap")
    if tagged:
        answers[f"show interfaces {port} switchport"] = capture(f"{platform}-trunk")
        device._set(port, re.compile("^switchport mode "), "switchport mode trunk")
    answers.update(path_answers(platform, peer))
    device.saved = list(device.lines)
    replay(monkeypatch, device, answers)
    return device, make_runtime(tmp_path, device), port, answers, peer


def preview(runtime, action, port, impact):
    return ios_cycle.preview(runtime, "lab-ios", action, cycle(action, port, impact=impact))


def refused(result, code):
    assert result["result"] == "rejected" and result["reason_codes"] == [code], result
    assert not result.get("plan_sha256")


def new_reads(commands):
    return [command for command in commands if command.startswith(NEW_COMMANDS)]


ACTIONS = [ios_cycle.BOUNCE, ios_cycle.POE]


# --- parsers over the real captures ---------------------------------------------------------------------------

@pytest.mark.parametrize("platform", NODES)
def test_route_answers_of_both_images(platform):
    assert ios_port_guard.route_paths(real(platform, "show ip route %s" % PEER), PEER) == ("none", [])
    # a static default route names its next hop without an interface (resolved by the route of the next hop)
    assert ios_port_guard.route_paths(real(platform, "show ip route 0.0.0.0"), "0.0.0.0") == (
        "route", [(GATEWAY, None)])
    assert ios_port_guard.route_paths(real(platform, "show ip route %s" % GATEWAY), GATEWAY) == (
        "route", [(None, "Vlan99")])
    with pytest.raises(Unreadable, match="another route"):
        ios_port_guard.route_paths(real(platform, "show ip route %s" % GATEWAY), "192.0.2.9")


def test_route_answer_of_the_ios_subnet_form_and_of_a_routed_next_hop():
    helper = Path(__file__).parents[2] / "netops-helper" / "tests" / "fixtures" / "real" / "cisco_ios"
    # IOSvL2 15.2, show ip route for an address of a known major network without its subnet (real capture)
    subnet = (helper / "iosvl2_15.2.20200924" / "route_lookup.txt").read_text(encoding="utf-8")
    assert ios_port_guard.route_paths(subnet, "192.0.2.77") == ("none", [])
    # derived from the captured layout: an ECMP route with "from ..., via" descriptors
    ecmp = ("Routing entry for 0.0.0.0/0, supernet\n  Known via \"ospf 1\", distance 110, metric 1\n"
            "  Routing Descriptor Blocks:\n  * 192.0.2.1, from 192.0.2.1, 00:01:02 ago, via Vlan10\n"
            "      Route metric is 1, traffic share count is 1\n"
            "    192.0.2.129, from 192.0.2.129, 00:01:02 ago, via GigabitEthernet0/1\n"
            "      Route metric is 1, traffic share count is 1\n")
    assert ios_port_guard.route_paths(ecmp, "0.0.0.0") == (
        "route", [("192.0.2.1", "Vlan10"), ("192.0.2.129", "GigabitEthernet0/1")])
    # a switch without ip routing (the layout of the IOSvL2 capture without ip routing)
    assert ios_port_guard.route_paths("Default gateway is 192.0.2.1\n\nHost               Gateway           "
                                      "Last Use    Total Uses  Interface\nICMP redirect cache is empty\n",
                                      PEER) == ("gateway", [("192.0.2.1", None)])
    with pytest.raises(Unreadable):
        ios_port_guard.route_paths("Routing entry for 0.0.0.0/0, supernet\n", "0.0.0.0")


@pytest.mark.parametrize("platform", NODES)
def test_arp_fdb_and_spanning_tree_answers_of_both_images(platform):
    uplink, lag = UPLINK[platform], "Po7"
    assert ios_port_guard.arp_entry(real(platform, "show ip arp %s" % GATEWAY), GATEWAY) == (GATEWAY_MAC, "Vlan99")
    # IOS prints nothing for an address without an ARP entry
    assert real(platform, "show ip arp %s" % PEER) == ""
    assert ios_port_guard.arp_entry("", PEER) is None
    full = {"Gi0/0": "GigabitEthernet0/0", "Et0/0": "Ethernet0/0"}[uplink]
    assert ios_port_guard.fdb_ports(real(platform, "show mac address-table address %s vlan 99" % GATEWAY_MAC),
                                    GATEWAY_MAC, "99") == [full]
    commands = json.loads((CAPTURES / NODES[platform] / "commands.json").read_text(encoding="utf-8"))
    lag_command, = [shown for shown in commands.values() if shown.endswith("vlan 976")]
    mac = lag_command.split()[4]
    assert ios_port_guard.fdb_ports(real(platform, lag_command), mac, "976") == ["Port-channel7"]
    absent = [shown for shown in commands.values() if shown.startswith("show mac address-table address")
              and shown.endswith("vlan 99") and GATEWAY_MAC not in shown][0]
    assert ios_port_guard.fdb_ports(real(platform, absent), absent.split()[4], "99") == []
    roots = ios_port_guard.root_ports(real(platform, "show spanning-tree root"))
    assert roots == ({full, "Port-channel7"} if platform == "iosxe" else {full})
    assert lag  # the LAG of the lab is the root port of VLAN 976 on IOL-L2 XE only


def test_route_answers_without_ip_routing():
    """IOSvL2 15.2 with no ip routing answers every lookup, also of an address of its own subnet, with the default
    gateway (real captures)."""
    for target in (PEER, "0.0.0.0", GATEWAY, CLIENT):
        assert ios_port_guard.route_paths(without_routing("show ip route %s" % target), target) == (
            "gateway", [(GATEWAY, None)])
    assert ios_port_guard.arp_entry(without_routing("show ip arp %s" % CLIENT), CLIENT) == (CLIENT_MAC, "Vlan99")
    assert ios_port_guard.fdb_ports(without_routing("show mac address-table address %s vlan 99" % CLIENT_MAC),
                                    CLIENT_MAC, "99") == ["GigabitEthernet0/0"]


def test_spanning_tree_without_instances_and_unknown_answers():
    helper = Path(__file__).parents[2] / "netops-helper" / "tests" / "fixtures" / "real"
    for path in ("cisco_xe/iolxe_17.18.2/stp_tree.txt", "cisco_ios/router-path/iosv/stp"):
        assert ios_port_guard.root_ports((helper / path).read_text(encoding="utf-8")) == set()
    with pytest.raises(Unreadable):
        ios_port_guard.root_ports("VLAN0001 32769 0000.5e00.5302 0 2 20 15\n")
    with pytest.raises(Unreadable):
        ios_port_guard.fdb_ports("Vlan Mac Address Type Ports\n", GATEWAY_MAC, "99")


@pytest.mark.parametrize("platform", NODES)
def test_refused_reads_are_unreadable(platform):
    # IOL-L2 XE and IOSvL2 without the VRF: the route and ARP forms answer with an error (real captures)
    for command in ("show ip route vrf Mgmt-vrf %s" % PEER, "show ip arp vrf Mgmt-vrf %s" % GATEWAY):
        with pytest.raises(Unreadable, match="%"):
            ios_port_guard._read(lambda _command, text=real(platform, command): text, command)


class _Snapshot:
    def __init__(self, lines):
        self.lines = lines

    def interface_lines(self, name):
        return self.lines.get(name, [])


def test_out_of_band_session_reads_only_the_route_in_its_vrf():
    """The session reaches the device on its management port in Mgmt-vrf; the route lookup in the VRF names
    that port, so no ARP or FDB read follows (route answer derived from the captured connected route)."""
    tcp = real("iosxe", "show tcp brief")
    answers = {
        "show ip route vrf Mgmt-vrf %s" % PEER: "% Network not in table\n",
        "show ip route vrf Mgmt-vrf 0.0.0.0": real("iosxe", "show ip route 0.0.0.0"),
        "show ip route vrf Mgmt-vrf %s" % GATEWAY: real("iosxe", "show ip route %s" % GATEWAY).replace(
            "Vlan99", "GigabitEthernet0/0"),
        "show spanning-tree root": real("iosxe", "show spanning-tree root"),
    }
    sent = []

    def query(command):
        sent.append(command)
        return answers[command]

    snapshot = _Snapshot({"GigabitEthernet0/0": ["vrf forwarding Mgmt-vrf", "ip address 203.0.113.58 255.255.255.0"]})
    with port_guard.observing() as facts:
        ios_port_guard.observe(query, snapshot, "GigabitEthernet1/0/4", tcp, {"203.0.113.58": "GigabitEthernet0/0"})
    assert facts.management.result == port_guard.ELSEWHERE
    assert facts.port.stp_root is False
    assert not [command for command in sent if command.startswith(("show ip arp", "show mac address-table"))]


def test_without_ip_routing_the_subnet_of_the_session_interface_must_be_known():
    """A management SVI without an address in the running configuration (ip address dhcp): the peer cannot be placed
    inside or outside its subnet, so the reading fails instead of guessing the gateway."""
    tcp = without_routing("show tcp brief")
    answers = {"show ip route %s" % PEER: without_routing("show ip route %s" % PEER),
               "show spanning-tree root": real("ios", "show spanning-tree root")}
    snapshot = _Snapshot({"Vlan99": ["ip address dhcp"]})
    with port_guard.observing() as facts:
        ios_port_guard.observe(answers.__getitem__, snapshot, "GigabitEthernet1/3", tcp, {"203.0.113.52": "Vlan99"})
    assert facts.management.result == port_guard.UNREADABLE
    assert "subnet of Vlan99" in facts.management.detail


# --- the pipeline: preview and apply ------------------------------------------------------------------------------

@pytest.mark.parametrize("platform", NODES)
@pytest.mark.parametrize("action", ACTIONS)
def test_free_access_port_runs_in_enforce_after_reading_the_management_path(tmp_path, monkeypatch, platform, action):
    """The management path leaves through the uplink, the port is an access port without a neighbor and
    without a learned MAC address and is not a root port: the action is ready in enforce; warn keeps 1.0.18."""
    device, runtime, port, _, peer = setup(platform, tmp_path, monkeypatch)
    with recorded(monkeypatch, device) as commands:
        warn = preview(runtime, action, port, port)
        assert warn["result"] == "ready", warn
        assert not new_reads(commands)
        commands.clear()
        with gate.use(enforcing(warn)):
            enforce = preview(runtime, action, port, port)
    assert enforce["result"] == "ready", enforce
    assert new_reads(commands) == [
        "show ip route %s" % peer, "show ip route 0.0.0.0", "show ip route 192.0.2.1", "show ip arp 192.0.2.1",
        "show mac address-table address %s vlan 99" % GATEWAY_MAC, "show spanning-tree root"]
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks and "does not carry the management path" in checks[0]
    assert device.applied_blocks == [] and not runtime.store.records()


@pytest.mark.parametrize("platform", NODES)
@pytest.mark.parametrize("action", ACTIONS)
def test_port_that_carries_the_management_path_is_refused(tmp_path, monkeypatch, platform, action):
    """The next hop of the session is learned on the port of the action (the captured FDB row moved to the
    port; the lab keeps its management VLAN, which the existing check refuses first, off every other port)."""
    device, runtime, port, answers, _ = setup(platform, tmp_path, monkeypatch)
    command = "show mac address-table address %s vlan 99" % GATEWAY_MAC
    short = {"ios": "Gi1/3", "iosxe": "Gi1/0/4"}[platform]
    answers[command] = answers[command].replace(UPLINK[platform] + "\n", short + "\n")
    warn = preview(runtime, action, port, port)
    assert warn["result"] == "ready", warn
    with gate.use(enforcing(warn)):
        result = preview(runtime, action, port, port)
    refused(result, "port_management_path")
    assert "carries the management path" in result["reasons"][0] and GATEWAY_MAC in result["reasons"][0]
    assert device.applied_blocks == [] and not runtime.store.records()


@pytest.mark.parametrize("platform", NODES)
@pytest.mark.parametrize("failure", ["route-refused", "arp-missing", "fdb-empty", "vrf-missing"])
def test_failed_management_path_reading_is_refused(tmp_path, monkeypatch, platform, failure):
    """A refused command, a missing ARP entry, an empty FDB answer (real captures of each answer) refuse with
    port_management_path_unreadable and name the step."""
    device, runtime, port, answers, peer = setup(platform, tmp_path, monkeypatch)
    if failure == "route-refused":
        answers["show ip route %s" % peer] = real(platform, "show ip arp vrf Mgmt-vrf %s" % GATEWAY)
        step = "show ip route %s" % peer
    elif failure == "arp-missing":
        answers["show ip arp 192.0.2.1"] = real(platform, "show ip arp %s" % PEER)
        step = "show ip arp 192.0.2.1"
    elif failure == "fdb-empty":
        commands = json.loads((CAPTURES / NODES[platform] / "commands.json").read_text(encoding="utf-8"))
        absent = [shown for shown in commands.values() if shown.startswith("show mac address-table address")
                  and shown.endswith("vlan 99") and GATEWAY_MAC not in shown][0]
        answers["show mac address-table address %s vlan 99" % GATEWAY_MAC] = real(platform, absent)
        step = "is not learned"
    else:
        answers["show ip route %s" % peer] = real(platform, "show ip route vrf Mgmt-vrf %s" % PEER)
        step = "does not exist"
    warn = preview(runtime, ios_cycle.BOUNCE, port, port)
    assert warn["result"] == "ready", warn
    with gate.use(enforcing(warn)):
        result = preview(runtime, ios_cycle.BOUNCE, port, port)
    refused(result, "port_management_path_unreadable")
    assert step in result["reasons"][0]
    assert device.applied_blocks == []


@pytest.mark.parametrize("platform", NODES)
def test_root_port_and_unreadable_spanning_tree_are_refused(tmp_path, monkeypatch, platform):
    """S9 as decided by port_guard: the root port of a VLAN is refused (the captured root port row moved to the
    port); an answer that is not recognised refuses with port_neighbor_unreadable."""
    device, runtime, port, answers, _ = setup(platform, tmp_path, monkeypatch)
    short = {"ios": "Gi1/3", "iosxe": "Gi1/0/4"}[platform]
    warn = preview(runtime, ios_cycle.BOUNCE, port, port)
    original = answers["show spanning-tree root"]
    with gate.use(enforcing(warn)):
        answers["show spanning-tree root"] = original.replace(UPLINK[platform] + " ", short + " ", 1)
        refused(preview(runtime, ios_cycle.BOUNCE, port, port), "port_spanning_tree_root")
        answers["show spanning-tree root"] = real(platform, "show ip arp vrf Mgmt-vrf %s" % GATEWAY)
        result = preview(runtime, ios_cycle.BOUNCE, port, port)
    refused(result, "port_neighbor_unreadable")
    assert "spanning" in result["reasons"][0]


@pytest.mark.parametrize("platform", NODES)
def test_consent_is_asked_before_any_new_read(tmp_path, monkeypatch, platform):
    """A connected port without endpoint_impact asks for the consent as in 1.0.18, without a new command; the reads
    follow once the consent is given."""
    device, runtime, port, _, _ = setup(platform, tmp_path, monkeypatch)
    warn = preview(runtime, ios_cycle.BOUNCE, port, port)
    with recorded(monkeypatch, device) as commands:
        with gate.use(enforcing(warn)):
            refused(preview(runtime, ios_cycle.BOUNCE, port, None), "endpoint_impact_required")
    assert not new_reads(commands)


PATH_READS = ["show ip route %s", "show ip route 0.0.0.0", "show ip route 192.0.2.1", "show ip arp 192.0.2.1",
              "show mac address-table address %s vlan 99" % GATEWAY_MAC]


@pytest.mark.parametrize("platform", NODES)
@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_access_point_reads_the_management_path_in_enforce_only(tmp_path, monkeypatch, platform, action, tagged):
    """Rule g of port_guard: an access point identified by LLDP (access port or trunk) passes in enforce only after
    the management path is read (here over the uplink: ready); no spanning-tree read; warn keeps the reads of 1.0.18."""
    device, runtime, port, _, peer = setup(platform, tmp_path, monkeypatch, neighbors=True, tagged=tagged)
    with recorded(monkeypatch, device) as commands:
        warn = preview(runtime, action, port, port)
        assert warn["result"] == "ready", warn
        warn_commands = list(commands)
        commands.clear()
        with gate.use(enforcing(warn)):
            enforce = preview(runtime, action, port, port)
    assert enforce["result"] == "ready", enforce
    assert not new_reads(warn_commands)
    assert new_reads(commands) == [PATH_READS[0] % peer, *PATH_READS[1:]]
    assert [command for command in commands if not command.startswith(NEW_COMMANDS)] == warn_commands
    checks = [check for check in enforce["prechecks"] if check.startswith("port check")]
    assert checks and "access point" in checks[0] and "management path does not use the port" in checks[0]


@pytest.mark.parametrize("platform", NODES)
@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_access_point_on_the_management_path_is_refused(tmp_path, monkeypatch, platform, tagged):
    """The Admin session runs over the access point: the next hop of the session is learned on the port of the access
    point (the captured FDB row moved to the port). Both actions are refused with port_management_path, no write."""
    device, runtime, port, answers, _ = setup(platform, tmp_path, monkeypatch, neighbors=True, tagged=tagged)
    command = "show mac address-table address %s vlan 99" % GATEWAY_MAC
    short = {"ios": "Gi1/3", "iosxe": "Gi1/0/4"}[platform]
    answers[command] = answers[command].replace(UPLINK[platform] + "\n", short + "\n")
    warn = preview(runtime, ios_cycle.BOUNCE, port, port)
    assert warn["result"] == "ready", warn
    with gate.use(enforcing(warn)):
        for action in ACTIONS:
            result = preview(runtime, action, port, port)
            refused(result, "port_management_path")
            assert "carries the management path" in result["reasons"][0]
    assert device.applied_blocks == [] and not runtime.store.records()


@pytest.mark.parametrize("platform", NODES)
def test_access_point_with_a_failed_management_path_reading_is_refused(tmp_path, monkeypatch, platform):
    device, runtime, port, answers, peer = setup(platform, tmp_path, monkeypatch, neighbors=True)
    answers["show ip route %s" % peer] = real(platform, "show ip arp vrf Mgmt-vrf %s" % GATEWAY)
    warn = preview(runtime, ios_cycle.BOUNCE, port, port)
    assert warn["result"] == "ready", warn
    with gate.use(enforcing(warn)):
        result = preview(runtime, ios_cycle.BOUNCE, port, port)
    refused(result, "port_management_path_unreadable")
    assert "show ip route %s" % peer in result["reasons"][0]
    assert device.applied_blocks == []


@pytest.mark.parametrize("platform", NODES)
def test_apply_reads_the_path_again_before_the_write(tmp_path, monkeypatch, platform):
    """The check repeats right before the off step: a path that moved onto the port after the preview refuses the
    action before any write; an unchanged path runs the bounce."""
    device, runtime, port, answers, _ = setup(platform, tmp_path, monkeypatch)
    warn = preview(runtime, ios_cycle.BOUNCE, port, port)
    request = cycle(ios_cycle.BOUNCE, port, impact=port)
    with gate.use(enforcing(warn)):
        approved = ios_cycle.preview(runtime, "lab-ios", ios_cycle.BOUNCE, request)
        assert approved["result"] == "ready", approved
        command = "show mac address-table address %s vlan 99" % GATEWAY_MAC
        short = {"ios": "Gi1/3", "iosxe": "Gi1/0/4"}[platform]
        kept = answers[command]
        answers[command] = kept.replace(UPLINK[platform] + "\n", short + "\n")
        assert codes(ios_cycle.apply, runtime, "lab-ios", ios_cycle.BOUNCE, request,
                     expected_plan_sha256=approved["plan_sha256"]) == ["port_management_path"]
        assert device.applied_blocks == []
        answers[command] = kept
        again = cycle(ios_cycle.BOUNCE, port, request_id="ios-port-guard-apply-0002", impact=port)
        approved = ios_cycle.preview(runtime, "lab-ios", ios_cycle.BOUNCE, again)
        with recorded(monkeypatch, device) as commands:
            result = ios_cycle.apply(runtime, "lab-ios", ios_cycle.BOUNCE, again,
                                     expected_plan_sha256=approved["plan_sha256"])
    assert result["result"] == "confirmed", (result.get("reason"), result.get("steps"))
    # the plan that apply rebuilds and the last check before the off step read the path once each
    assert commands.count("show mac address-table address %s vlan 99" % GATEWAY_MAC) == 2


# --- a switch without ip routing (Default gateway is A) ------------------------------------------------------------

def routing_less(platform, answers, device, peer):
    """The answers of IOSvL2 15.2 without ip routing for the fake device (management SVI 192.0.2.x/24, the gateway
    192.0.2.1 and the local client 192.0.2.53, learned on the uplink); the SSH peer is peer."""
    commands = ("show ip route %s" % PEER, "show ip route %s" % CLIENT, "show ip route %s" % GATEWAY,
                "show ip arp %s" % CLIENT, "show ip arp %s" % GATEWAY,
                "show mac address-table address %s vlan 99" % CLIENT_MAC,
                "show mac address-table address %s vlan 99" % GATEWAY_MAC)
    answers.update({fake_addresses(command, peer): fake_addresses(without_routing(command), peer)
                    for command in commands})
    answers["show ip route 0.0.0.0"] = fake_addresses(without_routing("show ip route 0.0.0.0"), peer)
    uplink = UPLINK[platform]
    for mac in (CLIENT_MAC, GATEWAY_MAC):
        command = "show mac address-table address %s vlan 99" % mac
        answers[command] = answers[command].replace("Gi0/0\n", uplink + "\n")
    tcp = device.query("show tcp brief")
    answers["show tcp brief"] = tcp
    return tcp


def local_client(platform, answers, device):
    """The SSH client 192.0.2.53 sits in the subnet of the management SVI; the switch has no ARP entry of its unused
    gateway (the real empty answer of an absent entry)."""
    tcp = routing_less(platform, answers, device, "192.0.2.53")
    current = re.search(r"\s([0-9.]+)\.([0-9]+)\s+ESTAB", tcp)
    answers["show tcp brief"] = tcp.replace(current.group(1) + "." + current.group(2), "192.0.2.53." + current.group(2))
    answers["show ip arp 192.0.2.1"] = real(platform, "show ip arp %s" % PEER)
    return "192.0.2.53"


@pytest.mark.parametrize("platform", NODES)
@pytest.mark.parametrize("action", ACTIONS)
def test_without_ip_routing_a_client_in_the_svi_subnet_is_followed_not_the_gateway(tmp_path, monkeypatch,
                                                                                  platform, action):
    """Review finding 1: a switch without ip routing names only its default gateway. The SSH client inside the
    management subnet is reached directly: the check follows the ARP and FDB entries of the client (learned on the
    uplink), needs no ARP entry of the gateway, and the station port in another VLAN is ready in enforce."""
    device, runtime, port, answers, _ = setup(platform, tmp_path, monkeypatch)
    client = local_client(platform, answers, device)
    warn = preview(runtime, action, port, port)
    assert warn["result"] == "ready", warn
    with recorded(monkeypatch, device) as commands:
        with gate.use(enforcing(warn)):
            enforce = preview(runtime, action, port, port)
    assert enforce["result"] == "ready", enforce
    assert new_reads(commands) == [
        "show ip route %s" % client, "show ip arp %s" % client,
        "show mac address-table address %s vlan 99" % CLIENT_MAC, "show spanning-tree root"]
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks and "does not carry the management path" in checks[0]
    assert device.applied_blocks == [] and not runtime.store.records()


@pytest.mark.parametrize("platform", NODES)
def test_without_ip_routing_a_client_learned_on_the_port_is_refused(tmp_path, monkeypatch, platform):
    """The client of the same subnet learned on the port of the action (the captured FDB row moved to the port):
    port_management_path, no write."""
    device, runtime, port, answers, _ = setup(platform, tmp_path, monkeypatch)
    local_client(platform, answers, device)
    command = "show mac address-table address %s vlan 99" % CLIENT_MAC
    short = {"ios": "Gi1/3", "iosxe": "Gi1/0/4"}[platform]
    answers[command] = answers[command].replace(UPLINK[platform] + "\n", short + "\n")
    warn = preview(runtime, ios_cycle.BOUNCE, port, port)
    with gate.use(enforcing(warn)):
        result = preview(runtime, ios_cycle.BOUNCE, port, port)
    refused(result, "port_management_path")
    assert CLIENT_MAC in result["reasons"][0]
    assert device.applied_blocks == [] and not runtime.store.records()


@pytest.mark.parametrize("platform", NODES)
def test_without_ip_routing_a_remote_client_follows_the_gateway(tmp_path, monkeypatch, platform):
    """An SSH client outside the subnets of the management SVI goes through the default gateway: its ARP and FDB
    entries decide (ready on the uplink, port_management_path when it is learned on the port)."""
    device, runtime, port, answers, peer = setup(platform, tmp_path, monkeypatch)
    routing_less(platform, answers, device, peer)
    warn = preview(runtime, ios_cycle.BOUNCE, port, port)
    with recorded(monkeypatch, device) as commands:
        with gate.use(enforcing(warn)):
            enforce = preview(runtime, ios_cycle.BOUNCE, port, port)
    assert enforce["result"] == "ready", enforce
    assert new_reads(commands) == [
        "show ip route %s" % peer, "show ip arp 192.0.2.1",
        "show mac address-table address %s vlan 99" % GATEWAY_MAC, "show spanning-tree root"]
    command = "show mac address-table address %s vlan 99" % GATEWAY_MAC
    short = {"ios": "Gi1/3", "iosxe": "Gi1/0/4"}[platform]
    answers[command] = answers[command].replace(UPLINK[platform] + "\n", short + "\n")
    with gate.use(enforcing(warn)):
        refused(preview(runtime, ios_cycle.BOUNCE, port, port), "port_management_path")
    assert device.applied_blocks == []


@pytest.mark.parametrize("platform", NODES)
def test_last_check_before_the_write_sees_a_path_that_moves_inside_apply(tmp_path, monkeypatch, platform):
    """Review finding 2: the FDB is unchanged for the plan that apply rebuilds and moves onto the port only at the
    second read inside apply, the last check before the off step; that check refuses the action without a write."""
    device, runtime, port, answers, _ = setup(platform, tmp_path, monkeypatch)
    warn = preview(runtime, ios_cycle.BOUNCE, port, port)
    request = cycle(ios_cycle.BOUNCE, port, impact=port)
    command = "show mac address-table address %s vlan 99" % GATEWAY_MAC
    short = {"ios": "Gi1/3", "iosxe": "Gi1/0/4"}[platform]
    moved = answers[command].replace(UPLINK[platform] + "\n", short + "\n")
    with gate.use(enforcing(warn)):
        approved = ios_cycle.preview(runtime, "lab-ios", ios_cycle.BOUNCE, request)
        assert approved["result"] == "ready", approved
        reads = []
        read = device.query

        def query(sent):
            if sent == command:
                reads.append(sent)
                if len(reads) >= 2:
                    return moved
            return read(sent)

        monkeypatch.setattr(device, "query", query)
        assert codes(ios_cycle.apply, runtime, "lab-ios", ios_cycle.BOUNCE, request,
                     expected_plan_sha256=approved["plan_sha256"]) == ["port_management_path"]
    assert len(reads) == 2
    assert device.applied_blocks == []
