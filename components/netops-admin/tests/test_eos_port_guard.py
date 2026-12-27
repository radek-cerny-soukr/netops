"""Arista EOS facts of the port check before a one-shot action in admin_gate=enforce (NetOps 1.0.19, port_guard).

The answers of the new reads are captures of cEOSLab 4.36.1F (fixtures/mgmt-path/eos/4.36.1F, see its PROVENANCE.md):
the spanning-tree role of the port, the route to the SSH peer of the Admin session, the ARP entry of the next hop
and the FDB entry of its MAC address. The scenarios follow section (c) of the 1.0.19 design (S2-S9 as far as they
apply to EOS); warn keeps the reads and the result of 1.0.18.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from fake_eos import FakeEos
from netops_admin import gate, plugin_host
from netops_admin.access import AccessError
from oneshot_endpoint_replay import capture, replay
from test_eos_eos_port_maintenance import PORT, bounce, poe_cycle, runtime_for
from test_port_guard import enforcing, recorded, refused

eos_cycle = plugin_host.family_layer("eos", "adapter.eos_cycle")
exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")

CAPTURES = Path(__file__).parent / "fixtures" / "mgmt-path" / "eos" / "4.36.1F"
GUARD = re.compile(r"show (?:spanning-tree interface|ip route vrf|ip arp vrf|mac address-table address) ")
STP = "show spanning-tree interface %s | json" % PORT


def mgmt(name):
    return (CAPTURES / name).read_text(encoding="utf-8")


def on_port(text, port=PORT):
    """A captured FDB answer with the entry learned on another port (the lab next hop is on Ethernet1)."""
    return text.replace('"interface": "Ethernet1"', '"interface": "%s"' % port)


def route(peer):
    return "show ip route vrf default %s | json" % peer


def arp(address):
    return "show ip arp vrf default %s | json" % address


def fdb(mac, vlan="10"):
    return "show mac address-table address %s vlan %s | json" % (mac, vlan)


# peer behind the gateway 198.51.100.1 (OSPF route via Vlan10), the gateway learned on the port
GATEWAY = {
    route("192.0.2.201"): mgmt("show-ip-route-vrf-default-192.0.2.201-json__ospf-via-vlan10.json"),
    arp("198.51.100.1"): mgmt("show-ip-arp-vrf-default-198.51.100.1-json.json"),
    fdb("0000.5e00.5301"): mgmt("show-mac-address-table-address-0000.5e00.5301-vlan-10-json.json"),
}
# peer in the VLAN of the SVI (connected route via Vlan10, the peer itself in ARP, S4)
SAME_VLAN = {
    route("198.51.100.2"): mgmt("show-ip-route-vrf-default-198.51.100.2-json__connected-vlan10.json"),
    arp("198.51.100.2"): mgmt("show-ip-arp-vrf-default-198.51.100.2-json.json"),
    fdb("0000.5e00.5302"): mgmt("show-mac-address-table-address-0000.5e00.5302-vlan-10-json.json"),
}


def device_with(peer="192.0.2.36", answers=None):
    device = FakeEos()
    device.ssh_source = peer
    device.guard_answers.update(answers or {})
    return device


def preview(runtime, impact=PORT, action=eos_cycle.BOUNCE):
    request = bounce if action == eos_cycle.BOUNCE else poe_cycle
    return eos_cycle.preview(runtime, "lab-ceos", action, request(endpoint_impact=impact))


def enforce_preview(tmp_path, monkeypatch, device, impact=PORT):
    """warn first (the result and the reads of 1.0.18), then enforce with the transport log of the device."""
    runtime = runtime_for(tmp_path, device)
    with recorded(monkeypatch, device) as commands:
        warn = preview(runtime, impact)
        warn_commands = list(commands)
        basis = warn if warn["result"] == "ready" else preview(runtime, PORT)
        commands.clear()
        with gate.use(enforcing(basis)):
            result = preview(runtime, impact)
    assert not any(GUARD.match(command) for command in warn_commands), warn_commands
    return runtime, warn, result, commands


def test_access_port_with_oob_management_is_allowed_after_the_route_lookup(tmp_path, monkeypatch):
    """The SSH session reaches the switch through Management0 (the lab): ready; after the route lookup no ARP or
    FDB read."""
    device = device_with()
    runtime, warn, result, commands = enforce_preview(tmp_path, monkeypatch, device)
    assert warn["result"] == "ready" and result["result"] == "ready", result
    guard = [command for command in commands if GUARD.match(command)]
    assert guard == [STP, route("192.0.2.36")]
    check = [line for line in result["prechecks"] if line.startswith("port check (admin_gate enforce)")]
    assert check and "no discovery neighbor" in check[0]
    with gate.use(enforcing(warn)):
        applied = eos_cycle.apply(runtime, "lab-ceos", eos_cycle.BOUNCE, bounce(endpoint_impact=PORT),
                                  expected_plan_sha256=result["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    # the recheck before the off step repeats the reads
    assert sum(command == STP for command in commands) >= 2


@pytest.mark.parametrize("answers,peer", [(GATEWAY, "192.0.2.201"), (SAME_VLAN, "198.51.100.2")],
                         ids=["gateway-S2", "same-vlan-S4"])
@pytest.mark.parametrize("impact", [None, PORT])
def test_port_on_the_management_path_is_refused_with_and_without_consent(tmp_path, monkeypatch, answers, peer,
                                                                          impact):
    learned = dict(answers)
    key = next(command for command in learned if command.startswith("show mac"))
    learned[key] = on_port(learned[key])
    device = device_with(peer, learned)
    runtime, warn, result, _ = enforce_preview(tmp_path, monkeypatch, device, impact)
    refused(result, "port_management_path")
    assert "carries the management path" in result["reasons"][0] and "learned on %s" % PORT in result["reasons"][0]
    assert not device.applied_blocks and not runtime.store.records()


@pytest.mark.parametrize("answers,peer", [(GATEWAY, "192.0.2.201"), (SAME_VLAN, "198.51.100.2")],
                         ids=["gateway", "same-vlan"])
def test_management_path_over_another_port_is_allowed(tmp_path, monkeypatch, answers, peer):
    """S1 for a port without a neighbor: the next hop is learned on Ethernet1 (as captured), not on the port."""
    device = device_with(peer, answers)
    _, _, result, commands = enforce_preview(tmp_path, monkeypatch, device)
    assert result["result"] == "ready", result
    assert [command for command in commands if GUARD.match(command)] == [STP, *answers]


def test_next_hop_on_a_port_channel_uses_its_members(tmp_path, monkeypatch):
    channel = mgmt("show-mac-address-table-address-0000.5e00.5305-vlan-304-json__port-channel.json")
    answers = {
        route("198.51.100.2"): mgmt("show-ip-route-vrf-default-198.51.100.2-json__connected-vlan10.json"),
        arp("198.51.100.2"): mgmt("show-ip-arp-vrf-default-198.51.100.2-json.json").replace("0000.5e00.5302",
                                                                                         "0000.5e00.5305"),
        fdb("0000.5e00.5305"): channel.replace('"vlanId": 304', '"vlanId": 10'),
    }
    device = device_with("198.51.100.2", answers)
    # no member in the running configuration: not determined
    _, _, result, _ = enforce_preview(tmp_path / "none", monkeypatch, device)
    refused(result, "port_management_path_unreadable")
    assert "members of Port-Channel104" in result["reasons"][0]
    device = device_with("198.51.100.2", answers)
    device._set("Ethernet14", re.compile("^channel-group "), "channel-group 104 mode active")
    device.saved = list(device.lines)
    _, _, result, _ = enforce_preview(tmp_path / "other", monkeypatch, device)
    assert result["result"] == "ready", result


FAILURES = {
    "route-error": {route("198.51.100.2"): AccessError("query ended with exit status 1")},
    "route-unrecognised": {route("198.51.100.2"): mgmt("show-ip-route-vrf-NOSUCH-198.51.100.2-json__error-rc1.json")},
    "arp-empty": {**SAME_VLAN, arp("198.51.100.2"): mgmt("show-ip-arp-vrf-default-198.51.100.99-json__empty.json")},
    "arp-error": {**SAME_VLAN, arp("198.51.100.2"): AccessError("query ended with exit status 1")},
    "fdb-empty": {**SAME_VLAN, fdb("0000.5e00.5302"):
                  mgmt("show-mac-address-table-address-0000.5e00.53ff-vlan-10-json__empty.json")},
    "fdb-not-json": {**SAME_VLAN, fdb("0000.5e00.5302"): "% Invalid input at line 1\n"},
    "no-route": {route("198.51.100.2"): '{"vrfs": {"default": {"routes": {}}}}'},
}


@pytest.mark.parametrize("failure", sorted(FAILURES))
@pytest.mark.parametrize("impact", [None, PORT])
def test_failed_management_path_reading_is_refused(tmp_path, monkeypatch, failure, impact):
    """A command error, an unrecognised or empty answer refuses as unreadable, also before the consent."""
    device = device_with("198.51.100.2", FAILURES[failure])
    runtime, warn, result, _ = enforce_preview(tmp_path, monkeypatch, device, impact)
    assert warn["result"] == ("ready" if impact else "rejected")
    refused(result, "port_management_path_unreadable")
    assert "show " in result["reasons"][0] or "no SSH VRF" in result["reasons"][0]
    assert not device.applied_blocks and not runtime.store.records()


def test_ipv6_session_peer_is_not_determined(tmp_path, monkeypatch):
    device = device_with("2001:db8::36")
    _, _, result, _ = enforce_preview(tmp_path, monkeypatch, device)
    refused(result, "port_management_path_unreadable")
    assert "IPv6" in result["reasons"][0]


def test_root_port_is_refused_without_the_management_path_read(tmp_path, monkeypatch):
    """The rule c of port_guard (decision of the administrator in 1.0.19) replaces S9 of the design: a root port
    without a discovery neighbor is refused. The captured switch is the root bridge; the role is derived."""
    root = mgmt("show-spanning-tree-interface-Ethernet10-json.json").replace("Ethernet10", PORT).replace(
        '"role": "designated"', '"role": "root"')
    device = device_with(answers={STP: root})
    _, _, result, commands = enforce_preview(tmp_path, monkeypatch, device)
    refused(result, "port_spanning_tree_root")
    assert [command for command in commands if GUARD.match(command)] == [STP]


@pytest.mark.parametrize("answer", [AccessError("query ended with exit status 1"),
                                    mgmt("show-spanning-tree-interface-Ethernet14-json__lag-member.json")])
def test_spanning_tree_reading_of_another_port_or_a_failed_one_is_unreadable(tmp_path, monkeypatch, answer):
    device = device_with(answers={STP: answer})
    _, _, result, _ = enforce_preview(tmp_path, monkeypatch, device)
    refused(result, "port_neighbor_unreadable")
    assert "spanning-tree" in result["reasons"][0]


def test_port_outside_spanning_tree_is_not_a_root_port():
    class Access:
        @staticmethod
        def query(command):
            return mgmt("show-spanning-tree-interface-Ethernet14-json__lag-member.json")

    assert exec_eos.guard_stp_root(Access, "Ethernet14") is False


def test_port_with_several_learned_mac_addresses_is_refused_without_new_reads(tmp_path, monkeypatch):
    device = device_with()
    device.learned_macs[PORT] = 2
    _, _, result, commands = enforce_preview(tmp_path, monkeypatch, device)
    refused(result, "port_neighbor_unidentified")
    assert not any(GUARD.match(command) for command in commands)


def ap_device(tagged=False, peer="192.0.2.36", answers=None):
    """An access point identified by LLDP (captured EOS detail) on the port, untagged or on a trunk; the SSH peer of
    the Admin session and the answers of the management path reads as in device_with."""
    device = device_with(peer, answers)
    device.poe_ports[PORT] = "powered"
    device.lldp_extra.append("Et12")
    replies = {"show lldp neighbors ethernet 12 detail": capture("eos-lldp-ap")}
    if tagged:
        replies[f"show interfaces {PORT} switchport"] = capture("eos-trunk")
        device._set(PORT, re.compile("^switchport mode "), "switchport mode trunk")
    device.saved = list(device.lines)
    return device, replies


@pytest.mark.parametrize("action", [eos_cycle.BOUNCE, eos_cycle.POE])
@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_access_point_reads_the_management_path_in_enforce_only(tmp_path, monkeypatch, action, tagged):
    """Rule g of port_guard: in enforce an identified access point (on an access port or a trunk) needs the management
    path of the session (here out of band over Management0: ready), not the spanning-tree role; warn keeps the reads of
    1.0.18 (no new command)."""
    device, replies = ap_device(tagged)
    replay(monkeypatch, device, replies)
    runtime = runtime_for(tmp_path, device)
    with recorded(monkeypatch, device) as commands:
        warn = preview(runtime, action=action)
        warn_commands = list(commands)
        commands.clear()
        with gate.use(enforcing(warn)):
            result = preview(runtime, action=action)
    assert warn["result"] == "ready" and result["result"] == "ready", result
    assert not any(GUARD.match(command) for command in warn_commands), warn_commands
    assert [command for command in commands if GUARD.match(command)] == [route("192.0.2.36")]
    extra = [command for command in commands if command not in warn_commands]
    assert all(command.startswith(("show users detail", "show management ssh", "show ip route vrf "))
               for command in extra), extra
    check = [line for line in result["prechecks"] if line.startswith("port check (admin_gate enforce)")]
    assert check and "access point" in check[0] and "management path does not use the port" in check[0]


@pytest.mark.parametrize("answers,peer", [(GATEWAY, "192.0.2.201"), (SAME_VLAN, "198.51.100.2")],
                         ids=["gateway", "same-vlan"])
@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
@pytest.mark.parametrize("impact", [None, PORT])
def test_access_point_on_the_management_path_is_refused_without_a_write(tmp_path, monkeypatch, answers, peer, tagged,
                                                                        impact):
    """The Admin session runs over the access point (or the PC behind it): the next hop of the SSH peer is learned on
    the port of the access point. enforce refuses with port_management_path, with and without the consent."""
    learned = dict(answers)
    key = next(command for command in learned if command.startswith("show mac"))
    learned[key] = on_port(learned[key])
    device, replies = ap_device(tagged, peer, learned)
    replay(monkeypatch, device, replies)
    runtime = runtime_for(tmp_path, device)
    warn = preview(runtime)
    assert warn["result"] == "ready", warn
    with gate.use(enforcing(warn)):
        for action in (eos_cycle.BOUNCE, eos_cycle.POE):
            result = preview(runtime, impact, action)
            refused(result, "port_management_path")
            assert "carries the management path" in result["reasons"][0]
    assert not device.applied_blocks and not runtime.store.records()


@pytest.mark.parametrize("answers,peer", [(GATEWAY, "192.0.2.201"), (SAME_VLAN, "198.51.100.2")],
                         ids=["gateway", "same-vlan"])
def test_access_point_with_the_management_path_over_another_port_is_allowed(tmp_path, monkeypatch, answers, peer):
    device, replies = ap_device(True, peer, answers)
    replay(monkeypatch, device, replies)
    runtime = runtime_for(tmp_path, device)
    warn = preview(runtime)
    with recorded(monkeypatch, device) as commands:
        with gate.use(enforcing(warn)):
            result = preview(runtime)
    assert result["result"] == "ready", result
    assert [command for command in commands if GUARD.match(command)] == list(answers)


@pytest.mark.parametrize("failure", ["route-error", "arp-error", "fdb-not-json"])
def test_access_point_with_a_failed_management_path_reading_is_refused(tmp_path, monkeypatch, failure):
    device, replies = ap_device(False, "198.51.100.2", FAILURES[failure])
    replay(monkeypatch, device, replies)
    runtime = runtime_for(tmp_path, device)
    warn = preview(runtime)
    assert warn["result"] == "ready", warn
    with gate.use(enforcing(warn)):
        result = preview(runtime)
    refused(result, "port_management_path_unreadable")
    assert not device.applied_blocks and not runtime.store.records()


def test_router_neighbor_of_the_capture_keeps_its_existing_refusal(tmp_path, monkeypatch):
    """The captured IOSvL2 neighbor reports Bridge, Router as system and only Router as enabled capabilities; the
    existing endpoint check does not confirm it, so both modes refuse it with port_lldp_neighbor (documented) and
    enforce adds no read."""
    device = FakeEos()
    device.lldp_extra.append("Et12")
    detail = mgmt("show-lldp-neighbors-ethernet-1-detail__enabled-router.txt").replace(
        "Interface Ethernet1 detected", "Interface Ethernet12 detected")
    replay(monkeypatch, device, {"show lldp neighbors ethernet 12 detail": detail})
    runtime = runtime_for(tmp_path, device)
    warn = preview(runtime)
    refused(warn, "port_lldp_neighbor")
    basis = preview(runtime_for(tmp_path / "basis", FakeEos()))
    with recorded(monkeypatch, device) as commands:
        with gate.use(enforcing(basis)):
            for impact in (None, PORT):
                refused(preview(runtime, impact), "port_lldp_neighbor")
    assert not any(GUARD.match(command) for command in commands)
    assert not device.applied_blocks


def test_captured_lldp_list_counts_the_neighbors_per_port():
    from netops_core.plugins.ar.plan import eos

    rows = eos.lldp_rows(mgmt("show-lldp-neighbors.txt"))
    assert rows.count("Et1") == 1 and rows.count("Et10") == 0 and rows.count("Ma0") == 7
