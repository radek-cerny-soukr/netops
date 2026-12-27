"""Junos facts of the port check before a one-shot action (admin_gate enforce, 1.0.19, design scenarios S1-S9).

The parsers run on outputs captured on vJunos-switch 26.2R1.7 (fixtures/mgmt-path/junos-vjunos-switch/26.2R1.7,
PROVENANCE.md); the previews and the apply run against FakeJunos, whose new answers are built from the same captures."""
from __future__ import annotations

import json

import pytest

from fake_junos import FakeJunos, mgmt_path_fixture
from netops_admin import gate, plugin_host, port_guard
from netops_admin.errors import Rejected
from oneshot_endpoint_replay import capture, replay
from test_junos_junos_port_maintenance import NAME, PORT, cycle_request, make_runtime
from test_port_guard import enforcing, recorded, refused

exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
junos = plugin_host.family_layer("junos", "plan.junos")
junos_cycle = plugin_host.family_layer("junos", "adapter.junos_cycle")

OOB = ("192.0.2.56", "192.0.2.1")  # the measured session: fxp0 address -> the QEMU host of the lab
IN_BAND = ("198.51.100.6", "198.51.100.80")  # an SSH peer in the VLAN of irb.10
PEER_MAC = "00:00:5e:00:53:80"
GATEWAY_MAC = "00:00:5e:00:53:81"


def fixture(name):
    return mgmt_path_fixture(name)


# --- parsers on the captured outputs -----------------------------------------------------------------------------

def test_spanning_tree_role_from_the_captures():
    assert exec_junos.stp_root(fixture("show-spanning-tree-interface-json__disabled.json"), PORT) is False
    root = fixture("show-spanning-tree-interface-json__root-ge-0-0-5.json")
    assert exec_junos.stp_root(root, "ge-0/0/5") is True
    assert exec_junos.stp_root(root, "ge-0/0/0") is False
    assert exec_junos.stp_root(root, "ge-0/0/7") is False  # a port the answer does not list has no role
    with pytest.raises(ValueError):
        exec_junos.stp_root('{"output": [{"data": "error: the l2-learning subsystem is not responding"}]}', PORT)
    with pytest.raises((ValueError, KeyError)):
        exec_junos.stp_root(root.replace('"port-role"', '"port-rule"'), "ge-0/0/5")


def test_active_route_from_the_captures():
    assert exec_junos.route_hops(fixture("show-route-active-path-json__direct-irb.json")) == [("irb.20", None)]
    assert exec_junos.route_hops(fixture("show-route-active-path-table-json__direct-fxp0.json")) == [("fxp0.0", None)]
    assert exec_junos.route_hops(fixture("show-route-active-path-table-json__static-fxp0.json")) == [
        ("fxp0.0", "192.0.2.1")]
    # mgmt_junos.inet.0 without a management instance: no route table
    assert exec_junos.route_hops(fixture("show-route-active-path-table-json__no-instance.json")) == []


def test_arp_and_fdb_from_the_captures():
    assert exec_junos.arp_entries(fixture("show-arp-no-resolve-hostname-json__irb-peer.json")) == [
        ("00:00:5e:00:53:a2", "198.51.100.99", "irb.20 [ge-0/0/1.0]")]
    assert exec_junos.arp_entries(fixture("show-arp-no-resolve-hostname-json__fxp0-peer.json")) == [
        ("00:00:5e:00:53:01", "192.0.2.1", "fxp0.0")]
    assert exec_junos.arp_entries(fixture("show-arp-no-resolve-hostname-json__no-entry.json")) == []
    table = fixture("show-ethernet-switching-table-vlan-name-json__one-mac.json")
    assert exec_junos.fdb_interfaces(table, "D20", "00:00:5e:00:53:a2") == {"ge-0/0/1.0"}
    assert exec_junos.fdb_interfaces(table, "D20", "00:00:5e:00:53:a3") == set()
    assert exec_junos.fdb_interfaces(fixture("show-ethernet-switching-table-vlan-name-json__missing-vlan.json"),
                                     "NOPE", "00:00:5e:00:53:a2") == set()


def test_ipv6_neighbors_and_routes_from_the_captures():
    assert exec_junos.nd_entries(fixture("show-ipv6-neighbors-interface-json__irb-peer.json")) == [
        ("00:00:5e:00:53:b6", "2001:db8:20::99", "irb.20 [ge-0/0/1.0]")]
    assert exec_junos.nd_entries(fixture("show-ipv6-neighbors-interface-json__no-entry.json")) == []
    # an ARP answer is not a neighbor cache
    with pytest.raises(ValueError):
        exec_junos.nd_entries(fixture("show-arp-no-resolve-hostname-json__irb-peer.json"))
    assert exec_junos.route_hops(fixture("show-route-active-path-table-inet6-json__direct-irb.json")) == [
        ("irb.20", None)]
    assert exec_junos.route_hops(fixture("show-route-active-path-table-inet6-json__static-irb.json")) == [
        ("irb.20", "2001:db8:20::99")]


def test_ssh_session_from_the_capture():
    text = fixture("show-system-connections__fxp0-session.txt")
    assert {tuple(map(str, socket)) for socket in exec_junos._ssh_connections(text, "22")} == {OOB}


# --- previews and apply against FakeJunos --------------------------------------------------------------------------

def switch(*, paths=(OOB,)):
    device = FakeJunos()
    device.ssh_paths = list(paths)
    return device


def in_band(device, port=PORT, *, routed_peer=False):
    """The Admin session arrives over irb.10 (VLAN D10) and the next hop is learned on port."""
    device.lines.append("set interfaces %s unit 0 family ethernet-switching vlan members D10" % port)
    device.lines.append("set interfaces %s unit 0 family ethernet-switching interface-mode access" % port)
    if routed_peer:
        # a remote peer behind a gateway in D10 (a host route: the documentation networks are connected in FakeJunos)
        device.lines.append("set routing-options static route 203.0.113.200/32 next-hop 198.51.100.1")
        device.ssh_paths = [("198.51.100.6", "203.0.113.200")]
        device.arp["198.51.100.1"] = (GATEWAY_MAC, "irb.10 [%s.0]" % port)
        device.fdb[("D10", GATEWAY_MAC)] = "%s.0" % port
    else:
        device.ssh_paths = [IN_BAND]
        device.arp[IN_BAND[1]] = (PEER_MAC, "irb.10 [%s.0]" % port)
        device.fdb[("D10", PEER_MAC)] = "%s.0" % port


def previews(tmp_path, monkeypatch, device, action=junos_cycle.BOUNCE, port=PORT, impact=PORT):
    """(warn preview, enforce preview, commands of warn, commands of enforce) of the same request."""
    runtime = make_runtime(tmp_path, device)
    request = cycle_request(action, port, endpoint_impact=impact)
    with monkeypatch.context() as patch, recorded(patch, device) as commands:
        warn = junos_cycle.preview(runtime, NAME, action, request)
        warn_commands = list(commands)
        commands.clear()
        with gate.use(enforcing(warn)):
            enforce = junos_cycle.preview(runtime, NAME, action, request)
        enforce_commands = list(commands)
    return warn, enforce, warn_commands, enforce_commands


def no_write(device):
    return all(block == [junos.SCREEN, "configure", junos.LEAVE] for block in device.applied_blocks)


def guard_commands(commands):
    return [command for command in commands
            if command.startswith(("show spanning-tree", "show arp", "show ipv6 neighbors",
                                   "show ethernet-switching table vlan-name"))
            or " active-path " in command]


def test_s5_out_of_band_session_reads_only_the_route(tmp_path, monkeypatch):
    device = switch()
    warn, enforce, warn_commands, enforce_commands = previews(tmp_path, monkeypatch, device)
    assert warn["result"] == "ready", warn
    assert enforce["result"] == "ready", enforce
    assert guard_commands(warn_commands) == []
    assert guard_commands(enforce_commands) == [
        "show spanning-tree interface | display json",
        "show route 192.0.2.1 active-path table inet.0 | display json"]
    check = [line for line in enforce["prechecks"] if line.startswith("port check (admin_gate enforce)")]
    assert check and "does not carry the management path" in check[0]


def test_only_up_port_can_bounce_with_out_of_band_management(tmp_path):
    device = switch()
    runtime = make_runtime(tmp_path, device)
    request = cycle_request(junos_cycle.BOUNCE, PORT, endpoint_impact=PORT)
    basis = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request)
    assert basis["result"] == "ready", basis
    device.up_ports = {PORT}

    refused(junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request), "port_management_interface")
    with gate.use(enforcing(basis)):
        preview = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request)
        assert preview["result"] == "ready", preview
        result = junos_cycle.apply(runtime, NAME, junos_cycle.BOUNCE, request,
                                   expected_plan_sha256=preview["plan_sha256"])

    assert result["result"] == "confirmed", result
    assert device.guard_queries.count("show route 192.0.2.1 active-path table inet.0 | display json") >= 2
    assert junos.physical_up(device.query("show interfaces terse")) == [PORT]


def test_s5_management_instance_reads_its_table(tmp_path, monkeypatch):
    device = switch()
    device.lines.append("set system management-instance")
    device.guard_override["show route 192.0.2.1 active-path table mgmt_junos.inet.0 | display json"] = fixture(
        "show-route-active-path-table-json__direct-fxp0.json").replace('"inet.0"', '"mgmt_junos.inet.0"')
    _warn, enforce, _commands, enforce_commands = previews(tmp_path, monkeypatch, device)
    assert enforce["result"] == "ready", enforce
    assert "show route 192.0.2.1 active-path table mgmt_junos.inet.0 | display json" in enforce_commands


@pytest.mark.parametrize("routed_peer", [False, True], ids=["s4-peer-in-the-vlan", "s2-gateway"])
def test_s2_s4_next_hop_learned_on_the_port_is_refused(tmp_path, monkeypatch, routed_peer):
    device = switch()
    in_band(device, routed_peer=routed_peer)
    warn, enforce, _warn_commands, enforce_commands = previews(tmp_path, monkeypatch, device)
    # warn keeps 1.0.18: the port carries the VLAN of the IRB of the session
    refused(warn, "port_management_interface")
    refused(enforce, "port_management_path")
    assert "carries the management path" in enforce["reasons"][0]
    assert ("learned on %s in VLAN D10" % PORT) in enforce["reasons"][0]
    assert any(command.startswith("show ethernet-switching table vlan-name D10") for command in enforce_commands)
    assert no_write(device)


def test_s1_next_hop_learned_on_another_port_is_elsewhere(tmp_path, monkeypatch):
    device = switch()
    in_band(device, "ge-0/0/1")
    _warn, enforce, _commands, _enforce_commands = previews(tmp_path, monkeypatch, device)
    assert enforce["result"] == "ready", enforce
    check = [line for line in enforce["prechecks"] if line.startswith("port check (admin_gate enforce)")]
    assert check, enforce["prechecks"]


@pytest.mark.parametrize("override,step", [
    ("show spanning-tree interface | display json", "show spanning-tree interface"),
    ("show route 192.0.2.1 active-path table inet.0 | display json", "show route 192.0.2.1"),
])
def test_s7_refused_reading_is_unreadable(tmp_path, monkeypatch, override, step):
    device = switch()
    device.guard_override[override] = "error: permission denied\n"
    warn, enforce, _commands, _enforce_commands = previews(tmp_path, monkeypatch, device)
    assert warn["result"] == "ready", warn
    code = "port_neighbor_unreadable" if "spanning" in override else "port_management_path_unreadable"
    refused(enforce, code)
    assert step in enforce["reasons"][0]


@pytest.mark.parametrize("missing", ["arp", "fdb", "session"])
def test_s7_missing_arp_fdb_or_session_is_unreadable(tmp_path, monkeypatch, missing):
    device = switch()
    in_band(device, "ge-0/0/1")
    if missing == "arp":
        device.arp.clear()
    elif missing == "fdb":
        device.fdb.clear()
    else:
        device.ssh_paths = []
    _warn, enforce, _commands, _enforce_commands = previews(tmp_path, monkeypatch, device)
    refused(enforce, "port_management_path_unreadable")
    assert {"arp": "show arp", "fdb": "show ethernet-switching table", "session": "show system connections"}[
        missing] in enforce["reasons"][0]


def access_point(monkeypatch, device, *, tagged=False, members="AP-GUEST"):
    """An access point identified by LLDP (captured Junos detail) on the port, untagged or on the captured trunk; the
    port would be a root port if the spanning-tree role were read (an access point does not need it)."""
    device.poe_capable, device.powered = True, {PORT}
    device.lldp_extra.append(PORT)
    device.stp_enabled, device.stp_roots = True, {PORT}
    if tagged:
        device.lines.extend(capture("junos-trunk").replace("members AP-GUEST", "members " + members).splitlines())
    replay(monkeypatch, device, {"show lldp neighbors interface %s | no-more" % PORT: capture("junos-lldp-ap")})
    return device


@pytest.mark.parametrize("action", [junos_cycle.BOUNCE, junos_cycle.POE])
@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_s8_access_point_reads_the_management_path_in_enforce_only(tmp_path, monkeypatch, action, tagged):
    """Rule g of port_guard: in enforce an identified access point needs the management path of the session (here
    out of band over fxp0: ready), not the spanning-tree role; warn reads nothing new (1.0.18)."""
    device = access_point(monkeypatch, switch(), tagged=tagged)
    warn, enforce, warn_commands, enforce_commands = previews(tmp_path, monkeypatch, device, action)
    assert warn["result"] == "ready", warn
    assert enforce["result"] == "ready", enforce
    assert guard_commands(warn_commands) == []
    assert guard_commands(enforce_commands) == ["show route 192.0.2.1 active-path table inet.0 | display json"]
    extra = [command for command in enforce_commands if command not in warn_commands]
    assert all(command.startswith(("show route ", "show system connections")) for command in extra), extra
    check = [line for line in enforce["prechecks"] if line.startswith("port check (admin_gate enforce)")]
    assert check and "access point" in check[0] and "management path does not use the port" in check[0]


@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
@pytest.mark.parametrize("routed_peer", [False, True], ids=["peer-in-the-vlan", "gateway"])
def test_s8_access_point_on_the_management_path_is_refused_without_a_write(tmp_path, monkeypatch, tagged,
                                                                           routed_peer):
    """The Admin session runs over the access point (D10 on the port, the next hop learned on it): both actions are
    refused in enforce with port_management_path before any write; warn keeps the coarse refusal of 1.0.18."""
    device = switch()
    in_band(device, routed_peer=routed_peer)
    if tagged:
        # the captured trunk carries D10 instead of the access membership of in_band
        for line in ("set interfaces %s unit 0 family ethernet-switching vlan members D10" % PORT,
                     "set interfaces %s unit 0 family ethernet-switching interface-mode access" % PORT):
            device.lines.remove(line)
    access_point(monkeypatch, device, tagged=tagged, members="D10")
    runtime = make_runtime(tmp_path, device)
    warn = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE,
                               cycle_request(junos_cycle.BOUNCE, PORT, endpoint_impact=PORT))
    refused(warn, "port_management_interface")
    # the firmware to accept comes from a ready preview of the plain switch (a refused preview may carry none)
    (tmp_path / "basis").mkdir()
    basis = junos_cycle.preview(make_runtime(tmp_path / "basis", switch()), NAME, junos_cycle.BOUNCE,
                                cycle_request(junos_cycle.BOUNCE, PORT, endpoint_impact=PORT))
    assert basis["result"] == "ready", basis
    with monkeypatch.context() as patch, recorded(patch, device) as commands, gate.use(enforcing(basis)):
        for action in (junos_cycle.BOUNCE, junos_cycle.POE):
            enforce = junos_cycle.preview(runtime, NAME, action, cycle_request(action, PORT, endpoint_impact=PORT))
            refused(enforce, "port_management_path")
            assert ("learned on %s in VLAN D10" % PORT) in enforce["reasons"][0]
    assert "show spanning-tree interface | display json" not in commands
    assert no_write(device)


def test_s8_access_point_with_a_failed_management_path_reading_is_refused(tmp_path, monkeypatch):
    device = access_point(monkeypatch, switch())
    device.guard_override["show route 192.0.2.1 active-path table inet.0 | display json"] = "error: permission denied\n"
    warn, enforce, _commands, _enforce_commands = previews(tmp_path, monkeypatch, device)
    assert warn["result"] == "ready", warn
    refused(enforce, "port_management_path_unreadable")
    assert "show route 192.0.2.1" in enforce["reasons"][0]
    assert no_write(device)


def test_s9_root_port_without_neighbor_is_refused(tmp_path, monkeypatch):
    device = switch()
    device.stp_enabled, device.stp_roots = True, {PORT}
    device.lines.append("set interfaces %s unit 0 family ethernet-switching interface-mode access" % PORT)
    warn, enforce, _commands, _enforce_commands = previews(tmp_path, monkeypatch, device)
    assert warn["result"] == "ready", warn
    refused(enforce, "port_spanning_tree_root")


def test_designated_port_and_learned_macs(tmp_path, monkeypatch):
    device = switch()
    device.stp_enabled = True
    device.lines.append("set interfaces %s unit 0 family ethernet-switching interface-mode access" % PORT)
    _warn, enforce, _commands, _enforce_commands = previews(tmp_path, monkeypatch, device)
    assert enforce["result"] == "ready", enforce
    device.learned_macs[PORT] = 2
    _warn, enforce, _commands, _enforce_commands = previews(tmp_path / "macs", monkeypatch, device)
    refused(enforce, "port_neighbor_unidentified")


def test_routed_port_is_refused(tmp_path, monkeypatch):
    device = switch()
    device.lines.append("set interfaces %s unit 0 family inet address 192.0.2.200/30" % PORT)
    _warn, enforce, _commands, _enforce_commands = previews(tmp_path, monkeypatch, device)
    refused(enforce, "port_routed")


def test_downstream_switch_needs_no_new_command(tmp_path, monkeypatch):
    device = switch()
    device.lldp_extra.append(PORT)
    replay(monkeypatch, device, {"show lldp neighbors interface %s | no-more" % PORT: capture("junos-lldp-switch")})
    warn, enforce, warn_commands, enforce_commands = previews(tmp_path, monkeypatch, device)
    assert enforce["result"] == "rejected", enforce
    assert enforce["reason_codes"] == warn["reason_codes"] or enforce["reason_codes"] == ["port_neighbor_switch"]
    assert device.guard_queries == [] and no_write(device)


def test_apply_rechecks_the_management_path_before_the_write(tmp_path, monkeypatch):
    device = switch()
    in_band(device, "ge-0/0/1")
    runtime = make_runtime(tmp_path, device)
    request = cycle_request(junos_cycle.BOUNCE, PORT, endpoint_impact=PORT)
    warn = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request)
    with gate.use(enforcing(warn)):
        preview = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request)
        assert preview["result"] == "ready", preview
        # the next hop moves to the port before the apply
        device.arp[IN_BAND[1]] = (PEER_MAC, "irb.10 [%s.0]" % PORT)
        device.fdb[("D10", PEER_MAC)] = "%s.0" % PORT
        # apply refuses in its preflight, before the first write
        with pytest.raises(Rejected) as refusal:
            junos_cycle.apply(runtime, NAME, junos_cycle.BOUNCE, request, expected_plan_sha256=preview["plan_sha256"])
    assert refusal.value.reason_codes == ["port_management_path"]
    assert no_write(device)


def test_fake_answers_keep_the_measured_layout():
    device = switch()
    device.stp_enabled, device.stp_roots = True, {"ge-0/0/1"}
    data = json.loads(device.query("show spanning-tree interface | display json"))
    assert exec_junos.stp_root(json.dumps(data), "ge-0/0/1") is True
    device.lines.append("set routing-options static route 203.0.113.9/32 next-hop 192.0.2.1")
    assert exec_junos.route_hops(device.query("show route 203.0.113.9 active-path table inet.0 | display json")) == [
        ("fxp0.0", "192.0.2.1")]
    assert port_guard.THIS_PORT == "this-port"


# --- review r2 -----------------------------------------------------------------------------------------------------

def test_elsewhere_replaces_the_irb_heuristic_in_enforce(tmp_path, monkeypatch):
    """The session runs out of band over fxp0 while the default route and the VLAN D10 of the access port use irb.10:
    the coarse 1.0.18 check (a port carrying a VLAN whose IRB may carry the management path) stays in warn, while
    enforce, which read the exact path as elsewhere, allows the port."""
    device = switch()
    device.lines.remove("set routing-options static route 0.0.0.0/0 next-hop 192.0.2.1")
    device.lines.append("set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1")
    device.lines.append("set interfaces %s unit 0 family ethernet-switching interface-mode access" % PORT)
    device.lines.append("set interfaces %s unit 0 family ethernet-switching vlan members D10" % PORT)
    warn, enforce, _warn_commands, enforce_commands = previews(tmp_path, monkeypatch, device)
    refused(warn, "port_management_interface")
    assert enforce["result"] == "ready", enforce
    assert "show route 192.0.2.1 active-path table inet.0 | display json" in enforce_commands
    check = [line for line in enforce["prechecks"] if line.startswith("port check (admin_gate enforce)")]
    assert check and "does not carry the management path" in check[0]


def test_elsewhere_keeps_the_protected_management_vlan(tmp_path, monkeypatch):
    """An inventory management VLAN is an independent protection: elsewhere does not lift it."""
    device = switch()
    device.lines.append("set interfaces %s unit 0 family ethernet-switching interface-mode access" % PORT)
    device.lines.append("set interfaces %s unit 0 family ethernet-switching vlan members D10" % PORT)
    runtime = make_runtime(tmp_path, device, protected={"vlan": ["D10"]})
    request = cycle_request(junos_cycle.BOUNCE, PORT, endpoint_impact=PORT)
    warn = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request)
    refused(warn, "port_management_interface")
    with gate.use(enforcing(warn)):
        enforce = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request)
    refused(enforce, "port_management_interface")
    assert no_write(device)


def poe_enforce_gate(runtime, request):
    """The enforce input built from a ready warn preview of the PoE cycle on the plain port (the refused warn previews
    below carry no firmware support to accept)."""
    warn = junos_cycle.preview(runtime, NAME, junos_cycle.POE, request)
    assert warn["result"] == "ready", warn
    return enforcing(warn)


def test_poe_cycle_on_the_management_path_is_refused_without_a_write(tmp_path, monkeypatch):
    device = switch()
    device.poe_capable, device.powered = True, {PORT}
    runtime = make_runtime(tmp_path, device)
    request = cycle_request(junos_cycle.POE, PORT, endpoint_impact=PORT)
    enforce_gate = poe_enforce_gate(runtime, request)
    in_band(device)
    warn = junos_cycle.preview(runtime, NAME, junos_cycle.POE, request)
    refused(warn, "port_management_interface")
    with monkeypatch.context() as patch, recorded(patch, device) as commands, gate.use(enforce_gate):
        enforce = junos_cycle.preview(runtime, NAME, junos_cycle.POE, request)
    refused(enforce, "port_management_path")
    assert "plan_sha256" not in enforce
    assert ("learned on %s in VLAN D10" % PORT) in enforce["reasons"][0]
    assert any(command.startswith("show ethernet-switching table vlan-name D10") for command in commands)
    assert no_write(device) and device.powered == {PORT}


UPLINK_CODES = {"port_neighbor_switch", "port_lldp_neighbor", "port_uplink"}


@pytest.mark.parametrize("mode", ["access", "trunk"])
def test_poe_cycle_on_an_uplink_is_refused_in_enforce_without_a_write(tmp_path, monkeypatch, mode):
    """A port to a downstream switch (LLDP: bridge enabled): the PoE cycle is refused in enforce before any write."""
    device = switch()
    device.poe_capable, device.powered = True, {PORT}
    runtime = make_runtime(tmp_path, device)
    request = cycle_request(junos_cycle.POE, PORT, endpoint_impact=PORT)
    enforce_gate = poe_enforce_gate(runtime, request)
    device.lines.append("set interfaces %s unit 0 family ethernet-switching interface-mode %s" % (PORT, mode))
    device.lines.append("set interfaces %s unit 0 family ethernet-switching vlan members D20" % PORT)
    device.lldp_extra.append(PORT)
    replay(monkeypatch, device, {"show lldp neighbors interface %s | no-more" % PORT: capture("junos-lldp-switch")})
    with gate.use(enforce_gate):
        enforce = junos_cycle.preview(runtime, NAME, junos_cycle.POE, request)
    assert enforce["result"] == "rejected" and "plan_sha256" not in enforce, enforce
    assert enforce["reason_codes"] and set(enforce["reason_codes"]) <= UPLINK_CODES, enforce
    assert no_write(device) and device.powered == {PORT}


IN_BAND6 = ("2001:db8:10::6", "2001:db8:10::80")  # an IPv6 SSH peer in the VLAN of irb.10


def in_band6(device, port, *, carries=True, routed_peer=False):
    """The Admin session arrives over IPv6 on irb.10 (VLAN D10); the next hop is in the neighbor cache of irb.10 and
    its MAC is learned on port."""
    device.lines.append("set interfaces irb unit 10 family inet6 address 2001:db8:10::6/64")
    if carries:
        device.lines.append("set interfaces %s unit 0 family ethernet-switching interface-mode access" % port)
        device.lines.append("set interfaces %s unit 0 family ethernet-switching vlan members D10" % port)
    if routed_peer:
        device.lines.append("set routing-options rib inet6.0 static route 2001:db8:99::/64 next-hop 2001:db8:10::1")
        device.ssh_paths = [("2001:db8:10::6", "2001:db8:99::80")]
        hop, mac = "2001:db8:10::1", GATEWAY_MAC
    else:
        device.ssh_paths = [IN_BAND6]
        hop, mac = IN_BAND6[1], PEER_MAC
    device.nd[hop] = (mac, "irb.10 [%s.0]" % port)
    device.fdb[("D10", mac)] = "%s.0" % port


@pytest.mark.parametrize("routed_peer", [False, True], ids=["s4-peer-in-the-vlan", "s2-gateway"])
def test_ipv6_next_hop_learned_on_the_port_is_refused(tmp_path, monkeypatch, routed_peer):
    device = switch()
    in_band6(device, PORT, routed_peer=routed_peer)
    warn, enforce, _warn_commands, enforce_commands = previews(tmp_path, monkeypatch, device)
    refused(warn, "port_management_interface")
    refused(enforce, "port_management_path")
    assert ("learned on %s in VLAN D10" % PORT) in enforce["reasons"][0]
    assert "show ipv6 neighbors interface irb.10 | display json" in enforce_commands
    assert not [command for command in enforce_commands if command.startswith("show arp")]
    assert no_write(device)


@pytest.mark.parametrize("carries", [False, True], ids=["other-vlan", "same-vlan"])
def test_ipv6_next_hop_learned_on_another_port_is_allowed(tmp_path, monkeypatch, carries):
    """The next hop of the IPv6 session is learned on ge-0/0/1: the port is not on the path (also when it is an access
    port of the same VLAN, review r2 finding 2)."""
    device = switch()
    in_band6(device, "ge-0/0/1", carries=False)
    if carries:
        device.lines.append("set interfaces %s unit 0 family ethernet-switching interface-mode access" % PORT)
        device.lines.append("set interfaces %s unit 0 family ethernet-switching vlan members D10" % PORT)
    warn, enforce, _warn_commands, enforce_commands = previews(tmp_path, monkeypatch, device)
    if carries:
        refused(warn, "port_management_interface")  # the 1.0.18 IRB evidence stays in warn
    else:
        assert warn["result"] == "ready", warn
    assert enforce["result"] == "ready", enforce
    assert guard_commands(enforce_commands) == [
        "show spanning-tree interface | display json",
        "show route 2001:db8:10::80 active-path table inet6.0 | display json",
        "show ipv6 neighbors interface irb.10 | display json",
        "show ethernet-switching table vlan-name D10 | display json"]
    check = [line for line in enforce["prechecks"] if line.startswith("port check (admin_gate enforce)")]
    assert check and "does not carry the management path" in check[0]


def test_ipv6_next_hop_missing_from_the_neighbor_cache_is_unreadable(tmp_path, monkeypatch):
    device = switch()
    in_band6(device, "ge-0/0/1", carries=False)
    device.nd.clear()
    _warn, enforce, _commands, _enforce_commands = previews(tmp_path, monkeypatch, device)
    refused(enforce, "port_management_path_unreadable")
    assert "show ipv6 neighbors interface irb.10" in enforce["reasons"][0]


# --- an identified access point in a VLAN with an IRB -------------------------------------------------

def irb_access_point(monkeypatch):
    """An access point identified by LLDP on the access port in VLAN D10, whose irb.10 carries the default route,
    while the Admin session runs out of band over fxp0 (the static route of the session peer 192.0.2.1 stays on
    fxp0). Derived (PROVENANCE.md of fixtures/mgmt-path/junos-vjunos-switch/26.2R1.7): the captured LLDP detail of
    the access point on a port given the access membership D10 of the FakeJunos baseline."""
    device = switch()
    device.lines.remove("set routing-options static route 0.0.0.0/0 next-hop 192.0.2.1")
    device.lines.append("set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1")
    device.lines.append("set interfaces %s unit 0 family ethernet-switching interface-mode access" % PORT)
    device.lines.append("set interfaces %s unit 0 family ethernet-switching vlan members D10" % PORT)
    return access_point(monkeypatch, device)


@pytest.mark.parametrize("action", [junos_cycle.BOUNCE, junos_cycle.POE])
def test_access_point_in_a_vlan_with_an_irb_is_released_by_elsewhere(tmp_path, monkeypatch, action):
    """Rule g on the production flow: the exact management path read as elsewhere (fxp0) replaces the coarse IRB
    check also for a port with an identified access point; warn keeps the refusal of 1.0.18; nothing is written."""
    device = irb_access_point(monkeypatch)
    runtime = make_runtime(tmp_path, device)
    request = cycle_request(action, PORT, endpoint_impact=PORT)
    refused(junos_cycle.preview(runtime, NAME, action, request), "port_management_interface")
    # the firmware to accept comes from a ready preview of the plain switch (a refused preview may carry none)
    (tmp_path / "basis").mkdir()
    basis = junos_cycle.preview(make_runtime(tmp_path / "basis", switch()), NAME, junos_cycle.BOUNCE,
                                cycle_request(junos_cycle.BOUNCE, PORT, endpoint_impact=PORT))
    assert basis["result"] == "ready", basis
    with monkeypatch.context() as patch, recorded(patch, device) as commands, gate.use(enforcing(basis)):
        enforce = junos_cycle.preview(runtime, NAME, action, request)
        enforce_commands = list(commands)
    assert enforce["result"] == "ready", enforce
    assert guard_commands(enforce_commands) == ["show route 192.0.2.1 active-path table inet.0 | display json"]
    check = [line for line in enforce["prechecks"] if line.startswith("port check (admin_gate enforce)")]
    assert check and "access point" in check[0] and "management path does not use the port" in check[0]
    assert no_write(device)


def test_access_point_in_a_vlan_with_an_irb_keeps_the_protected_management_vlan(tmp_path, monkeypatch):
    device = irb_access_point(monkeypatch)
    runtime = make_runtime(tmp_path, device, protected={"vlan": ["D10"]})
    request = cycle_request(junos_cycle.BOUNCE, PORT, endpoint_impact=PORT)
    warn = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request)
    refused(warn, "port_management_interface")
    with gate.use(enforcing(warn)):
        enforce = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request)
    refused(enforce, "port_management_interface")
    assert no_write(device)


def test_access_point_in_a_vlan_with_an_irb_keeps_the_coarse_check_for_a_separate_check_address(tmp_path,
                                                                                               monkeypatch):
    """The sessions read on the switch do not cover a separate check address: the coarse IRB check stays."""
    from dataclasses import replace

    from enrollment_helpers import certify

    device = irb_access_point(monkeypatch)
    (tmp_path / "basis").mkdir()
    basis = junos_cycle.preview(make_runtime(tmp_path / "basis", switch()), NAME, junos_cycle.BOUNCE,
                                cycle_request(junos_cycle.BOUNCE, PORT, endpoint_impact=PORT))
    assert basis["result"] == "ready", basis
    runtime = make_runtime(tmp_path, device)
    runtime.config.devices[NAME] = replace(runtime.config.devices[NAME], check_address="192.0.2.57")
    certify(runtime, device, NAME)
    with gate.use(enforcing(basis)):
        enforce = junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE,
                                      cycle_request(junos_cycle.BOUNCE, PORT, endpoint_impact=PORT))
    refused(enforce, "port_management_interface")
    assert no_write(device)
