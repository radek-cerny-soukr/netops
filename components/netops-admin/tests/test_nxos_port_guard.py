"""NX-OS facts of the port check before a port bounce in admin_gate=enforce (port_guard, NetOps 1.0.19).

The bounce prechecks report the neighbors and the port mode (the existing discovery check), the LAG membership, the
routed mode and the learned MAC addresses (the running configuration and the MAC table read in 1.0.18), and, only in
enforce, the management path of the Admin session (every bounce, also with an identified access point, phone or
station) and, for a port without a discovery neighbor, the spanning-tree root ports (show users, show sockets, show ip route, then show ip arp and show mac address-table behind an
SVI). The replies are the measured NX-OS 9.3(12) layouts of fixtures/mgmt-path/nxos/9.3.12 (PROVENANCE.md there).
"""

from pathlib import Path

import pytest

from netops_admin import gate, plugin_host, port_guard
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from enrollment_helpers import certify
from oneshot_endpoint_replay import capture, replay, replay_check, safety_answers
from test_nxos_oneshot_endpoints import KEY, bounce_request, configured, endpoint_switch
from test_nxos_nxos_channel_admin import capture as port_capture
from test_port_guard import enforcing, recorded, refused

exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")
nxos = plugin_host.cisco_layer("plan.nxos")

PATHS = Path(__file__).parent / "fixtures" / "mgmt-path" / "nxos" / "9.3.12"
BASELINE = Path(__file__).parent / "fixtures" / "nxos_9_3_12"
PEER = "192.0.2.36"
GATEWAY = "198.51.100.1"
STP = exec_nxos.QUERY_STP_ROOT
NEW_READS = ("show spanning-tree", "show ip route", "show ip arp", "show mac address-table address")


def path(name):
    return (PATHS / name).read_text(encoding="utf-8")


def oob_routes():
    """The measured management path of the lab node: the peer through the static default route of VRF management,
    the gateway attached on mgmt0."""
    return {exec_nxos.QUERY_ROUTE % (PEER, "management"):
            path("show-ip-route-peer-vrf-management__default-static.txt"),
            exec_nxos.QUERY_ROUTE % (GATEWAY, "management"):
            path("show-ip-route-gateway-vrf-management__attached-am-mgmt0.txt")}


def lone_port(tagged=False, *, idle=True, macs=0):
    """The access port Ethernet1/48 without a discovery neighbor (the empty LLDP and CDP summaries), link down as
    on the lab node or up with learned MAC addresses."""
    device, answers = endpoint_switch(tagged)
    answers["show lldp neighbors"] = capture("nxos-lldp-summary-empty")
    if idle:
        answers[f"show interface {KEY} status"] = capture("nxos-status-access").replace("connected", "notconnec")
        answers[f"show interface {KEY} | json"] = port_capture("ethernet-up-admin.json")
    device.learned_macs[KEY] = macs
    answers[STP] = path("show-spanning-tree-root__no-instance.txt")
    answers.update(oob_routes())
    return device, answers


def preview(runtime, impact=KEY):
    return exec_nxos.preview(runtime, "lab-nxos", exec_nxos.BOUNCE, bounce_request(impact))


def run_both(tmp_path, monkeypatch, device, answers, impact=KEY):
    """warn first (1.0.18), then enforce with the firmware of the warn preview accepted; the commands of each."""
    replay(monkeypatch, device, answers)
    replay_check(monkeypatch, device, safety_answers("nxos", port=KEY))
    runtime = configured(device, tmp_path)
    with recorded(monkeypatch, device) as commands:
        warn = preview(runtime, impact)
        warn_commands = list(commands)
        commands.clear()
        with gate.use(enforcing(warn)):
            enforce = preview(runtime, impact)
        enforce_commands = list(commands)
    assert not device.applied_blocks and not device.port_writes and not runtime.store.records()
    return warn, warn_commands, enforce, enforce_commands


def new_reads(commands):
    return [command for command in commands if command.startswith(NEW_READS)]


@pytest.mark.parametrize("idle,macs", [(True, 0), (False, 1)], ids=["link-down", "one-mac"])
def test_port_without_neighbor_with_out_of_band_management_runs_in_enforce(tmp_path, monkeypatch, idle, macs):
    """The SSH peer is routed through mgmt0, so after the route lookup there is no ARP or MAC read."""
    device, answers = lone_port(idle=idle, macs=macs)
    warn, warn_commands, enforce, enforce_commands = run_both(tmp_path, monkeypatch, device, answers)
    assert warn["result"] == "ready", warn
    assert enforce["result"] == "ready", enforce
    # warn: 1.0.18, no new command and no port check line
    assert not new_reads(warn_commands)
    assert not any(check.startswith("port check") for check in warn["prechecks"])
    # enforce: the switch-wide root ports and the route lookups of the peer and its gateway, nothing else
    extra = list(enforce_commands)
    for command in warn_commands:
        extra.remove(command)
    # (show sockets of the simulated interactive session is answered before its transport log)
    assert extra == [STP, exec_nxos.QUERY_USERS, exec_nxos.QUERY_ROUTE % (PEER, "management"),
                     exec_nxos.QUERY_ROUTE % (GATEWAY, "management")]
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks == ["port check (admin_gate enforce): allowed, the port has no discovery neighbor, is an access "
                      "port with %d learned MAC address%s and does not carry the management path"
                      % (macs, "" if macs == 1 else "es")]


def test_spanning_tree_root_port_is_refused_in_enforce(tmp_path, monkeypatch):
    """S9 for a port without a neighbor: the root port of a VLAN is refused; a root port elsewhere is not."""
    device, answers = lone_port()
    answers[STP] = path("show-spanning-tree-root__root-port.txt").replace("Ethernet1/1", KEY)
    warn, _, enforce, _ = run_both(tmp_path, monkeypatch, device, answers)
    assert warn["result"] == "ready", warn
    refused(enforce, port_guard.SPANNING_TREE_ROOT)
    assert enforce["reason_details"][0]["admin_gate"] == "enforce"


def test_root_port_elsewhere_is_allowed(tmp_path, monkeypatch):
    device, answers = lone_port()
    answers[STP] = path("show-spanning-tree-root__root-port.txt")
    _, _, enforce, _ = run_both(tmp_path, monkeypatch, device, answers)
    assert enforce["result"] == "ready", enforce


@pytest.mark.parametrize("command,reply,code", [
    (exec_nxos.QUERY_ROUTE % (PEER, "management"), "% Permission denied for the role\n",
     port_guard.MANAGEMENT_PATH_UNREADABLE),
    (exec_nxos.QUERY_ROUTE % (PEER, "management"), path("show-ip-route__not-found.txt").replace(
        '"default"', '"management"'), port_guard.MANAGEMENT_PATH_UNREADABLE),
    (exec_nxos.QUERY_ROUTE % (GATEWAY, "management"), "", port_guard.MANAGEMENT_PATH_UNREADABLE),
    (STP, "% Invalid command at '^' marker.\n", port_guard.NEIGHBOR_UNREADABLE),
], ids=["route-denied", "route-not-found", "gateway-empty", "stp-invalid"])
def test_failed_reading_is_refused_in_enforce_only(tmp_path, monkeypatch, command, reply, code):
    """A refused right, an answer without a route, an empty answer or an invalid command refuses with the step
    named; warn does not read and stays ready."""
    device, answers = lone_port()
    answers[command] = reply
    warn, _, enforce, _ = run_both(tmp_path, monkeypatch, device, answers)
    assert warn["result"] == "ready", warn
    refused(enforce, code)
    assert ("show ip route" if "route" in command else "show spanning-tree root") in enforce["reasons"][0]


def test_several_learned_macs_without_neighbor_are_refused_without_new_reads(tmp_path, monkeypatch):
    device, answers = lone_port(idle=True, macs=2)
    _, warn_commands, enforce, enforce_commands = run_both(tmp_path, monkeypatch, device, answers)
    refused(enforce, port_guard.NEIGHBOR_UNIDENTIFIED)
    assert not new_reads(enforce_commands)


@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_access_point_reads_the_management_path_in_enforce_only(tmp_path, monkeypatch, tagged):
    """Rule g of port_guard: an access point identified on its port (also on a trunk) needs the management path of
    the session in enforce (here out of band through mgmt0: ready), not the spanning-tree role. The access VLAN 20
    (and VLAN 20 on the trunk) has the SVI Vlan20: warn keeps the coarse SVI check of 1.0.18 (show users and show
    sockets of the session), while in enforce the exact management path replaces it (show users once, then the
    routes); the transport log of warn has no new command."""
    device, answers = endpoint_switch(tagged)
    answers.update(oob_routes())
    warn, warn_commands, enforce, enforce_commands = run_both(tmp_path, monkeypatch, device, answers)
    assert warn["result"] == "ready" and enforce["result"] == "ready", (warn, enforce)
    assert not new_reads(warn_commands)
    assert warn_commands.count(exec_nxos.QUERY_USERS) == 1 and enforce_commands.count(exec_nxos.QUERY_USERS) == 1
    extra = list(enforce_commands)
    for command in warn_commands:
        extra.remove(command)
    assert extra == [exec_nxos.QUERY_ROUTE % (PEER, "management"), exec_nxos.QUERY_ROUTE % (GATEWAY, "management")]
    assert enforce["port_impact"] == warn["port_impact"]
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks and "access point" in checks[0] and "management path does not use the port" in checks[0]


def svi_session(peer="192.0.2.3", learned="Eth1/48"):
    """The SSH peer in the subnet of Vlan10 (measured layouts of show users, show sockets, show ip route, show ip arp
    and show mac address-table), its MAC address learned on learned."""
    replies = svi_replies(peer, path("show-ip-route__attached-am-svi.txt"))
    replies[exec_nxos.QUERY_ARP % (peer, "default")] = arp_reply(peer)
    replies[exec_nxos.QUERY_FDB % ("0000.5e00.5302", "10")] = fdb_reply("0000.5e00.5302", learned)
    return replies


@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_access_point_with_an_in_band_svi_session_on_the_port_is_refused_without_a_write(tmp_path, monkeypatch,
                                                                                        tagged):
    """The Admin session runs in band over the SVI (the peer in the subnet of Vlan10, learned on the port of the
    access point). warn keeps the coarse check of 1.0.18 (an SVI on the port without a verified out-of-band SSH path:
    port_management_interface); in enforce the exact management path decides (review r2, finding 1) and refuses with
    port_management_path; nothing is written (run_both)."""
    device, answers = endpoint_switch(tagged)
    answers.update(svi_session())
    warn, _, enforce, enforce_commands = run_both(tmp_path, monkeypatch, device, answers)
    refused(warn, "port_management_interface")
    refused(enforce, port_guard.MANAGEMENT_PATH)
    assert "learned on Ethernet1/48 in VLAN 10" in enforce["reasons"][0]
    assert exec_nxos.QUERY_FDB % ("0000.5e00.5302", "10") in enforce_commands
    assert STP not in enforce_commands


@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_access_point_with_an_in_band_svi_session_elsewhere_is_allowed_in_enforce(tmp_path, monkeypatch, tagged):
    """The same in-band session, its peer learned on another port (Eth1/1): warn refuses with the coarse SVI check
    of 1.0.18, enforce reads the exact management path (elsewhere) and allows the access point."""
    device, answers = endpoint_switch(tagged)
    answers.update(svi_session(learned="Eth1/1"))
    warn, _, enforce, _ = run_both(tmp_path, monkeypatch, device, answers)
    refused(warn, "port_management_interface")
    assert enforce["result"] == "ready", enforce
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks and "access point" in checks[0] and "management path does not use the port" in checks[0]


def test_access_point_keeps_the_protected_management_vlan_in_enforce(tmp_path, monkeypatch):
    """A management VLAN of the audit policy is an independent protection: the exact path does not lift it."""
    from dataclasses import replace

    from netops_auditor.management import load_policy

    device, answers = endpoint_switch(False)
    answers.update(oob_routes())
    replay(monkeypatch, device, answers)
    replay_check(monkeypatch, device, safety_answers("nxos", port=KEY))
    runtime = configured(device, tmp_path)
    warn = preview(runtime)
    assert warn["result"] == "ready", warn
    policy = tmp_path / "policy.json"
    policy.write_text('{"version": 1, "platform": "nxos", "management_vlans": [20]}')
    target = runtime.config.devices["lab-nxos"]
    runtime.config.devices["lab-nxos"] = replace(target, audit_policy=load_policy(policy, "nxos"))
    certify(runtime, device, "lab-nxos")
    with gate.use(enforcing(warn)):
        enforce = preview(runtime)
    refused(enforce, "port_protected")
    assert not device.applied_blocks and not device.port_writes


def test_access_point_keeps_the_coarse_svi_check_for_a_separate_check_address(tmp_path, monkeypatch):
    """The sessions read on the switch do not cover a separate check address: the coarse SVI check of 1.0.18 stays
    in enforce (the in-band session elsewhere would otherwise be allowed)."""
    from dataclasses import replace

    device, answers = endpoint_switch(False)
    answers.update(svi_session(learned="Eth1/1"))
    replay(monkeypatch, device, answers)
    replay_check(monkeypatch, device, safety_answers("nxos", port=KEY))
    (tmp_path / "basis").mkdir()
    basis_device, basis_answers = endpoint_switch(False)
    basis_answers.update(oob_routes())
    with monkeypatch.context() as patch:
        replay(patch, basis_device, basis_answers)
        replay_check(patch, basis_device, safety_answers("nxos", port=KEY))
        basis = preview(configured(basis_device, tmp_path / "basis"))
    assert basis["result"] == "ready", basis
    runtime = configured(device, tmp_path)
    runtime.config.devices["lab-nxos"] = replace(runtime.config.devices["lab-nxos"], check_address="192.0.2.99")
    certify(runtime, device, "lab-nxos")
    with gate.use(enforcing(basis)):
        enforce = preview(runtime)
    refused(enforce, "port_management_interface")
    assert not device.applied_blocks and not device.port_writes


def svi_ap_decided(access, tagged):
    """The port check of an access point on the port (rule g): the management path only, no spanning-tree read (the
    reader of Interactive raises on any read it does not hold)."""
    ap = {"protocol": "lldp", "chassis_id": "0000.5e00.53a1", "system_name": "lab-ap",
          "capabilities": ["bridge", "wlan ap"]}
    with port_guard.observing() as observation:
        port_guard.observe_neighbors({"key": KEY}, 1, [ap], tagged=tagged)
        port_guard.observe_port(lag=False, routed=False, mac_count=3)
        exec_nxos.guard_facts(access, nxos.load(BASELINE.joinpath("show-running-config__baseline.txt").read_text(),
                                                "9.3(12)"), KEY, stp=False)
    assert observation.port.stp_root is None
    return port_guard.decide(observation.facts())


@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_access_point_on_the_management_path_is_refused(tmp_path, tagged):
    """Rule g on the measured layouts: the SSH peer learned on the port of the access point refuses with
    port_management_path (derived: the measured FDB row moved to the port); learned on another port it is allowed."""
    decision = svi_ap_decided(Interactive(svi_session()), tagged)
    assert decision.reason_code == port_guard.MANAGEMENT_PATH
    assert "learned on Ethernet1/48 in VLAN 10" in port_guard.message(KEY, "port-bounce", decision)
    assert svi_ap_decided(Interactive(svi_session(learned="Eth1/1")), tagged).allowed
    failed = svi_ap_decided(Interactive({}, AccessError("interactive query failed: timeout")), tagged)
    assert failed.reason_code == port_guard.MANAGEMENT_PATH_UNREADABLE


@pytest.mark.parametrize("reply", ["% Permission denied for the role\n", ""], ids=["denied", "empty"])
def test_access_point_with_a_failed_management_path_reading_is_refused(tmp_path, monkeypatch, reply):
    device, answers = endpoint_switch(False)
    answers.update(oob_routes())
    answers[exec_nxos.QUERY_ROUTE % (PEER, "management")] = reply
    warn, _, enforce, _ = run_both(tmp_path, monkeypatch, device, answers)
    assert warn["result"] == "ready", warn
    refused(enforce, port_guard.MANAGEMENT_PATH_UNREADABLE)
    assert "show ip route" in enforce["reasons"][0]


# --- the management path on the measured layouts ----------------------------------------------------------------

def users(peer):
    return (BASELINE / "show-users.txt").read_text(encoding="utf-8").replace("192.0.2.36", peer)


def sockets(peer, vrf):
    return path("show-sockets-connection-tcp-foreign__management.txt").replace(
        "192.0.2.36", peer).replace("management   0", "%-10s   0" % vrf)


def arp_reply(row):
    """show ip arp ADDRESS vrf default with one entry: the measured single-entry layout with a measured row of the
    ARP table of the Helper capture (fixtures/mgmt-path/nxos/9.3.12/show-ip-arp__svi-table.txt)."""
    table = path("show-ip-arp__svi-table.txt").splitlines()
    line = next(text for text in table if text.startswith(row + " "))
    head = path("show-ip-arp-vrf-default__svi.txt").splitlines()[:-1]
    return "\n".join(head + [line]) + "\n"


def fdb_reply(mac, port):
    """show mac address-table address MAC vlan 10: the measured filtered layout with the measured row of MAC in
    VLAN 10 of nxos_9_3_12/show-mac-address-table__baseline.txt, learned on port."""
    head = path("show-mac-address-table-address-vlan__no-entry.txt").rstrip("\n")
    row = next(line for line in (BASELINE / "show-mac-address-table__baseline.txt").read_text().splitlines()
               if line.startswith("*   10") and mac in line)
    return head + "\n" + row.replace("Eth1/1", port) + "\n"


def reader(replies):
    asked = []

    def read(command):
        asked.append(command)
        if command not in replies:
            raise AssertionError("unexpected read %r" % command)
        return replies[command]

    return read, asked


def svi_replies(peer, route, port="Eth1/1"):
    replies = {exec_nxos.QUERY_USERS: users(peer), exec_nxos.QUERY_SSH_SOCKETS % peer: sockets(peer, "default"),
               exec_nxos.QUERY_ROUTE % (peer, "default"): route}
    return replies


@pytest.mark.parametrize("key,result", [("Ethernet1/1", port_guard.THIS_PORT), (KEY, port_guard.ELSEWHERE)])
def test_peer_in_the_svi_subnet_is_followed_to_its_port(key, result):
    """The peer is attached on Vlan10 (show ip route: an adjacency route), its MAC address is learned on
    Eth1/1."""
    replies = svi_replies("192.0.2.3", path("show-ip-route__attached-am-svi.txt"))
    replies[exec_nxos.QUERY_ARP % ("192.0.2.3", "default")] = arp_reply("192.0.2.3")
    replies[exec_nxos.QUERY_FDB % ("0000.5e00.5302", "10")] = fdb_reply("0000.5e00.5302", "Eth1/1")
    read, asked = reader(replies)
    found, detail = exec_nxos._management_path(read, key)
    assert found == result, detail
    assert asked[-1] == exec_nxos.QUERY_FDB % ("0000.5e00.5302", "10")
    if result == port_guard.THIS_PORT:
        assert detail == "peer 192.0.2.3, next hop 192.0.2.3 0000.5e00.5302 learned on Ethernet1/1 in VLAN 10"


@pytest.mark.parametrize("learned,result", [("Eth1/1", port_guard.THIS_PORT), ("Po12", port_guard.ELSEWHERE),
                                            ("Eth1/2", port_guard.ELSEWHERE)])
def test_gateway_of_a_routed_peer_is_followed_to_its_port(learned, result):
    """The peer is behind an OSPF route through the gateway 192.0.2.1 on Vlan10."""
    replies = svi_replies("203.0.113.1", path("show-ip-route__ospf-svi.txt"))
    replies[exec_nxos.QUERY_ARP % ("192.0.2.1", "default")] = arp_reply("192.0.2.1")
    replies[exec_nxos.QUERY_FDB % ("0000.5e00.5304", "10")] = fdb_reply("0000.5e00.5304", learned)
    read, _ = reader(replies)
    found, detail = exec_nxos._management_path(read, "Ethernet1/1")
    assert found == result, detail


def test_routed_exit_is_compared_with_the_port():
    route = path("show-ip-route__ospf-svi.txt").replace("Vlan10", "Eth1/5")
    for key, result in (("Ethernet1/5", port_guard.THIS_PORT), ("Ethernet1/6", port_guard.ELSEWHERE)):
        read, asked = reader(svi_replies("203.0.113.1", route))
        assert exec_nxos._management_path(read, key)[0] == result
        assert not any(command.startswith(("show ip arp", "show mac")) for command in asked)


@pytest.mark.parametrize("change,step", [
    ("no-arp", "show ip arp 192.0.2.1 vrf default"),
    ("no-fdb", "show mac address-table address 0000.5e00.5304 vlan 10"),
    ("switch-itself", "show mac address-table address 0000.0c07.ac5d vlan 3953"),
    ("users", "show users"),
    ("recursive-loop", "show ip route"),
])
def test_unreadable_steps_name_the_step(change, step):
    """S7 on the measured layouts: no ARP entry, no MAC entry, a next hop that is the switch itself (the HSRP
    address of the lab node, learned on sup-eth1(R)), no own row in show users, a recursive route without end."""
    replies = svi_replies("203.0.113.1", path("show-ip-route__ospf-svi.txt"))
    replies[exec_nxos.QUERY_ARP % ("192.0.2.1", "default")] = arp_reply("192.0.2.1")
    replies[exec_nxos.QUERY_FDB % ("0000.5e00.5304", "10")] = fdb_reply("0000.5e00.5304", "Eth1/1")
    if change == "no-arp":
        replies[exec_nxos.QUERY_ARP % ("192.0.2.1", "default")] = path("show-ip-arp-vrf-default__no-entry.txt")
    elif change == "no-fdb":
        replies[exec_nxos.QUERY_FDB % ("0000.5e00.5304", "10")] = path(
            "show-mac-address-table-address-vlan__no-entry.txt")
    elif change == "switch-itself":
        replies[exec_nxos.QUERY_ROUTE % ("203.0.113.1", "default")] = path("show-ip-route__static-recursive.txt")
        replies[exec_nxos.QUERY_USERS] = users("198.51.100.130")
        replies[exec_nxos.QUERY_SSH_SOCKETS % "198.51.100.130"] = sockets("198.51.100.130", "default")
        replies[exec_nxos.QUERY_ROUTE % ("198.51.100.130", "default")] = path("show-ip-route__static-recursive.txt")
        replies[exec_nxos.QUERY_ROUTE % ("192.0.2.1", "default")] = path(
            "show-ip-route-vrf-default__attached-hsrp-svi.txt")
        replies[exec_nxos.QUERY_ARP % ("192.0.2.1", "default")] = path("show-ip-arp-vrf-default__svi.txt")
        replies[exec_nxos.QUERY_FDB % ("0000.0c07.ac5d", "3953")] = path(
            "show-mac-address-table-address-vlan__gateway-mac.txt")
    elif change == "users":
        replies[exec_nxos.QUERY_USERS] = users("203.0.113.1").replace(" *", "")
    else:
        replies[exec_nxos.QUERY_ROUTE % ("203.0.113.1", "default")] = path(
            "show-ip-route__static-recursive.txt").replace("198.51.100.128/25", "203.0.113.0/24").replace(
            "192.0.2.1", "203.0.113.1")
    read, _ = reader(replies)
    found, detail = exec_nxos._management_path(read, "Ethernet1/1")
    assert found is None and detail.startswith(step), detail


def test_out_of_band_session_reads_only_the_routes():
    replies = {exec_nxos.QUERY_USERS: users(PEER), exec_nxos.QUERY_SSH_SOCKETS % PEER: sockets(PEER, "management"),
               **oob_routes()}
    read, asked = reader(replies)
    found, detail = exec_nxos._management_path(read, KEY)
    assert found == port_guard.ELSEWHERE
    assert detail == "peer 192.0.2.36 in VRF management: the route leaves through mgmt0 (out of band)"
    assert asked[-1] == exec_nxos.QUERY_ROUTE % (GATEWAY, "management")


class Interactive:
    """The write account's interactive session: replies, or a failed session."""

    def __init__(self, replies, error=None):
        self.replies, self.error = replies, error

    def with_interactive_reader(self, spec, inspect, *, check=False):
        if self.error is not None:
            raise self.error
        return inspect(reader(self.replies)[0])


def decided(access, key=KEY, mode="access", macs=0):
    with port_guard.observing() as observation:
        port_guard.observe_neighbors({"key": key}, 0, [], tagged=mode == "trunk")
        port_guard.observe_port(lag=False, routed=False, mac_count=macs)
        exec_nxos.guard_facts(access, nxos.load(BASELINE.joinpath("show-running-config__baseline.txt").read_text(),
                                                "9.3(12)"), key)
    return port_guard.decide(observation.facts())


def test_facts_reach_the_port_check():
    replies = svi_replies("192.0.2.3", path("show-ip-route__attached-am-svi.txt"))
    replies[exec_nxos.QUERY_ARP % ("192.0.2.3", "default")] = arp_reply("192.0.2.3")
    replies[exec_nxos.QUERY_FDB % ("0000.5e00.5302", "10")] = fdb_reply("0000.5e00.5302", "Eth1/48")
    replies[STP] = path("show-spanning-tree-root__no-instance.txt")
    decision = decided(Interactive(replies), macs=1)
    assert decision.reason_code == port_guard.MANAGEMENT_PATH
    assert "learned on Ethernet1/48 in VLAN 10" in port_guard.message(KEY, "port-bounce", decision)
    replies[exec_nxos.QUERY_FDB % ("0000.5e00.5302", "10")] = fdb_reply("0000.5e00.5302", "Eth1/1")
    assert decided(Interactive(replies), macs=1).allowed
    replies[STP] = path("show-spanning-tree-root__root-port.txt").replace("Ethernet1/1", KEY)
    assert decided(Interactive(replies), macs=1).reason_code == port_guard.SPANNING_TREE_ROOT


@pytest.mark.parametrize("error", [AccessError("interactive query failed: timeout"), TimeoutError()])
def test_failed_session_is_unreadable(error):
    decision = decided(Interactive({}, error))
    assert decision.reason_code == port_guard.MANAGEMENT_PATH_UNREADABLE
    assert decision.detail.startswith("the interactive read failed")


def test_measured_layouts_parse():
    assert nxos.spanning_tree_root_ports(path("show-spanning-tree-root__no-instance.txt")) == set()
    assert nxos.spanning_tree_root_ports(path("show-spanning-tree-root__root-port.txt")) == {"Ethernet1/1"}
    with pytest.raises(Rejected):
        nxos.spanning_tree_root_ports("No spanning tree information available for Ethernet1/3\n")
    import ipaddress
    gateway = ipaddress.IPv4Address(GATEWAY)
    assert nxos.route_paths(path("show-ip-route-gateway-vrf-management__attached-am-mgmt0.txt"), gateway,
                            "management") == (True, ((gateway, "mgmt0", "am"),))
    assert nxos.arp_entry(path("show-ip-arp-gateway-vrf-management__mgmt0.txt"), gateway) == (
        "0000.5e00.5321", "mgmt0")
    assert nxos.arp_entry(path("show-ip-arp-vrf-default__no-entry.txt"), ipaddress.IPv4Address("192.0.2.77")) is None
    with pytest.raises(Rejected):
        nxos.arp_entry(path("show-ip-arp__svi-table.txt"), ipaddress.IPv4Address("192.0.2.3"))
    assert nxos.mac_ports(path("show-mac-address-table-address-vlan__gateway-mac.txt"), "0000.0c07.ac5d",
                          "3953") == {"sup-eth1(R)"}
    assert nxos.mac_ports(path("show-mac-address-table-address-vlan__no-entry.txt"), "0000.5e00.5301",
                          "3953") == set()
    assert nxos.ssh_session_vrf(path("show-sockets-connection-tcp-foreign__management.txt"),
                                ipaddress.ip_address(PEER)) == "management"
