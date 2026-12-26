"""FortiSwitch through FortiOS: the facts of the port check of a one-shot action in admin_gate=enforce (NetOps 1.0.19).

The simulated lab is the FortiGate-60F 7.6.9 with its FortiSwitch 108E 7.4.9 (fixtures/mgmt-path/fortios/7.6.9, real
answers, see PROVENANCE.md): port2 has link up, no LLDP neighbor and no learned MAC address, the Admin session comes
over a WAN interface. The other topologies change single rows of these answers in their own format; the neighbor
blocks come from the real FortiSwitch detail of fixtures/port_guard. Scenarios S1-S10 of the 1.0.19 design.
"""
from __future__ import annotations

import re
from contextlib import nullcontext
from functools import wraps
from pathlib import Path

import pytest

from test_fortios_oneshot import Switch, capture as cycle_capture, runtime_for
from test_port_guard import enforcing, recorded, refused

from netops_admin import gate, plugin_host, port_guard
from netops_core.plugins.ft.plan import fortios
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.errors import Rejected, StateUnreadable

LAB = Path(__file__).parent / "fixtures" / "mgmt-path" / "fortios" / "7.6.9"
FG80F_DETAIL = Path(__file__).parent / "fixtures" / "port_guard" / "fortiswitch-fg80f__lldp-detail.txt"
ROUTE = "get router info routing-table details "
SYS_INFO = "get extender sys-info "
EXTENDERS = "show extension-controller extender"
NEW_READS = (ROUTE, SYS_INFO, EXTENDERS, "get system arp", "get system admin list", "lldp neighbors-detail", " stp ")
PEER = "192.0.2.50"
PEER_MAC = "00:00:5e:00:53:50"


def lab(name):
    return (LAB / name).read_text()


def interface_blocks(*names):
    text = "".join(lab(name) for name in names)
    return "".join(line + "\n" for line in text.splitlines() if line.startswith("    "))


def neighbor_block(port, source_port):
    """The real FortiSwitch neighbor block of source_port (fixtures/port_guard) as learned on port."""
    blocks = re.split(r"(?m)^(?=_{20,}\s*$)", FG80F_DETAIL.read_text())
    block = next(block for block in blocks if f"Neighbor learned on port {source_port} by" in block)
    return block.replace(f"on port {source_port} by", f"on port {port} by")


def mac_row(mac, port, vlan=1):
    return f"MAC: {mac}\tVLAN: {vlan} Port: {port}(port-id 2)\n  Flags: 0x00000041 [ hit dynamic ]\n\n"


class LabSwitch(Switch):
    """FG-60F 7.6.9 with FortiSwitch 108E 7.4.9: port2 with link up, no LLDP neighbor, no learned MAC address."""

    def __init__(self):
        super().__init__("fg60")
        self.port = "port2"
        self.key = f"{self.serial}:{self.port}"
        self.status = lab("fsw108e__port-stats-port2.txt")
        self.port_lines = ""
        self.sessions = lab("fg60f__get-system-admin-list.txt")
        self.routes = {"203.0.113.36": lab("fg60f__route-details-wan-gateway.txt"),
                       "203.0.113.240": lab("fg60f__route-details-wan-static-connected.txt"),
                       PEER: lab("fg60f__route-details-fortilink-vlan.txt")}
        self.arp = lab("fg60f__get-system-arp.txt")
        self.macs = []
        self.summary = lab("fsw108e__lldp-neighbors-summary.txt")
        self.detail = lab("fsw108e__lldp-neighbors-detail-port2.txt")
        self.stp = lab("fsw108e__stp.txt")
        # the entries of config vpn ipsec phase1-interface (none in the lab) and further interface entries
        self.phase1 = ""
        self.extra_interfaces = ""
        # the entries of config extension-controller extender (none in the lab) and the sys-info answer of each serial
        self.extenders = ""
        self.sys_info = {}
        self.answers = {}

    def port_config(self):
        marker = f'            edit "{self.port}"\n'
        return super().port_config().replace(marker, marker + self.port_lines, 1)

    def interface_blocks(self):
        return interface_blocks("fg60f__show-system-interface-fortilink.txt",
                                "fg60f__show-system-interface-default.txt") + self.extra_interfaces

    def phase1_section(self):
        return "config vpn ipsec phase1-interface\n" + self.phase1 + "end\n"

    def extender_section(self):
        return "config extension-controller extender\n" + self.extenders + "end\n"

    def snapshot(self):
        phase1 = self.phase1_section() if self.phase1 else ""
        phase1 += self.extender_section() if self.extenders else ""
        return super().snapshot().replace("config system interface\n",
                                          phase1 + "config system interface\n" + self.interface_blocks(), 1)

    def mac_table(self):
        text = lab("fsw108e__mac-table.txt")
        rows = "".join(self.macs)
        total = 3 + rows.count("MAC: ")
        return text.replace("Total Displayed: 3", rows + f"Total Displayed: {total}")

    def check_query(self, command):
        if command in self.answers:
            return self.answers[command]
        prefix, serial = exec_fortios.SWITCH_INFO, self.serial
        if command.startswith(ROUTE):
            return self.routes[command[len(ROUTE):]]
        if command.startswith(SYS_INFO):
            return self.sys_info[command[len(SYS_INFO):]]
        table = {"get system admin list": self.sessions, "get system arp": self.arp,
                 "show system interface": "config system interface\n" + self.interface_blocks() + "end\n",
                 exec_fortios.GUARD_PHASE1: self.phase1_section(),
                 EXTENDERS: self.extender_section(),
                 f"{prefix} trunk status {serial}": lab("fsw108e__trunk-status.txt"),
                 f"{prefix} mac-table {serial}": self.mac_table(),
                 f"{prefix} lldp neighbors-summary {serial}": self.summary,
                 f"{prefix} lldp neighbors-detail {serial} {self.port}": self.detail,
                 f"{prefix} stp {serial}": self.stp}
        if command in table:
            return table[command]
        return super().check_query(command)

    # topologies -------------------------------------------------------------------------------------------------
    def neighbor(self, source_port, name, capabilities, med="-", enabled=None):
        self.summary = self.summary.replace(
            "  port2       Up       -                           -     -           -         -",
            f"  port2       Up       {name:<27} 120   {capabilities:<11} {med:<9} a")
        block = neighbor_block("port2", source_port)
        if enabled is not None:
            block = re.sub(r"(?m)^Enabled Capabilities: \S+", "Enabled Capabilities: " + enabled, block)
        self.detail = self.detail + block

    def session_from(self, peer, ingress="_default"):
        self.sessions = self.sessions.replace("wan1:203.0.113.130:22", f"{ingress}:192.0.2.1:22").replace(
            "203.0.113.36:52436", f"{peer}:52436".ljust(18))

    def learn(self, address, mac, interface, port):
        self.arp = self.arp.rstrip("\n") + f"\n{address:<17} 0          {mac} {interface}\n"
        self.macs.append(mac_row(mac, port))


def request(switch, impact=True):
    return exec_fortios.request("port-bounce", "lab", switch.key, "test", "bounce", "port-fsw-1",
                                switch.key if impact else None)


def previews(tmp_path, switch, impact=True):
    """(warn preview, enforce preview, the commands of each)."""
    runtime = runtime_for(tmp_path, switch)
    with recorded_reads(switch) as warn_reads:
        warn = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch, impact))
    with recorded_reads(switch) as reads:
        with gate.use(enforcing(warn)):
            enforce = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch, impact))
    assert not switch.applied_blocks and not runtime.store.records()
    return warn, enforce, warn_reads, reads


class recorded_reads:
    def __init__(self, switch):
        self.switch, self.commands = switch, []

    def __enter__(self):
        original = self.switch.check_query

        def record(command):
            self.commands.append(command)
            return original(command)

        self.switch.check_query = record
        return self.commands

    def __exit__(self, *exc):
        del self.switch.check_query


def new_reads(commands):
    return [command for command in commands if any(part in command for part in NEW_READS)]


# --- parsers over the real answers ------------------------------------------------------------------------------

def test_parsers_read_the_real_fortios_769_and_fortiswitch_749_answers():
    assert exec_fortios.route_paths(lab("fg60f__route-details-wan-static-connected.txt")) == [(None, "wan2")]
    assert exec_fortios.route_paths(lab("fg60f__route-details-wan-gateway.txt")) == [("203.0.113.129", "wan1")]
    assert exec_fortios.route_paths(lab("fg60f__route-details-fortilink.txt")) == [(None, "fortilink")]
    assert exec_fortios.route_paths(lab("fg60f__route-details-fortilink-vlan.txt")) == [(None, "_default")]
    assert exec_fortios.route_paths("% Network not in table\n") == []
    arp = lab("fg60f__get-system-arp.txt")
    assert exec_fortios.arp_macs(arp, "198.51.100.2", "fortilink") == {"00:00:5e:00:53:7c"}
    assert exec_fortios.arp_macs(arp, "198.51.100.2", "wan1") == set()
    assert exec_fortios.arp_macs("Unknown action 0\n", "198.51.100.2", "fortilink") is None
    serial = "S108ENTQ00000001"
    assert exec_fortios.lldp_detail(lab("fsw108e__lldp-neighbors-detail-port2.txt"), serial, "port2") == []
    (fortigate,) = exec_fortios.lldp_detail(lab("fsw108e__lldp-neighbors-detail.txt"), serial, "port1")
    # the summary shows BR (supported); the detail enables only R
    assert fortigate["capabilities"] == (port_guard.ROUTER,) and fortigate["system_name"] == "FortiGate-60F"
    assert "  port1       Up       FortiGate-60F               120   BR " in lab("fsw108e__lldp-neighbors-summary.txt")
    stp = lab("fsw108e__stp.txt")
    assert exec_fortios.stp_root(stp, serial, "port2") is False
    assert exec_fortios.stp_root(stp.replace("128        DESIGNATED   FORWARDING   2          EN ED",
                                             "128        ROOT         FORWARDING   2          EN ED"),
                                 serial, "port2") is True
    with pytest.raises(exec_fortios._GuardUnreadable):
        exec_fortios.stp_root(stp, serial, "port11")
    with pytest.raises(exec_fortios._GuardUnreadable):
        exec_fortios.lldp_detail("Unknown action 0\n", serial, "port2")


# --- the session runs over a WAN interface ----------------------------------------------------------------

@pytest.mark.parametrize("peer", ["203.0.113.36", "203.0.113.240"])
def test_s10_wan_session_allows_the_empty_access_port_after_one_route_read(tmp_path, peer):
    switch = LabSwitch()
    switch.sessions = switch.sessions.replace("203.0.113.36", peer)
    warn, enforce, warn_reads, reads = previews(tmp_path, switch)
    assert warn["result"] == "ready", warn
    # warn keeps 1.0.18: no new read
    assert new_reads(warn_reads) == []
    assert enforce["result"] == "ready", enforce
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks and "no discovery neighbor" in checks[0] and "0 learned MAC addresses" in checks[0]
    assert [command for command in reads if command.startswith(ROUTE)] == [ROUTE + peer]
    assert "get system arp" not in reads
    assert enforce["plan_sha256"] != warn["plan_sha256"]


def test_s10_bounce_runs_in_enforce_and_repeats_the_check_before_the_off_step(tmp_path):
    switch = LabSwitch()
    runtime = runtime_for(tmp_path, switch)
    warn = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    with gate.use(enforcing(warn)):
        preview = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
        assert preview["result"] == "ready", preview
        with recorded_reads(switch) as reads:
            result = exec_fortios.apply(runtime, "lab", "port-bounce", request(switch),
                                        expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert len(switch.applied_blocks) == 2
    # the apply prechecks and the repetition immediately before the off step, which reads the configuration facts
    # again (the managed switch port and the system interfaces)
    assert reads.count(ROUTE + "203.0.113.36") == 2
    assert "show system interface" in reads


def test_consent_is_still_asked_for_on_an_allowed_active_port(tmp_path):
    switch = LabSwitch()
    warn, enforce, _, _ = previews(tmp_path, switch, impact=False)
    refused(warn, "endpoint_impact_required")
    refused(enforce, "endpoint_impact_required")


# --- the session crosses the FortiLink ------------------------------------------------------------------

@pytest.mark.parametrize("impact", [False, True])
def test_s4_session_peer_learned_on_the_port_is_refused_with_and_without_consent(tmp_path, impact):
    switch = LabSwitch()
    switch.session_from(PEER)
    switch.learn(PEER, PEER_MAC, "_default", "port2")
    warn, enforce, _, reads = previews(tmp_path, switch, impact)
    refused(enforce, "port_management_path")
    assert f"peer {PEER}, next hop {PEER} {PEER_MAC} learned on port2 over _default" in enforce["reasons"][0]
    assert "console" in enforce["reasons"][0]
    assert reads.count("get system arp") == 1
    if impact:
        assert warn["result"] == "ready", warn


def test_s2_gateway_of_the_session_learned_on_the_port_is_refused(tmp_path):
    switch = LabSwitch()
    gateway = "192.0.2.254"
    switch.routes["203.0.113.36"] = lab("fg60f__route-details-wan-gateway.txt").replace(
        "* vrf 0 203.0.113.129, via wan1", f"* vrf 0 {gateway}, via _default")
    switch.learn(gateway, PEER_MAC, "_default", "port2")
    _, enforce, _, _ = previews(tmp_path, switch)
    refused(enforce, "port_management_path")
    assert f"next hop {gateway} {PEER_MAC} learned on port2" in enforce["reasons"][0]


@pytest.mark.parametrize("gateway_port, result", [("port2", "rejected"), ("port3", "ready")])
def test_remote_peer_over_a_gateway_on_the_ingress_vlan_needs_only_the_gateway_step(tmp_path, gateway_port, result):
    """Management over a router on the FortiLink VLAN: the session comes in on _default and the route to the remote
    peer leaves _default through a gateway. The peer behind the router has no ARP entry; only the gateway step
    (gateway MAC -> port) decides and a second step does not replace its result."""
    switch = LabSwitch()
    peer, gateway, gateway_mac = "203.0.113.77", "192.0.2.254", "00:00:5e:00:53:fe"
    switch.session_from(peer, ingress="_default")
    switch.routes[peer] = lab("fg60f__route-details-wan-gateway.txt").replace(
        "* vrf 0 203.0.113.129, via wan1", f"* vrf 0 {gateway}, via _default")
    switch.learn(gateway, gateway_mac, "_default", gateway_port)
    assert exec_fortios.arp_macs(switch.arp, peer, "_default") == set()
    _, enforce, _, reads = previews(tmp_path, switch)
    assert enforce["result"] == result, enforce
    if result == "rejected":
        refused(enforce, "port_management_path")
        assert f"peer {peer}, next hop {gateway} {gateway_mac} learned on port2 over _default" in enforce["reasons"][0]
    else:
        checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
        assert checks and "does not carry the management path" in checks[0]
    assert [command for command in reads if command.startswith(ROUTE)] == [ROUTE + peer]
    assert reads.count("get system arp") == 1


def test_s1_session_over_the_fortilink_through_another_port_is_allowed(tmp_path):
    switch = LabSwitch()
    switch.session_from(PEER)
    switch.learn(PEER, PEER_MAC, "_default", "port3")
    _, enforce, _, _ = previews(tmp_path, switch)
    assert enforce["result"] == "ready", enforce


def test_management_path_moving_onto_the_port_after_the_preview_is_refused_before_the_off_step(tmp_path, monkeypatch):
    switch = LabSwitch()
    runtime = runtime_for(tmp_path, switch)
    warn = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    original = exec_fortios.oneshot_prepare

    def prepare(access, plan):
        # the session moves onto the port between the apply prechecks and the off step
        switch.session_from(PEER)
        switch.learn(PEER, PEER_MAC, "_default", "port2")
        switch.macs.clear()
        switch.macs.append(mac_row(PEER_MAC, "port2"))
        return original(access, plan)

    with gate.use(enforcing(warn)):
        preview = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
        monkeypatch.setattr(exec_fortios, "oneshot_prepare", prepare)
        result = exec_fortios.apply(runtime, "lab", "port-bounce", request(switch),
                                    expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "rejected", result
    assert "port_management_path" in str(result)
    assert switch.applied_blocks == []


# --- a failed read refuses ------------------------------------------------------------------------------------

@pytest.mark.parametrize("case", ["route", "arp", "fdb", "sessions", "fortilink"])
@pytest.mark.parametrize("impact", [False, True])
def test_s7_failed_management_path_read_is_unreadable(tmp_path, case, impact):
    switch = LabSwitch()
    switch.session_from(PEER)
    switch.learn(PEER, PEER_MAC, "_default", "port2")
    switch.macs.clear()
    if case == "route":
        switch.routes[PEER] = "command parse error before 'details'\nCommand fail. Return code -61\n"
    elif case == "arp":
        switch.arp = lab("fg60f__get-system-arp.txt")
    elif case == "sessions":
        switch.sessions = lab("fg60f__get-system-admin-list.txt").replace("netops-rw ", "netops-xx ")
    elif case == "fortilink":
        switch.snapshot = lambda: Switch.snapshot(switch)
    warn, enforce, _, _ = previews(tmp_path, switch, impact)
    refused(enforce, "port_management_path_unreadable")
    assert {"route": "route to " + PEER, "arp": "ARP: no single entry", "fdb": "MAC table: " + PEER_MAC,
            "sessions": "administrator sessions", "fortilink": "FortiLink interfaces"}[case] in enforce["reasons"][0]
    if impact:
        assert warn["result"] == "ready", warn


@pytest.mark.parametrize("answer", ["Unknown action 0\n", "Command fail. Return code -1\n"])
def test_s7_refused_spanning_tree_read_is_unreadable(tmp_path, answer):
    switch = LabSwitch()
    switch.stp = answer
    _, enforce, _, _ = previews(tmp_path, switch)
    refused(enforce, "port_neighbor_unreadable")
    assert "spanning tree" in enforce["reasons"][0]


# --- neighbors from the enabled capabilities of the detail ------------------------------------------------------------

@pytest.mark.parametrize("impact", [False, True])
@pytest.mark.parametrize("source_port, name, summary, med, enabled, code", [
    # the FortiGate of the real 80F detail (supported BR, enabled R) and of the 108E lab (the same values on port1)
    ("port2", "FortiGate-60F", "BR", "Network", None, "port_neighbor_router"),
    # the FortiSwitch of the real 80F detail enables Bridge and Router: rule a) refuses it as a router
    ("port13", "S000SSSS00000004", "BR", "-", None, "port_neighbor_router"),
    # derived: the same FortiSwitch with only Bridge enabled
    ("port13", "S000SSSS00000004", "BR", "-", "B", "port_neighbor_switch"),
])
def test_switch_or_router_neighbor_is_refused_before_the_consent(tmp_path, impact, source_port, name, summary, med,
                                                                 enabled, code):
    switch = LabSwitch()
    switch.neighbor(source_port, name, summary, med, enabled)
    warn, enforce, _, reads = previews(tmp_path, switch, impact)
    refused(enforce, code)
    assert "all devices behind it" in enforce["reasons"][0]
    # the neighbors decide: no management path, MAC or spanning-tree read
    assert not any(command.startswith(ROUTE) or " stp " in command for command in reads)
    if impact:
        assert warn["result"] == "ready", warn
        assert "downstream switch" in " ".join(warn["prechecks"])


def test_warn_bounces_a_downstream_switch_after_rechecking_the_neighbor(tmp_path):
    switch = LabSwitch()
    switch.neighbor("port13", "S000SSSS00000004", "B", enabled="B")
    runtime = runtime_for(tmp_path, switch)
    item = request(switch)
    preview = exec_fortios.preview(runtime, "lab", "port-bounce", item)
    assert preview["result"] == "ready", preview
    assert preview["cycle_state"]["downstream_switch"] == "S000SSSS00000004 a"

    with recorded_reads(switch) as reads:
        result = exec_fortios.apply(runtime, "lab", "port-bounce", item,
                                    expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert result["cycle"]["before"] == preview["cycle_state"]
    assert reads.count(f"{exec_fortios.SWITCH_INFO} lldp neighbors-summary {switch.serial}") == 2
    assert switch.applied_blocks == [step["commands"] for step in preview["oneshot"]["steps"]]


# A port with the tagged voice VLAN of an LLDP-MED network policy passes the legacy tagged-port check.
VOICE_PORT = '                set allowed-vlans "voice"\n                set lldp-profile "phone profile"\n'
VOICE_PROFILE = ('config switch-controller lldp-profile\n    edit "phone profile"\n        set med-tlvs network-policy\n'
                 '        config med-network-policy\n            edit "voice"\n                set status enable\n'
                 '                set vlan-intf "voice"\n            next\n        end\n    next\nend\n')


def endpoint(switch, tagged):
    """An access point on the access port, or (tagged) a phone on the port with the tagged voice VLAN (derived: the
    real FortiAP block of the 80F detail with Bridge and Telephone enabled)."""
    if not tagged:
        switch.neighbor("port3", "FortiAP-23JK", "BRWS")
        return "access point"
    switch.neighbor("port3", "lab-phone", "BT", "Generic", enabled="BT")
    switch.port_lines = VOICE_PORT
    snapshot = switch.snapshot
    switch.snapshot = lambda: snapshot() + VOICE_PROFILE
    return "IP phone"


@pytest.mark.parametrize("tagged", [False, True], ids=["access-ap", "voice-tagged-phone"])
def test_s8_endpoint_is_allowed_after_the_management_path_read(tmp_path, tagged):
    """Rule g of port_guard: an access point or a phone identified by the enabled capabilities of the detail is
    allowed in enforce only after the management path is read (the WAN session of the lab: one route read, elsewhere);
    no spanning-tree read; warn reads nothing new (1.0.18)."""
    switch = LabSwitch()
    kind = endpoint(switch, tagged)
    warn, enforce, warn_reads, reads = previews(tmp_path, switch)
    assert warn["result"] == "ready", warn
    assert enforce["result"] == "ready", enforce
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks and kind in checks[0] and "management path does not use the port" in checks[0]
    assert new_reads(warn_reads) == []
    assert new_reads(reads) == [f"{exec_fortios.SWITCH_INFO} lldp neighbors-detail {switch.serial} port2",
                                "get system admin list", ROUTE + "203.0.113.36"]


@pytest.mark.parametrize("tagged", [False, True], ids=["access-ap", "voice-tagged-phone"])
@pytest.mark.parametrize("impact", [False, True])
def test_s8_endpoint_on_the_management_path_is_refused_with_and_without_consent(tmp_path, tagged, impact):
    """The Admin session runs over the access point or the phone (the PC behind it): the peer of the session is
    learned on its port across the FortiLink (derived from the lab answers like S4). Refused before the consent, no
    write."""
    switch = LabSwitch()
    endpoint(switch, tagged)
    switch.session_from(PEER)
    switch.learn(PEER, PEER_MAC, "_default", "port2")
    warn, enforce, _, reads = previews(tmp_path, switch, impact)
    refused(enforce, "port_management_path")
    assert f"peer {PEER}, next hop {PEER} {PEER_MAC} learned on port2 over _default" in enforce["reasons"][0]
    assert not any(" stp " in command for command in reads)
    if impact:
        assert warn["result"] == "ready", warn


def test_s8_access_point_with_the_session_through_another_port_is_allowed(tmp_path):
    switch = LabSwitch()
    switch.neighbor("port3", "FortiAP-23JK", "WS")
    switch.session_from(PEER)
    switch.learn(PEER, PEER_MAC, "_default", "port3")
    _, enforce, _, _ = previews(tmp_path, switch)
    assert enforce["result"] == "ready", enforce


@pytest.mark.parametrize("case", ["route", "arp"])
def test_s8_access_point_with_a_failed_management_path_read_is_refused(tmp_path, case):
    switch = LabSwitch()
    switch.neighbor("port3", "FortiAP-23JK", "BRWS")
    switch.session_from(PEER)
    if case == "route":
        switch.routes[PEER] = "command parse error before 'details'\nCommand fail. Return code -61\n"
    _, enforce, _, _ = previews(tmp_path, switch)
    refused(enforce, "port_management_path_unreadable")
    assert {"route": "route to " + PEER, "arp": "ARP: no single entry"}[case] in enforce["reasons"][0]


@pytest.mark.parametrize("kind", ["access-ap", "tagged-ap", "tagged-phone"])
def test_s8_apply_with_an_endpoint_repeats_the_management_path_before_the_off_step(tmp_path, kind):
    switch = LabSwitch()
    if kind == "tagged-phone":
        switch.neighbor("port3", "lab-phone", "BT", "Generic", enabled="BT")
    else:
        switch.neighbor("port3", "FortiAP-23JK", "BRWS" if kind == "tagged-ap" else "WS")
    runtime = runtime_for(tmp_path, switch)
    basis = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    assert basis["result"] == "ready", basis
    if kind.startswith("tagged-"):
        switch.port_lines = '                set allowed-vlans "voice"\n'
        refused(exec_fortios.preview(runtime, "lab", "port-bounce", request(switch)), "port_uplink")
    with gate.use(enforcing(basis)):
        preview = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
        assert preview["result"] == "ready", preview
        with recorded_reads(switch) as reads:
            result = exec_fortios.apply(runtime, "lab", "port-bounce", request(switch),
                                        expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert len(switch.applied_blocks) == 2
    detail = f"{exec_fortios.SWITCH_INFO} lldp neighbors-detail {switch.serial} port2"
    assert reads.count(detail) == 2
    assert reads.count(ROUTE + "203.0.113.36") == 2
    assert f"show {exec_fortios.fortios.MANAGED_SWITCH} {switch.serial}" in reads
    assert "show system interface" in reads
    assert not any(" stp " in command for command in reads)


def test_poe_cycle_on_a_tagged_access_point_uses_enabled_capabilities(tmp_path):
    class PoweredLabSwitch(LabSwitch):
        def check_query(self, command):
            if command == f"{exec_fortios.SWITCH_INFO} poe detail {self.serial} {self.port}":
                capture = self.power.pop(0) if self.power else self.powered
                return capture.replace("S224EPTF00000002", self.serial).replace("Port(3)", "Port(2)")
            return super().check_query(command)

    switch = PoweredLabSwitch()
    switch.powered = cycle_capture("fg80-powered")
    switch.neighbor("port3", "FortiAP-23JK", "BRWS")
    switch.port_lines = '                set allowed-vlans "voice"\n'
    runtime = runtime_for(tmp_path, switch)
    item = exec_fortios.request("poe-cycle", "lab", switch.key, "test", "restart the access point",
                                "port-fsw-poe-1", switch.key)

    refused(exec_fortios.preview(runtime, "lab", "poe-cycle", item), "port_uplink")
    # Read the configured firmware through a ready preview on the same device.
    switch.port_lines = ""
    basis = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    assert basis["result"] == "ready", basis
    switch.port_lines = '                set allowed-vlans "voice"\n'
    with gate.use(enforcing(basis)), recorded_reads(switch) as reads:
        preview = exec_fortios.preview(runtime, "lab", "poe-cycle", item)
        assert preview["result"] == "ready", preview
        result = exec_fortios.apply(runtime, "lab", "poe-cycle", item, expected_plan_sha256=preview["plan_sha256"])

    assert result["result"] == "confirmed", result
    assert reads.count(ROUTE + "203.0.113.36") == 3
    assert switch.applied_blocks == [[exec_fortios.fortios.switch_poe_reset(switch.key)]]


def test_allow_all_tagged_vlans_still_protect_the_management_vlan(tmp_path):
    switch = LabSwitch()
    switch.neighbor("port3", "FortiAP-23JK", "BRWS")
    switch.config = switch.config.replace("        config ports\n",
                                          '        set fsw-wan1-peer "fortilink"\n        config ports\n', 1)
    runtime = runtime_for(tmp_path, switch)
    item = request(switch)
    basis = exec_fortios.preview(runtime, "lab", "port-bounce", item)
    assert basis["result"] == "ready", basis
    switch.port_lines = "                set allowed-vlans-all enable\n"
    with gate.use(enforcing(basis)):
        refused(exec_fortios.preview(runtime, "lab", "port-bounce", item), "port_management_vlan")
        # The captured default VLAN has the device's configured management address.
        parent, marker, vlan = switch.interface_blocks().partition('edit "_default"')
        switch.interface_blocks = lambda: parent + marker + vlan.replace(
            "set ip 192.0.2.1 255.255.255.0", "set ip 192.0.2.254 255.255.255.0", 1)
        preview = exec_fortios.preview(runtime, "lab", "port-bounce", item)
        assert preview["result"] == "ready", preview
    assert not switch.applied_blocks


def test_neighbor_listed_in_the_summary_without_a_readable_detail_is_unreadable(tmp_path):
    switch = LabSwitch()
    switch.neighbor("port3", "FortiAP-23JK", "BRWS")
    switch.detail = lab("fsw108e__lldp-neighbors-detail-port2.txt")
    _, enforce, _, _ = previews(tmp_path, switch)
    refused(enforce, "port_neighbor_unreadable")


# --- the port state -----------------------------------------------------------------------------------------------

def test_tagged_port_without_neighbor_is_refused_without_further_reads(tmp_path):
    switch = LabSwitch()
    switch.port_lines = '                set allowed-vlans "quarantine" "voice"\n                set untagged-vlans "quarantine"\n'
    _, enforce, _, reads = previews(tmp_path, switch)
    refused(enforce, "port_uplink")
    assert not any(command.startswith(ROUTE) or " stp " in command for command in reads)


def test_quarantine_allowed_and_untagged_stays_an_access_port(tmp_path):
    switch = LabSwitch()
    switch.port_lines = '                set allowed-vlans "quarantine"\n                set untagged-vlans "quarantine"\n'
    _, enforce, _, _ = previews(tmp_path, switch)
    assert enforce["result"] == "ready", enforce


def test_several_learned_macs_without_neighbor_are_refused(tmp_path):
    switch = LabSwitch()
    switch.macs = [mac_row("00:00:5e:00:53:51", "port2"), mac_row("00:00:5e:00:53:52", "port2")]
    _, enforce, _, reads = previews(tmp_path, switch)
    refused(enforce, "port_neighbor_unidentified")
    assert not any(command.startswith(ROUTE) for command in reads)


def test_one_learned_mac_without_neighbor_is_allowed(tmp_path):
    switch = LabSwitch()
    switch.macs = [mac_row("00:00:5e:00:53:51", "port2")]
    _, enforce, _, _ = previews(tmp_path, switch)
    assert enforce["result"] == "ready", enforce


def test_s9_root_port_is_refused_and_a_designated_port_is_not(tmp_path):
    switch = LabSwitch()
    switch.stp = switch.stp.replace("128        DESIGNATED   FORWARDING   2          EN ED",
                                    "128        ROOT         FORWARDING   2          EN ED")
    _, enforce, _, _ = previews(tmp_path, switch)
    refused(enforce, "port_spanning_tree_root")


def test_trunk_member_stays_port_protected_in_enforce(tmp_path):
    switch = LabSwitch()
    switch.port = "port1"
    switch.key = f"{switch.serial}:port1"
    switch.status = lab("fsw108e__port-stats-port2.txt").replace("Port(port2)", "Port(port1)")
    _, enforce, _, reads = previews(tmp_path, switch)
    refused(enforce, "port_protected")
    assert new_reads(reads) == []


# --- 1.0.19 review notes (task fsw-drobnosti) ---------------------------------------------------------------------

def test_tagged_port_with_a_summary_neighbor_without_a_readable_detail_is_unreadable(tmp_path):
    """A tagged port whose LLDP summary lists a neighbor while the real detail of port2 has no neighbor block: the
    port check refuses with port_neighbor_unreadable (not an exception, not a tagged endpoint)."""
    switch = LabSwitch()
    switch.neighbor("port3", "FortiAP-23JK", "BRWS")
    switch.detail = lab("fsw108e__lldp-neighbors-detail-port2.txt")
    runtime = runtime_for(tmp_path, switch)
    # the firmware accepted for enforce from a preview of the same device
    basis = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    assert basis["result"] == "ready", basis
    switch.port_lines = '                set allowed-vlans "voice"\n'
    with gate.use(enforcing(basis)):
        refused(exec_fortios.preview(runtime, "lab", "port-bounce", request(switch)), "port_neighbor_unreadable")
    assert not switch.applied_blocks


@pytest.mark.parametrize("recheck", [False, True])
def test_tagged_port_with_a_neighbor_count_without_identity_is_not_an_endpoint(monkeypatch, recheck):
    """count 1 without an identity (no readable detail) is never a tagged endpoint and never an IndexError; the
    repetition before the write refuses it as an unreadable neighbor."""
    switch = LabSwitch()
    plan = {"key": switch.key, "oneshot": {"action": "port-bounce"}}
    facts = {"mode": "trunk", "lag": False, "routed": False}
    monkeypatch.setattr(plugin_host.native("admin.exec_fortios"), "_port_guard_facts",
                        lambda *args, **kwargs: ([], 1, dict(facts), [], None))
    basis = {"mode": "trunk", "fortilink": None, "error": None}
    if recheck:
        with pytest.raises(Rejected) as caught:
            exec_fortios._port_guard(None, plan, basis, None, recheck=True)
        assert list(caught.value.reason_codes) == [port_guard.NEIGHBOR_UNREADABLE]
    else:
        with port_guard.observing():
            assert exec_fortios._port_guard(None, plan, basis, None) is False


class _WithoutManagedSwitch:
    """A loaded snapshot whose managed switch table lacks the switch of the port."""

    def __init__(self, snapshot):
        self.snapshot = snapshot

    def entries(self, table):
        if table == exec_fortios.fortios.MANAGED_SWITCH:
            return {}
        return self.snapshot.entries(table)


def test_missing_managed_switch_or_port_in_the_snapshot_is_unreadable():
    from types import SimpleNamespace

    switch = LabSwitch()
    switch.port_lines = "                set allowed-vlans-all enable\n"
    snapshot = fortios.load(switch.snapshot(), None, requests=plugin_host.host().request)
    device = SimpleNamespace(protected={}, address="192.0.2.254", check_address=None)
    with pytest.raises(StateUnreadable) as caught:
        exec_fortios._protect_management_vlans(_WithoutManagedSwitch(snapshot), device, switch.key)
    assert caught.value.reasons == [f"the configuration snapshot has no managed switch {switch.serial}"]
    with pytest.raises(StateUnreadable) as caught:
        exec_fortios._protect_management_vlans(snapshot, device, f"{switch.serial}:port99")
    assert caught.value.reasons == [f"the configuration snapshot has no managed switch port {switch.serial}:port99"]


@pytest.mark.parametrize("mode", ["warn", "enforce"])
def test_bounce_of_a_port_without_neighbor_returns_the_state_in_every_preflight(tmp_path, monkeypatch, mode):
    """oneshot.run compares the readback of switch_port_preflight with the approved state: every call (prechecks of
    preview and apply, the repetition immediately before the off step) returns the state dict, in warn and enforce."""
    switch = LabSwitch()
    runtime = runtime_for(tmp_path, switch)
    adapter = plugin_host.native("admin.exec_fortios")
    returned = []

    # Both the initial check and the Admin recheck now use the same registered function.
    original = adapter.switch_port_preflight

    @wraps(original)
    def preflight(*args, **kwargs):
        state = original(*args, **kwargs)
        returned.append((kwargs.get("state") is not None, state))
        return state

    monkeypatch.setattr(adapter, "switch_port_preflight", preflight)
    warn = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    assert warn["result"] == "ready", warn
    # without gate.use the tests run in warn (the previews of LabSwitch above)
    with gate.use(enforcing(warn)) if mode == "enforce" else nullcontext():
        preview = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
        assert preview["result"] == "ready", preview
        returned.clear()
        result = exec_fortios.apply(runtime, "lab", "port-bounce", request(switch),
                                    expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert len(switch.applied_blocks) == 2
    assert [rechecked for rechecked, _ in returned] == [False, True]
    assert all(isinstance(state, dict) and state["link"] == "up" for _, state in returned)
    assert returned[0][1] == returned[1][1]


# --- management path over an IPsec tunnel (FortiOS 8.0.3, fixtures/mgmt-path/fortios/8.0.3) -----------------------
# The Admin session reaches the FortiGate over a site-to-site IPsec tunnel: the route back to the session peer is a
# BGP route whose next hop resolves into the tunnel, the next hop itself a static route into the tunnel. The tunnel
# is not a FortiLink interface; its underlay is: the phase1-interface VPN-T1 is bound to WAN-XX1 (a FortiExtender
# WAN) and the route to its remote gateway leaves on WAN-XX1 and WAN-XX2 (real answers), so the management path does
# not cross the managed switch (the route reads of the peer and of the remote gateway, no ARP read).

VPN = Path(__file__).parent / "fixtures" / "mgmt-path" / "fortios" / "8.0.3"
VPN_PEER = "198.51.100.66"
TUNNEL_PEER = "203.0.113.253"
REMOTE_GW = "203.0.113.29"
BGP_PATH = "  * vrf default(0) 203.0.113.254 priority 1 (recursive via VPN-T1 tunnel 203.0.113.253)\n"
UNDERLAY_PATHS = ("  * vrf default(0) 203.0.113.61, via WAN-XX1, origin 2\n"
                  "  * vrf default(0) 203.0.113.73, via WAN-XX2, origin 2\n")
FEX1, FEX2 = "FXE11FTQ00000001", "FXE11FTQ00000002"
FEX1_ADDRESS, FEX1_MAC = "198.51.100.202", "00:00:5e:00:53:a2"
VPN_T1 = '    edit "VPN-T1"\n        set interface "WAN-XX1"\n'


def vpn(name):
    return (VPN / name).read_text()


def blocks(text):
    return "".join(line + "\n" for line in text.splitlines() if line.startswith("    "))


def vpn_switch(cls=LabSwitch):
    switch = cls()
    switch.sessions = vpn("fg80f__get-system-admin-list.txt")
    switch.routes[VPN_PEER] = vpn("fg80f__route-details-bgp-recursive-tunnel.txt")
    switch.routes[REMOTE_GW] = vpn("fg80f__route-details-remote-gateway.txt")
    switch.phase1 = blocks(vpn("fg80f__show-vpn-ipsec-phase1-interface.txt"))
    switch.extra_interfaces = blocks(vpn("fg80f__show-system-interface-wan-xx1.txt"))
    # WAN-XX1 is the WAN of the FortiExtender FEX-1, plugged directly into wan2 of the FortiGate (real answers)
    switch.extenders = blocks(vpn("fg80f__show-extension-controller-extender.txt"))
    switch.sys_info = {FEX1: vpn("fg80f__get-extender-sys-info-fex1.txt"),
                       FEX2: vpn("fg80f__get-extender-sys-info-fex2.txt")}
    switch.arp = vpn("fg80f__get-system-arp.txt")
    assert VPN_T1 in switch.phase1 and UNDERLAY_PATHS in switch.routes[REMOTE_GW]
    return switch


def over_fortilink_vlan(switch, gateway_port):
    """Derived from captured responses. The tunnel WAN uses VLAN _default over FortiLink.
    The route to the remote gateway goes through an upstream router on gateway_port without LLDP."""
    switch.phase1 = switch.phase1.replace(VPN_T1, VPN_T1.replace('"WAN-XX1"', '"_default"'))
    switch.routes[REMOTE_GW] = switch.routes[REMOTE_GW].replace(
        UNDERLAY_PATHS, "  * vrf default(0) 203.0.113.61, via _default, origin 2\n")
    switch.learn("203.0.113.61", "00:00:5e:00:53:61", "_default", gateway_port)


def test_route_paths_read_the_ipsec_tunnel_routes_of_fortios_803():
    assert exec_fortios.route_paths(vpn("fg80f__route-details-bgp-recursive-tunnel.txt")) == [(TUNNEL_PEER, "VPN-T1")]
    assert exec_fortios.route_paths(vpn("fg80f__route-details-static-tunnel.txt")) == [(TUNNEL_PEER, "VPN-T1")]
    assert exec_fortios.route_paths(vpn("fg80f__route-details-fortilink.txt")) == [(None, "fortilink")]


def test_route_paths_read_a_named_vrf_and_every_resolution_of_a_recursive_next_hop():
    # FortiOS 8.0 prints the VRF by name also before a gateway (rows of a FortiGate-80F 8.0.2 default route)
    gateway = ("Routing table for VRF=default(0)\nRouting entry for 0.0.0.0/0\n"
               "  Known via \"static\", distance 1, metric 0, best\n"
               "  * vrf default(0) 198.51.100.1, via wan1, origin 2\n"
               "  * vrf default(0) 203.0.113.225, via LTE-1, origin 2\n")
    assert exec_fortios.route_paths(gateway) == [("198.51.100.1", "wan1"), ("203.0.113.225", "LTE-1")]
    # a recursive next hop resolved over two tunnels prints the second resolution on its own line
    ecmp = ("Routing table for VRF=0\nRouting entry for 203.0.113.0/24\n"
            "  Known via \"bgp\", distance 200, metric 0, best\n  Last update 01:35:35 ago\n"
            "  * vrf 0 192.0.2.65 priority 1 (recursive via EDGE_T3 tunnel 192.0.2.7 [1])\n"
            "                                               (recursive via EDGE_T1 tunnel 192.0.2.65 [10])\n")
    paths = [("192.0.2.7", "EDGE_T3"), ("192.0.2.65", "EDGE_T1")]
    assert exec_fortios.route_paths(ecmp) == paths
    # the 7.6.9 captures print a blank line after every line
    assert exec_fortios.route_paths(ecmp.replace("\n", "\n\n")) == paths


@pytest.mark.parametrize("line", [
    "  * vrf default(0) 203.0.113.254 priority 1 (recursive is directly connected, port1)\n",
    "  * vrf default(0) 203.0.113.254 priority 1 (recursive via 192.0.2.1, wan1)\n",
    "  * vrf default(0) 203.0.113.254 priority 1\n",
    "  * via VPN-T1\n",
    BGP_PATH + "  * vrf default(0) 192.0.2.9 via wan1\n",
    "  * is directly connected, fortilink\n  (recursive via VPN-T1 tunnel 203.0.113.253)\n",
], ids=["recursive-connected", "recursive-gateway", "recursive-without-resolution", "tunnel-without-peer",
        "partly-known", "resolution-without-recursive-path"])
def test_route_paths_refuse_a_selected_path_in_an_unknown_layout(line):
    text = vpn("fg80f__route-details-bgp-recursive-tunnel.txt")
    assert BGP_PATH in text
    assert exec_fortios.route_paths(text.replace(BGP_PATH, line)) is None


def test_route_selection_and_tunnel_underlay_read_the_real_answers_of_fortios_803():
    assert exec_fortios.route_selection(vpn("fg80f__route-details-bgp-recursive-tunnel.txt")) == [
        (TUNNEL_PEER, "VPN-T1", True)]
    assert exec_fortios.route_selection(vpn("fg80f__route-details-remote-gateway.txt")) == [
        ("203.0.113.61", "WAN-XX1", False), ("203.0.113.73", "WAN-XX2", False)]
    section = exec_fortios.fortios.parse_snapshot(vpn("fg80f__show-vpn-ipsec-phase1-interface.txt")).section(
        exec_fortios.fortios.PHASE1_TABLE)
    assert exec_fortios.tunnel_underlay(section.entries) == {
        "vpn-t1": ("wan-xx1", REMOTE_GW), "vpn-t2": ("wan1", REMOTE_GW), "vpn-t3": ("wan-xx2", "203.0.113.196")}
    # a dial-up gateway and a DDNS gateway have no fixed remote gateway
    text = vpn("fg80f__show-vpn-ipsec-phase1-interface.txt")
    for variant in ("        set type dynamic\n", "        set type ddns\n"):
        changed = text.replace(VPN_T1, VPN_T1 + variant)
        entries = exec_fortios.fortios.parse_snapshot(changed).section(exec_fortios.fortios.PHASE1_TABLE).entries
        assert exec_fortios.tunnel_underlay(entries)["vpn-t1"] == ("wan-xx1", None)


def test_session_over_an_ipsec_tunnel_on_an_independent_wan_allows_the_empty_access_port(tmp_path):
    switch = vpn_switch()
    warn, enforce, warn_reads, reads = previews(tmp_path, switch)
    assert warn["result"] == "ready", warn
    assert new_reads(warn_reads) == []
    assert enforce["result"] == "ready", enforce
    # the preview takes the phase1-interface from the configuration snapshot of the plan (no new read)
    assert [command for command in reads if command.startswith(ROUTE)] == [ROUTE + VPN_PEER, ROUTE + REMOTE_GW]
    # the WAN of the tunnel belongs to a FortiExtender: its identity and one ARP read locate it
    assert [command for command in reads if command.startswith(SYS_INFO)] == [SYS_INFO + FEX1]
    assert reads.count("get system arp") == 1
    assert exec_fortios.GUARD_PHASE1 not in reads and EXTENDERS not in reads


def test_bounce_with_the_session_over_an_ipsec_tunnel_is_confirmed_in_enforce(tmp_path):
    switch = vpn_switch()
    runtime = runtime_for(tmp_path, switch)
    warn = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    with gate.use(enforcing(warn)):
        preview = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
        assert preview["result"] == "ready", preview
        with recorded_reads(switch) as reads:
            result = exec_fortios.apply(runtime, "lab", "port-bounce", request(switch),
                                        expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert len(switch.applied_blocks) == 2
    assert reads.count(ROUTE + VPN_PEER) == 2 and reads.count(ROUTE + REMOTE_GW) == 2
    # immediately before the off step the phase1-interface entries are read again with the write account
    assert reads.count(exec_fortios.GUARD_PHASE1) == 1 and reads.count(EXTENDERS) == 1


def test_poe_cycle_of_an_access_point_with_the_session_over_an_ipsec_tunnel_is_confirmed_in_enforce(tmp_path):
    class PoweredLabSwitch(LabSwitch):
        def check_query(self, command):
            if command == f"{exec_fortios.SWITCH_INFO} poe detail {self.serial} {self.port}":
                capture = self.power.pop(0) if self.power else self.powered
                return capture.replace("S224EPTF00000002", self.serial).replace("Port(3)", "Port(2)")
            return super().check_query(command)

    switch = vpn_switch(PoweredLabSwitch)
    switch.powered = cycle_capture("fg80-powered")
    switch.neighbor("port3", "FortiAP-23JK", "WS")
    runtime = runtime_for(tmp_path, switch)
    item = exec_fortios.request("poe-cycle", "lab", switch.key, "test", "restart the access point",
                                "port-fsw-poe-1", switch.key)
    basis = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    assert basis["result"] == "ready", basis
    with gate.use(enforcing(basis)), recorded_reads(switch) as reads:
        preview = exec_fortios.preview(runtime, "lab", "poe-cycle", item)
        assert preview["result"] == "ready", preview
        result = exec_fortios.apply(runtime, "lab", "poe-cycle", item, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert reads.count(ROUTE + VPN_PEER) == 3 and reads.count(ROUTE + REMOTE_GW) == 3
    assert reads.count(SYS_INFO + FEX1) == 3 and reads.count("get system arp") == 3
    assert switch.applied_blocks == [[exec_fortios.fortios.switch_poe_reset(switch.key)]]


@pytest.mark.parametrize("impact", [False, True])
def test_route_over_a_tunnel_in_an_unknown_layout_is_unreadable(tmp_path, impact):
    switch = vpn_switch()
    switch.routes[VPN_PEER] = switch.routes[VPN_PEER].replace(
        BGP_PATH, "  * vrf default(0) 203.0.113.254 priority 1 (recursive is directly connected, port1)\n")
    warn, enforce, _, _ = previews(tmp_path, switch, impact)
    refused(enforce, "port_management_path_unreadable")
    assert f"route to {VPN_PEER}: a selected path is not in a known layout" in enforce["reasons"][0]
    if impact:
        assert warn["result"] == "ready", warn


@pytest.mark.parametrize("gateway_port, result", [("port2", "rejected"), ("port3", "ready")])
def test_tunnel_over_a_fortilink_vlan_wan_is_decided_by_the_arp_and_mac_of_its_next_hop(tmp_path, gateway_port,
                                                                                       result):
    """The review finding of 1.0.19: the tunnel name alone said "elsewhere". With the WAN of the tunnel on a VLAN of
    the FortiLink and the upstream router (no LLDP) on the port, a bounce would cut the session."""
    switch = vpn_switch()
    over_fortilink_vlan(switch, gateway_port)
    _, enforce, _, reads = previews(tmp_path, switch)
    assert enforce["result"] == result, enforce
    if result == "rejected":
        refused(enforce, "port_management_path")
        assert (f"peer {VPN_PEER} over IPsec tunnel vpn-t1, remote gateway {REMOTE_GW}, next hop 203.0.113.61 "
                f"00:00:5e:00:53:61 learned on port2 over _default") in enforce["reasons"][0]
    else:
        checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
        assert checks and "does not carry the management path" in checks[0]
    assert [command for command in reads if command.startswith(ROUTE)] == [ROUTE + VPN_PEER, ROUTE + REMOTE_GW]
    assert reads.count("get system arp") == 1


@pytest.mark.parametrize("learned", [False, True])
def test_tunnel_bound_to_a_fortilink_vlan_without_a_route_over_it_needs_the_arp_entry_of_the_remote_gateway(
        tmp_path, learned):
    """The phase1-interface is bound to the FortiLink VLAN while the route to the remote gateway leaves elsewhere: the
    bound interface adds the step of the remote gateway itself on that VLAN (no gateway to fall back to)."""
    switch = vpn_switch()
    switch.phase1 = switch.phase1.replace(VPN_T1, VPN_T1.replace('"WAN-XX1"', '"_default"'))
    if learned:
        switch.learn(REMOTE_GW, "00:00:5e:00:53:29", "_default", "port2")
    _, enforce, _, _ = previews(tmp_path, switch)
    if learned:
        refused(enforce, "port_management_path")
        assert (f"remote gateway {REMOTE_GW}, next hop {REMOTE_GW} 00:00:5e:00:53:29 learned on port2"
                in enforce["reasons"][0])
    else:
        refused(enforce, "port_management_path_unreadable")
        assert f"ARP: no single entry for {REMOTE_GW} on _default" in enforce["reasons"][0]


@pytest.mark.parametrize("case, detail", [
    ("no-entry", "IPsec tunnel vpn-t1: no phase1-interface entry"),
    ("no-interface", "IPsec tunnel vpn-t1: the phase1-interface names no interface"),
    ("dial-up", "IPsec tunnel vpn-t1: the remote gateway is not a fixed IPv4 address"),
    ("ddns", "IPsec tunnel vpn-t1: the remote gateway is not a fixed IPv4 address"),
    ("tunnel-in-tunnel", f"IPsec tunnel vpn-t1: the route to its remote gateway {REMOTE_GW} leads into a tunnel"),
    ("unknown-layout", f"route to {REMOTE_GW}: a selected path is not in a known layout"),
    ("no-route", f"route to {REMOTE_GW}: no route entry in the answer"),
])
@pytest.mark.parametrize("impact", [False, True])
def test_tunnel_underlay_that_cannot_be_determined_is_unreadable(tmp_path, case, detail, impact):
    switch = vpn_switch()
    start = switch.phase1.index(VPN_T1)
    end = switch.phase1.index("    next\n", start) + len("    next\n")
    if case == "no-entry":
        switch.phase1 = switch.phase1[:start] + switch.phase1[end:]
    elif case == "no-interface":
        switch.phase1 = switch.phase1.replace(VPN_T1, '    edit "VPN-T1"\n')
    elif case in ("dial-up", "ddns"):
        block = switch.phase1[start:end]
        changed = block.replace(f"        set remote-gw {REMOTE_GW}\n",
                                "" if case == "dial-up" else '        set remotegw-ddns "hub.example.net"\n')
        switch.phase1 = switch.phase1.replace(block, changed.replace(
            VPN_T1, VPN_T1 + ("        set type dynamic\n" if case == "dial-up" else "        set type ddns\n")))
    elif case == "tunnel-in-tunnel":
        switch.routes[REMOTE_GW] = vpn("fg80f__route-details-static-tunnel.txt")
    elif case == "unknown-layout":
        switch.routes[REMOTE_GW] = switch.routes[REMOTE_GW].replace(
            UNDERLAY_PATHS, "  * vrf default(0) 203.0.113.254 priority 1 (recursive via 192.0.2.1, wan1)\n")
    else:
        switch.routes[REMOTE_GW] = "% Network not in table\n"
    warn, enforce, _, _ = previews(tmp_path, switch, impact)
    refused(enforce, "port_management_path_unreadable")
    assert detail in enforce["reasons"][0]
    if impact:
        assert warn["result"] == "ready", warn


def test_session_ingress_on_a_tunnel_with_the_route_elsewhere_still_checks_the_underlay(tmp_path):
    """An asymmetric path: the session comes in on the tunnel, the route back leaves through the WAN gateway of the
    lab. The ingress tunnel is found in the phase1-interface entries and its underlay is checked."""
    switch = vpn_switch()
    switch.routes[VPN_PEER] = lab("fg60f__route-details-wan-gateway.txt")
    over_fortilink_vlan(switch, "port2")
    _, enforce, _, _ = previews(tmp_path, switch)
    refused(enforce, "port_management_path")
    assert f"over IPsec tunnel vpn-t1, remote gateway {REMOTE_GW}" in enforce["reasons"][0]


# --- 1.0.19: numbered tunnels and the next hop of a routed path ------------------------------------

def numbered_tunnel_route(tunnel="VPN-T1", subnet="198.51.100.64/26"):
    """SYNTHETIC variant of the real connected route of FortiOS 8.0.3 (fg80f__route-details-fortilink.txt): the subnet
    of a numbered IPsec tunnel (an IP address on the tunnel interface, as with BGP over IPsec) is a connected route
    into the tunnel, `* is directly connected, <tunnel>`, without the word "tunnel"."""
    text = vpn("fg80f__route-details-fortilink.txt")
    assert "192.0.2.128/25" in text and "connected, fortilink" in text
    return text.replace("192.0.2.128/25", subnet).replace("connected, fortilink", "connected, " + tunnel)


def test_connected_route_of_a_numbered_tunnel_is_read_as_a_plain_connected_path():
    # the layout alone does not say "tunnel": the phase1-interface entries decide (management_path)
    assert exec_fortios.route_selection(numbered_tunnel_route()) == [(None, "VPN-T1", False)]


@pytest.mark.parametrize("wan, gateway_port, result", [
    ("independent", None, "ready"), ("fortilink-vlan", "port2", "rejected"), ("fortilink-vlan", "port3", "ready")])
def test_session_over_a_numbered_tunnel_with_a_connected_route_checks_the_underlay(tmp_path, wan, gateway_port,
                                                                                  result):
    """A numbered tunnel (1.0.19): the route back to the session peer is the connected route of a numbered
    tunnel and the session comes in on the same tunnel. The tunnel is found in the phase1-interface entries, so its
    underlay is checked: over the independent WAN of the real answers it passes, over a FortiLink VLAN the ARP and
    MAC entries of its next hop decide."""
    switch = vpn_switch()
    switch.routes[VPN_PEER] = numbered_tunnel_route()
    if wan != "independent":
        over_fortilink_vlan(switch, gateway_port)
    _, enforce, _, reads = previews(tmp_path, switch)
    assert enforce["result"] == result, enforce
    if result == "rejected":
        refused(enforce, "port_management_path")
        assert (f"peer {VPN_PEER} over IPsec tunnel vpn-t1, remote gateway {REMOTE_GW}, next hop 203.0.113.61 "
                f"00:00:5e:00:53:61 learned on port2 over _default") in enforce["reasons"][0]
    else:
        checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
        assert checks and "does not carry the management path" in checks[0]
    assert [command for command in reads if command.startswith(ROUTE)] == [ROUTE + VPN_PEER, ROUTE + REMOTE_GW]
    assert reads.count("get system arp") == 1
    assert reads.count(SYS_INFO + FEX1) == (1 if wan == "independent" else 0)


@pytest.mark.parametrize("case, detail", [
    ("no-interface", "IPsec tunnel vpn-t1: the phase1-interface names no interface"),
    ("dial-up", "IPsec tunnel vpn-t1: the remote gateway is not a fixed IPv4 address"),
    ("underlay-numbered-tunnel", f"IPsec tunnel vpn-t1: the route to its remote gateway {REMOTE_GW} leads into a "
                                 "tunnel"),
])
@pytest.mark.parametrize("impact", [False, True])
def test_numbered_tunnel_without_a_determinable_underlay_is_unreadable(tmp_path, case, detail, impact):
    switch = vpn_switch()
    switch.routes[VPN_PEER] = numbered_tunnel_route()
    if case == "no-interface":
        switch.phase1 = switch.phase1.replace(VPN_T1, '    edit "VPN-T1"\n')
    elif case == "dial-up":
        switch.phase1 = switch.phase1.replace(VPN_T1, VPN_T1 + "        set type dynamic\n")
    else:
        # SYNTHETIC: the remote gateway of VPN-T1 lies in the subnet of the numbered tunnel VPN-T2
        switch.routes[REMOTE_GW] = numbered_tunnel_route("VPN-T2", "203.0.113.0/27")
    warn, enforce, _, _ = previews(tmp_path, switch, impact)
    refused(enforce, "port_management_path_unreadable")
    assert detail in enforce["reasons"][0]
    if impact:
        assert warn["result"] == "ready", warn


@pytest.mark.parametrize("case", ["moved", "independent"])
def test_numbered_tunnel_is_found_in_the_live_phase1_entries_before_the_off_step(tmp_path, monkeypatch, case):
    """The recheck immediately before the write reads the phase1-interface entries live also for a connected route
    of a numbered tunnel: on the independent WAN the bounce is confirmed, a tunnel moved onto a FortiLink VLAN stops
    the action before any write."""
    switch = vpn_switch()
    switch.routes[VPN_PEER] = numbered_tunnel_route()
    runtime = runtime_for(tmp_path, switch)
    warn = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    original = exec_fortios.oneshot_prepare

    def prepare(access, plan):
        if case == "moved":
            over_fortilink_vlan(switch, "port2")
        return original(access, plan)

    with gate.use(enforcing(warn)):
        preview = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
        assert preview["result"] == "ready", preview
        monkeypatch.setattr(exec_fortios, "oneshot_prepare", prepare)
        with recorded_reads(switch) as reads:
            result = exec_fortios.apply(runtime, "lab", "port-bounce", request(switch),
                                        expected_plan_sha256=preview["plan_sha256"])
    if case == "moved":
        assert result["result"] == "rejected", result
        assert "port_management_path" in result["reason_codes"]
        assert switch.applied_blocks == []
    else:
        assert result["result"] == "confirmed", result
        assert len(switch.applied_blocks) == 2
    assert reads.count(exec_fortios.GUARD_PHASE1) == 1


@pytest.mark.parametrize("remote_port, gateway_port, result", [
    ("port2", "port3", "ready"), ("port3", "port2", "rejected")])
def test_arp_entry_of_the_remote_gateway_does_not_replace_the_next_hop_of_a_routed_underlay(
        tmp_path, remote_port, gateway_port, result):
    """The next hop of a routed underlay (1.0.19, SYNTHETIC variant of the real answers): the route to the remote
    gateway leaves through a router on the FortiLink VLAN while a (stale) ARP entry of the remote gateway itself is
    left on the same VLAN with its MAC on another port. Only the next hop of the selected route decides."""
    switch = vpn_switch()
    over_fortilink_vlan(switch, gateway_port)
    switch.learn(REMOTE_GW, "00:00:5e:00:53:29", "_default", remote_port)
    _, enforce, _, _ = previews(tmp_path, switch)
    assert enforce["result"] == result, enforce
    if result == "rejected":
        refused(enforce, "port_management_path")
        assert "next hop 203.0.113.61 00:00:5e:00:53:61 learned on port2" in enforce["reasons"][0]
        assert f"next hop {REMOTE_GW}" not in enforce["reasons"][0]


@pytest.mark.parametrize("gateway_port, result", [("port3", "ready"), ("port2", "rejected")])
def test_arp_entry_of_the_session_peer_does_not_replace_the_gateway_of_its_route(tmp_path, gateway_port, result):
    """The same for the session peer (real 7.6.9 lab answers, SYNTHETIC route over a router on _default): ARP entries
    of the peer and of the gateway with the MAC addresses on different ports; the gateway decides."""
    switch = LabSwitch()
    gateway, gateway_mac = "192.0.2.254", "00:00:5e:00:53:fe"
    switch.routes["203.0.113.36"] = lab("fg60f__route-details-wan-gateway.txt").replace(
        "* vrf 0 203.0.113.129, via wan1", f"* vrf 0 {gateway}, via _default")
    switch.learn("203.0.113.36", PEER_MAC, "_default", "port3" if gateway_port == "port2" else "port2")
    switch.learn(gateway, gateway_mac, "_default", gateway_port)
    _, enforce, _, _ = previews(tmp_path, switch)
    assert enforce["result"] == result, enforce
    if result == "rejected":
        refused(enforce, "port_management_path")
        assert f"next hop {gateway} {gateway_mac} learned on port2" in enforce["reasons"][0]


@pytest.mark.parametrize("case", ["missing", "ambiguous"])
def test_missing_or_ambiguous_arp_entry_of_the_next_hop_is_unreadable_despite_an_entry_of_the_target(tmp_path, case):
    switch = vpn_switch()
    over_fortilink_vlan(switch, "port3")
    if case == "missing":
        switch.arp = "\n".join(line for line in switch.arp.splitlines() if not line.startswith("203.0.113.61 "))
    else:
        switch.learn("203.0.113.61", "00:00:5e:00:53:62", "_default", "port4")
    switch.learn(REMOTE_GW, "00:00:5e:00:53:29", "_default", "port3")
    _, enforce, _, _ = previews(tmp_path, switch)
    refused(enforce, "port_management_path_unreadable")
    assert "ARP: no single entry for 203.0.113.61 on _default" in enforce["reasons"][0]


@pytest.mark.parametrize("case", ["moved", "unreadable"])
def test_tunnel_underlay_is_read_again_immediately_before_the_off_step(tmp_path, monkeypatch, case):
    """The preview takes the phase1-interface from the plan snapshot; the recheck before the write reads it live (show
    vpn ipsec phase1-interface, the write account): a tunnel moved onto a FortiLink VLAN WAN or a refused read stops
    the action before any write."""
    switch = vpn_switch()
    runtime = runtime_for(tmp_path, switch)
    warn = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    original = exec_fortios.oneshot_prepare

    def prepare(access, plan):
        if case == "moved":
            over_fortilink_vlan(switch, "port2")
        else:
            switch.answers[exec_fortios.GUARD_PHASE1] = "command parse error before 'phase1-interface'\n"
        return original(access, plan)

    with gate.use(enforcing(warn)):
        preview = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
        assert preview["result"] == "ready", preview
        monkeypatch.setattr(exec_fortios, "oneshot_prepare", prepare)
        result = exec_fortios.apply(runtime, "lab", "port-bounce", request(switch),
                                    expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "rejected", result
    assert ("port_management_path" if case == "moved" else "port_management_path_unreadable") in result["reason_codes"]
    assert switch.applied_blocks == []


# --- 1.0.28: a FortiExtender WAN on the management path (FortiOS 8.0.3, fixtures/mgmt-path/fortios/8.0.3) ------------
# The real FortiExtender is plugged into the FortiGate itself (ARP entry on wan2, no row in the MAC table of the
# switch). DERIVED: extender_behind moves its ARP entry to a FortiLink VLAN and adds its row to the switch MAC table.

EXTENDER = "port_management_path_extender"


def extender_behind(switch, port, address=FEX1_ADDRESS, mac=FEX1_MAC):
    """DERIVED from the real answers: the FortiExtender behind the managed switch; port None: on a FortiLink VLAN, but
    not learned on this switch."""
    row = next(line for line in switch.arp.splitlines() if line.startswith(address + " "))
    assert row.endswith(mac + " wan2")
    switch.arp = switch.arp.replace(row, row.replace(" wan2", " _default"))
    if port is not None:
        switch.macs.append(mac_row(mac, port))


def direct_session(switch, route=True):
    """DERIVED: the Admin session over the FortiExtender WAN itself, without a tunnel: ingress WAN-XX1 and (route) the
    real default route of the FortiGate over both FortiExtender WANs, reduced to WAN-XX1."""
    peer = "203.0.113.36"
    switch.sessions = lab("fg60f__get-system-admin-list.txt").replace("wan1:", "WAN-XX1:")
    assert "WAN-XX1:" in switch.sessions
    if route:
        switch.routes[peer] = vpn("fg80f__route-details-remote-gateway.txt").replace(
            "  * vrf default(0) 203.0.113.73, via WAN-XX2, origin 2\n", "")
    return peer


def extender_reads(reads):
    return [command for command in reads if command.startswith(SYS_INFO) or command == EXTENDERS]


@pytest.mark.parametrize("path", ["tunnel", "numbered-tunnel", "direct", "ingress-only"])
@pytest.mark.parametrize("place, code", [
    ("port2", EXTENDER), ("port3", None), ("fortigate", None), ("other-switch", "port_management_path_unreadable")])
@pytest.mark.parametrize("impact", [False, True])
def test_extender_wan_on_the_management_path_is_decided_by_the_place_of_the_extender(tmp_path, path, place, code,
                                                                                     impact):
    switch = vpn_switch()
    if path == "numbered-tunnel":
        switch.routes[VPN_PEER] = numbered_tunnel_route()
    elif path in ("direct", "ingress-only"):
        direct_session(switch, route=path == "direct")
    if place != "fortigate":
        extender_behind(switch, None if place == "other-switch" else place)
    warn, enforce, warn_reads, reads = previews(tmp_path, switch, impact)
    assert new_reads(warn_reads) == []
    assert extender_reads(reads) == [SYS_INFO + FEX1]
    # a learned MAC address decides without the ARP table
    assert reads.count("get system arp") == (0 if place in ("port2", "port3") else 1)
    if impact:
        assert warn["result"] == "ready", warn
    if code is None:
        if impact:
            assert enforce["result"] == "ready", enforce
        else:
            refused(enforce, "endpoint_impact_required")
        return
    refused(enforce, code)
    reason = enforce["reasons"][0]
    if code == EXTENDER:
        assert f"FortiExtender {FEX1} {FEX1_MAC} learned on port2" in reason and "wan-xx1" in reason
        assert "console" in reason
    else:
        assert f"FortiExtender {FEX1}" in reason and f"is not learned on {switch.serial}" in reason


@pytest.mark.parametrize("case, detail", [
    ("no-entry", "FortiExtender WAN wan-xx1: no extension-controller extender entry names the interface"),
    ("no-serial", "FortiExtender WAN wan-xx1: no extension-controller extender entry names the interface"),
    ("refused", f"FortiExtender {FEX1}: the device refused the read"),
    ("no-mac", f"FortiExtender {FEX1}: the answer names no IPv4 and MAC address"),
    ("no-address", f"FortiExtender {FEX1}: the answer names no IPv4 and MAC address"),
    ("no-arp", f"ARP: no single entry for FortiExtender {FEX1} {FEX1_ADDRESS} {FEX1_MAC}"),
    ("other-mac", f"ARP: no single entry for FortiExtender {FEX1} {FEX1_ADDRESS} {FEX1_MAC}"),
    ("arp-refused", "ARP: the device refused the read"),
    ("arp-header", "ARP: the answer has no ARP table header"),
])
@pytest.mark.parametrize("impact", [False, True])
def test_extender_that_cannot_be_located_is_unreadable_and_says_why(tmp_path, case, detail, impact):
    switch = vpn_switch()
    if case == "no-entry":
        switch.extenders = switch.extenders.replace('set modem1-extension "WAN-XX1"', 'set modem1-extension "OTHER"')
    elif case == "no-serial":
        switch.extenders = switch.extenders.replace(f'        set id "{FEX1}"\n', "")
    elif case == "refused":
        switch.sys_info[FEX1] = "command parse error before 'sys-info'\nCommand fail. Return code -61\n"
    elif case == "no-mac":
        switch.sys_info[FEX1] = switch.sys_info[FEX1].replace(FEX1_MAC, "00:00:00:00:00:00")
    elif case == "no-address":
        switch.sys_info[FEX1] = switch.sys_info[FEX1].replace(FEX1_ADDRESS, "0.0.0.0")
    elif case == "no-arp":
        switch.arp = "\n".join(line for line in switch.arp.splitlines() if not line.startswith(FEX1_ADDRESS + " "))
    elif case == "other-mac":
        switch.arp = switch.arp.replace(FEX1_MAC, "00:00:5e:00:53:a3")
    else:
        switch.arp = "Unknown action 0\n" if case == "arp-refused" else "Address Interface\n"
    warn, enforce, _, _ = previews(tmp_path, switch, impact)
    refused(enforce, "port_management_path_unreadable")
    assert detail in enforce["reasons"][0]
    if impact:
        assert warn["result"] == "ready", warn


@pytest.mark.parametrize("egress, bound, serials", [
    # the bound WAN is an egress of the route: the tunnel leaves over it alone
    (("wan1", "WAN-XX1"), "wan1", []), (("wan1", "WAN-XX1"), "WAN-XX1", [FEX1]),
    # bound to an interface that is no egress (a loopback): every egress of the route counts
    (("wan1", "WAN-XX1"), "loop0", [FEX1]), (("wan1",), "loop0", [])])
def test_only_the_wan_that_carries_the_tunnel_counts(tmp_path, egress, bound, serials):
    switch = vpn_switch()
    switch.phase1 = switch.phase1.replace(VPN_T1, VPN_T1.replace('"WAN-XX1"', f'"{bound}"'))
    switch.routes[REMOTE_GW] = switch.routes[REMOTE_GW].replace(UNDERLAY_PATHS, "".join(
        f"  * vrf default(0) 203.0.113.61, via {name}, origin 2\n" for name in egress))
    extender_behind(switch, "port2")
    _, enforce, _, reads = previews(tmp_path, switch)
    assert extender_reads(reads) == [SYS_INFO + serial for serial in serials]
    if serials:
        refused(enforce, EXTENDER)
    else:
        assert enforce["result"] == "ready", enforce
        assert "get system arp" not in reads


def test_extender_that_is_not_on_the_path_adds_no_read(tmp_path):
    """The session of the lab over wan1 on a FortiGate with a FortiExtender behind the port: the reads are the same as
    without a FortiExtender."""
    plain, switch = LabSwitch(), vpn_switch()
    switch.sessions, switch.phase1 = plain.sessions, ""
    extender_behind(switch, "port2")
    macs = switch.macs
    plain.macs = list(macs)
    for name in ("plain", "extender"):
        (tmp_path / name).mkdir()
    _, expected, _, expected_reads = previews(tmp_path / "plain", plain)
    _, enforce, _, reads = previews(tmp_path / "extender", switch)
    assert expected["result"] == enforce["result"] == "ready", enforce
    assert reads == expected_reads


@pytest.mark.parametrize("attribute", ["modem2-extension", "modem1-pdn2-interface"])
def test_every_interface_attribute_of_the_wan_extension_names_the_extender(tmp_path, attribute):
    switch = vpn_switch()
    switch.extenders = switch.extenders.replace('set modem1-extension "WAN-XX1"', f'set {attribute} "WAN-XX1"')
    extender_behind(switch, "port2")
    _, enforce, _, _ = previews(tmp_path, switch)
    refused(enforce, EXTENDER)


def test_poe_cycle_of_the_extender_that_carries_the_session_is_refused(tmp_path):
    class PoweredLabSwitch(LabSwitch):
        def check_query(self, command):
            if command == f"{exec_fortios.SWITCH_INFO} poe detail {self.serial} {self.port}":
                return self.powered.replace("S224EPTF00000002", self.serial).replace("Port(3)", "Port(2)")
            return super().check_query(command)

    switch = vpn_switch(PoweredLabSwitch)
    switch.powered = cycle_capture("fg80-powered")
    extender_behind(switch, "port2")
    runtime = runtime_for(tmp_path, switch)
    basis = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    assert basis["result"] == "ready", basis
    item = exec_fortios.request("poe-cycle", "lab", switch.key, "test", "restart the extender", "port-fsw-poe-1",
                                switch.key)
    with gate.use(enforcing(basis)):
        refused(exec_fortios.preview(runtime, "lab", "poe-cycle", item), EXTENDER)
    assert not switch.applied_blocks


@pytest.mark.parametrize("case, code", [("moved", EXTENDER), ("unreadable", "port_management_path_unreadable"),
                                        ("cut-off", "port_management_path_unreadable")])
def test_extender_is_located_again_immediately_before_the_off_step(tmp_path, monkeypatch, case, code):
    """The recheck before the write reads the extender entries live: a FortiExtender moved behind the port, a refused
    read or an answer that is cut off stops the action before any write."""
    switch = vpn_switch()
    runtime = runtime_for(tmp_path, switch)
    warn = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    original = exec_fortios.oneshot_prepare

    def prepare(access, plan):
        if case == "moved":
            extender_behind(switch, "port2")
        elif case == "cut-off":
            switch.answers[EXTENDERS] = switch.extender_section().rpartition("    next\n")[0]
        else:
            switch.answers[EXTENDERS] = "command parse error before 'extension-controller'\n"
        return original(access, plan)

    with gate.use(enforcing(warn)):
        preview = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
        assert preview["result"] == "ready", preview
        monkeypatch.setattr(exec_fortios, "oneshot_prepare", prepare)
        result = exec_fortios.apply(runtime, "lab", "port-bounce", request(switch),
                                    expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "rejected", result
    assert code in result["reason_codes"]
    assert switch.applied_blocks == []


def test_a_cut_off_list_of_extenders_is_not_an_empty_one():
    text = vpn_switch().extender_section().rpartition("    next\n")[0]

    class Access:
        def query_status(self, command):
            assert command == EXTENDERS
            return 0, text

    with pytest.raises(exec_fortios._GuardUnreadable, match="extender answer is not readable"):
        exec_fortios._live_extenders(Access())


def test_extender_result_is_the_one_of_port_guard():
    assert exec_fortios.EXTENDER_PATH == port_guard.EXTENDER_PATH
