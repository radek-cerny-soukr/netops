"""Switch Engine facts for the port check of a one-shot action (admin_gate enforce, NetOps 1.0.19, port_guard).

The platform delivers the neighbors (the existing LLDP endpoint check), the port mode, LAG and routed state, the
learned MAC addresses of the complete FDB the prechecks already read, the root port (show stpd, only for a port
without a discovery neighbor) and the management path of the Admin SSH session (_management_path: route, ARP, port,
confirmed by the FDB). The simulated switch replays real X440-G2/X435 output; fixtures/mgmt-path/exos holds the
captures of 2026-12-09 (see its PROVENANCE.md). warn keeps the behaviour of 1.0.18.
"""
from __future__ import annotations

import ipaddress
import itertools
import re
from pathlib import Path

import pytest

from fake_exos import MANAGEMENT_FIXTURES
from netops_admin import gate, plugin_host
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from netops_core import firmware_warnings
from test_exos_oneshot_endpoints import (TAGGED_VLANS, Port3Switch, X435PoweredSwitch,
                                         endpoint_request, full_fdb, poe_runtime, preview_port3)
from test_port_guard import enforcing, recorded, refused

exos_poe = plugin_host.xt_layer("plan.exos_poe")

exos = plugin_host.xt_layer("plan.exos")

CAPTURES = Path(__file__).parent / "fixtures" / "mgmt-path" / "exos"
FIRMWARE_CAPTURES = CAPTURES.parents[1] / "exos_maintenance"
X440 = "x440g2-33.7.1.6__"


def capture(command):
    return (CAPTURES / (X440 + command + ".txt")).read_text()


STPD = capture("show-stpd")
# The same summary with port 3 as the root port of s0 (the switch is not the root bridge).
STPD_ROOT_3 = STPD.replace("800000005e005340 -------", "800000005e005341 3      ")
CLIENT = "192.0.2.9"  # the SSH client of the simulated X440 session list
ARP_CLIENT = (MANAGEMENT_FIXTURES / "arp-client.txt").read_text()
# the real answer of show iparp for an address without an entry (X440, fixtures/exos_switch_maintenance)
ARP_MISS = (Path(__file__).parent / "fixtures" / "exos_switch_maintenance" / "arp-miss-vr.out").read_text()


class PortWithoutNeighbor(Port3Switch):
    """The X440 with port 3 without a discovery neighbor; show stpd answers with the X440 capture."""

    def __init__(self, *, stpd=STPD, **options):
        super().__init__(detail="", neighbors=(), **options)
        self.stpd = stpd
        self.check_answers = {}

    def check_query(self, command):
        if command in self.check_answers:
            answer = self.check_answers[command]
            if isinstance(answer, Exception):
                raise answer
            return answer
        if command == exos.QUERY_STPD:
            if isinstance(self.stpd, Exception):
                raise self.stpd
            return self.stpd
        return super().check_query(command)

    def on_management_path(self):
        """Port 3 untagged in Default, the VLAN of the SSH route, and the client learned on port 3."""
        self.vlans.pop("DATA")
        self.ssh_client_port = "3"
        return self


_RUNS = itertools.count()


def enforce_mode(tmp_path):
    """admin_gate enforce with the exact build of the simulated X440 accepted (the firmware gate is not tested here)."""
    ready = preview_port3(tmp_path / ("firmware-%d" % next(_RUNS)), Port3Switch(), "port-bounce")
    assert ready["result"] == "ready", ready
    return gate.use(enforcing(ready))


def both_modes(tmp_path, device, action, impact="3"):
    """The preview in warn (1.0.18) and in enforce with the commands that each sent (the transport log)."""
    with pytest.MonkeyPatch.context() as monkeypatch, recorded(monkeypatch, device) as commands:
        warn = preview_port3(tmp_path / "warn", device, action, impact)
        warn_commands = list(commands)
        commands.clear()
        with enforce_mode(tmp_path):
            enforce = preview_port3(tmp_path / "enforce", device, action, impact)
        enforce_commands = list(commands)
    return warn, warn_commands, enforce, enforce_commands


# --- parsing of the real captures ----------------------------------------------------------------------------------

def test_captured_summary_has_no_root_port_on_the_root_bridge():
    assert exos.stpd_root_ports(STPD) == set()
    assert exos.stpd_root_ports(STPD_ROOT_3) == {"3"}


def test_x435_summary_of_the_existing_fake_is_read_alike():
    text = X435PoweredSwitch().check_query("show stpd")
    assert exos.stpd_root_ports(text) == {"1"}


@pytest.mark.parametrize("answer", [
    "%% Invalid input detected at '^' marker.\n",
    STPD.split("Total number of STPDs")[0],
    STPD.replace("Total number of STPDs: 1", "Total number of STPDs: 2"),
    STPD.replace(" -------       0", " ------- --more--"),
    STPD.replace("s0         0000 EM----    14", "s0 0000 EM---- fourteen"),
    "",
], ids=["invalid-input", "truncated", "count", "paged", "row", "empty"])
def test_unrecognised_summary_is_unreadable(answer):
    with pytest.raises(ValueError):
        exos.stpd_root_ports(answer)


def test_arp_port_column_matches_the_forwarding_database():
    """Captured at the same moment: each ARP entry names the port on which the FDB learned its MAC address, so the
    Port column of show iparp that _management_path reads is the FDB port."""
    fdb = exos.fdb_locations(capture("show-fdb"))
    rows = re.findall(r"(?m)^VR-Default +(\S+) +(\S+) +\d+ +NO +(\S+) +\d+ +(\S+) *$",
                      capture("show-iparp-vr-VR-Default"))
    assert len(rows) == 13
    for _address, mac, vlan, port in rows:
        assert fdb[(mac.replace(":", ""), vlan.casefold())] == {port}
    own = re.search(r"(?m)^\*\d+ .* (\S+) *$", capture("show-session")).group(1)
    assert own in {address for address, *_ in rows}
    routes = exos.route_rows(capture("show-iproute-vr-VR-Default"), 4)
    direct = [row for row in routes if row.active_unicast and ipaddress.ip_address(own) in row.network
              and row.origin == "d"]
    assert len(direct) == 1 and direct[0].vlan == "Default"


# --- rule c: a port without a discovery neighbor --------------------------------------------------------------------

@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_access_port_without_neighbor_passes_with_one_new_read(tmp_path, action):
    warn, warn_commands, enforce, enforce_commands = both_modes(tmp_path, PortWithoutNeighbor(), action)
    assert warn["result"] == "ready", warn
    assert enforce["result"] == "ready", enforce
    assert exos.QUERY_STPD not in warn_commands
    # the root port is the only new read; the management path, the FDB and the LLDP list are read as in 1.0.18
    assert [command for command in enforce_commands if command not in warn_commands] == [exos.QUERY_STPD]
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks == ["port check (admin_gate enforce): allowed, the port has no discovery neighbor, is an access "
                      "port with 1 learned MAC address and does not carry the management path"]
    assert not any(check.startswith("port check") for check in warn["prechecks"])


def test_bounce_runs_in_enforce_and_rechecks_before_the_write(tmp_path, monkeypatch):
    device = PortWithoutNeighbor()
    runtime = poe_runtime(tmp_path, device)
    request = endpoint_request("port-bounce")
    with enforce_mode(tmp_path):
        approved = exos_poe.preview(runtime, "sw", request, action="port-bounce")
        assert approved["result"] == "ready", approved
        with recorded(monkeypatch, device) as commands:
            result = exos_poe.apply(runtime, "sw", request, action="port-bounce",
                                    expected_plan_sha256=approved["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert device.applied_blocks == [["disable ports 3"], ["enable ports 3"]]
    # the check runs again before the off step: the root port and the management path are read again
    assert exos.QUERY_STPD in commands and "show iproute vr VR-Default" in commands


def test_root_port_changed_before_the_write_refuses_without_a_write(tmp_path):
    device = PortWithoutNeighbor()
    runtime = poe_runtime(tmp_path, device)
    request = endpoint_request("port-bounce")
    with enforce_mode(tmp_path):
        approved = exos_poe.preview(runtime, "sw", request, action="port-bounce")
        assert approved["result"] == "ready", approved
        device.stpd = STPD_ROOT_3
        with pytest.raises(Rejected) as refusal:
            exos_poe.apply(runtime, "sw", request, action="port-bounce", expected_plan_sha256=approved["plan_sha256"])
    assert refusal.value.reason_codes == ["port_spanning_tree_root"]
    assert device.applied_blocks == []


@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_root_port_without_neighbor_is_refused(tmp_path, action):
    """The root port of the switch (the uplink without LLDP) is refused in enforce; warn reads no STP state."""
    warn, warn_commands, enforce, _ = both_modes(tmp_path, PortWithoutNeighbor(stpd=STPD_ROOT_3), action)
    assert warn["result"] == "ready", warn
    assert exos.QUERY_STPD not in warn_commands
    refused(enforce, "port_spanning_tree_root")


@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_refused_port_action_reports_the_same_firmware_as_ready_preview(tmp_path, action):
    class ObservedSwitch(PortWithoutNeighbor):
        def snapshot(self):
            self.query(exos.QUERY_SWITCH)
            return super().snapshot()

        def answer(self, command):
            if command in (exos.QUERY_SWITCH, exos.QUERY_VERSION):
                path = FIRMWARE_CAPTURES / ("x440__" + command.replace(" ", "-") + ".out")
                text = path.read_text()
                firmware_warnings.observe_cli("sw", "exos", command, 0, text)
                return text
            return super().answer(command)

    device = ObservedSwitch()
    runtime = poe_runtime(tmp_path / "device", device)
    item = endpoint_request(action)
    with enforce_mode(tmp_path):
        with firmware_warnings.firmware_result():
            ready = exos_poe.preview(runtime, "sw", item, action=action)
        device.stpd = STPD_ROOT_3
        with firmware_warnings.firmware_result():
            rejected = exos_poe.preview(runtime, "sw", item, action=action)

    assert ready["result"] == "ready", ready
    refused(rejected, "port_spanning_tree_root")
    assert rejected["firmware_support"] == ready["firmware_support"]
    assert rejected["firmware_support"]["device_version"] == "33.7.1.6"
    assert rejected["firmware_support"]["status"] == "tested"


@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_root_port_with_an_access_point_reads_no_stp_state(tmp_path, action):
    """An identified access point passes on any port without a new command (no show stpd)."""
    device = Port3Switch()
    device.check_query = lambda command, _original=device.check_query: (
        STPD_ROOT_3 if command == exos.QUERY_STPD else _original(command))
    warn, warn_commands, enforce, enforce_commands = both_modes(tmp_path, device, action)
    assert warn["result"] == "ready" and enforce["result"] == "ready", enforce
    assert enforce_commands == warn_commands
    assert exos.QUERY_STPD not in enforce_commands


@pytest.mark.parametrize("topology", ["", TAGGED_VLANS], ids=["untagged", "tagged"])
@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_access_point_sends_the_same_commands_in_both_modes(tmp_path, topology, action):
    """An access point (untagged or on a trunk) adds no command in the transport log."""
    warn, warn_commands, enforce, enforce_commands = both_modes(tmp_path, Port3Switch(topology=topology), action)
    assert warn["result"] == "ready" and enforce["result"] == "ready", enforce
    assert enforce_commands == warn_commands
    assert enforce["port_impact"] == warn["port_impact"]


def test_several_learned_macs_without_neighbor_are_refused_before_the_consent(tmp_path):
    device = PortWithoutNeighbor()
    device.fdb_text = full_fdb("00:00:5e:00:53:20 DATA(0010) 20 d 3", "00:00:5e:00:53:21 DATA(0010) 20 d 3",
                               "00:00:5e:00:53:01 Default(0001) 20 d 1")
    warn = preview_port3(tmp_path / "warn", device, "port-bounce")
    assert warn["result"] == "ready", warn
    for impact in (None, "3"):
        with enforce_mode(tmp_path):
            preview = preview_port3(tmp_path / ("enforce-%s" % impact), device, "port-bounce", impact)
        refused(preview, "port_neighbor_unidentified")
        assert "2 learned MAC addresses" in preview["reasons"][0]


def test_tagged_port_without_neighbor_is_an_uplink_also_before_the_consent(tmp_path):
    device = PortWithoutNeighbor(topology=TAGGED_VLANS)
    warn = preview_port3(tmp_path / "warn", device, "poe-cycle")
    refused(warn, "port_uplink")
    with enforce_mode(tmp_path):
        for impact in (None, "3"):
            refused(preview_port3(tmp_path / ("enforce-%s" % impact), device, "poe-cycle", impact), "port_uplink")


# --- the management path (S2-S5, S7) -------------------------------------------------------------------------------

@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_management_path_over_the_port_is_refused(tmp_path, action):
    """The SSH client is in the VLAN of the port (direct route) and learned on it."""
    warn, _, enforce, enforce_commands = both_modes(tmp_path, PortWithoutNeighbor().on_management_path(), action)
    refused(warn, "port_management_interface")
    refused(enforce, "port_management_path")
    assert "carries the management path of this session" in enforce["reasons"][0]
    assert "SSH client %s, next hop %s 00:00:5e:00:53:01 learned on port 3 in VLAN Default" % (CLIENT, CLIENT) \
        in enforce["reasons"][0]
    assert enforce["reason_details"][0]["admin_gate"] == "enforce"
    # refused before the root port is read
    assert exos.QUERY_STPD not in enforce_commands


def test_management_path_over_the_gateway_on_the_port_is_refused(tmp_path, monkeypatch):
    """The SSH client is routed; the default gateway is learned on the port."""
    device = PortWithoutNeighbor()
    device.vlans.pop("DATA")
    remote = "198.51.100.7"
    answer = device.answer
    monkeypatch.setattr(device, "answer", lambda command: answer(command).replace(CLIENT, remote))
    device.check_answers["show iparp 192.0.2.1 vr VR-Default"] = ARP_CLIENT.replace(CLIENT, "192.0.2.1").replace(
        "Default          1  1\n", "Default          1  3\n")
    warn = preview_port3(tmp_path / "warn", device, "port-bounce")
    refused(warn, "port_management_interface")
    with enforce_mode(tmp_path):
        enforce = preview_port3(tmp_path / "enforce", device, "port-bounce")
    refused(enforce, "port_management_path")
    assert "SSH client %s, next hop 192.0.2.1" % remote in enforce["reasons"][0]


def test_forwarding_database_confirms_the_port_of_the_next_hop(tmp_path):
    """The gap of test_x435_does_not_check_root_gateway_or_source_fdb (scenario ssh): ARP names port 1 while the FDB
    learned the client MAC on the selected port. enforce takes the FDB port too (no new command); warn keeps 1.0.18."""
    device = PortWithoutNeighbor()
    device.vlans.pop("DATA")
    device.fdb_text = full_fdb("00:00:5e:00:53:01 Default(0001) 20 d 3")
    warn, warn_commands, enforce, enforce_commands = both_modes(tmp_path, device, "port-bounce")
    assert warn["result"] == "ready", warn
    refused(enforce, "port_management_path")
    assert "learned on port 3 in VLAN Default" in enforce["reasons"][0]
    # no new command: enforce stops at the refusal, warn reads on
    assert enforce_commands == warn_commands[:len(enforce_commands)]


def test_session_over_the_management_port_reads_no_arp(tmp_path):
    """The SSH client is reached over VR-Mgmt (the out-of-band port); no ARP read after the route lookup."""
    device = PortWithoutNeighbor()
    device.vlans.pop("DATA")
    # the captured VR-Default table without its default route: one direct route
    direct = (MANAGEMENT_FIXTURES / "route-VR-Default.txt").read_text().replace(
        "#bo  Default Route      192.0.2.1    1    UG-D---um--f- Default    30d:10h:7m:50s\n", "").replace(
        "Total number of routes = 2", "Total number of routes = 1")
    assert len(exos.route_rows(direct, 4)) == 1
    device.check_answers["show iproute vr VR-Default"] = direct.replace("192.0.2.0/24", "203.0.113.0/24").replace(
        "192.0.2.111", "203.0.113.111")
    device.check_answers["show iproute vr VR-Mgmt"] = direct.replace(" Default    30d", " Mgmt       30d")
    warn, warn_commands, enforce, enforce_commands = both_modes(tmp_path, device, "port-bounce")
    assert warn["result"] == "ready", warn
    assert enforce["result"] == "ready", enforce
    assert not any(command.startswith("show iparp") for command in enforce_commands)
    assert "show iproute vr VR-Mgmt" in enforce_commands


@pytest.mark.parametrize(("command", "answer", "step"), [
    ("show iproute vr VR-Default", "% Invalid input detected at '^' marker.\n", "the route table is not recognised"),
    ("show iparp %s vr VR-Default" % CLIENT, AccessError("permission denied"), "permission denied"),
    ("show iparp %s vr VR-Default" % CLIENT, ARP_MISS, "has no ARP entry with a port"),
    ("show virtual-router", TimeoutError(), "TimeoutError"),
], ids=["invalid-input", "refused-right", "empty-arp", "timeout"])
@pytest.mark.parametrize("neighbor", ["none", "access-point"])
def test_failed_management_path_reading_is_unreadable(tmp_path, command, answer, step, neighbor):
    """A failed step refuses with port_management_path_unreadable in enforce (also an identified access point;
    the reason names the step) and with port_management_interface in warn."""
    if neighbor == "none":
        device = PortWithoutNeighbor()
        device.vlans.pop("DATA")
    else:
        device = Port3Switch()
        device.vlans.pop("DATA")
        original = device.check_query

        def check_query(asked, _original=original):
            if asked == command:
                if isinstance(answer, Exception):
                    raise answer
                return answer
            return _original(asked)

        device.check_query = check_query
    if neighbor == "none":
        device.check_answers[command] = answer
    warn = preview_port3(tmp_path / "warn", device, "poe-cycle")
    refused(warn, "port_management_interface")
    with enforce_mode(tmp_path):
        enforce = preview_port3(tmp_path / "enforce", device, "poe-cycle")
    refused(enforce, "port_management_path_unreadable")
    assert step in enforce["reasons"][0], enforce["reasons"]


@pytest.mark.parametrize("answer", ["%% Invalid input detected at '^' marker.\n", AccessError("denied"),
                                    STPD.split("Total number")[0]], ids=["invalid-input", "refused", "truncated"])
def test_failed_root_port_reading_is_refused(tmp_path, answer):
    warn, _, enforce, _ = both_modes(tmp_path, PortWithoutNeighbor(stpd=answer), "port-bounce")
    assert warn["result"] == "ready", warn
    refused(enforce, "port_neighbor_unreadable")
    assert "stp root: show stpd: " in enforce["reasons"][0], enforce["reasons"]


# --- switches and routers (S1, S2 with a neighbor) -----------------------------------------------------------------

@pytest.mark.parametrize("scenario", [
    "root", "partial-stp", "gateway", "ssh", "missing-arp", "missing-source-arp", "missing-gateway-fdb",
    "truncated-fdb",
])
def test_x435_scenarios_behind_a_downstream_switch_are_refused_in_enforce(tmp_path, monkeypatch, scenario):
    """The scenarios of test_x435_does_not_check_root_gateway_or_source_fdb (warn, 1.0.18): behind the captured HP
    switch every one is refused in enforce before any path or STP read, with and without the consent."""
    from test_exos_oneshot_endpoints import DOWNSTREAM_FDB, MANAGEMENT_FDB

    device = X435PoweredSwitch()
    check = device.check_query
    commands = []

    def reply(command):
        commands.append(command)
        text = check(command)
        if command == "show stpd" and scenario == "root":
            return text.replace(" 1 0", " 3 0")
        if command == "show fdb" and scenario in ("gateway", "ssh"):
            return full_fdb(MANAGEMENT_FDB, DOWNSTREAM_FDB)
        return text

    monkeypatch.setattr(device, "check_query", reply)
    warn = preview_port3(tmp_path / "warn", device, "poe-cycle")
    for impact in (None, "3"):
        commands.clear()
        with enforce_mode(tmp_path):
            refused(preview_port3(tmp_path / ("enforce-%s" % impact), device, "poe-cycle", impact),
                    "port_neighbor_switch")
        assert "show stpd" not in commands
        assert not any(command.startswith(("show iproute", "show iparp")) for command in commands)


def test_router_neighbor_keeps_its_code_in_both_modes(tmp_path):
    from test_exos_oneshot_endpoints import fixture

    device = Port3Switch(detail=fixture("x440__lldp-detail-bridge-router.out"),
                         neighbors=(("00:00:5E:00:53:02", "Ethernet2", "host04"),))
    warn, _, enforce, _ = both_modes(tmp_path, device, "port-bounce")
    refused(warn, "port_lldp_neighbor")
    refused(enforce, "port_lldp_neighbor")


@pytest.mark.parametrize("topology", ["", TAGGED_VLANS], ids=["untagged", "tagged"])
@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_access_point_on_the_management_path_is_refused(tmp_path, topology, action):
    """Rule g: an identified access point (untagged or on a trunk) whose port carries the management path is refused
    in enforce (port_management_path), as in warn (port_management_interface); preview_port3 checks that nothing was
    written."""
    device = Port3Switch(topology=topology)
    device.vlans.pop("DATA")
    device.ssh_client_port = "3"
    warn, _, enforce, _ = both_modes(tmp_path, device, action)
    refused(warn, "port_management_interface")
    refused(enforce, "port_management_path")
    assert "learned on port 3 in VLAN Default" in enforce["reasons"][0]


@pytest.mark.parametrize("topology", ["", TAGGED_VLANS], ids=["untagged", "tagged"])
def test_access_point_with_the_management_path_elsewhere_is_allowed(tmp_path, topology):
    """The SSH path of the simulated X440 does not use port 3: the access point is allowed in both modes after the
    route read."""
    warn, _, enforce, enforce_commands = both_modes(tmp_path, Port3Switch(topology=topology), "port-bounce")
    assert warn["result"] == "ready" and enforce["result"] == "ready", enforce
    assert any(command.startswith("show iproute") for command in enforce_commands)
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks and "management path does not use the port" in checks[0]


# the real truncated layout: the captured show fdb without its total line
FDB_TRUNCATED = capture("show-fdb").split("Total:")[0]


@pytest.mark.parametrize("failure", ["refused", "truncated"])
@pytest.mark.parametrize("neighbor", ["none", "access-point"])
@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_failed_fdb_reading_is_a_failed_port_fact_in_enforce(tmp_path, monkeypatch, failure, neighbor, action):
    """Review exos, finding 1: show fdb that fails (a refused command or an answer that is not recognised) refuses a
    one-shot action in enforce with port_neighbor_unreadable (port_guard, a failed reading of the learned MAC
    addresses); warn keeps port_usage_unreadable of 1.0.18."""
    device = PortWithoutNeighbor() if neighbor == "none" else Port3Switch()
    original = device.query

    def query(command):
        if command == exos.QUERY_FDB:
            if failure == "refused":
                raise AccessError("query ended with exit status 1")
            return FDB_TRUNCATED
        return original(command)

    monkeypatch.setattr(device, "query", query)
    warn, _, enforce, enforce_commands = both_modes(tmp_path, device, action)
    refused(warn, "port_usage_unreadable")
    refused(enforce, "port_neighbor_unreadable")
    assert "learned MAC addresses: show fdb" in enforce["reasons"][0]
    assert enforce["reason_details"][0]["admin_gate"] == "enforce"
    assert not any(command.startswith(("show iproute", "show iparp", "show stpd")) for command in enforce_commands)


def test_poe_cycle_without_neighbor_keeps_the_existing_poe_checks(tmp_path):
    device = PortWithoutNeighbor()
    device.powered_devices.discard("3")
    warn, _, enforce, _ = both_modes(tmp_path, device, "poe-cycle")
    refused(warn, "poe_device_not_powered")
    refused(enforce, "poe_device_not_powered")
