"""One-shot EXOS previews against replayed port state and LLDP output."""

from dataclasses import replace
from pathlib import Path

import pytest

from fake_exos import FakeExos, fixture, without_management_vr
from netops_admin import plugin_host
from netops_admin.errors import Rejected
from oneshot_endpoint_replay import identity
from test_exos_port_admin_poe import poe_runtime

exos_poe = plugin_host.xt_layer("plan.exos_poe")


AP = fixture("x440__lldp-detail-ap.out")
AP_NEIGHBOR = ("00:00:5E:00:53:14", "00:00:5E:00:53:14", "host06")
ENABLED_AP = '      Enabled Capabilities: "Bridge, WLAN AP"\n'
HP_DETAIL = fixture("x435__lldp-hp-bridge.out")
HP_NEIGHBOR = ("00:00:5E:00:53:30", "00:00:5E:00:53:32", "lab-hp-switch")
FDB_EMPTY = (Path(__file__).parent / "fixtures/exos_switch_maintenance/fdb-miss.out").read_text()
MANAGEMENT_FDB = "00:00:5e:00:53:01 Default(0001) 20 d 1"
DOWNSTREAM_FDB = "00:00:5e:00:53:50 Default(0001) 20 d 3"
# The SSH client of the captured X435 session list (fixtures/exos_port_poe/x435__sessions.out).
X435_CLIENT = "192.0.2.36"


def full_fdb(*rows):
    return FDB_EMPTY.replace("\nFlags :", "\n" + "\n".join(rows) + "\n\nFlags :").replace(
        "Total: 11 Static: 1  Perm: 0  Dyn: 10", f"Total: {len(rows)} Static: 0  Perm: 0  Dyn: {len(rows)}")


class Port3Switch(FakeExos):
    def __init__(self, *, detail=AP, neighbors=(AP_NEIGHBOR,), topology="", link="A", port="3", vr_profile="x440"):
        super().__init__(vr_profile=vr_profile)
        self.powered_devices.add("3")
        self.detail = detail.replace("LLDP Port 3 ", f"LLDP Port {port} ")
        self.topology = topology
        self.link = link
        self.port = port
        if port not in self.port_numbers:
            self.port_numbers.append(port)
        lines = self.lldp_text.splitlines(keepends=True)
        closing = max(index for index, line in enumerate(lines) if line.startswith("="))
        rows = [f"{port:<8}{chassis:<19}{remote:<19}120     29      {name}\n"
                for chassis, remote, name in neighbors]
        self.lldp_text = "".join(lines[:closing] + rows + lines[closing:])

    def snapshot(self):
        text = super().snapshot()
        return text.replace("# Module ems configuration.", self.topology + "\n# Module ems configuration.", 1)

    def answer(self, command):
        if command == "show ports 3 configuration no-refresh":
            return fixture("x440__33-7-p-cfg-missing-row.out")
        if command == "show ports 3 no-refresh":
            summary = fixture("x440__33-7-p-summary-with-display.out")
            state = "D     R" if "3" in self.ports_down else f"E     {self.link}"
            return summary.replace("E     A", state)
        if command == f"show lldp port {self.port} neighbors detailed":
            return self.detail
        return super().answer(command)

    def check_query(self, command):
        if command == "show ports 3 no-refresh":
            return self.answer(command)
        return super().check_query(command)


TAGGED_VLANS = """create vlan "IOT"
configure vlan IOT tag 20
configure vlan IOT add ports 3 tagged
create vlan "GUEST"
configure vlan GUEST tag 30
configure vlan GUEST add ports 3 tagged
#"""


class X435PoweredSwitch(Port3Switch):
    def __init__(self, *, detail=HP_DETAIL, neighbors=(HP_NEIGHBOR,), topology=""):
        super().__init__(detail=detail, neighbors=neighbors, topology=topology, vr_profile="x435")
        self.pd_seconds = 75

    def check_query(self, command):
        if command == "show stpd":
            return ("Name Tag Flags Ports Bridge ID Designated Root Rt Port Rt Cost\n"
                    "s0 0000 EM---- 12 800000005e00530b 800000005e005309 1 0\n"
                    "Total number of STPDs: 1    STP Flush Method: VLAN and Port\n")
        if command == "show fdb":
            return full_fdb(MANAGEMENT_FDB)
        if command.startswith("show iproute ipv6 vr "):
            return "Total number of routes = 0\n"
        if command == "show iparp 192.0.2.1 vr VR-Default":
            return super().check_query(f"show iparp {X435_CLIENT} vr VR-Default").replace(X435_CLIENT, "192.0.2.1")
        if command.startswith("show iparp ") and command != f"show iparp {X435_CLIENT} vr VR-Default":
            return (Path(__file__).parent / "fixtures/exos_switch_maintenance/arp-miss-vr.out").read_text()
        if command == "show lldp neighbors" or command == "show lldp port 3 neighbors detailed":
            return self.answer(command)
        return super().check_query(command)

    def answer(self, command):
        if command == "show ports 3 no-refresh" and "3" not in self.ports_down:
            return fixture("x435__port3-link.out")
        return super().answer(command)


def x435_with(neighbor):
    """The X435 with the captured downstream HP switch or with an LLDP endpoint (AP) on port 3."""
    return X435PoweredSwitch() if neighbor == "switch" else X435PoweredSwitch(detail=AP, neighbors=(AP_NEIGHBOR,))


# The SSH management path refuses an unverified VR inventory with port_management_interface, behind an endpoint and
# behind a downstream switch alike (Admin 1.0.14 has no separate path check behind a downstream switch).
INVENTORY_REFUSAL = {"endpoint": "port_management_interface", "switch": "port_management_interface"}
REMOVED_PATH_CODES = {"port_stp_root", "port_stp_unreadable", "port_upstream_path", "port_upstream_path_unreadable"}


def endpoint_request(action, impact="3", *, port="3"):
    return exos_poe.request("sw", port, "endpoint maintenance", f"restart the endpoint on port {port}",
                            "exos-endpoint-preview", action=action, endpoint_impact=impact)


def preview_port3(tmp_path, device, action, impact="3"):
    runtime = poe_runtime(tmp_path, device)
    request = endpoint_request(action, impact, port=device.port)
    result = exos_poe.preview(runtime, "sw", request, action=action)
    assert not device.applied_blocks and device.saves == 0 and runtime.store.records() == []
    return result


@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
@pytest.mark.parametrize("topology", ["", TAGGED_VLANS], ids=["untagged", "tagged"])
def test_x435_downstream_switch_preview(tmp_path, action, topology):
    device = X435PoweredSwitch(topology=topology)
    result = preview_port3(tmp_path / "missing", device, action, impact=None)
    assert result["reason_codes"] == ["endpoint_impact_required"], result
    assert "all devices behind" in " ".join(result["reasons"])
    result = preview_port3(tmp_path / "approved", device, action)
    assert result["result"] == "ready", result
    assert result["port_impact"]["neighbors"] == [{
        "protocol": "lldp", "chassis_id": HP_NEIGHBOR[0], "system_name": HP_NEIGHBOR[2],
        "capabilities": ["bridge"], "neighbor_class": "downstream_switch",
    }]
    assert "all devices behind" in " ".join(result["prechecks"])
    assert result["oneshot"]["criteria"]["on_seconds"] == 180


@pytest.mark.parametrize(("model", "failure", "expected"), [
    ("x435", None, None),
    ("x435", "user-vr", None),
    ("x435", "client-port", "port_management_interface"),
    ("x435", "bad-listing", "port_management_interface"),
    ("x440", None, None),
    ("vm", None, None),
    ("x440", "bad-route-table", "port_management_interface"),
])
def test_preview_management_path_uses_listed_virtual_routers(tmp_path, monkeypatch, model, failure, expected):
    device = x435_with("endpoint") if model == "x435" else Port3Switch(vr_profile=model)
    if failure == "client-port":
        device.vlans.pop("DATA")
        device.ssh_client_port = "3"
    check = device.check_query
    commands = []

    def replay(command):
        commands.append(command)
        if command == "show virtual-router" and failure == "bad-listing":
            return check(command).split("Total VRs")[0]
        if command == "show virtual-router" and failure == "user-vr":
            listing = check(command).replace("Total VRs               :     2", "Total VRs               :     3")
            listing = listing.replace("Total User VRs          :     0", "Total User VRs          :     1")
            row = next(line for line in listing.splitlines() if line.startswith("VR-Default"))
            return listing.replace(row, row + "\n" + row.replace("VR-Default", "VR-Lab    ").replace("S-46", "U-46"))
        if command == "show iproute vr VR-Lab":
            return "Total number of routes = 0\n"
        if command == "show iproute vr VR-Mgmt" and failure == "bad-route-table":
            return fixture("x435__route-VR-Mgmt.out")
        return check(command)

    monkeypatch.setattr(device, "check_query", replay)
    result = preview_port3(tmp_path, device, "poe-cycle")
    if expected:
        assert result["result"] == "rejected" and result["reason_codes"] == [expected], result
    else:
        assert result["result"] == "ready" and result["port_impact"]["neighbors"], result
    assert "show virtual-router" in commands
    assert ("show vlan" in commands) == (model == "x435" and failure != "bad-listing")
    assert ("show iproute vr VR-Default" in commands) == (failure != "bad-listing")
    assert ("show iproute vr VR-Mgmt" in commands) == (model != "x435")
    assert ("show iproute vr VR-Lab" in commands) == (failure == "user-vr")
    assert "show iproute vr VR-Control" not in commands
    if failure == "client-port":
        assert "show iparp 192.0.2.36 vr VR-Default" in commands


@pytest.mark.parametrize("failure", [None, "user-vr", "bad-listing"])
def test_downstream_switch_uses_only_the_management_path_check(tmp_path, monkeypatch, failure):
    """Behind a downstream switch Admin runs the SSH management path check over the verified VR list; it reads no
    STP state and no default-route or IPv6 path of its own."""
    device = X435PoweredSwitch()
    check = device.check_query
    commands = []

    def replay(command):
        commands.append(command)
        if command == "show virtual-router" and failure == "bad-listing":
            return check(command).split("Total VRs")[0]
        if command == "show virtual-router" and failure == "user-vr":
            listing = check(command).replace("Total VRs               :     2", "Total VRs               :     3")
            listing = listing.replace("Total User VRs          :     0", "Total User VRs          :     1")
            row = next(line for line in listing.splitlines() if line.startswith("VR-Default"))
            return listing.replace(row, row + "\n" + row.replace("VR-Default", "VR-Lab    ").replace("S-46", "U-46"))
        if command == "show iproute vr VR-Lab":
            return "Total number of routes = 0\n"
        return check(command)

    monkeypatch.setattr(device, "check_query", replay)
    result = preview_port3(tmp_path, device, "poe-cycle")
    assert "show stpd" not in commands and "show virtual-router" in commands
    assert not any(command.startswith("show iproute ipv6 ") for command in commands)
    assert not any(command.endswith(" vr VR-Mgmt") or command.endswith(" vr VR-Control") for command in commands)
    if failure == "bad-listing":
        assert result["result"] == "rejected", result
        assert result["reason_codes"] == ["port_management_interface"], result
        assert not any(command.startswith("show iproute ") for command in commands)
        return
    assert result["result"] == "ready", result
    assert result["port_impact"]["neighbors"][0]["neighbor_class"] == "downstream_switch"
    assert not any(check.startswith("STP root ports") for check in result["prechecks"])
    assert ("show iproute vr VR-Lab" in commands) == (failure == "user-vr")


INVENTORY_CASES = (
    "missing-mgmt-in-snapshot", "missing-vlan-proof", "missing-user-vr",
    "user-total", "extra-preamble", "extra-footer", "system-total", "system-row-type", "missing-user-total",
)


@pytest.mark.parametrize(("case", "neighbor"), [("missing-mgmt-vlan-present", "endpoint")]
                         + [(case, neighbor) for neighbor in INVENTORY_REFUSAL for case in INVENTORY_CASES])
def test_preview_refuses_an_unverified_virtual_router_inventory(tmp_path, monkeypatch, case, neighbor):
    device = Port3Switch() if case == "missing-mgmt-vlan-present" else x435_with(neighbor)
    if case == "missing-mgmt-in-snapshot":
        device.topology = 'configure vlan "mGmT" ipaddress 192.0.2.54 255.255.255.128'
    if case == "missing-user-vr":
        device.topology = 'create virtual-router "VR-Lab"'
    check = device.check_query
    commands = []

    def replay(command):
        commands.append(command)
        if command == "show vlan" and case == "missing-vlan-proof":
            return check(command).split("Total number")[0]
        listing = check(command)
        if command == "show virtual-router":
            if case == "missing-mgmt-vlan-present":
                return without_management_vr(listing)
            if case == "user-total":
                return listing.replace("Total User VRs          :     0", "Total User VRs          :     1")
            if case == "extra-preamble":
                return "Unexpected preamble\n" + listing
            if case == "extra-footer":
                return listing + "Unexpected footer\n"
            if case == "system-total":
                return listing.replace("Total System VRs        :     2", "Total System VRs        :     3")
            if case == "system-row-type":
                # VR-Control listed as a non-VPN VRF: Total VRs and Total User VRs still agree with the rows
                return listing.replace("VR-Control                                    0            0    --------S-46",
                                       "VR-Control                                    0            0    --------F-46")
            if case == "missing-user-total":
                return "".join(line for line in listing.splitlines(keepends=True)
                               if not line.startswith("Total User VRs"))
        return listing

    monkeypatch.setattr(device, "check_query", replay)
    result = preview_port3(tmp_path, device, "poe-cycle")

    assert result["result"] == "rejected" and result["reason_codes"] == [INVENTORY_REFUSAL[neighbor]], result
    assert "show virtual-router" in commands
    assert not any(command.startswith("show iproute ") for command in commands)


@pytest.mark.parametrize("neighbor", INVENTORY_REFUSAL)
@pytest.mark.parametrize("cut", ["missing-row", "page-break"])
def test_preview_refuses_a_truncated_vlan_list_without_vr_mgmt(tmp_path, monkeypatch, cut, neighbor):
    """A paged or cut show vlan that otherwise looks complete does not prove the absence of VR-Mgmt."""
    from netops_core.plugins.xt.plan import exos

    device = x435_with(neighbor)
    check = device.check_query
    commands, verdicts = [], []
    absent = exos.vlan_absent_from_list

    def recorded(text, key):
        verdicts.append((key, absent(text, key)))
        return verdicts[-1][1]

    def replay(command):
        commands.append(command)
        listing = check(command)
        if command == "show vlan":
            # The summary still counts a VLAN whose row is missing: dropped from the list, or lost at a page break
            # that repeated the table header without a paging prompt.
            listing = listing.replace("Total number of VLAN(s) : 1", "Total number of VLAN(s) : 2")
            if cut == "page-break":
                lines = listing.splitlines(keepends=True)
                start = next(index for index, line in enumerate(lines) if line.startswith("Name "))
                row = next(index for index, line in enumerate(lines) if line.startswith("Default "))
                listing = "".join(lines[:row + 1] + lines[start - 1:row] + lines[row + 1:])
        return listing

    monkeypatch.setattr(exos, "vlan_absent_from_list", recorded)
    monkeypatch.setattr(device, "check_query", replay)
    result = preview_port3(tmp_path, device, "poe-cycle")

    assert result["result"] == "rejected" and result["reason_codes"] == [INVENTORY_REFUSAL[neighbor]], result
    assert verdicts == [(exos.MANAGEMENT_VLAN, False)]
    assert "show vlan" in commands
    assert not any(command.startswith("show iproute ") for command in commands)


@pytest.mark.parametrize(("model", "expected"), [
    ("x435", {"VR-Control", "VR-Default"}),
    ("x440", {"VR-Control", "VR-Default", "VR-Mgmt"}),
    ("vm", {"VR-Control", "VR-Default", "VR-Mgmt"}),
])
def test_captured_virtual_router_listings_remain_accepted(model, expected):
    from netops_admin import plugin_host
    exos = plugin_host.xt_layer("plan.exos")

    listing = fixture(f"{model}__virtual-routers.out")
    assert "Total System VRs" in listing and "Total User VRs" in listing
    assert exos.listed_virtual_routers(listing) == expected


@pytest.mark.parametrize("capability", ["Router", "DOCSIS Cable Device", "Repeater",
                                         "C-VLAN Component", "S-VLAN Component", "Two-Port MAC Relay", "Other"])
def test_x435_switch_with_disallowed_role(tmp_path, capability):
    detail = HP_DETAIL.replace('Enabled Capabilities: "Bridge"', f'Enabled Capabilities: "Bridge, {capability}"')
    result = preview_port3(tmp_path, X435PoweredSwitch(detail=detail), "poe-cycle")
    assert result["reason_codes"] == ["port_lldp_neighbor"], result


@pytest.mark.parametrize("second", ["Bridge", "Telephone"])
def test_x435_switch_refuses_a_second_neighbor_on_an_untagged_port(tmp_path, second):
    other = ("00:00:5E:00:53:34", "00:00:5E:00:53:36", "other-endpoint")
    block = HP_DETAIL[HP_DETAIL.index("  Neighbor:"):]
    for old, new in zip(HP_NEIGHBOR, other):
        block = block.replace(old, new)
    block = block.replace('Enabled Capabilities: "Bridge"', f'Enabled Capabilities: "{second}"')
    detail = HP_DETAIL.replace("detected 1 neighbor", "detected 2 neighbors") + block
    result = preview_port3(tmp_path, X435PoweredSwitch(detail=detail, neighbors=(HP_NEIGHBOR, other)), "poe-cycle")
    assert result["reason_codes"] == ["port_lldp_neighbor"], result


def test_x435_switch_refuses_an_extra_unclassified_detail_row(tmp_path):
    extra = "  Neighbor: 00:00:5E:00:53:34/00:00:5E:00:53:36, age 22 seconds\n"
    result = preview_port3(tmp_path, X435PoweredSwitch(detail=HP_DETAIL + extra), "poe-cycle")
    assert result["reason_codes"] == ["port_lldp_neighbor"], result


@pytest.mark.parametrize("protection", ["policy", "lag"])
def test_x435_switch_does_not_override_port_protection(tmp_path, protection):
    device = X435PoweredSwitch(topology="enable sharing 3 grouping 3-4 algorithm address-based L2"
                               if protection == "lag" else "")
    runtime = poe_runtime(tmp_path, device)
    if protection == "policy":
        entry = runtime.config.devices["sw"]
        runtime.config.devices["sw"] = replace(entry, audit_policy={"protected_ports": ["3"]})
    result = exos_poe.preview(runtime, "sw", endpoint_request("poe-cycle"), action="poe-cycle")
    assert result["reason_codes"] == ["port_protected" if protection == "policy" else "port_lag_member"], result
    assert not device.applied_blocks


@pytest.mark.parametrize("same_chassis", [True, False])
def test_x435_switch_waits_for_the_approved_chassis_after_power_returns(tmp_path, monkeypatch, same_chassis):
    device = X435PoweredSwitch()
    runtime = poe_runtime(tmp_path, device)
    request = endpoint_request("poe-cycle")
    approved = exos_poe.preview(runtime, "sw", request, action="poe-cycle")
    assert approved["result"] == "ready", approved
    answer = device.answer
    mac = HP_NEIGHBOR[0] if same_chassis else "00:00:5E:00:53:38"
    restore = []

    def read(command):
        text = answer(command)
        query = "show lldp port 3 neighbors detailed"
        if len(device.applied_blocks) == 2:
            if not restore:
                restore.append(device.uptime)
            if device.uptime < restore[0] + 95 and command == "show lldp neighbors":
                return "".join(line for line in text.splitlines(keepends=True) if HP_NEIGHBOR[0] not in line)
            if command in (query, "show lldp neighbors"):
                return text.replace(HP_NEIGHBOR[0], mac)
        return text

    monkeypatch.setattr(device, "answer", read)
    result = exos_poe.apply(runtime, "sw", request, action="poe-cycle", expected_plan_sha256=approved["plan_sha256"])
    assert result["result"] == ("confirmed" if same_chassis else "unknown"), result
    assert device.applied_blocks == [["disable inline-power ports 3"], ["enable inline-power ports 3"]]
    assert device.uptime >= restore[0] + 95
    if same_chassis:
        assert result["cycle"]["down"]["state"] == "disabled"
        assert result["cycle"]["after"]["state"] == "delivering"
        assert result["cycle"]["after"]["neighbor_chassis"] == [HP_NEIGHBOR[0]]


@pytest.mark.parametrize("action,target", [("poe-cycle", "inline-power ports 3"), ("port-bounce", "ports 3")])
def test_tagged_ap_with_endpoint_impact_is_ready(tmp_path, action, target):
    device = Port3Switch(topology=TAGGED_VLANS)
    result = preview_port3(tmp_path, device, action)
    assert result["result"] == "ready", result
    assert result["endpoint_impact"] == "3"
    assert result["cycle_commands"] == [f"disable {target}", f"enable {target}"]
    assert result["cycle_state"]["link"] == "up"
    assert result["port_impact"]["tagged_vlans"] == "GUEST, IOT"
    assert result["port_impact"]["lldp"] == "3"
    assert result["port_impact"]["neighbors"] == [identity("lldp", AP_NEIGHBOR[0], "host06", "bridge", "wlan ap")]


@pytest.mark.parametrize(("before", "after"), [
    (AP_NEIGHBOR[0], "00:00:5E:00:53:24"),
    ('Enabled Capabilities: "Bridge, WLAN AP"', 'Enabled Capabilities: "WLAN AP"'),
    ('System Name: "host06"', 'System Name: "host08"'),
], ids=["chassis", "capabilities", "system-name"])
def test_apply_rejects_changed_endpoint_identity(tmp_path, before, after):
    device = Port3Switch(topology=TAGGED_VLANS)
    runtime = poe_runtime(tmp_path, device)
    action = exos_poe.BOUNCE
    request = endpoint_request(action)
    approved = exos_poe.preview(runtime, "sw", request, action=action)
    assert approved["result"] == "ready", approved

    device.detail = AP.replace(before, after)
    device.lldp_text = device.lldp_text.replace(before, after)
    with pytest.raises(Rejected) as rejection:
        exos_poe.apply(runtime, "sw", request, action=action, expected_plan_sha256=approved["plan_sha256"])
    assert rejection.value.reason_codes == ["plan_changed"]
    assert not device.applied_blocks and device.saves == 0 and not runtime.store.records()
    refreshed = exos_poe.preview(runtime, "sw", request, action=action)
    assert refreshed["result"] == "ready" and refreshed["plan_sha256"] != approved["plan_sha256"], refreshed


def test_apply_with_unchanged_endpoint_stores_the_approved_identity(tmp_path):
    device = Port3Switch(topology=TAGGED_VLANS)
    runtime = poe_runtime(tmp_path, device)
    action = exos_poe.BOUNCE
    request = endpoint_request(action)
    approved = exos_poe.preview(runtime, "sw", request, action=action)
    result = exos_poe.apply(runtime, "sw", request, action=action, expected_plan_sha256=approved["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert result["plan"]["port_impact"]["neighbors"] == approved["port_impact"]["neighbors"]
    assert device.applied_blocks == [["disable ports 3"], ["enable ports 3"]]


@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_tagged_ap_requires_endpoint_impact(tmp_path, action):
    # Port-scoped output can start directly with the LLDP Port header.
    device = Port3Switch(detail=AP.split("\n", 1)[1], topology=TAGGED_VLANS)
    result = preview_port3(tmp_path, device, action, impact=None)
    assert result["result"] == "rejected" and result["reason_codes"] == ["endpoint_impact_required"], result


@pytest.mark.parametrize("tagged", [False, True], ids=["untagged-neighbor", "tagged-without-neighbor"])
def test_link_down_bounce_requires_impact_from_lldp_or_tagging(tmp_path, tagged):
    device = Port3Switch(topology=TAGGED_VLANS if tagged else "", link="R",
                         neighbors=() if tagged else (AP_NEIGHBOR,))
    device.fdb_text = "\n".join(device.fdb_text.splitlines()[:2] + ["Total: 0"]) + "\n"
    result = preview_port3(tmp_path / "without-impact", device, "port-bounce", impact=None)
    assert result["result"] == "rejected" and result["reason_codes"] == ["endpoint_impact_required"], result

    result = preview_port3(tmp_path / "with-impact", device, "port-bounce")
    if tagged:
        assert result["result"] == "rejected" and result["reason_codes"] == ["port_uplink"], result
    else:
        assert result["result"] == "ready", result
        assert result["cycle_state"] == {"link": "down", "lldp": "True", "learned_macs": "False"}
        assert result["port_impact"]["tagged_vlans"] == ""
        assert result["port_impact"]["neighbors"] == [identity("lldp", AP_NEIGHBOR[0], "host06", "bridge", "wlan ap")]


def test_lldp_med_does_not_confirm_an_endpoint(tmp_path):
    med = ('    - MED Capabilities: "MED Capabilities, Network Policy, Inventory"\n'
           '      MED Device Type : Endpoint Class III (3)\n')
    base = '    - System Capabilities : "Bridge, WLAN AP, Router"\n' + ENABLED_AP
    # Also refuse an enabled capability line placed under a MED TLV.
    for label, tlv in [("misplaced", med + ENABLED_AP), ("med-only", med)]:
        device = Port3Switch(detail=AP.replace(base, tlv))
        result = preview_port3(tmp_path / label, device, "port-bounce")
        assert result["result"] == "rejected" and result["reason_codes"] == ["port_lldp_neighbor"], result


@pytest.mark.parametrize("port", ["1:3", "3"], ids=["stack", "standalone"])
@pytest.mark.parametrize("via_summary", [False, True], ids=["configuration", "summary"])
def test_bounce_uses_exact_port_row(tmp_path, monkeypatch, port, via_summary):
    longer_port = port + "0"
    device = Port3Switch(port=port)
    device.port_numbers.append(longer_port)
    cfg = fixture("x440__33-7-p-cfg-missing-row.out").splitlines()
    cfg_row = next(line for line in fixture("x440__20-p-cfg-pre.out").splitlines() if line.startswith("10 "))
    summary = fixture("x440__33-7-p-summary-no-display.out").splitlines()
    summary_row = summary.pop(4)
    configuration_query = f"show ports {port} configuration no-refresh"
    summary_query = f"show ports {port} no-refresh"
    answer = device.answer
    reads = []
    include_target = True

    def rows(template, width):
        original = template[width:].rstrip()
        decoy = (original.replace("E     R", "D     R") if via_summary
                 else original.replace("E       R", "D       R"))
        return [f"{longer_port:<{width}}{decoy}", *([f"{port:<{width}}{original}"] if include_target else [])]

    def query(command):
        if command == configuration_query:
            reads.append(command)
            return "\n".join(cfg if via_summary else cfg[:2] + rows(cfg_row, 8) + cfg[2:])
        if command == summary_query:
            reads.append(command)
            return "\n".join(summary[:4] + rows(summary_row, 8) + summary[4:]) if via_summary else ""
        return answer(command)

    monkeypatch.setattr(device, "answer", query)
    result = preview_port3(tmp_path / "present", device, "port-bounce", impact=port)
    assert result["result"] == "ready", result
    assert result["cycle_state"]["link"] == "down"
    assert result["port_impact"]["neighbors"] == [identity("lldp", AP_NEIGHBOR[0], "host06", "bridge", "wlan ap")]
    assert reads == ([configuration_query, summary_query] if via_summary else [configuration_query])

    include_target = False
    result = preview_port3(tmp_path / "absent", device, "port-bounce", impact=port)
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_usage_unreadable"], result


@pytest.mark.parametrize("enabled", ["Bridge, Telephone", "Station"])
def test_other_lldp_endpoints_are_allowed(tmp_path, enabled):
    detail = AP.replace('"Bridge, WLAN AP, Router"', f'"{enabled}"').replace(
        ENABLED_AP, f'      Enabled Capabilities: "{enabled}"\n')
    result = preview_port3(tmp_path, Port3Switch(detail=detail, topology=TAGGED_VLANS), "port-bounce")
    assert result["result"] == "ready", result


def test_tagged_router_neighbor_is_refused(tmp_path):
    device = Port3Switch(detail=fixture("x440__lldp-detail-bridge-router.out"),
                         neighbors=(("00:00:5E:00:53:02", "Ethernet2", "host04"),), topology=TAGGED_VLANS)
    result = preview_port3(tmp_path, device, "poe-cycle")
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_lldp_neighbor"], result


@pytest.mark.parametrize("enabled_line", [
    "",
    '      Enabled Capabilities: "Bridge, WLAN AP\n',
    '      Enabled Capabilities: "Bridge, WLAN AP, Unknown role"\n',
    '      Enabled Capabilities: "Bridge, WLAN AP, Router"\n',
], ids=["missing", "truncated", "unknown", "router"])
def test_lldp_capabilities_must_confirm_an_endpoint(tmp_path, enabled_line):
    device = Port3Switch(detail=AP.replace(ENABLED_AP, enabled_line), topology=TAGGED_VLANS)
    result = preview_port3(tmp_path, device, "poe-cycle")
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_lldp_neighbor"], result


def test_tagged_port_without_neighbors_is_an_uplink(tmp_path):
    device = Port3Switch(detail="", neighbors=(), topology=TAGGED_VLANS)
    result = preview_port3(tmp_path, device, "poe-cycle")
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_uplink"], result


@pytest.mark.parametrize("complete", [True, False], ids=["two-endpoints", "missing-neighbor-block"])
def test_tagged_port_requires_exactly_one_confirmed_endpoint(tmp_path, complete):
    other = ("00:00:5E:00:53:24", "00:00:5E:00:53:24", "host08")
    detail = AP.replace("detected 1 neighbor", "detected 2 neighbors")
    if complete:
        block = AP[AP.index("  Neighbor:"):]
        detail += block.replace(AP_NEIGHBOR[0], other[0]).replace(AP_NEIGHBOR[2], other[2])
    device = Port3Switch(detail=detail, neighbors=(AP_NEIGHBOR, other), topology=TAGGED_VLANS)
    result = preview_port3(tmp_path, device, "poe-cycle")
    expected = "port_uplink" if complete else "port_lldp_neighbor"
    assert result["result"] == "rejected" and result["reason_codes"] == [expected], result


@pytest.mark.parametrize("configuration,code", [
    ("enable sharing 3 grouping 3-4 algorithm address-based L2", "port_lag_member"),
    ('create mlag peer "peer-switch"', "port_uplink"),
], ids=["lag-member", "mlag-peer-path"])
def test_tagged_ap_does_not_override_aggregation_protection(tmp_path, configuration, code):
    device = Port3Switch(topology=f"{TAGGED_VLANS}\n{configuration}\n#")
    result = preview_port3(tmp_path, device, "poe-cycle")
    assert result["result"] == "rejected" and result["reason_codes"] == [code], result


@pytest.mark.parametrize("scenario", [
    "root", "partial-stp", "gateway", "ssh", "missing-arp", "missing-source-arp", "missing-gateway-fdb",
    "truncated-fdb",
])
def test_x435_does_not_check_root_gateway_or_source_fdb(tmp_path, monkeypatch, scenario):
    # These answers were refused by the removed downstream-switch path check (port_stp_*, port_upstream_path*).
    device = X435PoweredSwitch()
    check = device.check_query

    def reply(command):
        text = check(command)
        if command == "show stpd":
            if scenario == "root":
                return text.replace(" 1 0", " 3 0")
            if scenario == "partial-stp":
                return text.split("Total number")[0]
        if command == "show fdb":
            if scenario in ("gateway", "ssh"):
                return full_fdb(MANAGEMENT_FDB, DOWNSTREAM_FDB)
            if scenario == "missing-gateway-fdb":
                return full_fdb(DOWNSTREAM_FDB)
            if scenario == "truncated-fdb":
                return text.replace("Total: 1", "Total: 2")
        if scenario == "gateway" and command == "show iparp 192.0.2.1 vr VR-Default":
            return text.replace("00:00:5e:00:53:01", "00:00:5e:00:53:50")
        if scenario == "ssh" and command == f"show iparp {X435_CLIENT} vr VR-Default":
            return text.replace("00:00:5e:00:53:01", "00:00:5e:00:53:50")
        if scenario == "missing-arp" and command == "show iparp 192.0.2.1 vr VR-Default":
            return text.split("Dynamic Entries")[0]
        if scenario == "missing-source-arp" and command == f"show iparp {X435_CLIENT} vr VR-Default":
            return text.replace(next(line for line in text.splitlines() if X435_CLIENT in line), "")
        return text

    monkeypatch.setattr(device, "check_query", reply)
    result = preview_port3(tmp_path, device, "poe-cycle")
    assert not REMOVED_PATH_CODES.intersection(result.get("reason_codes", [])), result
    if scenario in ("root", "partial-stp", "gateway", "missing-arp", "missing-gateway-fdb"):
        assert result["result"] == "ready", result


def test_x435_preview_refuses_timed_out_lldp_detail(tmp_path, monkeypatch):
    device = X435PoweredSwitch()
    answer = device.answer

    def reply(command):
        if command == "show lldp port 3 neighbors detailed":
            raise TimeoutError
        return answer(command)

    monkeypatch.setattr(device, "answer", reply)
    result = preview_port3(tmp_path, device, "poe-cycle")
    assert result["reason_codes"] == ["port_lldp_neighbor"], result


@pytest.mark.parametrize("stage", ["preview", "apply"])
def test_x435_specific_ssh_next_hop_is_left_to_the_management_path_check(tmp_path, monkeypatch, stage):
    # Only the SSH management path check older than the downstream switch support can refuse this next hop.
    device = X435PoweredSwitch()
    runtime = poe_runtime(tmp_path, device)
    request = endpoint_request("port-bounce")
    approved = exos_poe.preview(runtime, "sw", request, action="port-bounce")
    assert approved["result"] == "ready", approved
    check = device.check_query

    def reply(command):
        text = check(command)
        if command == "show iproute vr VR-Default":
            return text.replace("Origin(Ori):", f"#s {X435_CLIENT}/32 192.0.2.8 1 UG-----u---f- Default 1d:0h:0m:0s\n\nOrigin(Ori):").replace(
                "Total number of routes = 2", "Total number of routes = 3")
        if command == "show iparp 192.0.2.8 vr VR-Default":
            return check(f"show iparp {X435_CLIENT} vr VR-Default").replace(X435_CLIENT, "192.0.2.8").replace(
                "00:00:5e:00:53:01", "00:00:5e:00:53:50").replace("Default          1  1", "Default          1  3")
        if command == "show fdb":
            return full_fdb(MANAGEMENT_FDB, DOWNSTREAM_FDB)
        return text

    monkeypatch.setattr(device, "check_query", reply)
    if stage == "preview":
        result = exos_poe.preview(runtime, "sw", request, action="port-bounce")
        assert not REMOVED_PATH_CODES.intersection(result.get("reason_codes", [])), result
    else:
        try:
            result = exos_poe.apply(runtime, "sw", request, action="port-bounce",
                                    expected_plan_sha256=approved["plan_sha256"])
        except Rejected as exc:
            assert not REMOVED_PATH_CODES.intersection(exc.reason_codes), exc.reason_codes


@pytest.mark.parametrize("neighbor", ["switch", "endpoint"])
@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_missing_endpoint_impact_is_refused_before_the_management_path_check(tmp_path, monkeypatch, neighbor, action):
    """legatus-20 finding 4: without consent the refusal is endpoint_impact_required, also when the management path
    check would refuse; with consent the management path check still refuses (port_management_interface)."""
    for impact, expected in ((None, "endpoint_impact_required"), ("3", "port_management_interface")):
        device = x435_with(neighbor)
        check = device.check_query
        commands = []

        def replay(command):
            commands.append(command)
            if command == "show virtual-router":
                return check(command).split("Total VRs")[0]  # an unverified VR inventory fails the path check
            return check(command)

        monkeypatch.setattr(device, "check_query", replay)
        result = preview_port3(tmp_path / str(impact), device, action, impact=impact)
        assert result["result"] == "rejected" and result["reason_codes"] == [expected], result
        assert ("show virtual-router" in commands) is (impact is not None)
        if impact is None and neighbor == "switch":
            assert "Port 3 has a downstream switch" in " ".join(result["reasons"])


def test_vlan_list_counts_only_complete_rows():
    """legatus-20 finding 4: a row with only spaces after the VID is incomplete, so the list proves no absence."""
    from netops_admin import plugin_host
    exos = plugin_host.xt_layer("plan.exos")

    head = "Name            VID  Protocol Addr       Flags                         Proto  Ports  Virtual\n"
    row = "Default         1    ------------------------------------------   ANY    1 /12  VR-Default\n"
    complete = head + row + "DATA            20   ------------------------------------------   ANY    0 /1   VR-Default\n"
    assert exos.vlan_absent_from_list(complete + "Total number of VLAN(s) : 2\n", "Mgmt")
    for cut in ("DATA            20  \n", "DATA            20   ---------   ANY\n", "DATA  20  ANY    0 /1\n"):
        assert not exos.vlan_absent_from_list(head + row + cut + "Total number of VLAN(s) : 2\n", "Mgmt"), cut
    measured = fixture("x435__show-vlan.out")
    assert exos.vlan_absent_from_list(measured, "Mgmt") and not exos.vlan_absent_from_list(measured, "Default")


def test_vlan_list_with_crlf_line_ends_is_read_like_lf():
    """legatus-21 finding 6: an answer with CRLF line ends proves the same as with LF ends (VLAN_LIST_ROW and the
    Default row of the VR-Mgmt check accept a carriage return before the end of the line)."""
    from netops_admin import plugin_host
    exos = plugin_host.xt_layer("plan.exos")

    for name, measured in (("x435__show-vlan.out", fixture("x435__show-vlan.out")),
                           ("x440__show-vlan.out", (Path(__file__).parent / "fixtures/exos_switch_rest/x440__show-vlan.out")
                            .read_text())):
        crlf = measured.replace("\n", "\r\n")
        assert "\r\n" in crlf
        assert len(exos.VLAN_LIST_ROW.findall(crlf)) == len(exos.VLAN_LIST_ROW.findall(measured)) > 0
        for key in ("Mgmt", "Default", "absent-vlan"):
            assert exos.vlan_absent_from_list(crlf, key) == exos.vlan_absent_from_list(measured, key), (name, key)
    head = "Name            VID  Protocol Addr       Flags                         Proto  Ports  Virtual\r\n"
    row = "Default         1    ------------------------------------------   ANY    1 /12  VR-Default\r\n"
    for cut in ("DATA            20  \r\n", "DATA            20   ---------   ANY\r\n", "DATA  20  ANY    0 /1\r\n"):
        assert not exos.vlan_absent_from_list(head + row + cut + "Total number of VLAN(s) : 2\r\n", "Mgmt"), cut


class CrlfVlanX435(X435PoweredSwitch):
    def __init__(self):
        super().__init__()
        self.vlan_reads = 0

    def check_query_status(self, command):
        status, text = super().check_query_status(command)
        if command == "show vlan":
            self.vlan_reads += 1
            text = text.replace("\r\n", "\n").replace("\n", "\r\n")
        return status, text


def test_x435_vr_mgmt_check_reads_a_crlf_vlan_list(tmp_path):
    """The X435 has no VR-Mgmt: the VLAN inventory must prove that Mgmt is absent, also with CRLF line ends."""
    device = CrlfVlanX435()
    result = preview_port3(tmp_path, device, "poe-cycle")
    assert result["result"] == "ready", result
    assert device.vlan_reads >= 1
