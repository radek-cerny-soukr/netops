"""Regressions of the 1.0.18 live tests of Admin, wave 3 (X440-G2 dual-stack, X435 ports, 5320/4220 syslog,
2026-12-06), and the small fixes found beside them.

Each test drives the real plan and the ExtremeXOS execution adapter over a fake transport whose answers are the
anonymised outputs of the existing fixtures, changed only in the lines that the live tests measured (each test names
the measured line or the fixture it comes from).
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_execute_exos import make_runtime, request, steps
from fake_exos_maintenance import saved_xml
from test_exos_live_defects_1018 import SilentDifferenceBoot, SwitchEngineVrExos, confirmed, returned
from test_exos_aaa import SCENARIOS as AAA_SCENARIOS, VAULT, AaaExos, change as aaa_change
from test_exos_aaa import approved as aaa_approved_pair, make_runtime as aaa_runtime
from test_exos_maintenance import make_runtime as maintenance_runtime
from test_exos_switch_dhcp import SCENARIOS as SERVICE_SCENARIOS
from test_exos_switch_dhcp import ServiceExos
from test_exos_switch_engine import BUILD, MODELS, SavedSwitchEngine, bounce
from test_exos_switch_aggregation import ElrpLinks, Links, PeerLinks, SharingLinks
from test_exos_switch_ip_routing import FIRMWARE as G45_FIRMWARE, G45Exos, runtime_for
from test_exos_switch_rest import G43Exos
from fake_exos import FakeExos
from test_exos_switch_port_controls import ControlExos
from test_exos_switch_vlan_admin import args, preview_apply, setup, undo
from test_mcp_server import call

from netops import worker
from netops_admin import access, execute, mcp_server, plugin_host
from netops_core import api, registry
from netops_core import hostkey
from netops_admin.errors import Rejected
from netops_admin.profiles import firmware_support, load_profiles

backup_exos = registry.layer(api.Family.EXTREME, "adapter.backup_exos")
exos_restore = plugin_host.xt_layer("adapter.exos_restore")

exec_exos = plugin_host.xt_layer("adapter.exec_exos")

exos = plugin_host.xt_layer("plan.exos")
exos_vlan_vr = plugin_host.xt_layer("plan.exos_vlan_vr")

FIXTURES = Path(__file__).parent / "fixtures" / "exos_live_1018"


# --- X440-G2 writes configure ospfv3 vlan <vlan> priority 0 with IPv6 forwarding --------------------------------

def measured_edge_lines() -> dict:
    """module -> line template of the OSPF Edge priority lines that the X440-G2 wrote by itself for the dual-stack
    VLAN of the live test (fixture x440g2-33.7.1.6__vlan-l3-dual-stack-edge.txt)."""
    module, found = None, {}
    for line in (FIXTURES / "x440g2-33.7.1.6__vlan-l3-dual-stack-edge.txt").read_text().splitlines():
        if line.startswith("# Module "):
            module = line.split()[2]
        elif line.startswith("configure "):
            found[module] = line.replace("netops-tl3", "%s")
    return found


EDGE_LINES = measured_edge_lines()
OSPF_LINE, OSPFV3_LINE = EDGE_LINES["ospf"], EDGE_LINES["ospfv3"]


class DualStackEdgeExos(G45Exos):
    """Switch Engine with the OSPF Edge license as measured on X440-G2 33.7.1.6-patch1-11: module ospf holds the
    priority line of each VLAN with IPv4 forwarding and module ospfv3 that of each VLAN with IPv6 forwarding
    (rule4/rule6: forwarding state -> line present; the measured rule is the forwarding state itself)."""

    def __init__(self, rule4=lambda fwd: fwd, rule6=lambda fwd: fwd):
        super().__init__()
        self.rule4, self.rule6 = rule4, rule6

    def snapshot(self):
        text = super().snapshot()
        names = [name for name in self.l3 if name in self.vlans]
        ospf = "".join(OSPF_LINE % name + "\n" for name in names if self.rule4(self.l3[name]["fwd"]))
        ospfv3 = "".join(OSPFV3_LINE % name + "\n" for name in names if self.rule6(self.l3[name]["fwd6"]))
        return text.replace("#\n# Module upm configuration.",
                            "#\n# Module ospf configuration.\n#\n" + ospf + "#\n# Module ospfv3 configuration.\n#\n"
                            + ospfv3 + "#\n# Module upm configuration.")


# the L3 attributes of the live request (X440-E vlan-l3-create); the fake transport of switch IP routing has no
# port membership, so the untagged port of the live request is left out
DUAL_STACK = {"tag": 3987, "ipaddress": "198.51.100.1/29", "ipforwarding": "enabled",
              "ipv6-address": "2001:db8:3987::1/64", "ipforwarding-ipv6": "enabled"}


def routed_vlan(device, fwd=True, fwd6=True):
    device.vlans["netops-tl3"] = {"tag": "3987"}
    device.l3["netops-tl3"] = {"ipv4": "198.51.100.1/29", "fwd": fwd, "ipv6": ["2001:db8:3987::1/64"], "fwd6": fwd6}


def test_dual_stack_vlan_create_is_confirmed_beside_both_edge_priority_lines(tmp_path):
    # the request of the live test (X440-E vlan-l3-create): reverted with prediction mismatch before the fix
    device = DualStackEdgeExos()
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="create", changes=DUAL_STACK))
    assert preview["commands"] == [
        "create vlan netops-tl3 tag 3987", "configure vlan netops-tl3 ipaddress 198.51.100.1/29",
        "enable ipforwarding vlan netops-tl3", "configure vlan netops-tl3 ipaddress 2001:db8:3987::1/64",
        "enable ipforwarding ipv6 vlan netops-tl3"]
    snapshot = device.snapshot()
    assert OSPF_LINE % "netops-tl3" in snapshot and OSPFV3_LINE % "netops-tl3" in snapshot
    returned(runtime, record)
    assert device.snapshot() == baseline and "priority 0" not in device.snapshot()
    assert not device.profiles and not device.timers


def test_dual_stack_vlan_with_both_edge_priority_lines_is_deleted_and_returned(tmp_path):
    device = DualStackEdgeExos()
    routed_vlan(device)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    assert OSPFV3_LINE % "netops-tl3" in baseline
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="delete", changes={}))
    assert "netops-tl3" not in device.vlans and "priority 0" not in device.snapshot()
    returned(runtime, record)
    assert device.snapshot() == baseline


@pytest.mark.parametrize("forwarding", ["enabled", "disabled"])
def test_ipv6_forwarding_change_is_confirmed_beside_the_ospfv3_edge_priority_line(tmp_path, forwarding):
    # enable ipforwarding ipv6 vlan writes the ospfv3 line, disable removes it; undo returns either
    device = DualStackEdgeExos()
    routed_vlan(device, fwd6=forwarding == "disabled")
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="update",
                                                  changes={"ipforwarding-ipv6": forwarding}))
    assert (OSPFV3_LINE % "netops-tl3" in device.snapshot()) is (forwarding == "enabled")
    assert OSPF_LINE % "netops-tl3" in device.snapshot()
    returned(runtime, record)
    assert device.snapshot() == baseline


@pytest.mark.parametrize("forwarding", ["enabled", "disabled"], ids=["enable-line-disappears", "disable-line-appears"])
def test_ipv6_forwarding_change_that_moves_the_ospfv3_line_the_other_way_is_not_confirmed(tmp_path, forwarding):
    device = DualStackEdgeExos(rule6=lambda fwd: not fwd)
    routed_vlan(device, fwd6=forwarding == "disabled")
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    change_request = request(table="vlan", key="netops-tl3", op="update", changes={"ipforwarding-ipv6": forwarding})
    preview = execute.preview(runtime, "sw", change_request)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "sw", change_request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", (record["result"], record.get("reason"), steps(record))
    assert "configuration outside the planned object changed" in json.dumps(record)
    assert device.snapshot() == baseline


def test_ipv4_forwarding_change_that_moves_the_ospfv3_line_is_not_confirmed(tmp_path):
    # an IPv4 routing change explains only the ospf line: an ospfv3 line that disappears with it is a mismatch
    device = DualStackEdgeExos(rule6=lambda fwd: False)
    routed_vlan(device, fwd=False)
    device.rule6 = lambda fwd, device=device: fwd and not device.l3["netops-tl3"]["fwd"]
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    assert OSPFV3_LINE % "netops-tl3" in baseline
    change_request = request(table="vlan", key="netops-tl3", op="update", changes={"ipforwarding": "enabled"})
    preview = execute.preview(runtime, "sw", change_request)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "sw", change_request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", (record["result"], record.get("reason"), steps(record))
    assert "configuration outside the planned object changed" in json.dumps(record)
    assert device.snapshot() == baseline


# --- dual-stack VLAN without the OSPF Edge license, and with the untagged port of the live request ---------------

# the live request X440-E vlan-l3-create (preview commands of the live test, VLAN name anonymised)
LIVE_DUAL_STACK_COMMANDS = [
    "create vlan netops-tl3 tag 3987", "configure vlan netops-tl3 ipaddress 198.51.100.1/29",
    "enable ipforwarding vlan netops-tl3", "configure vlan netops-tl3 ipaddress 2001:db8:3987::1/64",
    "enable ipforwarding ipv6 vlan netops-tl3", "configure vlan netops-tl3 add ports 8 untagged"]
NO_LICENSE = {"rule4": lambda fwd: False, "rule6": lambda fwd: False}


class DualStackPortsExos(DualStackEdgeExos, G43Exos):
    """DualStackEdgeExos (VLAN IP attributes and the OSPF Edge lines by rule4/rule6; no license: never a line) with
    the port membership of G43Exos (an untagged port moves from Default, measured)."""

    def __init__(self, rule4=lambda fwd: fwd, rule6=lambda fwd: fwd):
        FakeExos.__init__(self, vr_profile="vm")
        # the state of G45Exos and G43Exos (their constructors each remove the VLAN DATA of FakeExos)
        self.firmware = G45_FIRMWARE
        self.vlans.pop("DATA")
        self.vlans["switch-ip-multicast"] = {"tag": "3945", "description": "switch-ip-routing test"}
        self.l3, self.routes, self.vrrp, self.dynamic = {}, {}, {}, {}
        self.ignore, self.client, self.truncate_check = None, "192.0.2.9", False
        self.native = {str(port): "Default" for port in range(1, 17)}
        self.tagged = {str(port): set() for port in range(1, 17)}
        self.rule4, self.rule6 = rule4, rule6

    def _show_vlan(self, name):
        text = super()._show_vlan(name)
        untagged = [port for port, vlan in self.native.items() if vlan == name]
        tagged = [port for port, names in self.tagged.items() if name in names]
        block = "    Ports:   %d. \t  (Number of active ports=0)\n" % (len(untagged) + len(tagged))
        block += "       Untag:      %s\n" % ",     ".join(sorted(untagged, key=int)) if untagged else ""
        block += "       Tag:        %s\n" % ",     ".join(sorted(tagged, key=int)) if tagged else ""
        return text.replace("    Ports:   0. \t  (Number of active ports=0)\n", block)


def test_dual_stack_vlan_without_the_ospf_edge_license_is_created_and_returned(tmp_path):
    # a switch without the OSPF Edge license writes neither the ospf nor the ospfv3 line
    device = DualStackEdgeExos(**NO_LICENSE)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="create", changes=DUAL_STACK))
    assert preview["commands"] == LIVE_DUAL_STACK_COMMANDS[:5]
    assert device.l3["netops-tl3"]["fwd"] and device.l3["netops-tl3"]["fwd6"]
    assert "priority 0" not in device.snapshot()
    returned(runtime, record)
    assert device.snapshot() == baseline


def test_dual_stack_vlan_without_the_ospf_edge_license_is_deleted_and_returned(tmp_path):
    device = DualStackEdgeExos(**NO_LICENSE)
    routed_vlan(device)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    assert "priority 0" not in baseline and "enable ipforwarding ipv6 vlan netops-tl3" in baseline
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="delete", changes={}))
    assert "netops-tl3" not in device.vlans
    returned(runtime, record)
    assert device.snapshot() == baseline


@pytest.mark.parametrize("forwarding", ["enabled", "disabled"])
def test_ipv6_forwarding_change_without_the_ospf_edge_license_is_confirmed(tmp_path, forwarding):
    device = DualStackEdgeExos(**NO_LICENSE)
    routed_vlan(device, fwd6=forwarding == "disabled")
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="update",
                                                  changes={"ipforwarding-ipv6": forwarding}))
    assert device.l3["netops-tl3"]["fwd6"] is (forwarding == "enabled") and "priority 0" not in device.snapshot()
    returned(runtime, record)
    assert device.snapshot() == baseline


@pytest.mark.parametrize("license", ["ospf-edge", "no-license"])
def test_the_live_dual_stack_request_with_its_untagged_port_is_created_and_returned(tmp_path, license):
    # the whole live request X440-E vlan-l3-create: dual stack and port 8 untagged (moved from Default)
    device = DualStackPortsExos(**({} if license == "ospf-edge" else NO_LICENSE))
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    assert device.native["8"] == "Default"
    preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="create",
                                                 changes=dict(DUAL_STACK, **{"untagged-ports": ["8"]})))
    assert preview["commands"] == LIVE_DUAL_STACK_COMMANDS
    snapshot = device.snapshot()
    assert device.native["8"] == "netops-tl3" and "configure vlan netops-tl3 add ports 8 untagged" in snapshot
    assert (OSPF_LINE % "netops-tl3" in snapshot) is (OSPFV3_LINE % "netops-tl3" in snapshot) is (
        license == "ospf-edge")
    returned(runtime, record)
    assert device.native["8"] == "Default" and device.snapshot() == baseline


# --- create virtual-router by the measured help of the model -----------------------------------------------------

def measured_vr_help(model) -> dict:
    """The fixture of the read-only help session: System Type and the options listed by create virtual-router NAME ?
    and create vr NAME ? (fixtures 4220-/5320-33.7.1.6__create-virtual-router-help.txt)."""
    text = (FIXTURES / ("%s-33.7.1.6__create-virtual-router-help.txt" % model)).read_text()
    found, current = {"refusal": None}, None
    for line in text.splitlines():
        if line.startswith("System Type:"):
            found["system_type"] = line
        elif line.startswith("# SW # "):
            current = found.setdefault(" ".join(line.split()[3:5]), [])
        elif line.startswith("  ") and current is not None:
            current.append(line.split()[0])
        elif line.startswith("%%"):
            found["refusal"] = line
    return found


class HelpVrExos(SwitchEngineVrExos):
    """A Switch Engine whose show switch names the measured System Type and which accepts create virtual-router only
    with the options its measured help lists (<cr>: without an option); another form is refused (5320: the measured
    Invalid input). saved: the form of the line the switch saves for a VR without an option (not measured)."""

    def __init__(self, model, saved='create vr "%s"'):
        super().__init__("--------U46")
        self.help = measured_vr_help(model)
        self.saved, self.refused = saved, []
        self.created = {}

    def answer(self, command):
        text = super().answer(command)
        return text + self.help["system_type"] + "\n" if command == "show switch" else text

    def _control(self, words, command):
        if words[:2] == ["create", "virtual-router"] and len(words) in (3, 4):
            option = words[3] if len(words) == 4 else "<cr>"
            if option not in self.help["create virtual-router"]:
                self.refused.append(command)
                return False
            self.vrs.add(words[2])
            self.created[words[2]] = option
            return True
        return super()._control(words, command)

    def snapshot(self):
        text = super().snapshot()
        for name, option in self.created.items():
            if option == "<cr>" and name in self.vrs:
                text = text.replace('create vr "%s" local-only' % name, self.saved % name)
        return text


def test_the_measured_help_names_the_create_option_of_each_model():
    assert measured_vr_help("4220")["create virtual-router"] == ["local-only"]
    assert measured_vr_help("4220")["create vr"] == ["local-only"]
    assert measured_vr_help("5320")["create virtual-router"] == ["<cr>", "type"]
    assert measured_vr_help("5320")["create vr"] == ["<cr>", "type"]
    assert exos_vlan_vr.vr_type("5320-48T-8XE-SwitchEngine") == ""
    for model in ("4220-12P-4X-SwitchEngine", "X440G2-12p-10G4", None):
        assert exos_vlan_vr.vr_type(model) == "local-only"


@pytest.mark.parametrize("saved", ['create vr "%s"', 'create virtual-router "%s"'], ids=["create-vr", "create-virtual-router"])
def test_virtual_router_on_5320_is_created_without_local_only_and_returned(tmp_path, saved):
    # 5320-C: create virtual-router netops-tvr local-only -> Invalid input, reverted after the safeguard
    device = HelpVrExos("5320", saved)
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    preview, record = confirmed(runtime, request(table="virtual-router", key="netops-tvr", op="create", changes={},
                                                 request_id="vr-5320-0002"))
    assert preview["commands"] == ["create virtual-router netops-tvr"]
    assert device.vrs == {"netops-tvr"} and not device.refused
    assert saved % "netops-tvr" in device.snapshot()
    _undo, result = returned(runtime, record)
    assert device.snapshot() == baseline and not device.vrs and not device.timers


def test_virtual_router_on_5320_is_deleted_and_created_again_without_local_only(tmp_path):
    device = HelpVrExos("5320")
    device.vrs.add("netops-tvr")
    device.created["netops-tvr"] = "<cr>"
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    assert 'create vr "netops-tvr"\n' in baseline
    preview, record = confirmed(runtime, request(table="virtual-router", key="netops-tvr", op="delete", changes={},
                                                 request_id="vr-5320-0003"))
    assert preview["commands"] == ["delete virtual-router netops-tvr"] and not device.vrs
    undo_preview, _result = returned(runtime, record)
    assert undo_preview["commands"] == ["create virtual-router netops-tvr"]
    assert device.snapshot() == baseline and not device.refused


def test_virtual_router_on_4220_keeps_local_only(tmp_path):
    device = HelpVrExos("4220")
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    preview, record = confirmed(runtime, request(table="virtual-router", key="netops-tvr", op="create", changes={},
                                                 request_id="vr-4220-0001"))
    assert preview["commands"] == ["create virtual-router netops-tvr local-only"]
    assert 'create vr "netops-tvr" local-only' in device.snapshot() and not device.refused
    returned(runtime, record)
    assert device.snapshot() == baseline


def test_a_virtual_router_without_local_only_stays_outside_the_profile_where_local_only_is_created(tmp_path):
    # on 4220 (and on a model Admin did not measure) a VR line without local-only is another VR type: not returned
    device = HelpVrExos("4220")
    device.vrs.add("other-vr")
    device.created["other-vr"] = "<cr>"
    runtime = make_runtime(tmp_path, device)
    preview = execute.preview(runtime, "sw", request(table="virtual-router", key="other-vr", op="delete", changes={},
                                                     request_id="vr-4220-0002"))
    assert preview["result"] == "rejected" and "other-vr" in device.vrs, preview


# --- V12 remainder: vr-vlan in a VR created without local-only on 5320 -------------------------------------------------

def measured_5320_vr_vlan() -> dict:
    """The sections of the measured 5320 readback (5320-33.7.1.6__vr-vlan-readback.txt) by heading."""
    sections, heading = {}, None
    for line in (FIXTURES / "5320-33.7.1.6__vr-vlan-readback.txt").read_text().splitlines(keepends=True):
        if line.startswith("# SW # "):
            heading = line[len("# SW # "):].strip()
            sections[heading] = ""
        elif heading is not None:
            sections[heading] += line
    return sections


MEASURED_5320_VR = measured_5320_vr_vlan()


class VrVlanExos(HelpVrExos):
    """HelpVrExos of a model with its VR created beforehand as the switch creates it (5320: create virtual-router
    netops-tvr, saved as the measured line 'create vr "netops-tvr" ' with flags --------U46; 4220: local-only) and the
    measured show vlan of a VLAN in that VR."""

    def __init__(self, model):
        saved = MEASURED_5320_VR["show configuration vlan (VR line after create virtual-router)"].rstrip("\n")
        super().__init__(model, saved.replace("netops-tvr", "%s"))
        assert MEASURED_5320_VR["show virtual-router (user VR row)"].split()[-1] == self.user_flags == "--------U46"
        self.vrs.add("netops-tvr")
        self.created["netops-tvr"] = "<cr>" if model == "5320" else "local-only"

    def check_query_status(self, command):
        name = command.split()[2] if command.startswith("show vlan ") and len(command.split()) == 3 else None
        if name in self.vr_vlans:
            state = self.vr_vlans[name]
            text = MEASURED_5320_VR["show vlan netops-tvv"].replace("netops-tvv", name)
            text = text.replace("netops-tvr", state["vr"]).replace("Tag 3996", "Tag %s" % state.get("tag", "4073"))
            return 0, text
        return super().check_query_status(command)


VLAN_3996 = {"vr": "netops-tvr", "tag": 3996}


@pytest.mark.parametrize("model", ["5320", "4220"])
def test_a_vlan_in_the_vr_of_the_model_is_created_and_returned(tmp_path, model):
    # retest 5320: preview rejected with exos_vlan_vr_scope "The VLAN must be created in an existing user local-only VR"
    device = VrVlanExos(model)
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    saved = 'create vr "netops-tvr" ' if model == "5320" else 'create vr "netops-tvr" local-only'
    assert saved + "\n" in baseline
    preview, record = confirmed(runtime, request(table="vr-vlan", key="netops-tvv", op="create", changes=VLAN_3996,
                                                 request_id="vrv-%s-0001" % model))
    assert preview["commands"] == ["create vlan netops-tvv vr netops-tvr", "configure vlan netops-tvv tag 3996"]
    # the lines the 5320 saved after the same commands (manual fixture of the retest)
    measured = MEASURED_5320_VR["show configuration vlan (VLAN lines after the fixture)"]
    assert measured in device.snapshot() and device.vr_vlans == {"netops-tvv": {"vr": "netops-tvr", "tag": "3996"}}
    undo_preview, _result = returned(runtime, record)
    assert undo_preview["commands"] == ["delete vlan netops-tvv"]
    assert device.snapshot() == baseline and not device.vr_vlans and not device.refused


@pytest.mark.parametrize("model", ["5320", "4220"])
def test_a_vlan_in_the_vr_of_the_model_is_deleted_and_created_again(tmp_path, model):
    device = VrVlanExos(model)
    device.vr_vlans["netops-tvv"] = {"vr": "netops-tvr", "tag": "3996"}
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    preview, record = confirmed(runtime, request(table="vr-vlan", key="netops-tvv", op="delete", changes={},
                                                 request_id="vrv-%s-0002" % model))
    assert preview["commands"] == ["delete vlan netops-tvv"] and not device.vr_vlans
    undo_preview, _result = returned(runtime, record)
    assert undo_preview["commands"] == ["create vlan netops-tvv vr netops-tvr", "configure vlan netops-tvv tag 3996"]
    assert device.snapshot() == baseline


def test_the_measured_vr_line_of_5320_and_the_local_only_line_are_user_vrs_and_others_are_not():
    Snapshot = plugin_host.xt_layer("plan.exos").Snapshot
    head = "#\n# Module vlan configuration.\n#\nconfigure vlan default delete ports all\n"
    vr_5320 = MEASURED_5320_VR["show configuration vlan (VR line after create virtual-router)"]
    for vlan, expected in ((vr_5320, {"netops-tvr"}), ('create vr "netops-tvr" local-only\n', {"netops-tvr"}),
                           ('create vr "netops-tvr" type vpn-vrf\n', set()),
                           (vr_5320 + 'create vr "netops-tvr" local-only\n', set())):
        snapshot = Snapshot(head + vlan, "33.7.1.6")
        assert set(exos_vlan_vr._user_vrs(snapshot)) == expected, vlan


# --- show netlogin port N of 5320 after disable netlogin ports N mac --------------------------------------------

def measured_5320_netlogin_port() -> dict:
    """show netlogin port 48 of the 5320 with network login on the port ('enabled') and right after disable netlogin
    ports 48 mac ('disabled'), fixture 5320-33.7.1.6__netlogin-port-48.txt."""
    sections, state = {}, None
    for line in (FIXTURES / "5320-33.7.1.6__netlogin-port-48.txt").read_text().splitlines(keepends=True):
        if line.startswith("# SW # "):
            state = line[len("# SW # "):].strip()
            sections[state] = ""
        elif state is not None:
            sections[state] += line
    return sections


class NetloginPort5320Exos(AaaExos):
    """AaaExos whose check account reads show netlogin port N as the 5320 printed it: the whole block with
    Authentication mac-based / Port State Enabled when network login is on, and the whole block with Authentication
    Disabled / Port State Administratively Disabled after it was turned off (the port stays a VLAN member); a port
    whose network login was never on prints only the client count (as before the create of 5320-B)."""

    def __init__(self):
        super().__init__()
        self.measured = measured_5320_netlogin_port()
        self.turned_on = set()

    def check_query_status(self, command):
        if command.startswith("show netlogin port "):
            port = command.split()[3]
            if port in self.netlogin_ports:
                self.turned_on.add(port)
            elif port not in self.turned_on:
                return super().check_query_status(command)
            text = self.measured["enabled" if port in self.netlogin_ports else "disabled"]
            return 0, text.replace("Port                          : 48", "Port                          : %s" % port)
        return super().check_query_status(command)


def test_the_5320_answer_of_a_port_with_network_login_turned_off_is_no_network_login():
    exos_netlogin = plugin_host.xt_layer("plan.exos_netlogin")
    measured = measured_5320_netlogin_port()
    assert exos_netlogin.port_state(measured["enabled"], "48") == {}
    # before: {"authentication": "Disabled"}, configuration outside the profile
    assert exos_netlogin.port_state(measured["disabled"], "48") is None
    # another state of the block stays outside the profile
    assert exos_netlogin.port_state(measured["disabled"].replace("Administratively Disabled", "Enabled"), "48") == {
        "authentication": "Disabled"}
    with pytest.raises(Rejected):
        exos_netlogin.port_state(measured["disabled"], "47")


@pytest.mark.parametrize("op", ["undo", "delete"])
def test_netlogin_port_on_5320_is_created_and_returned(tmp_path, op):
    # 5320-B: undo of netlogin-port create -> check_identity_failed, reverted; the port stayed with network login on
    device = NetloginPort5320Exos()
    runtime = aaa_runtime(tmp_path, device)
    glob = aaa_approved(runtime, aaa_change("netlogin-mac", "mac", "create", {"vlan": "e19-nl", "radius": "enabled"}, 71))
    assert glob["result"] == "confirmed", glob
    baseline = device.snapshot()
    port = aaa_approved(runtime, aaa_change("netlogin-port", "5", "create", {}, 72, "5"))
    assert port["result"] == "confirmed" and device.netlogin_ports == {"5"}, port
    if op == "undo":
        undo_preview = execute.preview_undo(runtime, port["change_id"], "return the test change", issue=True)
        assert undo_preview["result"] == "ready", undo_preview
        back = execute.undo(runtime, port["change_id"], "return the test change",
                            expected_plan_sha256=undo_preview["plan_sha256"])
    else:
        back = aaa_approved(runtime, aaa_change("netlogin-port", "5", "delete", {}, 73, "5"))
    assert back["result"] == "confirmed", (steps(back), back.get("reason"))
    assert "check_identity_failed" not in steps(back)
    assert not device.netlogin_ports and device.turned_on == {"5"} and device.snapshot() == baseline
    # the port can be created again (before: "configuration outside the profile: authentication")
    again = execute.preview(runtime, "sw", aaa_change("netlogin-port", "5", "create", {}, 74, "5"))
    assert again["result"] == "ready", again


# --- the longest shared secret of a RADIUS or TACACS+ server ------------------------------------------------------

def measured_secret_lengths() -> list:
    """[(model, length, accepted, answer)] of fixture 4220-5320-33.7.1.6__shared-secret-length.txt."""
    rows = []
    for line in (FIXTURES / "4220-5320-33.7.1.6__shared-secret-length.txt").read_text().splitlines():
        if line.startswith("#"):
            continue
        head = re.fullmatch(r"(4220|5320) (\d+) (accepted|refused)", line)
        if head:
            rows.append([head[1], int(head[2]), head[3] == "accepted", ""])
        else:
            rows[-1][3] += line + "\n"
    return rows


def measured_secret_bounds() -> list:
    """[(model, protocol, length, accepted, answer)] of fixture 4220-5320-33.7.1.6__shared-secret-bounds.txt (lab-4220,
    section A)."""
    rows = []
    for line in (FIXTURES / "4220-5320-33.7.1.6__shared-secret-bounds.txt").read_text().splitlines():
        if line.startswith("#"):
            continue
        head = re.fullmatch(r"(4220|5320) (radius|tacacs) (\d+) (accepted|refused)", line)
        if head:
            rows.append([head[1], head[2], int(head[3]), head[4] == "accepted", ""])
        else:
            rows[-1][4] += line + "\n"
    return rows


# the bound of each profile: the longest secret both models accepted (RADIUS 32, 33 refused on 5320 with "must be less
# than 32 characters", one character off; TACACS+ 64, the longest measured, nothing longer was tried)
SECRET_BOUNDS = {"radius-server": ("radius", 32), "tacacs-server": ("tacacs", 64)}


def test_the_profiles_allow_the_longest_shared_secret_both_switches_accepted():
    profiles = load_profiles()
    measured = measured_secret_bounds()
    for table, (protocol, bound) in SECRET_BOUNDS.items():
        low, high = profiles["exos", table].attributes["shared-secret-ref"].length
        assert (low, high) == (16, bound)
        rows = [row for row in measured if row[1] == protocol]
        for model in ("4220", "5320"):
            assert any(accepted and n == high for m, _p, n, accepted, _a in rows if m == model), (table, model)
            assert all(n > high for m, _p, n, accepted, _a in rows if m == model and not accepted), (table, model)
    # RADIUS: the next length was refused (5320), the refusal names "less than 32" though 32 was accepted
    assert ("5320", "radius", 33, False) in [tuple(row[:4]) for row in measured]
    refusals = {answer for _m, protocol, _n, accepted, answer in measured if not accepted}
    assert all("Error: Invalid secret length, must be less than 32 characters, was " in answer for answer in refusals)
    # the earlier measurement (4220 retest): 64 refused for RADIUS on both models
    earlier = measured_secret_lengths()
    assert {m for m, n, accepted, _a in earlier if n == 64 and not accepted} == {"4220", "5320"}


@pytest.mark.parametrize("scenario,length,result", [
    ("radius", 31, "ready"), ("radius", 32, "ready"), ("radius", 33, "rejected"), ("radius", 64, "rejected"),
    ("tacacs", 32, "ready"), ("tacacs", 64, "ready"), ("tacacs", 65, "rejected")])
def test_a_shared_secret_longer_than_the_switch_accepts_is_refused_in_the_preview(tmp_path, monkeypatch, scenario,
                                                                                    length, result):
    # retest 4220: 64 characters passed the preview of a RADIUS server; the switch refused the line at the apply,
    # which was reverted. lab-4220: RADIUS takes 32 (33 refused on 5320), TACACS+ 64 on both models
    entry = "RADIUS_LAB" if scenario == "radius" else "TACACS_LAB"
    secret = ("Ab1" * 30)[:length]
    monkeypatch.setitem(VAULT, entry, secret)
    device = AaaExos()
    preview = aaa_preview(aaa_runtime(tmp_path, device), scenario, 81)
    assert preview["result"] == result, preview
    if result == "rejected":
        assert preview["reason_codes"] == ["secret_value_unsupported"], preview
        bound = SECRET_BOUNDS[scenario + "-server"][1]
        assert "is not 16 to %d characters" % bound in preview["reasons"][0], preview
        assert secret not in json.dumps(preview)
    assert not device.radius and not device.tacacs and not device.applied_blocks


@pytest.mark.parametrize("length", [32, 33])
def test_radius_preview_preserves_secret_labels_through_the_worker(tmp_path, monkeypatch, length):
    table, key, changes, _impact = AAA_SCENARIOS["radius"]
    value = ("Ab1" * 11)[:length]
    monkeypatch.setitem(VAULT, "RADIUS_LAB", value)
    runtime = aaa_runtime(tmp_path, AaaExos())
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    monkeypatch.setattr(worker, "_role_secrets", lambda directory: (value,))
    arguments = dict(device="sw", table=table, op="create", key=key, changes=changes,
                     reason="test response", user_request="preview RADIUS", request_id="aaa-worker-0001")

    async def preview():
        response = await mcp_server.mcp.call_tool("admin_preview", arguments)
        return await worker._worker_result(response, tmp_path)

    result = asyncio.run(preview())
    structured = result["structuredContent"]
    assert json.loads(result["content"][0]["text"]) == structured
    assert value not in json.dumps(result)
    if length == 32:
        assert structured["result"] == "ready"
        assert any(command.endswith("shared-secret <vault-secret:RADIUS_LAB>") for command in structured["commands"])
    else:
        assert structured["reason_codes"] == ["secret_value_unsupported"]
        [reason] = structured["reasons"]
        assert "shared-secret" in reason and "the value of the vault entry RADIUS_LAB" in reason
        assert "is not 16 to 32 characters" in reason and "REDACTED" not in reason


# --- 5320-B: the undo of a secret object compares only its own module -------------------------------------------------

def created_server(tmp_path, scenario):
    device = AaaExos()
    runtime = aaa_runtime(tmp_path, device)
    baseline = device.snapshot()
    table, key, changes, _impact = AAA_SCENARIOS[scenario]
    record = aaa_approved(runtime, aaa_change(table, key, "create", changes, 91))
    assert record["result"] == "confirmed", record
    return device, runtime, record, baseline


@pytest.mark.parametrize("scenario", ["radius", "tacacs"])
def test_the_undo_of_a_server_survives_an_unrelated_vlan_change(tmp_path, scenario):
    # 5320-B: a manual fixture VLAN between the create and the undo of the RADIUS server made the undo preview
    # secret_object_delete_refused (rest_digest over the whole configuration)
    device, runtime, record, baseline = created_server(tmp_path, scenario)
    device.vlans["netops-tunrel"] = {"tag": "3998"}
    assert 'create vlan "netops-tunrel"' in device.snapshot()
    undo_preview = execute.preview_undo(runtime, record["change_id"], "return the test change", issue=True)
    assert undo_preview["result"] == "ready", undo_preview
    back = execute.undo(runtime, record["change_id"], "return the test change",
                        expected_plan_sha256=undo_preview["plan_sha256"])
    assert back["result"] == "confirmed", (steps(back), back.get("reason"))
    assert not device.radius and not device.tacacs
    del device.vlans["netops-tunrel"]
    assert device.snapshot() == baseline


@pytest.mark.parametrize("change", ["the-server-itself", "its-module"])
@pytest.mark.parametrize("scenario", ["radius", "tacacs"])
def test_the_undo_of_a_server_stays_refused_after_a_change_of_the_server_or_its_module(tmp_path, scenario, change):
    device, runtime, record, _baseline = created_server(tmp_path, scenario)
    if change == "the-server-itself":
        server = device.radius["netlogin-primary"] if scenario == "radius" else device.tacacs["primary"]
        server["server"] = "192.0.2.67"
    else:
        # another server of the aaa module (a secondary one added outside the change)
        other = dict(device.radius.get("netlogin-primary") or device.tacacs["primary"], server="192.0.2.68")
        (device.radius if scenario == "radius" else device.tacacs)[
            "netlogin-secondary" if scenario == "radius" else "secondary"] = other
    try:
        undo_preview = execute.preview_undo(runtime, record["change_id"], "return the test change", issue=True)
    except Rejected as exc:
        undo_preview = {"result": "rejected", "reasons": exc.reasons, "reason_codes": exc.reason_codes}
    assert undo_preview["result"] != "ready", undo_preview
    if change == "its-module":
        assert undo_preview["reason_codes"] == ["secret_object_delete_refused"], undo_preview


# --- an apply with the plan_sha256 of a save preview before redacted-v2 --------------------------------------------

# the preview lines of 1.0.17 (whole line replaced by "[redacted: KIND]", no snapshot_input) for AAA_SAVE_DIFF
EARLIER_AAA_SAVE_LINES = [
    "+ configure radius mgmt-access primary server 192.0.2.138 1812 client-ip 192.0.2.29 vr VR-Mgmt",
    "+ [redacted: radius secret]",
    "+ configure tacacs primary server 192.0.2.139 49 client-ip 192.0.2.29 vr VR-Mgmt",
    "+ [redacted: tacacs secret]",
    "+ [redacted: snmpv3 key]"]


def save_switch(tmp_path, diff):
    from test_exos_switch_dhcp import ServiceExos
    transport = ServiceExos("exosvm", "ntp-server")
    transport.diff = diff
    return transport, make_runtime(tmp_path, transport)


def earlier_save_plan_sha256(plan, lines):
    """plan_sha256 of the same save plan as 1.0.17 previewed it: no snapshot_input, the earlier preview lines."""
    from netops_admin import engine
    before = {name: value for name, value in plan["predicted"]["before"].items() if name != "snapshot_input"}
    return engine.plan_digest({**plan, "predicted": {"before": dict(before, diff=lines),
                                                     "after": plan["predicted"]["after"]}})


@pytest.mark.parametrize("diff,lines", [("aaa", EARLIER_AAA_SAVE_LINES), ("plain", None)], ids=["aaa-lines", "plain-lines"])
def test_an_apply_with_the_hash_of_an_earlier_save_preview_is_refused_with_replan_advice(tmp_path, monkeypatch,
                                                                                         diff, lines):
    exos_save = registry.layer(api.Family.EXTREME, "adapter.exos_save")
    from test_exos_switch_dhcp import AAA_SAVE_DIFF
    text = AAA_SAVE_DIFF if diff == "aaa" else "+configure snmp sysName netops-tsw\n"
    transport, runtime = save_switch(tmp_path, text)
    plans, prepare = [], exos_save.prepare

    def keep(*args, **kwargs):
        result = prepare(*args, **kwargs)
        plans.append(result[0])
        return result
    monkeypatch.setattr(exos_save, "prepare", keep)
    change = request(table="startup-config", key="startup-config", op="save", changes={})
    preview = execute.preview(runtime, "sw", change)
    assert preview["result"] == "ready" and preview["predicted"]["before"]["snapshot_input"] == "redacted-v2", preview
    assert plans[-1]["plan_sha256"] == preview["plan_sha256"]
    earlier = earlier_save_plan_sha256(plans[-1], lines if lines is not None else preview["predicted"]["before"]["diff"])
    assert earlier != preview["plan_sha256"]
    try:
        record = execute.apply(runtime, "sw", change, expected_plan_sha256=earlier)
    except Rejected as exc:
        record = {"result": "rejected", "reasons": exc.reasons, "reason_codes": exc.reason_codes}
    # before: plan_changed only
    assert record["result"] == "rejected" and record["reason_codes"] == ["redaction_version_changed"], record
    assert "run a new preview" in record["reasons"][0]
    assert transport.saves == 0
    # another hash stays plan_changed
    try:
        other = execute.apply(runtime, "sw", change, expected_plan_sha256="0" * 64)
    except Rejected as exc:
        other = {"result": "rejected", "reason_codes": exc.reason_codes}
    assert other["reason_codes"] == ["plan_changed"] and transport.saves == 0, other


# --- 4220 found 2: the refusal after an own unsaved change names no owner and points to the save -----------------

def test_the_refusal_after_an_own_unsaved_change_points_to_the_save_without_blaming_someone_else(monkeypatch, tmp_path):
    # 4220 nlmac: after its own unsaved change Admin refused the next operation as "changes of someone else"
    device = SavedSwitchEngine("4220")
    setup(monkeypatch, tmp_path, device, firmware=BUILD)
    preview_apply(device, args("vlan", {"tag": 3994}, key="netops-tnl", op="create", request_id="swe-own-1"))
    assert not device.unsaved and device.saves == 1     # a VLAN change is saved by Admin after its confirmation
    # a change of a table that Admin keeps in the running configuration until the explicit save (RUNNING_ONLY, like
    # the RADIUS server of the live test) is left unsaved; modelled by the line it adds
    assert exos.exos_aaa.RADIUS in exec_exos.RUNNING_ONLY
    assert device._command(["create", "vlan", "netops-tnl3", "tag", "3996"], False)
    assert device.unsaved and device.answer(exec_exos.exos_save.counted_command("primary")) != "Total lines: 0\n"
    refused = call("admin_preview", args("vlan", {"tag": 3995}, key="netops-tnl2", op="create",
                                         request_id="swe-own-2"))
    # when it is refused is unchanged: the switch has a changed line against the selected startup configuration
    text = " ".join(refused["reasons"])
    assert refused["result"] == "rejected" and "unsaved configuration changes" in text, refused
    assert "of someone else" not in text and "startup-config save" in text and "earlier NetOps change" in text
    assert exec_exos.UNSAVED in refused["reasons"]
    assert "netops-tnl2" not in device.vlans


# --- 4220 found 4: the journal keeps the answer of the switch; the preview checks the client-ip ----------------------

# the answer of 4220 (33.7.1.6-patch1-32) to a RADIUS server line whose client-ip is no address of the switch in the VR
CLIENT_IP_REFUSAL = "IP address 192.0.2.129 is not configured in virtual router VR-Default"


class RefusingAaaExos(AaaExos):
    """AaaExos whose switch refuses the RADIUS server line as the 4220 did; like the real transport (access.apply), the
    error names the refused line with the answer of the switch, the vault value already replaced by <redacted>, and
    here also an echo of the line with an encrypted secret (the masker must remove its value)."""

    def apply(self, steps, spec):
        lines = [step for step in steps if isinstance(step, str)]
        if any(line.startswith("configure radius") and " server " in line for line in lines):
            from netops_admin.access import AccessError
            raise AccessError("line 1 was refused by the device: %s | configure radius netlogin primary "
                              'shared-secret encrypted "#$Zml4dHVyZS1yYWRpdXM=" | %%%% Invalid input detected'
                              % CLIENT_IP_REFUSAL, 0)
        return super().apply(steps, spec)


def test_a_failed_change_keeps_the_masked_answer_of_the_switch_in_the_journal(tmp_path):
    device = RefusingAaaExos()
    runtime = aaa_runtime(tmp_path, device)
    table, key, changes, _impact = AAA_SCENARIOS["radius"]
    item = aaa_change(table, key, "create", changes, 41)
    preview = execute.preview(runtime, "sw", item)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "sw", item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] != "confirmed", record
    [failed] = [step["detail"] for step in record["steps"] if step["step"] == "change_failed"]
    # before: "AccessError after 0 lines" only
    assert failed.startswith("AccessError after 0 lines: line 1 refused: "), failed
    assert len(failed) <= 200
    assert CLIENT_IP_REFUSAL in failed and "shared-secret encrypted <redacted-secret>" in failed, failed
    stored = json.dumps(record) + "".join(path.read_text(errors="replace") for path in tmp_path.rglob("*")
                                         if path.is_file())
    assert "Zml4dHVyZS1yYWRpdXM" not in stored and VAULT["RADIUS_LAB"] not in stored


@pytest.mark.parametrize("client,vr", [("192.0.2.129", "VR-Default"), ("192.0.2.111", "VR-Mgmt")],
                         ids=["no-address-of-the-switch", "address-in-another-vr"])
@pytest.mark.parametrize("scenario", ["radius", "tacacs"])
def test_a_server_with_a_client_ip_outside_the_vr_is_refused_in_the_preview(tmp_path, scenario, client, vr):
    # 4220 nlmac: client-ip 192.0.2.129 in VR-Default passed the preview; the switch refused the line at the apply
    device = AaaExos()
    runtime = aaa_runtime(tmp_path, device)
    table, key, changes, _impact = AAA_SCENARIOS[scenario]
    preview = execute.preview(runtime, "sw", aaa_change(table, key, "create", dict(changes, **{"client-ip": client,
                                                                                                "vr": vr}), 42))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["exos_aaa_scope"], preview
    assert "client-ip %s is not an address of the switch in %s" % (client, vr) in preview["reasons"][0]
    assert not device.radius and not device.tacacs and not device.applied_blocks
    # the address of the switch in the VR of the server (show vlan: Default 192.0.2.111 in VR-Default) passes
    assert execute.preview(runtime, "sw", aaa_change(table, key, "create", changes, 43))["result"] == "ready"


def test_the_switch_addresses_need_a_complete_vlan_list():
    listing = (Path(__file__).parent / "fixtures" / "exos_switch_rest" / "x440__show-vlan.out").read_text()
    assert exec_exos.switch_addresses(listing) == {"vr-default": {"192.0.2.111"}, "vr-mgmt": set()}
    assert exec_exos.switch_addresses(listing.replace("Total number of VLAN(s) : 7", "Total number of VLAN(s) : 8")) \
        is None


def measured_4220_vlans() -> dict:
    """The sections of the measured 4220 VLAN answers (show vlan, show vlan Mgmt) by command."""
    sections, command = {}, None
    for line in (FIXTURES / "4220-33.7.1.6__show-vlan-vr-mgmt.txt").read_text().splitlines(keepends=True):
        if line.startswith("# SW # "):
            command = line[len("# SW # "):].strip()
            sections[command] = ""
        elif command is not None:
            sections[command] += line
    return sections


# the form of the secondary addresses in show vlan <name> (ExtremeXOS/Switch Engine command reference; no lab switch
# had one): the first address beside the label, every further one alone on its own line
SECONDARY_4220 = "Secondary IPs:\t 192.0.2.30/24\n\t\t 192.0.2.31/24\n"


class Vlans4220Exos(AaaExos):
    """AaaExos whose check account reads the VLANs of the 4220 (show vlan with Mgmt and its address in VR-Mgmt, show
    vlan Mgmt), optionally with secondary addresses of Mgmt or a compact address column."""

    def __init__(self, secondary="", compact=False):
        super().__init__()
        self.measured = measured_4220_vlans()
        self.secondary, self.compact = secondary, compact
        self.vlan_reads = []

    def check_query(self, command):
        if command == "show vlan":
            text = self.measured["show vlan"]
            if self.compact:
                text = text.replace("192.0.2.29     /24", "192.0.2.29/24     ")
            return text
        if command.startswith("show vlan "):
            self.vlan_reads.append(command)
            text = self.measured["show vlan Mgmt"] if command == "show vlan Mgmt" else ""
            return text.replace("Primary IP:\t\t 192.0.2.29/24\n", "Primary IP:\t\t 192.0.2.29/24\n" + self.secondary)
        return super().check_query(command)

    def check_query_status(self, command):
        status, text = super().check_query_status(command)
        # the client address of the configured server (the x440 fixtures name 192.0.2.111 in VR-Default)
        server = {"show radius": self.radius.get("netlogin-primary"),
                  "show tacacs": self.tacacs.get("primary")}.get(command)
        if server is not None:
            text = text.replace("192.0.2.111 (VR-Default)", "%s (%s)" % (server["client-ip"], server["vr"]))
        return status, text


def aaa_approved(runtime, item):
    record, _preview = aaa_approved_pair(runtime, item)
    return record


def aaa_preview(runtime, scenario, number, **server):
    table, key, changes, _impact = AAA_SCENARIOS[scenario]
    return execute.preview(runtime, "sw", aaa_change(table, key, "create", dict(changes, **server), number))


@pytest.mark.parametrize("scenario", ["radius", "tacacs"])
def test_a_server_with_the_mgmt_address_of_the_4220_in_vr_mgmt_is_created_and_returned(tmp_path, scenario):
    # the measured 4220 lists Mgmt with its address in VR-Mgmt (show vlan); the preview passes, the apply
    # is confirmed and the undo returns the switch
    device = Vlans4220Exos()
    runtime = aaa_runtime(tmp_path, device)
    baseline = device.snapshot()
    table, key, changes, _impact = AAA_SCENARIOS[scenario]
    item = aaa_change(table, key, "create", dict(changes, **{"client-ip": "192.0.2.29", "vr": "VR-Mgmt"}), 61)
    preview = execute.preview(runtime, "sw", item)
    assert preview["result"] == "ready", preview
    assert "client-ip 192.0.2.29 is a primary address of the switch in VR-Mgmt (show vlan)" in preview["prechecks"]
    record = execute.apply(runtime, "sw", item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", (steps(record), record.get("reason"))
    undo_preview = execute.preview_undo(runtime, record["change_id"], "return the test change", issue=True)
    assert undo_preview["result"] == "ready", undo_preview
    back = execute.undo(runtime, record["change_id"], "return the test change",
                        expected_plan_sha256=undo_preview["plan_sha256"])
    assert back["result"] == "confirmed" and device.snapshot() == baseline, (steps(back), back.get("reason"))
    # a primary address needs no VLAN detail read
    assert device.vlan_reads == []


@pytest.mark.parametrize("client", ["192.0.2.30", "192.0.2.31"], ids=["first-secondary", "further-secondary"])
@pytest.mark.parametrize("scenario", ["radius", "tacacs"])
def test_a_server_with_a_secondary_address_of_the_switch_in_the_vr_passes_the_preview(tmp_path, scenario, client):
    device = Vlans4220Exos(secondary=SECONDARY_4220)
    preview = aaa_preview(aaa_runtime(tmp_path, device), scenario, 62, **{"client-ip": client, "vr": "VR-Mgmt"})
    # before: exos_aaa_scope "client-ip ... is not an address of the switch in VR-Mgmt (show vlan lists 192.0.2.29)"
    assert preview["result"] == "ready", preview
    assert ("client-ip %s is a secondary address of VLAN Mgmt in VR-Mgmt (show vlan Mgmt)" % client
            in preview["prechecks"]), preview["prechecks"]
    assert device.vlan_reads == ["show vlan Mgmt"]


@pytest.mark.parametrize("scenario", ["radius", "tacacs"])
def test_a_server_with_the_compact_address_column_passes_the_preview(tmp_path, scenario):
    # the prefix length right after the address (192.0.2.29/24) counted as a row but gave no address before
    device = Vlans4220Exos(compact=True)
    preview = aaa_preview(aaa_runtime(tmp_path, device), scenario, 63, **{"client-ip": "192.0.2.29", "vr": "VR-Mgmt"})
    assert preview["result"] == "ready", preview
    assert exec_exos.switch_addresses(device.check_query("show vlan")) == {"vr-default": set(),
                                                                         "vr-mgmt": {"192.0.2.29"}}


@pytest.mark.parametrize("client,vr", [("192.0.2.29", "VR-Default"), ("192.0.2.31", "VR-Default"),
                                       ("192.0.2.32", "VR-Mgmt")],
                         ids=["mgmt-address-in-another-vr", "secondary-address-in-another-vr", "no-address"])
@pytest.mark.parametrize("scenario", ["radius", "tacacs"])
def test_a_server_with_an_address_outside_the_vr_stays_refused_on_the_4220(tmp_path, scenario, client, vr):
    device = Vlans4220Exos(secondary=SECONDARY_4220)
    preview = aaa_preview(aaa_runtime(tmp_path, device), scenario, 64, **{"client-ip": client, "vr": vr})
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["exos_aaa_scope"], preview
    assert "client-ip %s is not an address of the switch in %s" % (client, vr) in preview["reasons"][0]
    assert not device.radius and not device.tacacs and not device.applied_blocks


def test_an_unreadable_vlan_answer_refuses_an_address_that_is_no_primary_one(tmp_path):
    device = Vlans4220Exos(secondary=SECONDARY_4220)
    device.measured["show vlan Mgmt"] = device.measured["show vlan Mgmt"].replace("VR-Mgmt", "VR-Default")
    preview = aaa_preview(aaa_runtime(tmp_path, device), "radius", 65, **{"client-ip": "192.0.2.31", "vr": "VR-Mgmt"})
    # an incomplete verification, not a proven address outside the VR (exos-opravy-r4 point 3)
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["exos_aaa_readback_unreadable"], preview
    assert "the addresses of VLAN Mgmt (show vlan Mgmt) cannot be read completely" in preview["reasons"][0]
    assert "incomplete verification, 0 of 1 VLANs read" in preview["reasons"][0]


def test_the_vlan_answer_gives_the_primary_and_every_secondary_address():
    text = measured_4220_vlans()["show vlan Mgmt"]
    assert exec_exos.vlan_addresses(text, "VR-Mgmt", "192.0.2.29") == {"192.0.2.29"}
    with_secondary = text.replace("Primary IP:\t\t 192.0.2.29/24\n", "Primary IP:\t\t 192.0.2.29/24\n" + SECONDARY_4220)
    assert exec_exos.vlan_addresses(with_secondary, "VR-Mgmt", "192.0.2.29") == {"192.0.2.29", "192.0.2.30",
                                                                                 "192.0.2.31"}
    # another primary address or VR than the VLAN list: the answer proves nothing
    assert exec_exos.vlan_addresses(text, "VR-Mgmt", "192.0.2.28") is None
    assert exec_exos.vlan_addresses(text, "VR-Default", "192.0.2.29") is None


# --- X435 has no MLAG and no vsm configuration module ------------------------------------------------------------

GOLDEN_X435 = Path(__file__).parent / "golden" / "exos" / "33.7.1.6-patch1-11" / "X435-8P-4S"


def x435_modules() -> list:
    """The module headers of the real X435-8P-4S show configuration (golden, ExtremeXOS 33.7.1.6-patch1-11)."""
    text = (GOLDEN_X435 / "show-configuration" / "X435-8P-4S__normal-redacted-secrets.conf").read_text()
    return re.findall(r"^# Module (\S+) configuration\.$", text, re.MULTILINE)


def x435_system_type() -> str:
    """The System Type row of the real X435-8P-4S show switch (golden)."""
    text = (GOLDEN_X435 / "show-switch" / "X435-8P-4S__normal.conf").read_text()
    return re.search(r"^System Type:.*$", text, re.MULTILINE)[0]


X435_TYPE = x435_system_type()
X440_TYPE = X435_TYPE.replace("X435-8P-4S", "X440G2-12p-10G4")


class WithoutVsm:
    """A switch whose show configuration has no vsm module, like the real X435-8P-4S (x435_modules), and whose show
    switch prints system_type (None: no System Type row)."""

    system_type = X435_TYPE

    def snapshot(self):
        text = super().snapshot()
        assert "# Module vsm configuration.\n" in text
        return text.replace("# Module vsm configuration.\n", "", 1)

    def answer(self, command):
        text = super().answer(command)
        if command == "show switch" and self.system_type:
            text += self.system_type + "\n"
        return text


class X435Links(WithoutVsm, Links):
    pass


class X435SharingLinks(WithoutVsm, SharingLinks):
    pass


class X435ElrpLinks(WithoutVsm, ElrpLinks):
    pass


def test_the_real_x435_configuration_has_no_vsm_module():
    modules = x435_modules()
    assert "vlan" in modules and "stp" in modules and "elrp" in modules and "vsm" not in modules
    assert X435_TYPE.split()[-1] == "X435-8P-4S"


def x435_sharing():
    switch = X435SharingLinks()
    switch.sharing, switch.native8, switch.tagged10 = "two", False, True
    return switch, args("sharing", {"algorithm": "L2"})


def x435_stp_port():
    switch = X435Links()
    switch.stp = True
    return switch, args("stpd-port", {"link-type": "edge", "cost": 30000, "edge-safeguard": "enabled",
                                      "bpdu-restrict": "enabled"}, "g44stp:10")


X435_CASES = {
    # the live request of the X435 test (speed/duplex/autoneg and per-port jumbo, port-link)
    "port-link": lambda: (X435Links(), args("port-link", {"autonegotiation": "disabled", "speed": "100",
                                                          "duplex": "full", "jumbo-frame": "enabled"})),
    "stpd-port": x435_stp_port,
    "sharing": x435_sharing,
    "elrp": lambda: (X435ElrpLinks("CLI    V10           10                 5.000     0 Yes            1       0 L      -",
                                   milliseconds=True),
                     args("elrp", {"ports": ["10"], "interval": 5}, "V10", op="create")),
}


@pytest.mark.parametrize("case", sorted(X435_CASES))
def test_port_link_tables_on_a_platform_without_mlag_are_confirmed_and_undone(monkeypatch, tmp_path, case):
    switch, change = X435_CASES[case]()
    setup(monkeypatch, tmp_path, switch)
    before = switch.snapshot()
    assert "# Module vsm configuration." not in before
    preview, applied = preview_apply(switch, change)
    assert "no MLAG binding: X435-8P-4S has no MLAG and its configuration no vsm module" in preview["prechecks"]
    undo(switch, applied)
    assert switch.snapshot() == before


@pytest.mark.parametrize("system_type", [X440_TYPE, None], ids=["platform-with-mlag", "no-system-type"])
def test_missing_vsm_module_on_another_platform_is_still_refused_before_any_write(monkeypatch, tmp_path,
                                                                                   system_type):
    switch = X435Links()
    switch.system_type = system_type
    setup(monkeypatch, tmp_path, switch)
    result = call("admin_preview", args("port-link", {"jumbo-frame": "enabled"}))
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_usage_unreadable"], result
    assert "the vsm configuration module is missing" in result["reasons"][0]
    assert not switch.applied_blocks


def test_mlag_tables_on_a_platform_without_mlag_stay_refused(monkeypatch, tmp_path):
    switch = X435Links()
    setup(monkeypatch, tmp_path, switch)
    result = call("admin_preview", args("mlag-port", {"peer": "peerA", "mlag-id": 104}, key="5", op="create"))
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_usage_unreadable"], result
    assert not switch.applied_blocks


# --- port-link autonegotiation on an empty SFP slot of X435 cannot be returned ----------------------------------

def x435_empty_slot_detail(port="10") -> str:
    """The real show ports 12 information detail of X435-8P-4S 33.7.1.6-patch1-11 (empty SFP slot, Type NONE, live
    retest 2026-12-06), with only the port number of its first line changed to the port of the fake transport."""
    text = (FIXTURES / "x435-33.7.1.6__port-12-information-detail.txt").read_text()
    assert text.startswith("Port:\t12\n") and "\tType:\t\tNONE \n" in text
    return text.replace("Port:\t12\n", "Port:\t%s\n" % port, 1)


class X435EmptySlotLinks(X435Links):
    """X435 whose port 10 is an empty SFP slot: show ports 10 information detail is the measured detail of port 12
    before the change; after a write the measured Type NONE line replaces the media line of the phase readback."""

    def check_query(self, command):
        if command == "show ports 10 information detail":
            if self.phase == "before":
                return x435_empty_slot_detail()
            return re.sub(r"^\tType:.*$", "\tType:\t\tNONE ", super().check_query(command), count=1,
                               flags=re.M)
        return super().check_query(command)


def test_the_real_empty_slot_detail_names_no_media():
    exos_g44 = plugin_host.xt_layer("plan.exos_g44")

    assert exos_g44.MEDIA_TYPE.findall(x435_empty_slot_detail()) == ["NONE"]


@pytest.mark.parametrize("changes", [
    # the live request of the retest (apply confirmed, undo configure ports 12 auto on refused by the switch)
    {"autonegotiation": "disabled", "speed": "1000", "duplex": "full"},
    {"autonegotiation": "disabled", "speed": "100", "duplex": "full", "jumbo-frame": "enabled"},
], ids=["forced-1000-full", "forced-with-jumbo"])
def test_link_mode_change_of_an_empty_slot_is_refused_before_any_write(monkeypatch, tmp_path, changes):
    switch = X435EmptySlotLinks()
    setup(monkeypatch, tmp_path, switch)
    before = switch.snapshot()
    result = call("admin_preview", args("port-link", changes))
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_media_absent"], result
    assert "cannot be undone" in result["reasons"][0]
    assert not switch.applied_blocks and switch.snapshot() == before


def test_jumbo_frame_of_an_empty_slot_is_still_confirmed_and_undone(monkeypatch, tmp_path):
    # measured: per-port jumbo on the empty port 12 of X435 was applied and returned (retest op2)
    switch = X435EmptySlotLinks()
    switch.phase = "forced"
    setup(monkeypatch, tmp_path, switch)
    before = switch.snapshot()
    preview, applied = preview_apply(switch, args("port-link", {"autonegotiation": "disabled", "speed": "100",
                                                                "duplex": "full", "jumbo-frame": "enabled"}))
    assert preview["commands"] == ["enable jumbo-frame ports 10"]
    undo(switch, applied)
    assert switch.snapshot() == before


def test_link_mode_change_of_a_port_with_media_is_confirmed_and_undone_with_auto_on(monkeypatch, tmp_path):
    switch = X435Links()
    assert "\tType:\t\tUTP" in switch.check_query("show ports 10 information detail")
    setup(monkeypatch, tmp_path, switch)
    before = switch.snapshot()
    preview, applied = preview_apply(switch, args("port-link", {"autonegotiation": "disabled", "speed": "100",
                                                                "duplex": "full"}))
    assert preview["commands"] == ["configure ports 10 auto off speed 100 duplex full"]
    check = call("admin_undo_preview", {"change_id": applied["change_id"], "reason": "restore"})
    assert check["result"] == "ready" and check["commands"] == ["configure ports 10 auto on"], check
    undo(switch, applied)
    assert switch.snapshot() == before


def test_the_undo_of_a_forced_empty_slot_is_refused_before_any_write(monkeypatch, tmp_path):
    # the state SW1 was left in: port 12 forced to 1000/full; returning autonegotiation is refused up front
    switch = X435EmptySlotLinks()
    switch.phase = "forced"
    setup(monkeypatch, tmp_path, switch)
    result = call("admin_preview", args("port-link", {"autonegotiation": "enabled"}))
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_media_absent"], result
    assert not switch.applied_blocks


# --- exos-restore preview: the counted comparison of the switch decides for every saved file -------------------------

def measured_exec_answers() -> list:
    """[(file, context, filtered, bytes, changed lines)] of the one-shot reads of show configuration difference on
    X440-G2 33.7.1.6-patch1-11 (fixture x440g2-33.7.1.6__difference-exec.txt)."""
    rows = []
    for line in (FIXTURES / "x440g2-33.7.1.6__difference-exec.txt").read_text().splitlines():
        if line and not line.startswith("#"):
            name, context, pipe, size, changed = line.split()
            rows.append((name, None if context == "-" else int(context), pipe == "count", int(size), int(changed)))
    return rows


def test_the_measured_one_shot_answer_is_empty_only_above_8_kb_without_the_filter():
    rows = measured_exec_answers()
    plain = [(size, changed) for _name, _context, filtered, size, changed in rows if not filtered]
    # every empty answer without the filter belongs to a comparison that had changed lines (interactive or filtered)
    assert any(size == 0 and changed for size, changed in plain)
    largest = max(size for size, _changed in plain)
    assert largest == 7988 < 8192
    # with | count every answer was complete, up to 12220 bytes, and Total lines: 0 for no difference
    counted_rows = [(size, changed) for _name, _context, filtered, size, changed in rows if filtered]
    assert max(size for size, _changed in counted_rows) == 12220 and (15, 0) in counted_rows


class X440Boot(SilentDifferenceBoot):
    """The X440-G2 restore fake: without the filter the one-shot comparison with primary answers nothing although the
    files differ (measured above 8 KB); show configuration difference ... | count prints it with Total lines."""


def test_restore_preview_of_another_file_shows_the_counted_difference(tmp_path, monkeypatch):
    switch = X440Boot()
    switch.files["primary.cfg"] = ([line for line in switch.running if "DATA" not in line], saved_xml(marker="   "))
    assert switch._plain_difference("primary") == "" and switch._difference("primary") != ""
    monkeypatch.setattr(backup_exos, "read_saved", switch.read_saved)
    runtime = maintenance_runtime(tmp_path, switch)
    result = exos_restore.run(runtime, runtime.config.devices["sw"], "primary.cfg")
    difference = result["difference"]
    assert difference["identical"] is False and difference["changed_lines"] > 0, difference
    assert set(difference) == {"changed_lines", "lines", "identical"}
    assert any("DATA" in line for line in difference["lines"])
    assert "show configuration difference primary context 256 | count" in switch.reads
    assert "show configuration difference primary context 256" not in switch.reads
    assert result["result"] == "ready" and not switch.writes


def test_restore_preview_of_another_file_with_the_running_configuration_is_identical(tmp_path, monkeypatch):
    switch = X440Boot()
    switch.files["primary.cfg"] = (list(switch.running), saved_xml(marker="   "))
    monkeypatch.setattr(backup_exos, "read_saved", switch.read_saved)
    runtime = maintenance_runtime(tmp_path, switch)
    difference = exos_restore.run(runtime, runtime.config.devices["sw"], "primary.cfg")["difference"]
    # Total lines: 0 proves the empty comparison, also for a file that is not the selected configuration
    assert difference == {"changed_lines": 0, "lines": [], "identical": True}
    assert not switch.writes


@pytest.mark.parametrize("answer", ["", "Total lines: 3\n", "%% Invalid input detected at '^' marker.\n"])
def test_restore_preview_without_a_confirmed_count_is_refused(tmp_path, monkeypatch, answer):
    switch = X440Boot()
    original = switch.answer

    def uncounted(command):
        return answer if command.endswith(" | count") else original(command)

    switch.answer = uncounted
    monkeypatch.setattr(backup_exos, "read_saved", switch.read_saved)
    runtime = maintenance_runtime(tmp_path, switch)
    with pytest.raises(Rejected) as refused:
        exos_restore.run(runtime, runtime.config.devices["sw"], "primary.cfg")
    assert refused.value.reason_codes == ["exos_maintenance_unreadable"]
    assert not switch.writes


# --- X440: the save preview reads the counted comparison --------------------------------------------------------------

# The measured comparison of the lab X440-G2 with one unsaved VLAN (fixture x440g2-33.7.1.6__difference-exec.txt, rows
# site-a: 2 added lines), names anonymised; context 1 keeps the example short.
X440_UNSAVED_VLAN = ("--- primary.cfg\tSun Dec  6 14:39:53 2026\n\n+++ Running Configuration \tSun Dec  6 15:36:57 2026\n"
                     "@@ -24,2 +24,4 @@\n configure vlan netops-tv1 tag 3995\n+create vlan \"netops-tdiff\"\n"
                     "+configure vlan netops-tdiff tag 3990\n create vlan \"VLAN100\"\n")


class X440SaveWire(ServiceExos):
    """X440-G2: without | count the one-shot comparison answers nothing (above about 8 KB); with it the complete
    comparison and Total lines."""

    def answer(self, command):
        if command == "show configuration difference primary context 256":
            return ""
        return super().answer(command)


def test_x440_save_preview_shows_the_unsaved_difference(tmp_path):
    transport = X440SaveWire("x440", "ntp-server")
    transport.unsaved = True
    transport.diff = X440_UNSAVED_VLAN
    runtime = make_runtime(tmp_path, transport)
    change = request(table="startup-config", key="startup-config", op="save", changes={})
    preview = execute.preview(runtime, "sw", change)
    assert preview["result"] == "ready", preview
    before = preview["predicted"]["before"]
    # before the fix: prompt_dirty true with changed_lines 0 and an empty diff
    assert before["prompt_dirty"] is True and before["unsaved_changes"] is True
    assert before["changed_lines"] == 2
    assert before["diff"] == ['+ create vlan "netops-tdiff"', "+ configure vlan netops-tdiff tag 3990"]


@pytest.mark.parametrize("answer", ["", "Total lines: 2\n", "%% Invalid input detected at '^' marker.\n"])
def test_x440_save_preview_without_a_confirmed_count_is_refused(tmp_path, answer):
    transport = X440SaveWire("x440", "ntp-server")
    transport.unsaved = True
    transport.diff = X440_UNSAVED_VLAN
    original = transport.answer
    transport.answer = lambda command: answer if command.endswith(" | count") else original(command)
    runtime = make_runtime(tmp_path, transport)
    change = request(table="startup-config", key="startup-config", op="save", changes={})
    preview = execute.preview(runtime, "sw", change)
    assert (preview["result"], preview["reason_codes"]) == ("rejected", ["exos_save_diff_unreadable"]), preview
    assert transport.saves == 0


# --- 5320 and 4220: deletion of the last syslog target -----------------------------------------------------------------

@pytest.mark.parametrize("device,firmware", [("exosvm", "33.6.1.14"), ("x440", "33.7.1.6")])
def test_deleting_the_last_syslog_target_is_refused_with_the_exos_audit_code(tmp_path, device, firmware):
    # 5320-A2 row 16 and 4220: the refusal is right, its code was unspecified_refusal
    transport = ServiceExos(device, "syslog-target")
    transport.firmware, transport.present = firmware, True
    runtime = make_runtime(tmp_path, transport, firmware=firmware)
    key = SERVICE_SCENARIOS["syslog-target"][0]
    assert transport.snapshot().count("configure syslog add ") == 1
    result = execute.preview(runtime, "sw", request(table="syslog-target", key=key, op="delete", changes={},
                                                    endpoint_impact=key))
    assert result["result"] == "rejected" and result["reason_codes"] == ["exos_audit_findings"], result
    assert result["reasons"] == ["predicted audit findings: exos.logging.no-syslog-target"]
    assert not transport.applied_blocks and transport.present


# --- X435: inline-power-port on a port without PoE ----------------------------------------------------------------------

class NoPoePortExos(ControlExos):
    """X435 port 12 (SFP, no PoE): the check account answers show inline-power configuration ports 12 with the single
    line of the live test (fixture); the exit status was not recorded, both 0 and the 250 of show inline-power info
    are modelled."""

    def __init__(self, status):
        super().__init__()
        self.status = status

    def check_query_status(self, command):
        if command == "show inline-power configuration ports 12":
            self.checks.append(command)
            return self.status, (FIXTURES / "x435-33.7.1.6__inline-power-configuration-ports-12.txt").read_text()
        return super().check_query_status(command)


@pytest.mark.parametrize("status", [0, 250])
def test_inline_power_port_on_a_port_without_poe_is_refused_as_poe_not_capable(tmp_path, status):
    transport = NoPoePortExos(status)
    runtime = make_runtime(tmp_path, transport)
    # the live request of the X435 test (op6)
    result = execute.preview(runtime, "sw", request(table="inline-power-port", key="12", op="update",
                                                    changes={"operator-limit": 15000, "priority": "high"},
                                                    endpoint_impact="12"))
    assert result["result"] == "rejected" and result["reason_codes"] == ["poe_not_capable"], result
    assert "port 12 is not inline-power capable" in result["reasons"][0]
    assert not transport.applied_blocks and transport.power == {}


# --- port-flood-limit: QoS profile in the spelling of the switch ------------------------------------------------------

@pytest.mark.parametrize("spelling", ["QP8", "Qp8", "qp8"])
def test_flood_limit_accepts_the_qos_profile_in_either_case(tmp_path, spelling):
    # X435 op5-flood-limit-QP8-uppercase: "attribute qosprofile must match ^qp[1-8]$" for QP8, as show qosprofile prints it
    device = ControlExos()
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    preview, record = confirmed(runtime, request(table="port-flood-limit", key="5", op="update",
                                                 changes={"broadcast": 1000, "qosprofile": spelling}))
    assert preview["commands"] == ["configure ports 5 rate-limit flood broadcast 1000", "configure ports 5 qosprofile QP8"]
    assert record["plan"]["predicted"]["after"]["qosprofile"] == "qp8"
    assert device.flood["5"] == {"broadcast": "1000", "qosprofile": "qp8"}
    undo_preview, _ = returned(runtime, record)
    assert undo_preview["commands"] == ["configure ports 5 rate-limit flood broadcast no-limit",
                                        "configure ports 5 qosprofile none"]
    assert device.snapshot() == baseline


def test_flood_limit_with_the_same_profile_in_another_case_changes_nothing_of_the_profile(tmp_path):
    device = ControlExos()
    device.flood["5"] = {"qosprofile": "qp8"}
    runtime = make_runtime(tmp_path, device)
    preview = execute.preview(runtime, "sw", request(table="port-flood-limit", key="5", op="update",
                                                     changes={"broadcast": 1000, "qosprofile": "QP8"}))
    assert preview["result"] == "ready", preview
    assert preview["commands"] == ["configure ports 5 rate-limit flood broadcast 1000"]


# --- doctor: model in firmware_support ----------------------------------------------------------------------------------

def test_doctor_names_the_model_in_firmware_support_of_every_table(monkeypatch, tmp_path):
    # X440-E: doctor reported firmware_support.model null for every table (V7 fixed apply and undo only)
    device = SavedSwitchEngine("4220")
    setup(monkeypatch, tmp_path, device, firmware=device.firmware)
    result = call("admin_doctor", {"device": "sw"})
    assert result["firmware_support"], result
    assert {support["model"] for support in result["firmware_support"].values()} == {MODELS["4220"]}


# --- 4220 found 5: admin_status names the model like apply and undo ------------------------------------------------

def test_admin_status_names_the_model_in_firmware_support_like_apply_and_undo(monkeypatch, tmp_path):
    # 4220 nlmac and 5320-C: apply and undo named the model, admin_status of the same change returned model null
    device = SavedSwitchEngine("4220")
    setup(monkeypatch, tmp_path, device, firmware=BUILD)
    _preview, applied = preview_apply(device, args("vlan", {"tag": 3994}, key="netops-tnl", op="create",
                                                   request_id="swe-status-1"))
    assert applied["firmware_support"]["model"] == MODELS["4220"]
    # a later admin_status reads nothing from the switch (each call observes anew): the model comes from the record
    for key in ("change_id", "request_id"):
        status = call("admin_status", {key: applied[key]})
        assert status["result"] == "confirmed", status
        assert status["firmware_support"]["model"] == MODELS["4220"], status["firmware_support"]


# --- profile exos-sntp-server: 33.7.1.6 ------------------------------------------------------------------------------

@pytest.mark.parametrize("build", ["33.7.1.6-patch1-32", "33.7.1.6-patch1-11"])
def test_sntp_server_profile_lists_the_live_tested_33_7_1_6(build):
    # passed live on 5320 (Switch Engine 33.7.1.6-patch1-32) and X440-G2 (33.7.1.6-patch1-11) in the 1.0.18 tests
    profile = load_profiles()[("exos", "sntp-server")]
    assert "33.7.1.6" in profile.versions
    assert build in {record.version for record in profile.measured_evidence}
    assert {record.date for record in profile.measured_evidence if record.version == build} == {"2026-12-06"}
    # like the other ExtremeXOS profiles measured on 33.7.1.6 (account, dns-server, ntp-server): the base release
    assert "33.7.1.6" in firmware_support(profile, build)["tested_versions"]


# --- SSH: the pinned public key of an ExtremeXOS device is not scanned again -----------------------------------------------

def test_exos_device_with_its_pinned_public_key_is_not_scanned(monkeypatch):
    # X435 NALEZENO 1: every Admin connection logged 2x exsshd.RejctConnKeyExchgFail, the ssh-keyscan connections for
    # ed25519 and ecdsa that an RSA-only switch refuses before the rsa one
    # a synthetic RSA public key (SSH wire form: algorithm, exponent, modulus), no key of a real device
    blob = base64.b64encode(b"".join(len(field).to_bytes(4, "big") + field for field in (
        b"ssh-rsa", b"\x01\x00\x01", b"\x00" + bytes(range(1, 129))))).decode("ascii")
    public_key = "ssh-rsa " + blob
    pin = hostkey.fingerprint_of(blob)
    calls, scans = [], []

    def run_command(address, port, login, credential, host_key_line, command, **options):
        calls.append((address, host_key_line))
        return SimpleNamespace(rc=0, stdout=b"SysName:          sw-lab\n")

    def scan(*args, **kwargs):
        scans.append(args[0])
        return "%s ssh-ed25519 AAAA" % args[0]

    monkeypatch.setattr(access.ssh, "run_command", run_command)
    monkeypatch.setattr(access.hostkey, "scan", scan)
    for host_key, scanned in ((public_key, []), (None, ["192.0.2.1"])):
        calls.clear(), scans.clear()
        handle = access.DeviceAccess.__new__(access.DeviceAccess)
        handle.device = SimpleNamespace(name="sw", address="192.0.2.1", check_address=None, port=22,
                                        host_key_fingerprint=pin, host_key=host_key, legacy_ssh="rsa-sha1",
                                        platform="exos")
        handle.credential = SimpleNamespace(login="netops-rw")
        handle._host_key_lines = {}
        handle.query("show switch")
        assert scans == scanned
        if host_key is not None:
            # the known-hosts line is the pinned key itself: StrictHostKeyChecking still compares the device with it
            assert calls == [("192.0.2.1", "192.0.2.1 " + public_key)]


def test_exos_configuration_snapshot_with_the_pinned_public_key_is_not_scanned(monkeypatch):
    # X435 retest: the snapshot of Admin (enroll, doctor, every preview, apply and undo) still scanned the host key
    # (ssh-keyscan ed25519, ecdsa, rsa), and the RSA-only switch logged a pair of exsshd.RejctConnKeyExchgFail at the
    # start of each call; the fake transport records every scan and every connection of the Auditor collector
    blob = base64.b64encode(b"".join(len(field).to_bytes(4, "big") + field for field in (
        b"ssh-rsa", b"\x01\x00\x01", b"\x00" + bytes(range(1, 129))))).decode("ascii")
    public_key = "ssh-rsa " + blob
    pin = hostkey.fingerprint_of(blob)
    connections, scans = [], []

    def run_command(address, port, login, credential, host_key_line, command, **options):
        connections.append((address, host_key_line, command))
        raise access.ssh.SshError("the fake switch ends the collection")

    def scan(address, *args, **kwargs):
        scans.append(address)
        return "%s %s" % (address, public_key)

    monkeypatch.setattr(access.ssh, "run_command", run_command)
    monkeypatch.setattr(access.hostkey, "scan", scan)
    for host_key, scanned in ((public_key, []), (None, ["192.0.2.1"])):
        connections.clear(), scans.clear()
        handle = access.DeviceAccess.__new__(access.DeviceAccess)
        handle.device = SimpleNamespace(name="sw", address="192.0.2.1", check_address=None, port=22,
                                        host_key_fingerprint=pin, host_key=host_key, legacy_ssh="rsa-sha1",
                                        platform="exos")
        handle.credential = SimpleNamespace(login="netops-rw", use=lambda: "secret", kind="password")
        handle._host_key_lines = {}
        with pytest.raises(access.AccessError, match="snapshot collection failed"):
            handle.snapshot()
        assert scans == scanned
        assert connections and connections[0][1] == "192.0.2.1 " + public_key


# --- X440-B: the reply of apply and undo names whether Admin saved the configuration -----------------------------------

def _undo_reply(applied):
    base = {"change_id": applied["change_id"], "reason": "restore original port state"}
    check = call("admin_undo_preview", base)
    assert check["result"] == "ready", check
    return call("admin_undo", dict(base, expected_plan_sha256=check["plan_sha256"]))


def test_a_saved_change_and_its_undo_reply_configuration_saved_true(monkeypatch, tmp_path):
    # X440-B: vlan-membership apply and undo ended with the step configuration_saved, but the reply had no
    # configuration_saved field and a client reading it got null
    switch = X435Links()
    setup(monkeypatch, tmp_path, switch)
    _preview, applied = preview_apply(switch, args("port-link", {"autonegotiation": "disabled", "speed": "100",
                                                                 "duplex": "full", "jumbo-frame": "enabled"}))
    assert applied["steps"][-1] == "configuration_saved" and applied["configuration_saved"] is True
    assert not switch.unsaved
    undone = _undo_reply(applied)
    assert undone["result"] == "confirmed" and undone["steps"][-1] == "configuration_saved"
    assert undone["configuration_saved"] is True


def test_a_running_only_change_and_its_undo_reply_configuration_saved_false(monkeypatch, tmp_path):
    # X440-B: mlag-peer, lldp voice and mirror changes stay in the running configuration (running_configuration_only)
    # until the explicit startup-config save
    switch = PeerLinks()
    switch.checkpoint = "Up"
    setup(monkeypatch, tmp_path, switch).simulate_unmeasured_profiles = True
    _preview, applied = preview_apply(switch, args("mlag-peer", {"peer-ip": "192.0.2.2"}, "host04", op="create"))
    assert applied["steps"][-1] == "running_configuration_only" and applied["configuration_saved"] is False
    undone = _undo_reply(applied)
    assert undone["result"] == "confirmed" and undone["configuration_saved"] is False


def test_a_change_refused_before_any_write_replies_configuration_saved_false(monkeypatch, tmp_path):
    switch = X435EmptySlotLinks()
    setup(monkeypatch, tmp_path, switch)
    request = args("port-link", {"autonegotiation": "disabled", "speed": "1000", "duplex": "full"})
    applied = call("admin_apply", dict(request, expected_plan_sha256="0" * 64))
    assert applied["result"] == "rejected" and applied.get("configuration_saved") in (None, False), applied


# --- X440-C: a refused preview names the model it read, like a ready preview ------------------------------------------

class Observed:
    """Like the real access (access.py), every answer of show version and show switch is offered to the Core firmware
    observation of the result (test_exos_switch_engine.SavedSwitchEngine)."""

    def answer(self, command):
        from netops_core import firmware_warnings

        text = super().answer(command)
        if command in (exos.QUERY_SWITCH, exos.QUERY_VERSION):
            firmware_warnings.observe_cli("sw", "exos", command, 0, text)
        return text


class ObservedEmptySlot(Observed, X435EmptySlotLinks):
    pass


class ObservedX435(Observed, X435Links):
    pass


def test_a_refused_link_preview_names_the_model_it_read(monkeypatch, tmp_path):
    # X440-C: the refused previews (clear_no_entry, exos_link_scope, port_protected) had no firmware_support, a client
    # reading firmware_support.model got null, while the ready previews named X440G2-12p-10G4
    switch = ObservedEmptySlot()
    setup(monkeypatch, tmp_path, switch)
    ready = call("admin_preview", args("port-link", {"jumbo-frame": "enabled"}))
    refused = call("admin_preview", args("port-link", {"autonegotiation": "disabled", "speed": "1000",
                                                       "duplex": "full"}))
    assert ready["result"] == "ready" and refused["reason_codes"] == ["port_media_absent"], refused
    assert refused["firmware_support"]["model"] == ready["firmware_support"]["model"] == "X435-8P-4S"
    assert refused["firmware_support"] == ready["firmware_support"]


def test_a_refused_mlag_preview_names_the_model_it_read(monkeypatch, tmp_path):
    switch = ObservedX435()
    setup(monkeypatch, tmp_path, switch)
    refused = call("admin_preview", args("mlag-port", {"peer": "peerA", "mlag-id": 104}, key="5", op="create"))
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["port_usage_unreadable"], refused
    assert refused["firmware_support"]["model"] == "X435-8P-4S"
    assert refused["firmware_support"]["device_version"]


def test_a_refused_clear_preview_names_the_model_of_show_switch(tmp_path):
    from netops_core.firmware_warnings import firmware_result
    from test_exos_switch_maintenance import FIRMWARE as CLEAR_FIRMWARE, FIXTURES as CLEAR_FIXTURES, G50Exos
    from test_exos_switch_maintenance import LLDP_MGMT_ONLY

    class ModelClear(G50Exos):
        def snapshot(self):
            # the real snapshot (Auditor collector) reads show version and show switch (section model) after show
            # configuration, and its transport offers both answers to the firmware observation
            from netops_core import firmware_warnings

            firmware_warnings.observe_cli("sw", "exos", exos.QUERY_SWITCH, 0, "\n" + X440_TYPE + "\n")
            return super().snapshot()

    read = "show neighbor-discovery cache ipv6 2001:db8::210 vr VR-Default"
    device = ModelClear(read, None, (CLEAR_FIXTURES / "nd-miss.out").read_text(), None, CLEAR_FIRMWARE,
                        lldp=LLDP_MGMT_ONLY)
    runtime = make_runtime(tmp_path, device, firmware=CLEAR_FIRMWARE)
    with firmware_result():
        refused = execute.preview(runtime, "sw", request(op="clear", table="neighbor-discovery", key="2001:db8::210",
                                                         changes={}))
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["clear_no_entry"], refused
    assert refused["firmware_support"]["model"] == "X440G2-12p-10G4"
    assert device.clears == []


def test_a_refusal_before_the_switch_was_read_names_no_model(monkeypatch, tmp_path):
    switch = X435Links()
    setup(monkeypatch, tmp_path, switch)
    refused = call("admin_preview", args("no-such-table", {"x": "y"}))
    assert refused["result"] == "rejected" and "firmware_support" not in refused, refused


# --- X440-C: iproute and vrrp passed live on X440-G2 33.7.1.6 -------------------------------------------------------------

@pytest.mark.parametrize("table", ["iproute", "vrrp"])
def test_routing_profiles_list_the_live_tested_33_7_1_6(table):
    # X440-C: iproute (IPv4 create/update/delete, IPv6 create/delete) and vrrp (create/update/delete) were confirmed on
    # X440-G2 with ExtremeXOS 33.7.1.6-patch1-11 and returned by undo
    build = "33.7.1.6-patch1-11"
    profile = load_profiles()[("exos", table)]
    assert "33.7.1.6" in profile.versions and "33.6.1.14" in profile.versions
    records = [record for record in profile.measured_evidence if record.version == build]
    assert [(record.platform, record.date, tuple(record.operations)) for record in records] == [
        ("X440-G2", "2026-12-06", ("apply", "undo"))]
    support = firmware_support(profile, build)
    assert "33.7.1.6" in support["tested_versions"]


# --- X440-C: the ospf Edge priority line of a VLAN with an IPv4 address but without IP forwarding ---------------------

def measured_address_only() -> list:
    """The lines of the VLAN with only an IPv4 address of the X440-B/X440-C fixtures (no enable ipforwarding vlan)."""
    text = (FIXTURES / "x440g2-33.7.1.6__vlan-l3-ipv4-without-forwarding-edge.txt").read_text()
    return [line for line in text.splitlines() if line and not line.startswith("#")]


class AddressEdgeExos(DualStackEdgeExos):
    """X440-G2 33.7.1.6-patch1-11 with the OSPF Edge license as measured (measured_address_only): module ospf holds the
    priority line of every VLAN with an IPv4 address, with or without IPv4 forwarding; module ospfv3 that of each VLAN
    with IPv6 forwarding."""

    def __init__(self):
        super().__init__(rule6=lambda fwd: fwd)

    def snapshot(self):
        text = G45Exos.snapshot(self)
        names = [name for name in self.l3 if name in self.vlans]
        ospf = "".join(OSPF_LINE % name + "\n" for name in names if self.l3[name]["ipv4"])
        ospfv3 = "".join(OSPFV3_LINE % name + "\n" for name in names if self.rule6(self.l3[name]["fwd6"]))
        return text.replace("#\n# Module upm configuration.",
                            "#\n# Module ospf configuration.\n#\n" + ospf + "#\n# Module ospfv3 configuration.\n#\n"
                            + ospfv3 + "#\n# Module upm configuration.")


def addressed_vlan(device, fwd=False):
    device.vlans["netops-tl3"] = {"tag": "3984"}
    device.l3["netops-tl3"] = {"ipv4": "198.51.100.65/30", "fwd": fwd, "ipv6": [], "fwd6": False}


def test_the_measured_vlan_with_only_an_ipv4_address_has_the_ospf_line():
    lines = measured_address_only()
    assert OSPF_LINE % "netops-tl3" in lines and "configure vlan netops-tl3 ipaddress 198.51.100.65 255.255.255.252" in lines
    assert not any("ipforwarding" in line for line in lines)


def test_vlan_with_only_an_ipv4_address_is_created_and_returned_beside_the_ospf_line(tmp_path):
    device = AddressEdgeExos()
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="create",
                                                 changes={"tag": 3984, "ipaddress": "198.51.100.65/30"}))
    assert preview["commands"] == ["create vlan netops-tl3 tag 3984", "configure vlan netops-tl3 ipaddress 198.51.100.65/30"]
    assert OSPF_LINE % "netops-tl3" in device.snapshot() and not device.l3["netops-tl3"]["fwd"]
    returned(runtime, record)
    assert device.snapshot() == baseline and "priority 0" not in device.snapshot()


def test_vlan_with_only_an_ipv4_address_is_deleted_and_returned_beside_the_ospf_line(tmp_path):
    device = AddressEdgeExos()
    addressed_vlan(device)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    assert OSPF_LINE % "netops-tl3" in baseline
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="delete", changes={}))
    assert "netops-tl3" not in device.vlans and "priority 0" not in device.snapshot()
    returned(runtime, record)
    assert device.snapshot() == baseline


@pytest.mark.parametrize("change", ["add", "remove"])
def test_ipv4_address_without_forwarding_is_added_or_removed_beside_the_ospf_line(tmp_path, change):
    device = AddressEdgeExos()
    if change == "add":
        device.vlans["netops-tl3"] = {"tag": "3984"}
    else:
        addressed_vlan(device)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(
        table="vlan", key="netops-tl3", op="update",
        changes={"ipaddress": "198.51.100.65/30" if change == "add" else None}))
    assert (OSPF_LINE % "netops-tl3" in device.snapshot()) is (change == "add")
    returned(runtime, record)
    assert device.snapshot() == baseline


@pytest.mark.parametrize("forwarding", ["enabled", "disabled"])
def test_ipv4_forwarding_change_of_an_addressed_vlan_keeps_the_ospf_line(tmp_path, forwarding):
    # X440-G2: the line follows the address, so turning forwarding on or off leaves it in place
    device = AddressEdgeExos()
    addressed_vlan(device, fwd=forwarding == "disabled")
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="update",
                                                  changes={"ipforwarding": forwarding}))
    assert OSPF_LINE % "netops-tl3" in device.snapshot()
    returned(runtime, record)
    assert device.snapshot() == baseline


def test_a_description_change_that_moves_the_ospf_line_is_still_not_confirmed(tmp_path):
    # the line may follow the address or the forwarding, never a change of neither
    device = AddressEdgeExos()
    addressed_vlan(device)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    real = device.snapshot
    device.snapshot = lambda: real() if "description" not in device.vlans["netops-tl3"] else real().replace(
        OSPF_LINE % "netops-tl3" + "\n", "")
    change_request = request(table="vlan", key="netops-tl3", op="update", changes={"description": "moved"})
    preview = execute.preview(runtime, "sw", change_request)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "sw", change_request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", (record["result"], record.get("reason"), steps(record))
    assert device.snapshot() == baseline


# --- X440-C: an unsaved change of someone else that the one-shot comparison does not show is never saved ---------------

# X440-G2 with 33.7.1.6-patch1-11 answers the one-shot (SSH exec) comparison show configuration difference without the
# filter | count with nothing when the comparison is longer than about 8 KB, although the running configuration differs
# (lab 2026-12-06, fixture x440g2-33.7.1.6__difference-exec.txt); in X440-C a manual fixture (VLANs with addresses),
# left unsaved before the first change of Admin, was saved with that change (configuration_saved).
X440_EMPTY_COMPARISON = ""


def foreign_unsaved(device):
    """The manual change of someone else, made beside Admin and left unsaved (the prompt is marked)."""
    assert device._command(["create", "vlan", "netops-tfx", "tag", "3983"], False)
    assert device.unsaved and "netops-tfx" not in device.saved_text


def test_a_foreign_unsaved_change_hidden_from_the_unfiltered_read_is_refused(monkeypatch, tmp_path):
    device = SavedSwitchEngine("4220")
    setup(monkeypatch, tmp_path, device, firmware=BUILD)
    foreign_unsaved(device)
    device.diff_answer = X440_EMPTY_COMPARISON
    # the counted read shows the foreign VLAN, so the marker is unsaved changes and the change is refused
    refused = call("admin_preview", args("vlan", {"tag": 3994}, key="netops-tnl", op="create",
                                         request_id="x440c-hidden-1"))
    assert refused["result"] == "rejected" and exec_exos.UNSAVED in refused["reasons"], refused
    assert "netops-tnl" not in device.vlans and device.saves == 0 and "netops-tfx" not in device.saved_text


def test_a_foreign_unsaved_change_that_the_comparison_shows_is_still_refused(monkeypatch, tmp_path):
    # unchanged: a changed line in the comparison refuses the change before any write (UNSAVED)
    device = SavedSwitchEngine("4220")
    setup(monkeypatch, tmp_path, device, firmware=BUILD)
    foreign_unsaved(device)
    assert device.answer(exec_exos.exos_save.counted_command("primary")).startswith("--- primary.cfg")
    refused = call("admin_preview", args("vlan", {"tag": 3994}, key="netops-tnl", op="create",
                                         request_id="x440c-hidden-2"))
    assert refused["result"] == "rejected" and exec_exos.UNSAVED in refused["reasons"], refused
    assert "netops-tnl" not in device.vlans and device.saves == 0


# --- 4220: after its own port bounce Admin saves its next change again -------------------------------------------------

# 4220-12P-4X (Switch Engine 33.7.1.6-patch1-32) keeps the unsaved marker after disable/enable ports of a port bounce
# with the configuration unchanged. 1.0.18 before the counted read kept every change beside such a marker in the running
# configuration (configuration_saved false), because an empty comparison could also be the X440 answer above 8 KB.
# The counted comparison (Total lines: 0) proves that the running configuration is saved, so the change is saved.

def test_after_an_own_port_bounce_the_next_change_is_saved_again(monkeypatch, tmp_path):
    device = SavedSwitchEngine("4220")
    bounce(device, monkeypatch, tmp_path)
    assert device.unsaved and device.saves == 0
    assert device.answer(exec_exos.exos_save.counted_command("primary")) == "Total lines: 0\n"
    preview, applied = preview_apply(device, args("vlan", {"tag": 3994}, key="netops-tnl", op="create",
                                                  request_id="swe-bounce-save"))
    assert not any("does not show" in line for line in preview["prechecks"])
    assert applied["steps"][-1] == "configuration_saved" and applied["configuration_saved"] is True, applied["steps"]
    assert device.saves == 1 and "netops-tnl" in device.saved_text and not device.unsaved


def test_after_an_own_port_bounce_a_foreign_unsaved_change_is_still_refused_and_never_saved(monkeypatch, tmp_path):
    # X440: the read without the filter answers nothing although the foreign VLAN differs; the counted one shows it
    device = SavedSwitchEngine("4220")
    bounce(device, monkeypatch, tmp_path)
    foreign_unsaved(device)
    device.diff_answer = X440_EMPTY_COMPARISON
    refused = call("admin_preview", args("vlan", {"tag": 3994}, key="netops-tnl", op="create",
                                         request_id="swe-bounce-foreign"))
    assert refused["result"] == "rejected" and exec_exos.UNSAVED in refused["reasons"], refused
    assert device.saves == 0 and "netops-tfx" not in device.saved_text and "netops-tnl" not in device.vlans


def test_a_change_without_an_unsaved_marker_is_saved_as_before(monkeypatch, tmp_path):
    device = SavedSwitchEngine("4220")
    setup(monkeypatch, tmp_path, device, firmware=BUILD)
    device.diff_answer = X440_EMPTY_COMPARISON
    preview, applied = preview_apply(device, args("vlan", {"tag": 3994}, key="netops-tnl", op="create",
                                                  request_id="x440c-hidden-3"))
    assert not any("does not show" in line for line in preview["prechecks"])
    assert applied["steps"][-1] == "configuration_saved"
    assert device.saves == 1 and "netops-tnl" in device.saved_text
