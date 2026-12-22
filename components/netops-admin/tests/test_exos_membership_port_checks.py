"""Switch Engine VLAN membership gets the port checks of the ports table (1.0.19 item 7).

vlan-membership and the ports of a VLAN plan (table vlan) run the same checks (exec_exos._membership_prechecks):
a protected port (port_protected), a link aggregation member (port_lag_member), a master with a protected member
(port_protected), the removal of a management VLAN (port_management_vlan, also with endpoint_impact), the removal of
the egress VLAN of the SSH management path from a trunk or master (port_management_interface, also with
endpoint_impact), endpoint_impact for a removal on a trunk, a master or a port with a Bridge LLDP neighbor
(endpoint_impact_required); a pure addition and an access port without a Bridge neighbor need no consent.

The previews run the whole Admin path (execute.preview) against a fake transport whose answers are real captures:
- the session list, routes, virtual routers and VLAN list of an X435-8P-4S with 33.7.1.6-patch1-11 and the ARP layout
  of an X440-G2 (FakeExos with vr_profile x435: fixtures/exos_port_poe, fixtures/exos_switch_vlan_admin); the ARP
  entry of the SSH client is learned on port 13;
- the LLDP neighbor list and the per-port details of an X440-G2-12p-10G4 with 33.7.1.6-patch1-11 (Helper fixtures
  real/exos/x440g2-12p-10g4_33.7.1.6_2): port 2 an HP switch (Bridge), port 3 an access point (Bridge, WLAN AP),
  port 11 a phone (Bridge, Telephone), ports 13 and 15 an ExtremeXOS switch that sends no capabilities TLV.
The configuration is the FakeExos one (the measured vlan module layout) with the VLANs and the link aggregation of
TOPOLOGY.
"""
from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import request_bytes
from enrollment_helpers import certify
from fake_exos import FakeExos, fixture
from test_exos_port_admin_poe import make_runtime

from netops_admin import execute, plugin_host
from netops_admin.errors import Rejected
from netops_admin.request import parse_request

exec_exos = plugin_host.xt_layer("adapter.exec_exos")

exos = plugin_host.xt_layer("plan.exos")
membership = plugin_host.xt_layer("plan.membership")

HELPER_REAL = Path(__file__).resolve().parents[2] / "netops-helper" / "tests" / "fixtures" / "real" / "exos"
X440 = HELPER_REAL / "x440g2-12p-10g4_33.7.1.6_2"
X440_FORTIGATE = HELPER_REAL / "x440g2-12p-10g4_33.7.1.6_3"
X435 = HELPER_REAL / "x435-8p-4s_33.7.1.6"
# the ARP entry of the SSH client of the X435 session list (fixtures/exos_port_poe/x435__sessions.out)
CLIENT_ARP = "show iparp 192.0.2.36 vr VR-Default"

TOPOLOGY = """enable sharing 7 grouping 7-8 algorithm address-based L2 lacp
configure vlan IOT add ports 7,13 tagged
configure vlan GUEST add ports 7,13 tagged
configure vlan SRV add ports 13 tagged
#"""
MANAGEMENT_READS = ("show session", "show virtual-router", "show iproute", "show iparp")
LLDP_READS = ("show lldp",)


def fixture_of(directory: str, name: str) -> str:
    return (Path(__file__).parent / "fixtures" / directory / name).read_text(encoding="utf-8")


def detail_of(text: str, port: str) -> str:
    """The answer of show lldp port N neighbors detailed: the block of port N of show lldp neighbors detailed."""
    for block in re.split(r"(?m)^(?=-{20,}[ \t]*$)", text):
        if re.search(r"(?m)^LLDP Port %s detected " % re.escape(port), block):
            return block
    raise LookupError(port)


class MembershipSwitch(FakeExos):
    def __init__(self):
        super().__init__(vr_profile="x435")
        self.vlans.update({"IOT": {"tag": "20"}, "GUEST": {"tag": "30"}, "SRV": {"tag": "40"}, "VOICE": {"tag": "50"}})
        self.lldp_text = (X440 / "lldp_neighbors.txt").read_text(encoding="utf-8")
        self.lldp_detail = (X440 / "lldp_neighbors_detail.txt").read_text(encoding="utf-8")
        self.ssh_client_port = "13"
        self.reads = []

    def snapshot(self):
        return super().snapshot().replace("# Module ems configuration.", TOPOLOGY + "\n# Module ems configuration.", 1)

    def answer(self, command):
        self.reads.append(command)
        match = re.fullmatch(r"show lldp port (\S+) neighbors detailed", command)
        if match:
            return detail_of(self.lldp_detail, match[1])
        return super().answer(command)

    def check_query(self, command):
        self.reads.append(command)
        words = command.split()
        if words[:2] == ["show", "ports"] and words[3:] == ["vlan"]:
            return self.port_vlans(words[2])
        if words[:2] == ["show", "vlan"] and len(words) == 3 and words[2] in self.vlans:
            return self.vlan_detail(words[2])
        return super().check_query(command)

    def members(self, lag=False):
        snapshot = exos.Snapshot(self.snapshot(), self.firmware)
        snapshot.inventory = frozenset(self.port_numbers)
        _vlans, members, _descriptions = membership.model(snapshot)
        for master, group in membership.lag_masters(snapshot).items() if lag else ():
            # every port of an aggregation reports the VLANs of its master
            for port in group:
                members[port] = members[master]
        return members

    def port_vlans(self, port):
        """show ports N vlan in the layout measured on X440-G2 33.7.1.6 (fixtures/exos_switch_port_controls)."""
        modes = self.members(lag=True).get(port, {})
        text = fixture_of("exos_switch_port_controls", "x440__ports-2-vlan-tagged-only.out")
        text = text.replace("2        Untagged  None", "%-8s Untagged  %s" % (port, ", ".join(sorted(modes.get(
            "untagged", ()))) or "None"))
        tagged = ", ".join(sorted(modes.get("tagged", ())))
        return text.replace("         Tagged    trunk\n", "         Tagged    %s\n" % tagged if tagged else "")

    def vlan_detail(self, name):
        """show vlan NAME in the layout measured on X440-G2 33.7.1.6 (fixtures/exos_switch_rest)."""
        text = fixture_of("exos_switch_rest", "x440__show-vlan-tagged.out")
        text = text.replace("with name switch-rest-management", "with name %s" % name)
        text = text.replace("Tag 3943", "Tag %s" % self.vlans[name]["tag"])
        text = text.replace("Description:\t switch-rest test", "Description:\t %s"
                            % self.vlans[name].get("description", "None"))
        untagged = sorted((port for port, modes in self.members().items() if name in modes["untagged"]), key=int)
        tagged = sorted((port for port, modes in self.members().items() if name in modes["tagged"]), key=int)
        block = "    Ports:   %d. \t  (Number of active ports=0)\n" % (len(untagged) + len(tagged))
        block += "       Untag:      %s\n" % ",     ".join(untagged) if untagged else ""
        block += "       Tag:        %s\n" % ",     ".join(tagged) if tagged else ""
        return re.sub(r"    Ports:.*?(?=\tFlags:)", lambda _match: block, text, count=1, flags=re.S)

    def live(self, prefixes=MANAGEMENT_READS + LLDP_READS):
        return [command for command in self.reads if command.startswith(prefixes)]


# every port allows every VLAN: the audit policy of a vlan-membership change needs a port allowlist (port-policy)
VLANS = ["DATA", "Default", "GUEST", "IOT", "SRV", "VOICE", "spare"]
ALLOWLIST = {str(port): {"tagged": VLANS, "untagged": VLANS} for port in range(1, 17)}


def preview(tmp_path, table, key, changes, *, impact=None, protected=None, policy=None, op="update", device=None):
    device = device or MembershipSwitch()
    runtime = make_runtime(tmp_path, device, protected=protected)
    policy = {"version": 1, "platform": "exos", "port_vlans": ALLOWLIST, "protected_ports": [], "management_vlans": [],
              **(policy or {})}
    target = replace(runtime.config.devices["sw"], audit_policy=policy)
    runtime.config = replace(runtime.config, devices={"sw": target})
    certify(runtime, device, "sw")
    body = {"table": table, "op": op, "key": key, "changes": changes, "request_id": "exos-membership-0001"}
    if impact is not None:
        body["endpoint_impact"] = impact
    result = execute.preview(runtime, "sw", parse_request(request_bytes(**body)))
    assert device.applied_blocks == [] and device.saves == 0
    return result, device


def refused(result, code):
    assert result["result"] == "rejected", result
    assert result["reason_codes"] == [code], result


def ready(result):
    assert result["result"] == "ready", result
    return result


# ---- the scenarios of item 7 through vlan-membership -------------------------------------------------------------

def test_removing_a_management_vlan_from_a_trunk_is_refused_even_with_endpoint_impact(tmp_path):
    result, device = preview(tmp_path, "vlan-membership", "13", {"tagged": ["IOT", "GUEST"]}, impact="13",
                             policy={"management_vlans": ["SRV"]})
    refused(result, "port_management_vlan")
    assert "management VLAN SRV" in result["reasons"][0]
    # a static refusal: nothing is read live
    assert device.live() == []


def test_removing_the_egress_vlan_of_the_management_path_from_the_uplink_is_refused(tmp_path):
    result, device = preview(tmp_path, "vlan-membership", "13", {"untagged": None}, impact="13")
    refused(result, "port_management_interface")
    assert CLIENT_ARP in device.reads
    # a trunk needs no LLDP read
    assert device.live(LLDP_READS) == []
    without, device = preview(tmp_path / "without", "vlan-membership", "13", {"untagged": None})
    refused(without, "endpoint_impact_required")
    assert device.live() == []


def test_removing_another_vlan_from_the_uplink_with_endpoint_impact_is_ready(tmp_path):
    result, device = preview(tmp_path, "vlan-membership", "13", {"tagged": ["IOT", "SRV"]}, impact="13")
    ready(result)
    assert result["commands"] == ["configure vlan GUEST delete ports 13"]
    # the route of the SSH client leaves through Default, not GUEST: no ARP read is needed
    assert "show session" in device.reads and CLIENT_ARP not in device.reads
    assert "VLAN GUEST leaves trunk 13; the SSH management path does not leave over it" in result["prechecks"]


def test_lag_master_needs_endpoint_impact_for_a_removal(tmp_path):
    result, device = preview(tmp_path, "vlan-membership", "7", {"tagged": ["IOT"]})
    refused(result, "endpoint_impact_required")
    assert "link aggregation master 7" in result["reasons"][0]
    assert device.live() == []
    result, device = preview(tmp_path / "impact", "vlan-membership", "7", {"tagged": ["IOT"]}, impact="7")
    ready(result)
    assert "show session" in device.reads
    assert "VLAN GUEST leaves link aggregation master 7; the SSH management path does not leave over it" \
        in result["prechecks"]


def test_endpoint_impact_must_name_the_port(tmp_path):
    # the request parser requires endpoint_impact to name the request key; the precheck refuses another value too
    with pytest.raises(Rejected, match="endpoint_impact must explicitly name"):
        preview(tmp_path, "vlan-membership", "7", {"tagged": ["IOT"]}, impact="13")
    snapshot = MembershipSwitch().snapshot()
    plan = {"key": "7", "firmware": "33.7.1.6", "prechecks": [], "endpoint_impact": "13", "table": "vlan-membership"}
    with pytest.raises(Rejected) as caught:
        exec_exos._membership_prechecks(None, type("Device", (), {})(), plan, snapshot,
                                        {"7": ({("GUEST", "tagged"), ("IOT", "tagged")}, {("IOT", "tagged")})})
    assert caught.value.reason_codes == ["endpoint_impact_required"]


def test_lag_member_is_refused_with_its_code(tmp_path):
    result, device = preview(tmp_path, "vlan-membership", "8", {"tagged": ["IOT"]})
    refused(result, "port_lag_member")
    assert device.live() == []


@pytest.mark.parametrize(("key", "changes", "options"), [
    ("5", {"untagged": "IOT"}, {"protected": {"ports": ["5"]}}),
    ("5", {"untagged": "IOT"}, {"policy": {"protected_ports": ["5"]}}),
    # the master of an aggregation with a protected member, even for an addition
    ("7", {"tagged": ["IOT", "GUEST", "VOICE"]}, {"protected": {"ports": ["8"]}}),
    ("7", {"tagged": ["IOT", "GUEST", "VOICE"]}, {"policy": {"protected_ports": ["8"]}}),
], ids=["device", "policy", "lag-device", "lag-policy"])
def test_protected_port_is_refused_with_its_code(tmp_path, key, changes, options):
    result, device = preview(tmp_path, "vlan-membership", key, changes, impact=key, **options)
    refused(result, "port_protected")
    assert device.live() == []


def test_adding_a_vlan_to_a_trunk_needs_no_consent_and_no_live_read(tmp_path):
    result, device = preview(tmp_path, "vlan-membership", "13", {"tagged": ["IOT", "GUEST", "SRV", "VOICE"]})
    ready(result)
    assert result["commands"] == ["configure vlan VOICE add ports 13 tagged"]
    assert device.live() == []


def test_native_change_of_an_access_port_with_a_pc_reads_only_the_lldp_list(tmp_path):
    result, device = preview(tmp_path, "vlan-membership", "10", {"untagged": "IOT"})
    ready(result)
    assert result["commands"] == ["configure vlan IOT add ports 10 untagged"]
    assert "port 10 is an access port without a Bridge LLDP neighbor" in result["prechecks"]
    assert device.live() == ["show lldp neighbors"]


def test_access_port_with_an_access_point_or_a_phone_needs_no_consent(tmp_path):
    for port in ("3", "11"):
        result, device = preview(tmp_path / port, "vlan-membership", port, {"untagged": "IOT"})
        ready(result)
        assert device.live() == ["show lldp neighbors", "show lldp port %s neighbors detailed" % port]


@pytest.mark.parametrize(("port", "egress"), [("2", False), ("15", True)], ids=["bridge", "exos-without-capabilities"])
def test_access_port_with_a_switch_or_an_unreadable_neighbor_needs_consent(tmp_path, port, egress):
    result, device = preview(tmp_path, "vlan-membership", port, {"untagged": "IOT"})
    refused(result, "endpoint_impact_required")
    assert not any(command.startswith(MANAGEMENT_READS) for command in device.reads)
    result, device = preview(tmp_path / "impact", "vlan-membership", port, {"untagged": "IOT"}, impact=port)
    ready(result)
    # port 2 leaves DATA, port 15 leaves Default (the egress VLAN of the SSH client, learned on port 13)
    assert "show session" in device.reads and (CLIENT_ARP in device.reads) == egress


def test_access_uplink_without_capabilities_carrying_the_management_path_is_refused(tmp_path):
    # port 15 has the ExtremeXOS neighbor without capabilities; here the SSH client is learned there
    device = MembershipSwitch()
    device.ssh_client_port = "15"
    result, device = preview(tmp_path, "vlan-membership", "15", {"untagged": "IOT"}, impact="15", device=device)
    refused(result, "port_management_interface")
    assert CLIENT_ARP in device.reads


# ---- the same through the ports of a VLAN plan (table vlan) ------------------------------------------------------

def test_vlan_plan_removing_a_management_vlan_is_refused(tmp_path):
    result, device = preview(tmp_path, "vlan", "SRV", {"tagged-ports": []}, impact="SRV",
                             policy={"management_vlans": ["SRV"]})
    refused(result, "port_management_vlan")
    assert device.live() == []


def test_vlan_plan_removing_a_trunk_port_needs_endpoint_impact_naming_the_vlan(tmp_path):
    result, device = preview(tmp_path, "vlan", "GUEST", {"tagged-ports": ["7"]})
    refused(result, "endpoint_impact_required")
    assert "trunk 13" in result["reasons"][0] and "naming GUEST" in result["reasons"][0]
    assert device.live() == []
    with pytest.raises(Rejected, match="endpoint_impact must explicitly name"):
        preview(tmp_path / "port", "vlan", "GUEST", {"tagged-ports": ["7"]}, impact="13")
    result, device = preview(tmp_path / "impact", "vlan", "GUEST", {"tagged-ports": ["7"]}, impact="GUEST")
    ready(result)
    assert result["commands"] == ["configure vlan GUEST delete ports 13"]
    assert "show session" in device.reads


def test_vlan_plan_lag_master_needs_endpoint_impact_for_a_removal(tmp_path):
    # GUEST leaves master port 7 of the aggregation 7-8: the common port checks, not the member refusal
    result, device = preview(tmp_path, "vlan", "GUEST", {"tagged-ports": ["13"]})
    refused(result, "endpoint_impact_required")
    assert "link aggregation master 7" in result["reasons"][0] and "naming GUEST" in result["reasons"][0]
    assert device.live() == []
    result, device = preview(tmp_path / "impact", "vlan", "GUEST", {"tagged-ports": ["13"]}, impact="GUEST")
    ready(result)
    assert result["commands"] == ["configure vlan GUEST delete ports 7"]
    assert "show session" in device.reads
    assert "VLAN GUEST leaves link aggregation master 7; the SSH management path does not leave over it" \
        in result["prechecks"]


def test_vlan_plan_adding_a_lag_master_needs_no_consent_and_no_live_read(tmp_path):
    result, device = preview(tmp_path, "vlan", "VOICE", {"tagged-ports": ["7"]})
    ready(result)
    assert result["commands"] == ["configure vlan VOICE add ports 7 tagged"]
    assert device.live() == []


def test_vlan_plan_refuses_a_lag_member_with_its_code(tmp_path):
    result, device = preview(tmp_path, "vlan", "VOICE", {"tagged-ports": ["8"]}, impact="VOICE")
    refused(result, "port_lag_member")
    assert "master port" in result["reasons"][0]
    assert device.live() == []


@pytest.mark.parametrize("options", [{"protected": {"ports": ["8"]}}, {"policy": {"protected_ports": ["8"]}}],
                         ids=["device", "policy"])
def test_vlan_plan_lag_master_with_a_protected_member_is_refused(tmp_path, options):
    for name, changes in (("add", {"tagged-ports": ["7"]}), ("remove", {"tagged-ports": ["13"]})):
        vlan = "VOICE" if name == "add" else "GUEST"
        result, device = preview(tmp_path / name, "vlan", vlan, changes, impact=vlan, **options)
        refused(result, "port_protected")
        assert device.live() == []


@pytest.mark.parametrize("options", [{"protected": {"ports": ["5"]}}, {"policy": {"protected_ports": ["5"]}}],
                         ids=["device", "policy"])
def test_vlan_plan_protected_port_is_refused_with_its_code(tmp_path, options):
    result, device = preview(tmp_path, "vlan", "VOICE", {"tagged-ports": ["5"]}, **options)
    refused(result, "port_protected")
    assert device.live() == []


def test_vlan_plan_adding_a_trunk_port_needs_no_consent_and_no_live_read(tmp_path):
    result, device = preview(tmp_path, "vlan", "VOICE", {"tagged-ports": ["13"]})
    ready(result)
    assert result["commands"] == ["configure vlan VOICE add ports 13 tagged"]
    assert device.live() == []


def test_vlan_plan_moving_an_access_port_with_a_pc_reads_only_the_lldp_list(tmp_path):
    result, device = preview(tmp_path, "vlan", "IOT", {"untagged-ports": ["10"]})
    ready(result)
    assert result["commands"] == ["configure vlan IOT add ports 10 untagged"]
    assert device.live() == ["show lldp neighbors"]


def test_vlan_plan_returning_a_port_with_a_switch_to_default_needs_consent(tmp_path):
    # port 2 (an HP switch) leaves DATA and returns to Default
    result, _device = preview(tmp_path, "vlan", "DATA", {"untagged-ports": ["1", "3", "4"]})
    refused(result, "endpoint_impact_required")
    ready(preview(tmp_path / "impact", "vlan", "DATA", {"untagged-ports": ["1", "3", "4"]}, impact="DATA")[0])


# ---- the LLDP classification on real captures ---------------------------------------------------------------------

class Answers:
    def __init__(self, summary, detail):
        self.summary, self.detail, self.commands = summary, detail, []

    def __call__(self, command):
        self.commands.append(command)
        if command == exos.QUERY_LLDP:
            return self.summary
        match = re.fullmatch(r"show lldp port (\S+) neighbors detailed", command)
        return detail_of(self.detail, match[1])


@pytest.mark.parametrize(("capture", "port", "expected"), [
    (X440, "2", "bridge"),          # HP OfficeConnect: Bridge
    (X440, "3", "none"),            # Ruckus access point: Bridge, WLAN AP
    (X440, "11", "none"),           # phone: Bridge, Telephone
    (X440, "13", "unreadable"),     # ExtremeXOS neighbor without the capabilities TLV
    (X440, "4", "none"),            # no neighbor: the detail is not read
    (X440_FORTIGATE, "1", "none"),  # FortiGate: Router enabled only
    (X440_FORTIGATE, "3", "unreadable"),
    (X435, "1", "unreadable"),
])
def test_bridge_neighbor_on_real_captures(capture, port, expected):
    answers = Answers((capture / "lldp_neighbors.txt").read_text(encoding="utf-8"),
                      (capture / "lldp_neighbors_detail.txt").read_text(encoding="utf-8"))
    assert exec_exos._bridge_neighbor(answers, port) == expected
    assert len(answers.commands) == (1 if port == "4" else 2)


def test_bridge_and_router_neighbor_is_a_switch():
    text = fixture("x440__lldp-detail-bridge-router.out")
    assert exos.lldp_enabled_capabilities(text, "3", 1) == [{"bridge", "router"}]
    assert exos.lldp_enabled_capabilities(fixture("x440__lldp-detail-ap.out"), "3", 1) == [{"bridge", "wlan ap"}]
    # a cut or foreign reply is unreadable
    assert exos.lldp_enabled_capabilities(text, "4", 1) is None
    assert exos.lldp_enabled_capabilities(text.replace('"Bridge, Router"', '"Bridge, Flux"'), "3", 1) is None


def test_unreadable_lldp_list_needs_consent_instead_of_a_refusal():
    answers = Answers("% Invalid input detected at '^' marker.\n", "")
    assert exec_exos._bridge_neighbor(answers, "2") == "unreadable"


def test_membership_refusal_codes_are_contract_codes():
    from test_reason_codes_contract import PORT_AND_POE_CODES, _source_codes
    codes = {"port_protected", "port_lag_member", "port_management_vlan", "port_management_interface",
             "endpoint_impact_required"}
    assert codes <= _source_codes()
    assert {"port_protected", "port_lag_member", "port_management_vlan"} <= PORT_AND_POE_CODES
    with pytest.raises(Rejected) as caught:
        exec_exos._membership_prechecks(None, type("Device", (), {"protected": {"ports": ["5"]}})(),
                                        {"key": "5", "firmware": "33.7.1.6", "prechecks": []},
                                        MembershipSwitch().snapshot(), {"5": ({("Default", "untagged")}, set())})
    assert caught.value.reason_codes == ["port_protected"]
