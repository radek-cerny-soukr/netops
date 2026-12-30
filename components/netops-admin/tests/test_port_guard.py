"""Port check before a one-shot action in admin_gate=enforce (NetOps 1.0.19, port_guard).

The rule table a-f decides on the enabled LLDP capabilities read from real captures (fixtures/port_guard, see its
PROVENANCE.md); the pipeline cases run the real preview of each platform against the simulated devices of the other
Admin tests with the security modes set the way the worker sets them (gate.use). warn keeps the behaviour of 1.0.18.
"""
from __future__ import annotations

import re
from contextlib import contextmanager
from pathlib import Path

import pytest

from netops_admin import gate, port_guard, plugin_host
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.errors import Rejected
from netops_admin.port_guard import (CODES, ELSEWHERE, THIS_PORT, UNREADABLE, Facts, ManagementPath, Neighbor,
                                     PortState, capabilities, decide)
from netops_core import security_modes

exos_poe = plugin_host.xt_layer("plan.exos_poe")

CAPTURES = Path(__file__).parent / "fixtures" / "port_guard"


def capture(name):
    return (CAPTURES / name).read_text()


# --- parsing of the real captures (test helpers: the platform readers come with T1-T6) ----------------------------

def exos_blocks(text):
    """{port: (supported, enabled, system name)} of a Switch Engine show lldp neighbors detailed."""
    rows = {}
    for port, block in re.findall(r"(?ms)^LLDP Port (\S+) detected 1 neighbor\n(.*?)(?=^-{20,}|\Z)", text):
        supported = re.search(r'System Capabilities : "([^"]*)"', block)
        enabled = re.search(r'Enabled Capabilities: "([^"]*)"', block)
        name = re.search(r'System Name: "([^"]*)"', block)
        rows[port] = (supported and supported[1], enabled and enabled[1], name and name[1])
    return rows


def cisco_blocks(text):
    """[(local port, supported, enabled, system name)] of an IOS show lldp neighbors detail."""
    rows = []
    for block in re.split(r"(?m)^-{10,}\s*$", text):
        local = re.search(r"(?m)^Local Intf: (\S+)", block)
        if local is None:
            continue
        supported = re.search(r"(?m)^System Capabilities(?::| -) ?(.*?)\s*$", block)[1]
        enabled = re.search(r"(?m)^Enabled Capabilities(?::| -) ?(.*?)\s*$", block)[1]
        rows.append((local[1], supported, enabled, re.search(r"(?m)^System Name: (\S+)", block)[1]))
    return rows


def fortios_blocks(text):
    """{port: (supported, enabled, system name)} of a FortiSwitch lldp neighbors-detail."""
    rows = {}
    for port, block in re.findall(r"(?ms)^Neighbor learned on port (\S+) by LLDP protocol\n(.*?)(?=^Neighbor learned|\Z)",
                                  text):
        rows[port] = (re.search(r"(?m)^System Capabilities: (\S+)", block)[1],
                      re.search(r"(?m)^Enabled Capabilities: (\S+)", block)[1],
                      re.search(r"(?m)^System Name: (\S+)", block)[1])
    return rows


def lldp(supported, enabled, style="words", name="neighbor"):
    return Neighbor(port_guard.LLDP, "00:00:5e:00:53:01", name, supported=capabilities(supported, style),
                    enabled=capabilities(enabled, style))


FULL_ACCESS = PortState(mode="access", lag=False, routed=False, stp_root=False, mac_count=1)


def one(neighbor, port=PortState(), management=ManagementPath(ELSEWHERE)):
    """The decision for a single neighbor; the management path is elsewhere unless given (rule g needs it for every
    identified endpoint, the capability tests decide on the neighbor)."""
    return decide(Facts((neighbor,), 1, port, management))


def code(decision):
    return None if decision.allowed else decision.reason_code


# --- a) enabled capabilities decide ------------------------------------------------------------------------------

def test_access_point_on_a_trunk_is_allowed_by_its_enabled_capabilities():
    supported, enabled, name = exos_blocks(capture("exos-x440g2-a__lldp-detail.txt"))["3"]
    assert (supported, enabled) == ("Bridge, WLAN AP, Router", "Bridge, WLAN AP")
    neighbor = lldp(supported, enabled, name=name)
    for mode in ("trunk", "access", None):
        decision = one(neighbor, PortState(mode=mode))
        assert decision.allowed, decision
    # read from the supported capabilities the same access point would be a router
    assert code(one(lldp(supported, supported))) == port_guard.NEIGHBOR_ROUTER


def test_phone_is_allowed_and_a_plain_bridge_is_a_switch():
    rows = exos_blocks(capture("exos-x440g2-a__lldp-detail.txt"))
    assert rows["11"][:2] == ("Bridge, Telephone", "Bridge, Telephone")
    assert one(lldp(*rows["11"][:2]), PortState(mode="access")).allowed
    assert rows["2"][:2] == ("Bridge", "Bridge")
    assert code(one(lldp(*rows["2"][:2]))) == port_guard.NEIGHBOR_SWITCH


def test_hp1820_bridge_is_refused_as_a_switch():
    text = (Path(__file__).parent / "fixtures/exos_port_poe/x435__lldp-hp-bridge.out").read_text()
    supported, enabled, _ = exos_blocks(text)["3"]
    assert (supported, enabled) == ("Bridge", "Bridge")
    decision = one(lldp(supported, enabled), FULL_ACCESS, ManagementPath(ELSEWHERE))
    assert code(decision) == port_guard.NEIGHBOR_SWITCH
    assert "Bridge without WLAN AP or Telephone" in decision.detail


def test_switch_with_enabled_router_is_refused():
    # EXOS VM: a cEOS switch Bridge, Router / Bridge, Router (as the TP-Link L2+ switch of the 2026-12-08 measurement)
    supported, enabled, _ = exos_blocks(capture("exosvm__lldp-detail.txt"))["1"]
    assert (supported, enabled) == ("Bridge, Router", "Bridge, Router")
    assert code(one(lldp(supported, enabled))) == port_guard.NEIGHBOR_ROUTER
    assert code(one(lldp("Bridge, Router", "Bridge, Router"))) == port_guard.NEIGHBOR_ROUTER
    # a FortiGate behind a Switch Engine port: Bridge, Router / Router
    supported, enabled, _ = exos_blocks(capture("exos-x440g2-b__lldp-detail.txt"))["1"]
    assert (supported, enabled) == ("Bridge, Router", "Router")
    assert code(one(lldp(supported, enabled), FULL_ACCESS, ManagementPath(ELSEWHERE))) == port_guard.NEIGHBOR_ROUTER


def test_proxmox_lldpd_host_is_a_bridge_by_its_enabled_capabilities():
    # measured 2026-12-08 on a Switch Engine port (Debian lldpd): supported B,W,R,S, enabled B
    supported, enabled = "Bridge, WLAN AP, Router, Station Only", "Bridge"
    assert code(one(lldp(supported, enabled), PortState(mode="trunk"))) == port_guard.NEIGHBOR_SWITCH
    # read from the supported capabilities it would pass as an access point with a router
    assert capabilities(supported) == {"bridge", "wlan ap", "router", "station"}


def test_ios_switch_reports_only_router_enabled_and_is_refused():
    rows = cisco_blocks(capture("iosvl2__lldp-detail.txt"))
    enabled_router = [row for row in rows if (row[1], row[2]) == ("B,R", "R")]
    assert enabled_router
    for _, supported, enabled, name in enabled_router:
        assert code(one(lldp(supported, enabled, "codes", name))) == port_guard.NEIGHBOR_ROUTER
    rows = cisco_blocks(capture("iosv__lldp-detail.txt"))
    assert {(row[1], row[2]) for row in rows} >= {("B,R", "R"), ("B,R", "B,R"), ("not advertised", "not advertised")}


def test_junos_and_fabric_engine_switches_are_routers_by_their_enabled_capabilities():
    enabled = re.search(r"(?m)^\s+Enabled\s+: (.*?)\s*$", capture("vjunos__lldp-detail.txt"))[1]
    assert enabled == "Bridge Router"
    assert code(one(lldp("Bridge Router", enabled))) == port_guard.NEIGHBOR_ROUTER
    text = capture("fabric-engine-vm__lldp-neighbor.txt")
    assert "R= Repeater" in text and "r= Router" in text
    supported, enabled = re.search(r"SysCap\s+: (\S+) / (\S+)", text).groups()
    assert (supported, enabled) == ("Br", "Br")
    # Short SysCap uses a different alphabet. Admin reads the numbered LLDP detail.
    assert capabilities(enabled, "codes") is None
    assert capabilities("R", "codes") == {"router"}
    assert capabilities("Repeater(2)") == {"repeater"}
    assert code(one(lldp("Repeater(2)", "Repeater(2)"))) == port_guard.NEIGHBOR_SWITCH
    assert capabilities("Bridge(4), Router(16)") == {"bridge", "router"}
    assert capabilities("Bridge(4), WLAN Access Point(8), Router(16)") == {"bridge", "wlan ap", "router"}
    assert one(lldp("Bridge(4), WLAN Access Point(8), Router(16)", "Bridge(4), WLAN Access Point(8)")).allowed
    assert code(one(lldp("Bridge(4), Router(16)", "Bridge(4), Router(16)"))) == port_guard.NEIGHBOR_ROUTER


def test_fortiswitch_detail_decides_and_the_summary_shows_supported_codes():
    rows = fortios_blocks(capture("fortiswitch-fg80f__lldp-detail.txt"))
    assert rows["port3"][:2] == ("BRWS", "BW")
    assert one(lldp(*rows["port3"][:2], style="codes"), PortState(mode="trunk")).allowed
    assert rows["port2"][:2] == ("BR", "R")
    assert code(one(lldp(*rows["port2"][:2], style="codes"))) == port_guard.NEIGHBOR_ROUTER
    assert rows["port13"][:2] == ("BR", "BR")
    assert code(one(lldp(*rows["port13"][:2], style="codes"))) == port_guard.NEIGHBOR_ROUTER
    summary = re.search(r"(?m)^\s+port3\s+Up\s+\S+\s+\d+\s+(\S+)", capture("fortiswitch-fg80f__lldp-summary.txt"))[1]
    assert summary == "BRWS" == rows["port3"][0]
    assert code(one(lldp(summary, summary, "codes"))) == port_guard.NEIGHBOR_ROUTER


# --- b) no capabilities TLV --------------------------------------------------------------------------------------

def test_neighbor_without_the_capabilities_tlv_is_unreadable():
    rows = exos_blocks(capture("exos-x440g2-a__lldp-detail.txt"))
    assert rows["13"][:2] == (None, None) and rows["15"][:2] == (None, None)
    decision = one(Neighbor(port_guard.LLDP, "00:00:5E:00:53:25", rows["13"][2]), FULL_ACCESS,
                   ManagementPath(ELSEWHERE))
    assert code(decision) == port_guard.NEIGHBOR_UNREADABLE
    assert capabilities("not advertised", "codes") is None and capabilities("", "words") is None
    assert capabilities("Bridge, Mystery", "words") is None


# --- c) no discovery neighbor ------------------------------------------------------------------------------------

@pytest.mark.parametrize(("port", "management", "expected"), [
    (FULL_ACCESS, ManagementPath(ELSEWHERE), None),
    (PortState(mode="access", lag=False, routed=False, stp_root=False, mac_count=0), ManagementPath(ELSEWHERE), None),
    (PortState(mode="trunk", lag=False, routed=False, stp_root=False, mac_count=1), ManagementPath(ELSEWHERE),
     "port_uplink"),
    (PortState(mode="access", lag=False, routed=False, stp_root=False, mac_count=2), ManagementPath(ELSEWHERE),
     "port_neighbor_unidentified"),
    (PortState(mode="access", lag=True, routed=False, stp_root=False, mac_count=1), ManagementPath(ELSEWHERE),
     "port_lag_member"),
    (PortState(mode="access", lag=False, routed=True, stp_root=False, mac_count=1), ManagementPath(ELSEWHERE),
     "port_routed"),
    (PortState(mode="access", lag=False, routed=False, stp_root=True, mac_count=1), ManagementPath(ELSEWHERE),
     "port_spanning_tree_root"),
    (FULL_ACCESS, ManagementPath(THIS_PORT, "next hop learned on the port"), "port_management_path"),
    (FULL_ACCESS, ManagementPath(None, "show ip arp: % Invalid input"), "port_management_path_unreadable"),
    (PortState(mode="access", lag=False, routed=False, mac_count=1), ManagementPath(ELSEWHERE),
     "port_neighbor_unreadable"),
    (PortState(), ManagementPath(), "port_management_path_unreadable"),
])
def test_port_without_neighbor(port, management, expected):
    decision = decide(Facts((), 0, port, management))
    assert code(decision) == expected, decision


def test_neighbors_that_were_not_read_are_unreadable():
    assert code(decide(Facts(None, None, FULL_ACCESS, ManagementPath(ELSEWHERE)))) == port_guard.NEIGHBOR_UNREADABLE
    assert code(decide(Facts(None, None, PortState(stp_root=True)))) == port_guard.SPANNING_TREE_ROOT


# --- d) several neighbors, CDP that does not pair ------------------------------------------------------------------

def test_several_neighbors_or_disagreeing_cdp_are_refused():
    rows = exos_blocks(capture("exos-x440g2-a__lldp-detail.txt"))
    ap, phone = lldp(*rows["3"][:2]), lldp(*rows["11"][:2])
    assert code(decide(Facts((ap, phone), 2, FULL_ACCESS))) == port_guard.NEIGHBOR_AMBIGUOUS
    # a CDP host that does not pair with the LLDP phone (the platform counts two physical neighbors)
    host = port_guard.from_identity({"protocol": "cdp", "chassis_id": "esxi", "capabilities": ["host"]})
    assert host.enabled == {"station"}
    assert code(decide(Facts((phone, host), 2))) == port_guard.NEIGHBOR_AMBIGUOUS
    # paired (one physical neighbor) but disagreeing
    assert code(decide(Facts((phone, host), 1))) == port_guard.NEIGHBOR_AMBIGUOUS
    # a CDP switch is refused as a switch first
    switch = port_guard.from_identity({"protocol": "cdp", "chassis_id": "sw", "capabilities": ["switch", "igmp"]})
    assert code(decide(Facts((phone, switch), 1))) == port_guard.NEIGHBOR_SWITCH


# --- e) phone only by the capability word ------------------------------------------------------------------------

def test_cdp_phone_is_a_word_of_its_own_and_cvta_phone_port_is_a_switch():
    text = capture("iosv__cdp-detail.txt")
    platform, value = re.search(r"Platform: ([^,]+),\s+Capabilities: (.*?)\s*$", text, re.M).groups()
    assert value == "Router Switch CVTA phone port"
    parse = plugin_host.cisco_layer("adapter.cisco_endpoint_neighbors")._cdp_capabilities
    assert parse(f"Platform: {platform}, Capabilities: {value}") is None
    neighbor = port_guard.from_identity({"protocol": "cdp", "chassis_id": "n9k",
                                         "capabilities": ["router", "switch", "cvta phone port"]})
    assert neighbor.enabled == {"router", "bridge"}
    assert code(one(neighbor)) == port_guard.NEIGHBOR_ROUTER
    for value, expected in (("Host Phone Two-port Mac Relay", "telephone"), ("Switch Phone", "bridge"),
                            ("Trans-Bridge", "wlan ap")):
        roles = parse(f"Platform: AIR-AP2802I-E-K9, Capabilities: {value}")
        assert port_guard.from_identity({"protocol": "cdp", "capabilities": roles}).enabled == {expected}
    assert parse("Platform: Linux, Capabilities: Trans-Bridge") is None


# --- the endpoint and the port facts ---------------------------------------------------------------------------

def test_endpoint_is_refused_on_a_reported_lag_root_port_or_management_path():
    ap = lldp("Bridge, WLAN AP, Router", "Bridge, WLAN AP")
    assert code(one(ap, PortState(lag=True))) == port_guard.LAG_MEMBER
    assert code(one(ap, PortState(stp_root=True))) == port_guard.SPANNING_TREE_ROOT
    assert code(one(ap, management=ManagementPath(THIS_PORT, "peer"))) == port_guard.MANAGEMENT_PATH
    assert code(one(ap, management=ManagementPath())) == port_guard.MANAGEMENT_PATH_UNREADABLE
    assert one(ap).allowed


# --- a fact the platform does not deliver yet vs. a reading that failed (review r2, finding 2) -------------------

AP_ROW = ("Bridge, WLAN AP, Router", "Bridge, WLAN AP")
PHONE_ROW = ("Bridge, Telephone", "Bridge, Telephone")


def test_management_path_with_a_failed_step_is_a_failed_reading():
    assert ManagementPath().result is None and not ManagementPath().delivered
    failed = ManagementPath(None, "show iproute: % Invalid input")
    assert failed.result == UNREADABLE and failed.delivered
    assert ManagementPath(UNREADABLE, "x") == ManagementPath(None, "x")
    with pytest.raises(ValueError):
        ManagementPath("somewhere")


@pytest.mark.parametrize("neighbor,port", [
    (lldp(*AP_ROW), PortState(mode="trunk")),
    (lldp(*PHONE_ROW), PortState(mode="access")),
    (lldp("Station Only", "Station Only"), PortState(mode="access")),
], ids=["ap-trunk", "phone-access", "station-access"])
def test_identified_endpoint_is_allowed_only_with_the_management_path_elsewhere(neighbor, port):
    # rule g (decision of 2026-12-09): an access point, a phone or a station needs the management path of the session
    # in enforce (an Admin over that access point or from that PC would cut its own session); the spanning-tree role
    # and the other port facts stay optional for it
    decision = one(neighbor, port, ManagementPath())
    assert code(decision) == port_guard.MANAGEMENT_PATH_UNREADABLE
    assert "not determined" in decision.detail
    allowed = one(neighbor, port, ManagementPath(ELSEWHERE, "peer over the out-of-band interface"))
    assert allowed.allowed and "management path does not use the port" in allowed.detail
    assert code(one(neighbor, port, ManagementPath(THIS_PORT, "peer"))) == port_guard.MANAGEMENT_PATH


def test_management_is_needed_only_for_a_neighbor_that_passes_the_neighbor_rules():
    ap = {"protocol": "lldp", "chassis_id": "ap", "system_name": "ap", "capabilities": ["bridge", "wlan ap"]}
    phone = {"protocol": "lldp", "chassis_id": "ph", "system_name": "ph", "capabilities": ["bridge", "telephone"]}
    station = {"protocol": "lldp", "chassis_id": "pc", "system_name": "pc", "capabilities": ["station"]}
    switch = {"protocol": "lldp", "chassis_id": "sw", "system_name": "sw", "capabilities": ["bridge"]}
    router = {"protocol": "lldp", "chassis_id": "rt", "system_name": "rt", "capabilities": ["router"]}
    unreadable = {"protocol": "lldp", "chassis_id": "x", "system_name": "x", "capabilities": []}
    for tagged in (False, True, None):
        assert port_guard.management_needed([ap], 1, tagged=tagged)
        assert port_guard.management_needed([phone], 1, tagged=tagged)
        for refused_row in (switch, router, unreadable):
            assert not port_guard.management_needed([refused_row], 1, tagged=tagged)
        assert not port_guard.management_needed([ap, phone], 2, tagged=tagged)
    assert port_guard.management_needed([station], 1, tagged=False)
    assert not port_guard.management_needed([station], 1, tagged=True)
    assert not port_guard.management_needed([], 0, tagged=False)


@pytest.mark.parametrize("neighbor,port", [
    (lldp(*AP_ROW), PortState(mode="trunk")),
    (lldp(*PHONE_ROW), PortState(mode="access")),
    (lldp("Station Only", "Station Only"), PortState(mode="access")),
], ids=["ap-trunk", "phone-access", "station-access"])
def test_identified_endpoint_with_a_failed_management_path_reading_is_refused(neighbor, port):
    for management in (ManagementPath(None, "show ip arp: % Invalid input"),
                       ManagementPath(UNREADABLE, "route lookup timed out")):
        decision = one(neighbor, port, management)
        assert code(decision) == port_guard.MANAGEMENT_PATH_UNREADABLE, decision
        assert management.detail in decision.detail
    # a reported management path still names its own code
    assert code(one(neighbor, port, ManagementPath(THIS_PORT, "peer"))) == port_guard.MANAGEMENT_PATH


def test_identified_endpoint_with_a_failed_port_reading_is_refused():
    ap = lldp(*AP_ROW)
    port = PortState(mode="trunk", unreadable=(("stp_root", "show spanning-tree: permission denied"),))
    decision = one(ap, port, ManagementPath(ELSEWHERE))
    assert code(decision) == port_guard.NEIGHBOR_UNREADABLE
    assert "spanning-tree: permission denied" in decision.detail
    # a reported LAG membership comes first
    assert code(one(ap, PortState(lag=True, unreadable=port.unreadable))) == port_guard.LAG_MEMBER


def test_port_without_neighbor_keeps_its_code_for_both_kinds():
    delivered_not = decide(Facts((), 0, FULL_ACCESS, ManagementPath()))
    failed = decide(Facts((), 0, FULL_ACCESS, ManagementPath(None, "next hop not found")))
    assert code(delivered_not) == code(failed) == port_guard.MANAGEMENT_PATH_UNREADABLE
    assert "next hop not found" in failed.detail
    failed_port = PortState(mode="access", lag=False, routed=False, stp_root=None, mac_count=1,
                            unreadable=(("stp_root", "timeout"),))
    assert code(decide(Facts((), 0, failed_port, ManagementPath(ELSEWHERE)))) == port_guard.NEIGHBOR_UNREADABLE


def test_observation_keeps_a_failed_reading_apart_from_an_undelivered_fact():
    with port_guard.observing() as observation:
        port_guard.observe_neighbors({}, 1, [{"protocol": "lldp", "chassis_id": "ap", "system_name": "ap",
                                              "capabilities": ["bridge", "wlan ap"]}], tagged=True)
        # rule g: the access point waits for the management path (not delivered yet, not a failed reading)
        facts = observation.facts()
        assert code(decide(facts)) == port_guard.MANAGEMENT_PATH_UNREADABLE and not port_guard.read_failed(facts)
        port_guard.observe_management(None, "show iproute: % Invalid input")
        facts = observation.facts()
        assert port_guard.read_failed(facts) and code(decide(facts)) == port_guard.MANAGEMENT_PATH_UNREADABLE
        port_guard.observe_management(ELSEWHERE)
        assert decide(observation.facts()).allowed
        port_guard.observe_port_unreadable("mac_count", "show fdb: timeout")
        facts = observation.facts()
        assert port_guard.read_failed(facts) and code(decide(facts)) == port_guard.NEIGHBOR_UNREADABLE
    with pytest.raises(ValueError):
        port_guard.observe_port_unreadable("colour", "x")
    with pytest.raises(ValueError):
        port_guard.observe_port(colour="red")


def _consent_plan(platform):
    return {"oneshot": {"action": "poe-cycle"}, "platform": platform, "key": "3", "prechecks": [],
            "security_modes": {"admin_gate": "enforce"}}


def test_before_consent_refuses_a_failed_reading_but_not_an_undelivered_fact():
    consent = Rejected(["needs endpoint_impact"], reason_codes=[port_guard.CONSENT])
    plan = _consent_plan("exos")
    with port_guard.observing() as observation:
        port_guard.observe_neighbors(plan, 0, [], tagged=False)
        # not delivered yet: the question for the consent stays
        assert port_guard.before_consent(plan, observation, consent) is None
        port_guard.observe_management(None, "show iproute: % Invalid input")
        with pytest.raises(Rejected) as refused_exc:
            port_guard.before_consent(plan, observation, consent)
    assert refused_exc.value.reason_codes == [port_guard.MANAGEMENT_PATH_UNREADABLE]
    assert "could not be determined" in refused_exc.value.reasons[0]


@pytest.mark.parametrize("platform", sorted(port_guard.NEIGHBOR_PLATFORMS))
def test_before_consent_with_an_access_point_whose_path_comes_after_the_consent(platform):
    """A platform that reads the management path of an access point after the consent question keeps that question;
    a management path over the port that was already read refuses before it."""
    consent = Rejected(["needs endpoint_impact"], reason_codes=[port_guard.CONSENT])
    plan = _consent_plan(platform)
    ap = {"protocol": "lldp", "chassis_id": "ap", "system_name": "ap", "capabilities": ["bridge", "wlan ap"]}
    with port_guard.observing() as observation:
        port_guard.observe_neighbors(plan, 1, [ap], tagged=True)
        assert port_guard.before_consent(plan, observation, consent) is None
        port_guard.observe_management(THIS_PORT, "peer 192.0.2.9 learned on 3")
        with pytest.raises(Rejected) as refused_exc:
            port_guard.before_consent(plan, observation, consent)
    assert refused_exc.value.reason_codes == [port_guard.MANAGEMENT_PATH]


def test_station_only_on_an_access_port():
    station = lldp("Station Only", "Station Only")
    assert one(station, PortState(mode="access")).allowed
    assert code(one(station, PortState(mode="trunk"))) == port_guard.UPLINK
    assert code(one(station)) == port_guard.NEIGHBOR_UNREADABLE


def test_refusal_texts_keep_the_warning_and_name_the_code():
    decision = one(lldp("Bridge", "Bridge", name="lab-hp-switch"))
    exc = port_guard.refusal("3", "poe-cycle", decision)
    assert exc.reason_codes == [port_guard.NEIGHBOR_SWITCH]
    assert "all devices behind it" in exc.reasons[0] and "PoE cycle" in exc.reasons[0]
    assert exc.reason_details[0]["admin_gate"] == "enforce"
    text = port_guard.message("Ethernet1", "port-bounce", decide(Facts((), 0, FULL_ACCESS,
                                                                        ManagementPath(THIS_PORT, "peer 192.0.2.1"))))
    assert "carries the management path of this session" in text and "console" in text
    text = port_guard.message("Ethernet1", "port-bounce", decide(Facts((), 0, FULL_ACCESS, ManagementPath(None, "x"))))
    assert "could not be determined" in text


def test_codes_are_named_like_the_port_codes_and_not_the_removed_ones():
    assert all(name.startswith("port_") for name in CODES)
    assert not {"port_upstream_path", "port_upstream_path_unreadable", "port_stp_root",
                "port_stp_unreadable"} & set(CODES)
    assert {"port_management_path", "port_management_path_unreadable"} <= set(CODES)


# --- pipeline: enforce refuses, warn keeps 1.0.18 ----------------------------------------------------------------

def enforcing(preview_result):
    """The enforce input of a call with the exact build of the preview accepted (the firmware gate is not what this
    test checks; the operator acceptance is the documented way to pass it)."""
    support = preview_result.get("firmware_support") or {}
    version = support.get("device_version") or support.get("observed") or preview_result.get("firmware")
    document = {"schema": security_modes.SCHEMA, "admin_gate": "enforce"}
    if version:
        document[security_modes.ACCEPT_KEY] = [{"platform": preview_result["platform"], "firmware": version,
                                                "reason": "port check test", "accepted": "2026-12-09",
                                                "all_devices": True}]
    return gate.parse({"document": document, "error": None, "header": {}})


@contextmanager
def recorded(monkeypatch, device):
    """The commands that the write and the check account sent (the transport log of the simulated device)."""
    commands = []
    for name in ("query", "check_query"):
        original = getattr(device, name)

        def record(command, _original=original):
            commands.append(command)
            return _original(command)

        monkeypatch.setattr(device, name, record)
    yield commands


def refused(preview, code_name):
    assert preview["result"] == "rejected" and preview["reason_codes"] == [code_name], preview


PIPELINE_PLATFORMS = ("eos", "ios", "iosxe", "junos", "nxos")


@pytest.mark.parametrize("platform", PIPELINE_PLATFORMS)
@pytest.mark.parametrize("tagged", [False, True])
def test_downstream_switch_is_refused_in_enforce_before_the_consent(tmp_path, monkeypatch, platform, tagged):
    from test_downstream_switch_execution import setup

    device, runtime, name, port, adapter, req, *_ = setup(platform, tmp_path, monkeypatch, tagged=tagged)
    warn = adapter.preview(runtime, name, "port-bounce", req(port))
    assert warn["result"] == "ready", warn
    assert warn["port_impact"]["neighbors"][0]["neighbor_class"] == "downstream_switch"
    assert any("all devices behind it" in check for check in warn["prechecks"])
    refused(adapter.preview(runtime, name, "port-bounce", req(None)), "endpoint_impact_required")
    with gate.use(enforcing(warn)):
        for impact in (None, port):
            preview = adapter.preview(runtime, name, "port-bounce", req(impact))
            refused(preview, "port_neighbor_switch")
            assert "all devices behind it" in preview["reasons"][0]
            assert "plan_sha256" not in preview or not preview.get("plan_sha256")
    assert not runtime.store.records()


@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
def test_access_point_runs_in_enforce_with_the_same_reads(tmp_path, monkeypatch, action):
    from test_exos_oneshot_endpoints import Port3Switch, preview_port3

    device = Port3Switch()
    with recorded(monkeypatch, device) as commands:
        warn = preview_port3(tmp_path / "warn", device, action)
        assert warn["result"] == "ready", warn
        warn_commands = list(commands)
        commands.clear()
        with gate.use(enforcing(warn)):
            enforce = preview_port3(tmp_path / "enforce", device, action)
    assert enforce["result"] == "ready", enforce
    assert enforce["port_impact"] == warn["port_impact"]
    # No new command in the transport log
    assert commands == warn_commands
    checks = [check for check in enforce["prechecks"] if check.startswith("port check (admin_gate enforce)")]
    assert checks and "access point" in checks[0]
    assert not any(check.startswith("port check") for check in warn["prechecks"])


def test_downstream_hp_switch_on_switch_engine_is_refused_without_asking_for_consent(tmp_path, monkeypatch):
    from test_exos_oneshot_endpoints import X435PoweredSwitch, preview_port3

    device = X435PoweredSwitch()
    warn = preview_port3(tmp_path / "warn", device, "poe-cycle")
    assert warn["result"] == "ready", warn
    with gate.use(enforcing(warn)):
        for impact in (None, "3"):
            refused(preview_port3(tmp_path / ("enforce-%s" % impact), device, "poe-cycle", impact=impact),
                    "port_neighbor_switch")


def test_port_without_neighbor_is_decided_on_the_management_path_the_platform_reads(tmp_path):
    """EOS reads the spanning-tree role and the management path (test_eos_port_guard.py): the session over
    Management0 allows the empty access port; a failed reading of the route refuses it."""
    from fake_eos import FakeEos
    from test_eos_eos_port_maintenance import PORT, bounce, make_runtime
    from netops_admin.access import AccessError
    eos_cycle = plugin_host.family_layer("eos", "adapter.eos_cycle")

    device = FakeEos()
    runtime = make_runtime(tmp_path, device)
    warn = eos_cycle.preview(runtime, "lab-ceos", eos_cycle.BOUNCE, bounce(endpoint_impact=PORT))
    assert warn["result"] == "ready", warn
    with gate.use(enforcing(warn)):
        preview = eos_cycle.preview(runtime, "lab-ceos", eos_cycle.BOUNCE, bounce(endpoint_impact=PORT))
        assert preview["result"] == "ready", preview
        device.guard_answers["show ip route vrf default %s | json" % device.ssh_source] = AccessError("exit status 1")
        preview = eos_cycle.preview(runtime, "lab-ceos", eos_cycle.BOUNCE, bounce(endpoint_impact=PORT))
    refused(preview, "port_management_path_unreadable")
    assert device.applied_blocks == [] and not runtime.store.records()


def lab_management_path(switch):
    """The FortiGate of the FortiSwitch lab (fixtures/mgmt-path/fortios/7.6.9, real answers): its FortiLink interfaces
    and the route of the WAN session peer, so the management path of the session (port_guard rule g, needed also for
    an identified access point) is read as elsewhere; the test models a FortiGate without an IPsec tunnel (an empty
    phase1-interface section)."""
    from test_fortios_port_guard import interface_blocks, lab

    blocks = interface_blocks("fg60f__show-system-interface-fortilink.txt", "fg60f__show-system-interface-default.txt")
    snapshot, check_query = switch.snapshot, switch.check_query

    def with_interfaces():
        text = snapshot()
        if "config system interface\n" in text:
            return text.replace("config system interface\n", "config system interface\n" + blocks, 1)
        return text + "config system interface\n" + blocks + "end\n"

    switch.snapshot = with_interfaces

    def check(command):
        if command.startswith("get router info routing-table details "):
            return lab("fg60f__route-details-wan-gateway.txt")
        if command == "show system interface":
            return "config system interface\n" + blocks + "end\n"
        if command == "get system admin list":
            return lab("fg60f__get-system-admin-list.txt")
        if command == exec_fortios.GUARD_PHASE1:
            # a FortiGate without an IPsec tunnel, as LabSwitch of test_fortios_port_guard models it: the repeated
            # check of the apply reads the phase1-interface entries live; the fake answers an empty section (1.0.19)
            return "config vpn ipsec phase1-interface\nend\n"
        return check_query(command)

    switch.check_query = check
    return switch


def test_fortios_reads_the_enabled_capabilities_of_its_neighbor_in_enforce(tmp_path):
    """FortiOS reads the detail of the FortiSwitch neighbor: the FortiAP of the real 80F capture (supported BRWS,
    enabled BW) is an access point; the consent stays required, a detail without the neighbor is unreadable."""
    from test_fortios_oneshot import Switch, runtime_for

    switch = lab_management_path(Switch("fg80-poe"))
    switch.ap_is_bridge = False
    detail = capture("fortiswitch-fg80f__lldp-detail.txt").replace("S000SSSS00000003", switch.serial)
    command = f"{exec_fortios.SWITCH_INFO} lldp neighbors-detail {switch.serial} {switch.port}"
    blocks = re.split(r"(?m)^(?=_{20,}\s*$)", detail)
    switch.ap_binding_reads[command] = blocks[0] + next(block for block in blocks if "port port3 by" in block)
    runtime = runtime_for(tmp_path, switch)
    approved = exec_fortios.request("poe-cycle", "lab", switch.key, "test", "cycle", "port-guard-1", switch.key)
    warn = exec_fortios.preview(runtime, "lab", "poe-cycle", approved)
    assert warn["result"] == "ready", warn
    missing = exec_fortios.request("poe-cycle", "lab", switch.key, "test", "cycle", "port-guard-0")
    with gate.use(enforcing(warn)):
        missing_preview = exec_fortios.preview(runtime, "lab", "poe-cycle", missing)
        assert missing_preview.get("reason_codes") == ["endpoint_impact_required"], missing_preview.get("reasons")
        enforce = exec_fortios.preview(runtime, "lab", "poe-cycle", approved)
        assert enforce["result"] == "ready", enforce
        assert "access point" in " ".join(enforce["prechecks"])
        switch.ap_binding_reads[command] = blocks[0]
        for request in (missing, approved):
            refused(exec_fortios.preview(runtime, "lab", "poe-cycle", request), "port_neighbor_unreadable")
    assert not switch.applied_blocks


@pytest.mark.parametrize("change", [None, "detail_unreadable"])
def test_fortios_poe_cycle_repeats_the_port_check_in_oneshot_before_reset(tmp_path, monkeypatch, change):
    """The PoE cycle in enforce through the real oneshot_before_reset (the offline replacement of a live PoE cycle: the
    lab FortiSwitch has no PoE): an unchanged access point is reset once; a neighbor detail that becomes unreadable
    after the apply prechecks is refused by the repeated check before the reset, with no write."""
    from test_fortios_oneshot import Switch, runtime_for
    from netops_core.plugins.ft.plan import fortios

    switch = lab_management_path(Switch("fg80-poe"))
    switch.ap_is_bridge = False
    detail = capture("fortiswitch-fg80f__lldp-detail.txt").replace("S000SSSS00000003", switch.serial)
    command = f"{exec_fortios.SWITCH_INFO} lldp neighbors-detail {switch.serial} {switch.port}"
    blocks = re.split(r"(?m)^(?=_{20,}\s*$)", detail)
    switch.ap_binding_reads[command] = blocks[0] + next(block for block in blocks if "port port3 by" in block)
    runtime = runtime_for(tmp_path, switch)
    approved = exec_fortios.request("poe-cycle", "lab", switch.key, "test", "cycle", "port-guard-1", switch.key)
    warn = exec_fortios.preview(runtime, "lab", "poe-cycle", approved)
    assert warn["result"] == "ready", warn
    reads, outcomes = [], []
    original_query, original_prepare = switch.check_query, exec_fortios.oneshot_prepare
    original_before = exec_fortios.oneshot_before_reset

    def record(text):
        reads.append(text)
        return original_query(text)

    def prepare(access, plan):
        # after the apply prechecks, before the repeated check
        reads.append("<prepare>")
        if change == "detail_unreadable":
            switch.ap_binding_reads[command] = blocks[0]
        return original_prepare(access, plan)

    def before_reset(access, plan):
        try:
            original_before(access, plan)
        except Exception as exc:
            outcomes.append(exc)
            raise
        outcomes.append(None)

    monkeypatch.setattr(switch, "check_query", record)
    monkeypatch.setattr(exec_fortios, "oneshot_prepare", prepare)
    monkeypatch.setattr(exec_fortios, "oneshot_before_reset", before_reset)
    with gate.use(enforcing(warn)):
        preview = exec_fortios.preview(runtime, "lab", "poe-cycle", approved)
        assert preview["result"] == "ready", preview.get("reasons")
        result = exec_fortios.apply(runtime, "lab", "poe-cycle", approved, expected_plan_sha256=preview["plan_sha256"])
    # the repeated check reads the neighbor detail again after oneshot_prepare
    assert command in reads[reads.index("<prepare>"):]
    assert len(outcomes) == 1
    if change is None:
        assert result["result"] == "confirmed", result
        assert outcomes == [None]
        assert switch.applied_blocks == [[fortios.switch_poe_reset(switch.key)]]
    else:
        assert result["result"] == "rejected", result
        assert "port_neighbor_unreadable" in str(result)
        assert isinstance(outcomes[0], Rejected) and outcomes[0].reason_codes == ["port_neighbor_unreadable"]
        assert switch.applied_blocks == []


@pytest.mark.parametrize("impact", [None, "3"])
def test_access_point_with_a_failed_management_path_reading_is_refused_in_enforce(tmp_path, monkeypatch, impact):
    """The platform reports a failed reading of the management path (as T1-T6 will through observe_management);
    an identified access point is refused, with and without the consent, and warn keeps 1.0.18."""
    from test_exos_oneshot_endpoints import Port3Switch, preview_port3
    from netops_admin import plugin_host

    # The plugin reaches guard_switch through the Admin host group, bound once per process (plugin_host.host() is
    # cached); replacing the module attribute would not reach a host assembled by an earlier test.
    neighbors = plugin_host.host().endpoint_neighbors
    original = neighbors.guard_switch

    def guard_and_fail_reading(*args, **kwargs):
        result = original(*args, **kwargs)
        port_guard.observe_management(None, "show iproute: % Invalid input")
        return result

    monkeypatch.setattr(neighbors, "guard_switch", guard_and_fail_reading)
    device = Port3Switch()
    warn = preview_port3(tmp_path / "warn", device, "poe-cycle")
    assert warn["result"] == "ready", warn
    with gate.use(enforcing(warn)):
        preview = preview_port3(tmp_path / ("enforce-%s" % impact), device, "poe-cycle", impact=impact)
    refused(preview, "port_management_path_unreadable")
    assert "show iproute" in preview["reasons"][0]
