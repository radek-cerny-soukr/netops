"""E21 (1.0.16) EOS Admin guards of the management path, the SPAN ports, the trunk class and the restore plan:

1. a shutdown of a routed Port-Channel checks the egress interface of the live route to every SSH peer in its VRF;
2. an approved undo skips only the new endpoint_impact, never the live checks of the current impact;
3. the occupancy of SPAN ports counts every source and destination line of the other sessions;
4. uplink-port treats only switchport mode trunk (or LAG membership) as a trunk;
5. the restore preflight compares the actual management path (in-band SVI, its VLAN and ports, routes).
The simulated cEOS is the interpreter of test_eos_e21_profiles (E21Device)."""
from __future__ import annotations

import pytest

from fake_eos import FakeEos
from netops_admin import execute, plugin_host
from netops_admin.errors import Rejected
from test_eos import make_runtime, request
from test_eos_e21_profiles import DEVICE, E21Device, run_change

eos = plugin_host.family_layer("eos", "plan.eos")
eos_access_profiles = plugin_host.family_layer("eos", "plan.eos_access_profiles")
eos_forwarding_profiles = plugin_host.family_layer("eos", "plan.eos_forwarding_profiles")
eos_maintenance = plugin_host.family_layer("eos", "adapter.eos_maintenance")

PEER = "192.0.2.36"  # SSH source of the writer and the check account in the fake


def outcome_of(call, *args, **kwargs):
    try:
        return call(*args, **kwargs)
    except Rejected as exc:
        return {"result": "rejected", "reason_codes": exc.reason_codes, "reasons": exc.reasons}


def routed_channel(device, *, shutdown=False):
    """Port-Channel20: routed (no switchport, 198.51.100.8/31), member Ethernet14; the SSH peer is in no subnet of it."""
    start, stop = device._block("interface Ethernet14")
    device.lines[start + 1:stop] = ["   channel-group 20 mode active"]
    position = device.lines.index("interface Loopback0")
    device.lines[position:position] = ["interface Port-Channel20", *(["   shutdown"] if shutdown else []),
                                       "   no switchport", "   ip address 198.51.100.8/31", "!"]
    device.saved = list(device.lines)
    return device


def shutdown_request(key):
    return request(table="uplink-port", op="update", key=key, changes={"admin-state": "disabled"},
                   endpoint_impact=key)


# ---- 1. routed Port-Channel: route to the SSH peers ----

@pytest.mark.parametrize("key", ["Port-Channel20", "Ethernet14"])
def test_routed_port_channel_carrying_the_route_to_the_ssh_peer_is_refused(tmp_path, key):
    # the peer is outside every connected subnet of the Port-Channel; only its live route leaves through it
    device = routed_channel(E21Device())
    device.routes[PEER] = "Port-Channel20"
    runtime = make_runtime(tmp_path, device)
    outcome = outcome_of(execute.preview, runtime, DEVICE, shutdown_request(key))
    assert outcome["result"] == "rejected" and "port_management_interface" in outcome["reason_codes"], outcome
    assert "show ip route vrf default %s | json" % PEER in device.route_queries
    assert not device.applied_blocks


def test_routed_port_channel_off_the_management_route_is_ready(tmp_path):
    device = routed_channel(E21Device())
    device.routes[PEER] = "Management0"
    runtime = make_runtime(tmp_path, device)
    preview = execute.preview(runtime, DEVICE, shutdown_request("Port-Channel20"))
    assert preview["result"] == "ready", preview
    assert any("do not leave through Port-Channel20" in line for line in preview["prechecks"]), preview["prechecks"]


@pytest.mark.parametrize(("route", "source", "code"), [
    ("unreadable", PEER, "eos_l2_readback_unreadable"),
    # the peer in the connected subnet of the Port-Channel
    ("Management0", "198.51.100.9", "port_management_interface"),
])
def test_routed_port_channel_with_an_undetermined_or_connected_path_is_refused(tmp_path, route, source, code):
    device = routed_channel(E21Device())
    device.ssh_source = source
    device.routes[source] = route
    runtime = make_runtime(tmp_path, device)
    outcome = outcome_of(execute.preview, runtime, DEVICE, shutdown_request("Port-Channel20"))
    assert outcome["result"] == "rejected" and code in outcome["reason_codes"], outcome
    assert not device.applied_blocks


@pytest.mark.parametrize("key", ["Port-Channel20", "Ethernet14"])
def test_routed_port_channel_without_a_route_to_the_ssh_peer_in_its_vrf_is_refused(tmp_path, key):
    # an empty answer does not determine the return path of the SSH session (it may use another VRF): fail closed,
    # also when the request names the member and Admin checks the carrying Port-Channel
    device = routed_channel(E21Device())
    device.routes[PEER] = None
    runtime = make_runtime(tmp_path, device)
    outcome = outcome_of(execute.preview, runtime, DEVICE, shutdown_request(key))
    assert outcome["result"] == "rejected" and "eos_l2_readback_unreadable" in outcome["reason_codes"], outcome
    assert any("no route to the SSH peer %s" % PEER in reason for reason in outcome["reasons"]), outcome
    assert "show ip route vrf default %s | json" % PEER in device.route_queries
    assert not device.applied_blocks


@pytest.mark.parametrize(("default_ssh", "egress", "ready"), [
    ("disabled", "Management0", True),
    ("enabled", "Management0", False),
    ("disabled", "Port-Channel20", False),
    ("disabled", None, False),
])
def test_routed_channel_without_a_local_route_checks_a_proven_ssh_vrf(tmp_path, default_ssh, egress, ready):
    device = routed_channel(E21Device())
    start, stop = device._block("interface Management0")
    device.lines.insert(stop, "   vrf MGMT")
    device.saved = list(device.lines)
    device.ssh_status = f"SSHD status for Default VRF: {default_ssh}\nSSHD status for VRF MGMT: enabled\n"
    device.routes["default", PEER] = None
    device.routes["MGMT", PEER] = egress
    runtime = make_runtime(tmp_path, device)
    outcome = outcome_of(execute.preview, runtime, DEVICE, shutdown_request("Port-Channel20"))
    if ready:
        assert outcome["result"] == "ready", outcome
        assert any("in VRF MGMT" in line for line in outcome["prechecks"])
    else:
        assert outcome["result"] == "rejected" and "eos_l2_readback_unreadable" in outcome["reason_codes"], outcome
    assert (f"show ip route vrf MGMT {PEER} | json" in device.route_queries) == (default_ssh == "disabled")
    assert not device.applied_blocks


def test_undo_that_shuts_a_port_with_an_undetermined_management_route_is_refused(tmp_path):
    device = routed_channel(E21Device(), shutdown=True)
    req = request(table="uplink-port", op="update", key="Port-Channel20", changes={"admin-state": "enabled"},
                  endpoint_impact="Port-Channel20")
    runtime, before, preview, record = run_change(tmp_path, device, req)
    assert record["result"] == "confirmed", record
    device.routes[PEER] = None  # the VRF of the Port-Channel no longer has a route to the SSH peer
    undo = outcome_of(execute.preview_undo, runtime, record["change_id"], "undo E21 test", issue=True)
    assert undo["result"] == "rejected" and "eos_l2_readback_unreadable" in undo["reason_codes"], undo
    assert any("manual intervention" in reason for reason in undo["reasons"]), undo
    assert "shutdown" not in device.interface("Port-Channel20")


# ---- 2. undo keeps the live checks ----

@pytest.mark.parametrize(("risk", "code"), [("lldp", "port_lldp_neighbor"), ("mac", "port_learned_mac")])
def test_undo_that_restores_a_mirror_destination_with_an_endpoint_is_refused(tmp_path, risk, code):
    device = E21Device()
    device.lines[device.lines.index("end"):device.lines.index("end")] = [
        "monitor session S0 source Ethernet10", "monitor session S0 destination Ethernet11"]
    device._canonical()
    device.saved = list(device.lines)
    req = request(table="monitor-session", op="delete", key="S0", changes={}, endpoint_impact="S0")
    runtime, before, preview, record = run_change(tmp_path, device, req)
    assert record["result"] == "confirmed", record
    # after the session is gone, Ethernet11 gets an endpoint; running-config does not change
    if risk == "lldp":
        device.lldp_ports = ["Ethernet11"]
    else:
        device.learned_macs["Ethernet11"] = 1
    after = device.snapshot()
    undo = outcome_of(execute.preview_undo, runtime, record["change_id"], "undo E21 test", issue=True)
    assert undo["result"] == "rejected" and code in undo["reason_codes"], undo
    assert any("manual intervention" in reason for reason in undo["reasons"]), undo
    assert device.snapshot() == after


def test_undo_that_shuts_a_port_now_carrying_the_management_route_is_refused(tmp_path):
    device = routed_channel(E21Device(), shutdown=True)
    req = request(table="uplink-port", op="update", key="Port-Channel20", changes={"admin-state": "enabled"},
                  endpoint_impact="Port-Channel20")
    runtime, before, preview, record = run_change(tmp_path, device, req)
    assert record["result"] == "confirmed", record
    assert "shutdown" not in device.interface("Port-Channel20")
    device.routes[PEER] = "Port-Channel20"  # the management route moved to the Port-Channel meanwhile
    undo = outcome_of(execute.preview_undo, runtime, record["change_id"], "undo E21 test", issue=True)
    assert undo["result"] == "rejected" and "port_management_interface" in undo["reason_codes"], undo
    assert any("manual intervention" in reason for reason in undo["reasons"]), undo
    assert "shutdown" not in device.interface("Port-Channel20")


def test_undo_without_a_new_risk_still_needs_no_endpoint_impact(tmp_path):
    device = routed_channel(E21Device(), shutdown=True)
    req = request(table="uplink-port", op="update", key="Port-Channel20", changes={"admin-state": "enabled"},
                  endpoint_impact="Port-Channel20")
    runtime, before, preview, record = run_change(tmp_path, device, req)
    undo = execute.preview_undo(runtime, record["change_id"], "undo E21 test", issue=True)
    assert undo["result"] == "ready", undo
    assert any("do not leave through Port-Channel20" in line for line in undo["prechecks"]), undo["prechecks"]
    returned = execute.undo(runtime, record["change_id"], "undo E21 test", undo["plan_sha256"])
    assert returned["result"] == "confirmed", returned
    assert device.snapshot() == before


# ---- 3. SPAN port occupancy ----

def span_device(*lines):
    device = E21Device()
    device.lines[device.lines.index("end"):device.lines.index("end")] = list(lines)
    device._canonical()
    device.saved = list(device.lines)
    return device


@pytest.mark.parametrize(("lines", "destination", "code"), [
    # the second source of S0 is the destination of the new session
    (("monitor session S0 source Ethernet10", "monitor session S0 source Ethernet12 tx",
      "monitor session S0 destination Ethernet11"), "Ethernet12", "port_in_use"),
    (("monitor session S0 source Ethernet10", "monitor session S0 destination Ethernet12"), "Ethernet12",
     "port_in_use"),
    # a list or a range of ports: the occupancy cannot be determined
    (("monitor session S0 source Ethernet10", "monitor session S0 source Ethernet6-7 rx",
      "monitor session S0 destination Ethernet11"), "Ethernet12", "port_usage_unreadable"),
    (("monitor session S0 source Ethernet10, Ethernet12", "monitor session S0 destination Ethernet11"),
     "Ethernet9", "port_usage_unreadable"),
    # the whole line is validated, not only its first port: a list with spaces and commas, a list with spaces,
    # a list without spaces, a range, a destination list and an unknown trailing token
    (("monitor session S0 source Ethernet10 , Ethernet12", "monitor session S0 destination Ethernet11"),
     "Ethernet9", "port_usage_unreadable"),
    (("monitor session S0 source Ethernet10 Ethernet12", "monitor session S0 destination Ethernet11"),
     "Ethernet9", "port_usage_unreadable"),
    (("monitor session S0 source Ethernet10,Ethernet12", "monitor session S0 destination Ethernet11"),
     "Ethernet9", "port_usage_unreadable"),
    (("monitor session S0 source Ethernet1-4", "monitor session S0 destination Ethernet11"),
     "Ethernet9", "port_usage_unreadable"),
    (("monitor session S0 source Ethernet10", "monitor session S0 destination Ethernet11 , Ethernet12"),
     "Ethernet9", "port_usage_unreadable"),
    (("monitor session S0 source Ethernet10 rx Ethernet12", "monitor session S0 destination Ethernet11"),
     "Ethernet9", "port_usage_unreadable"),
], ids=["second-source", "destination", "range-rx", "comma-attached", "comma-spaced", "space-list", "comma-list",
        "range", "destination-list", "token-after-direction"])
def test_span_destination_used_by_any_line_of_another_session_is_refused(tmp_path, lines, destination, code):
    device = span_device(*lines)
    runtime = make_runtime(tmp_path, device)
    req = request(table="monitor-session", op="create", key="S1",
                  changes={"source": "Ethernet13", "destination": destination}, endpoint_impact="S1")
    outcome = outcome_of(execute.preview, runtime, DEVICE, req)
    assert outcome["result"] == "rejected" and code in outcome["reason_codes"], outcome
    assert not device.applied_blocks


def test_session_ports_lists_every_source_destination_and_channel_member():
    device = routed_channel(span_device("monitor session S0 source Ethernet10",
                                        "monitor session S0 source Port-Channel20 rx",
                                        "monitor session S0 destination Ethernet11",
                                        "monitor session S2 destination Cpu",
                                        "monitor session S2 source Ethernet9"))
    snapshot = eos.load(device.snapshot(), "4.36.1F")
    assert eos_access_profiles.session_ports(snapshot) == {
        "S0": ({"Ethernet10", "Port-Channel20", "Ethernet14"}, {"Ethernet11"}),
        "S2": ({"Ethernet9"}, set()),
    }


@pytest.mark.parametrize("direction", ["", " rx", " tx", " both"])
def test_span_filtered_source_is_counted_without_blocking_a_free_destination(tmp_path, direction):
    # Derived from the Arista EOS Data Transfer command reference, monitor session source ip access-group.
    device = span_device("monitor session S0 source Ethernet10",
                         f"monitor session S0 source Ethernet12{direction} ip access-group MIRROR-ACL",
                         "monitor session S0 destination Ethernet11")
    runtime = make_runtime(tmp_path, device)
    req = request(table="monitor-session", op="create", key="S1",
                  changes={"source": "Ethernet13", "destination": "Ethernet9"}, endpoint_impact="S1")
    assert execute.preview(runtime, DEVICE, req)["result"] == "ready"
    occupied = request(table="monitor-session", op="create", key="S1",
                       changes={"source": "Ethernet13", "destination": "Ethernet12"}, endpoint_impact="S1")
    outcome = outcome_of(execute.preview, runtime, DEVICE, occupied)
    assert outcome["result"] == "rejected" and "port_in_use" in outcome["reason_codes"], outcome


# ---- 4. uplink-port classification ----

@pytest.mark.parametrize("lines", [
    ["switchport mode dot1q-tunnel"],
    ["switchport mode dot1q-tunnel", "switchport trunk allowed vlan 30"],
    ["switchport trunk allowed vlan 30"],
    ["switchport mode trunk phone"],
    ["no switchport", "switchport mode trunk"],
])
def test_uplink_port_refuses_a_port_that_is_not_a_trunk(tmp_path, lines):
    device = E21Device()
    start, stop = device._block("interface Ethernet6")
    device.lines[start + 1:stop] = ["   " + line for line in lines]
    device.saved = list(device.lines)
    runtime = make_runtime(tmp_path, device)
    outcome = outcome_of(execute.preview, runtime, DEVICE, shutdown_request("Ethernet6"))
    assert outcome["result"] == "rejected" and "port_unsupported_interface" in outcome["reason_codes"], outcome
    assert eos_forwarding_profiles.uplink_kind(eos.load(device.snapshot(), "4.36.1F"), "Ethernet6") is None
    assert not device.applied_blocks


def test_uplink_kind_of_trunk_lag_member_and_port_channel():
    snapshot = eos.load(routed_channel(E21Device()).snapshot(), "4.36.1F")
    kinds = {name: eos_forwarding_profiles.uplink_kind(snapshot, name)
             for name in ("Ethernet5", "Ethernet14", "Port-Channel20", "Ethernet10")}
    assert kinds == {"Ethernet5": "trunk", "Ethernet14": "lag-member", "Port-Channel20": "port-channel",
                     "Ethernet10": None}


# ---- 5. restore preflight: actual management path ----

ACCOUNTS = ("admin", "netops-admin", "netops-ro")
META = {"model": "cEOSLab", "version": "4.36.1F"}
INBAND = "203.0.113.254"  # Vlan10, carried by the trunks Ethernet1-5


def running():
    return FakeEos().snapshot()


def backup_of(text):
    return "\n".join(line for line in text.split("\n") if not line.startswith("> ")) + "\n"


def preflight(backup_text, *, addresses=(INBAND,), current=None):
    return eos_maintenance.restore_preflight(backup_of(backup_text), META, current or running(), ACCOUNTS,
                                             unsaved=False, management_addresses=addresses)


def test_restore_preflight_ready_names_the_path_and_requires_readback_and_access_before_commit():
    base = running()
    plan = preflight(base.replace("interface Ethernet10\n", "interface Ethernet10\n   description restored\n"))
    assert plan["result"] == "ready" and plan["changed_statements"] == 1, plan
    assert any("Vlan10" in item and "VRF default" in item for item in plan["checked"]), plan["checked"]
    assert plan["commands"][1:] == ["rollback clean-config", "copy flash:%s.cfg session-config"
                                    % plan["commands"][0].split()[-1], "commit timer 00:10:00"]
    assert plan["return"][0].endswith(" abort")
    assert plan["order"] == ["transfer", "commands", "verify_before_commit", "confirm", "after"]
    readback, access = plan["verify_before_commit"]
    assert readback.startswith("readback: show running-config") and plan["backup_sha256"][:12] in readback
    assert access.startswith("access: a new SSH login") and INBAND in access
    assert "write memory only after confirm" in plan["rule"]
    assert plan["after"] == ["write memory"] and plan["executed_by_admin"] is False


@pytest.mark.parametrize("change", [
    # the in-band SVI of Admin gets another address (the fix of finding 5)
    lambda text: text.replace("interface Vlan10\n   ip address 203.0.113.254/24",
                              "interface Vlan10\n   ip address 203.0.113.250/24"),
    # the SVI keeps its address, any other line of it changes
    lambda text: text.replace("interface Vlan10\n", "interface Vlan10\n   shutdown\n"),
    # its VLAN
    lambda text: text.replace("vlan 10\n   name D10", "vlan 10\n   name OTHER"),
    # a port that carries the VLAN
    lambda text: text.replace("interface Ethernet3\n   switchport trunk allowed vlan 10,20",
                              "interface Ethernet3\n   switchport trunk allowed vlan 20"),
    # a new port that carries the VLAN
    lambda text: text.replace("interface Ethernet9\n", "interface Ethernet9\n   switchport access vlan 10\n"),
    # the static route of the management VRF and the routing process
    lambda text: text.replace("ip route 0.0.0.0/0 203.0.113.1", "ip route 0.0.0.0/0 203.0.113.2"),
    lambda text: text.replace("   max-lsa 12000", "   max-lsa 11000"),
], ids=["svi-address", "svi-line", "vlan", "carrying-port", "new-carrying-port", "route", "router"])
def test_restore_preflight_refuses_a_change_of_the_in_band_management_path(change):
    base = running()
    changed = change(base)
    assert changed != base
    with pytest.raises(Rejected) as caught:
        preflight(changed)
    assert caught.value.reason_codes == ["eos_restore_management_path"]


@pytest.mark.parametrize("addresses", [(), ("192.0.2.99",), ("not-an-address",)],
                         ids=["none", "not-on-the-switch", "invalid"])
def test_restore_preflight_refuses_an_unproven_management_path(addresses):
    with pytest.raises(Rejected) as caught:
        preflight(running(), addresses=addresses)
    assert caught.value.reason_codes == ["eos_restore_management_path"]


def routed_management_channel(text):
    """Routed Port-Channel20 (198.51.100.8/31, members Ethernet14 and Ethernet15) carrying the static route back to the
    Admin network 192.0.2.0/24 in the management VRF default."""
    text = text.replace("interface Ethernet14\n", "interface Ethernet14\n   channel-group 20 mode active\n")
    text = text.replace("interface Ethernet15\n", "interface Ethernet15\n   channel-group 20 mode active\n")
    text = text.replace("!\ninterface Loopback0\n", "!\ninterface Port-Channel20\n   no switchport\n"
                        "   ip address 198.51.100.8/31\n!\ninterface Loopback0\n")
    return text.replace("ip route 0.0.0.0/0 203.0.113.1\n",
                        "ip route 0.0.0.0/0 203.0.113.1\nip route 192.0.2.0/24 198.51.100.9\n")


def without_members(text):
    return text.replace("   channel-group 20 mode active\n", "")


@pytest.mark.parametrize("variant", [
    lambda text: text,  # the route names the next hop in the subnet of the Port-Channel
    lambda text: text.replace("ip route 192.0.2.0/24 198.51.100.9", "ip route 192.0.2.0/24 Port-Channel20"),
], ids=["next-hop", "egress-interface"])
def test_restore_preflight_refuses_a_backup_that_removes_the_members_of_the_routed_return_channel(variant):
    current = variant(routed_management_channel(running()))
    assert "channel-group 20" in current
    # the backup keeps Port-Channel20 and the route, only its members lose channel-group
    with pytest.raises(Rejected) as caught:
        preflight(without_members(current), current=current)
    assert caught.value.reason_codes == ["eos_restore_management_path"]


def test_restore_preflight_refuses_a_backup_that_removes_the_members_of_the_management_channel():
    # the management address itself is on the routed Port-Channel
    current = routed_management_channel(running())
    with pytest.raises(Rejected) as caught:
        preflight(without_members(current), addresses=("198.51.100.8",), current=current)
    assert caught.value.reason_codes == ["eos_restore_management_path"]


def test_restore_preflight_keeps_a_routed_return_channel_with_its_members_ready():
    current = routed_management_channel(running())
    plan = preflight(current.replace("interface Ethernet10\n", "interface Ethernet10\n   description restored\n"),
                     current=current)
    assert plan["result"] == "ready" and plan["changed_statements"] == 1, plan


def test_management_path_refusal_omits_changed_statement():
    changed = running().replace("interface Ethernet9\n", "interface Ethernet9\n   switchport access vlan 10\n")
    with pytest.raises(Rejected) as caught:
        preflight(changed)
    assert caught.value.reason_codes == ["eos_restore_management_path"]
    assert "Ethernet9" in str(caught.value)
    assert "switchport access vlan 10" not in str(caught.value)
