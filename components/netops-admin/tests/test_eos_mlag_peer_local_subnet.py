"""EOS mlag-peer: the peer address must be another host in the subnet of the addressed local interface.

EOS keeps a `peer-address` line outside that subnet, or while the local interface has no address, and only warns
(measured on cEOSLab 4.36.1F, fixtures/eos_eos_mlag_admin/config-session__*.txt). Admin takes every "! " answer as a
refused line, so such a request passed the preview and failed after the write; the preview now refuses it before
anything is sent.

Real path: execute.preview / apply / undo over the EOS fake of test_eos_eos_mlag_admin.py, extended to answer the
mlag configuration lines like the measured device (the line is kept, the measured warning is the answer)."""
import dataclasses
import ipaddress
import re

import pytest

from netops_admin import execute
from netops_core.plugins.ar.plan import eos
from test_eos import make_runtime
from test_eos_eos_mlag_admin import FIXTURES, LabEOS, change, oob_management, round_trip

LOCAL = "Vlan4094"
NOT_CONFIGURED = "config-session__local-interface-not-configured.txt"
WITHOUT_IP = "config-session__peer-address-local-without-ip.txt"
OUTSIDE = "config-session__peer-address-outside-subnet.txt"


def measured(name):
    """The echo of the measured line and its answer (the warning row)."""
    rows = [row for row in (FIXTURES / name).read_text(encoding="utf-8").split("\n") if row]
    return rows[0], rows[-1] + "\n"


class MeasuredWarnings(LabEOS):
    """mlag configuration lines as the measured cEOSLab answers them: the line is kept, the answer is the warning."""

    def _line(self, line, mode):
        if mode[0] == "mlag" and line.startswith("local-interface ") and self.interface(line.split()[1]) is None:
            super()._line(line, mode)
            return measured(NOT_CONFIGURED)[1].replace("Vlan3999", line.split()[1])
        if mode[0] == "mlag" and line.startswith("peer-address "):
            super()._line(line, mode)
            local = next((row.split()[1] for row in self.section() if row.strip().startswith("local-interface ")),
                         None)
            rows = (self.interface(local) or []) if local else []
            address = next((row.split()[2] for row in rows if row.startswith("ip address ")), None)
            if address is None:
                return measured(WITHOUT_IP)[1]
            if ipaddress.IPv4Address(line.split()[1]) not in ipaddress.IPv4Interface(address).network:
                return measured(OUTSIDE)[1]
            return ""
        return super()._line(line, mode)


def lab(address=None):
    device = MeasuredWarnings()
    device._add_interface("Port-Channel200")
    device._add_interface(LOCAL)
    if address:
        device._set(LOCAL, re.compile("^ip address"), "ip address " + address)
    oob_management(device)
    device.saved = list(device.lines)
    return device


def peer(address):
    return change("mlag-peer", "global", {"local-interface": LOCAL, "peer-address": address,
                                          "peer-link": "Port-Channel200"})


def test_the_measured_warnings_are_refused_lines_for_admin():
    for name in (NOT_CONFIGURED, WITHOUT_IP, OUTSIDE):
        echo, answer = measured(name)
        assert eos.cli_error(echo + "\n" + answer) == answer.strip()


def test_a_peer_address_while_the_local_interface_has_no_address_is_refused_before_any_write(tmp_path):
    device = lab()
    runtime = make_runtime(tmp_path, device, firmware=device.firmware, simulate_unmeasured_profiles=True)
    preview = execute.preview(runtime, "lab-ceos", peer("192.0.2.2"))
    assert (preview["result"], preview["reason_codes"]) == ("rejected", ["eos_l2_dependency"]), preview
    assert "Local interface must have an IP address configured" in preview["reasons"][0]
    assert not device.applied_blocks and device.lines == device.saved


def test_a_peer_address_outside_the_local_subnet_is_refused_before_any_write(tmp_path):
    device = lab("192.0.2.1/30")
    runtime = make_runtime(tmp_path, device, firmware=device.firmware, simulate_unmeasured_profiles=True)
    for address in ("198.51.100.9", "192.0.2.1", "192.0.2.3"):
        preview = execute.preview(runtime, "lab-ceos", peer(address))
        assert (preview["result"], preview["reason_codes"]) == ("rejected", ["eos_l2_dependency"]), (address, preview)
        assert "Peer address must be in local-interface's subnet" in preview["reasons"][0]
    assert not device.applied_blocks and device.lines == device.saved


def test_a_peer_address_in_the_local_subnet_is_written_without_a_warning_and_undone(tmp_path):
    device = lab("192.0.2.1/30")
    round_trip(tmp_path, device, peer("192.0.2.2"), ["mlag configuration", "local-interface " + LOCAL,
                                                     "peer-address 192.0.2.2", "peer-link Port-Channel200"])
    assert not device.section()


# ---- Management0 in the default VRF next to the addressed MLAG control SVI -----------------------------------------
#
# Admin takes an addressed default-VRF SVI as a management path whenever Management0 is in the default VRF too
# (exec_eos._management_svi, the behaviour before S-A2-r2). The r2 exception that let such a change pass on a proof from
# the configuration was removed in: the configuration cannot prove the path of the SSH answers (a route leaked into
# the default VRF by `router general`, or any route or process Admin does not model, can send them over the SVI), so
# the SVI stays protected (fail-closed). A separate management VRF (oob_management) stays allowed.

MANAGEMENT = "198.51.100.200/25"
ADMIN_HOST = "198.51.100.142"


def default_vrf_management(device, tmp_path, *, address=MANAGEMENT.split("/")[0], routing=False):
    """Management0 (no vrf line) and SSH in the default VRF; the routing process of the baseline is removed unless
    `routing`; the runtime connects to `address`."""
    device._set("Management0", re.compile("^vrf "))
    device._set("Management0", re.compile("^ip address "), "ip address " + MANAGEMENT)
    device.ssh_source = ADMIN_HOST
    device.ssh_status = device.ssh_status.replace("SSHD status for VRF MGMT: enabled", "").replace(
        "SSHD status for Default VRF: disabled", "SSHD status for Default VRF: enabled")
    if not routing:
        start, end = device._block("router ospf 29")
        del device.lines[start:end + 1]
    device.saved = list(device.lines)
    runtime = make_runtime(tmp_path, device, firmware=device.firmware, simulate_unmeasured_profiles=True)
    runtime.config.devices["lab-ceos"] = dataclasses.replace(runtime.config.devices["lab-ceos"], address=address)
    from enrollment_helpers import certify
    return certify(runtime, device, "lab-ceos")


def leak_route_to_the_admin_host(device):
    """The reproduction of the r2 review: a more specific route to the Admin host from another VRF, next hop the MLAG
    peer behind the SVI, imported into the default VRF by `router general` (no `ip route` line without `vrf` and no
    routing protocol of the default VRF)."""
    device.insert("ip route vrf LEAK %s/32 192.0.2.2" % ADMIN_HOST, "router general", "   vrf default",
                  "      leak routes source-vrf LEAK subscribe-policy LEAK-ADMIN", "   !", "!")
    device.saved = list(device.lines)


def stp_vlan_on_the_svi(device):
    device.lines[device.lines.index("spanning-tree mode mstp")] = "spanning-tree mode rapid-pvst"
    device._add_vlan(LOCAL.removeprefix("Vlan"))
    device.saved = list(device.lines)


@pytest.mark.parametrize("table", ["mlag-peer", "stp-vlan"])
@pytest.mark.parametrize("leak", [False, True], ids=["separate_subnets", "router_general_leak"])
def test_an_addressed_svi_next_to_management0_in_the_default_vrf_stays_protected(tmp_path, table, leak):
    device = lab("192.0.2.1/30")
    runtime = default_vrf_management(device, tmp_path)
    assert "vrf" not in " ".join(device.interface("Management0"))
    if table == "stp-vlan":
        stp_vlan_on_the_svi(device)
    if leak:
        leak_route_to_the_admin_host(device)
    item = peer("192.0.2.2") if table == "mlag-peer" else change("stp-vlan", LOCAL.removeprefix("Vlan"),
                                                                    {"priority": 20480})
    preview = execute.preview(runtime, "lab-ceos", item)
    assert (preview["result"], preview["reason_codes"]) == ("rejected", ["port_management_vlan"]), preview
    assert not device.applied_blocks and device.lines == device.saved


def test_a_peer_with_management_in_its_own_vrf_stays_allowed_next_to_a_leak_into_the_default_vrf(tmp_path):
    """The positive case that stays allowed: Management0 and SSH in a separate VRF; a route leaked into the default VRF
    does not touch the management path."""
    device = lab("192.0.2.1/30")
    leak_route_to_the_admin_host(device)
    round_trip(tmp_path, device, peer("192.0.2.2"), ["mlag configuration", "local-interface " + LOCAL,
                                                     "peer-address 192.0.2.2", "peer-link Port-Channel200"])
    assert not device.section()


@pytest.mark.parametrize("case", ["session_from_the_svi", "routed_session", "target_on_the_svi", "specific_route",
                                  "routing_protocol", "overlapping_subnets", "writer_not_seen"])
def test_the_mlag_svi_on_the_management_path_stays_protected(tmp_path, case):
    local, peer_address = "192.0.2.1/30", "192.0.2.2"
    if case == "overlapping_subnets":
        local, peer_address = "198.51.100.129/30", "198.51.100.130"
    device = lab(local)
    runtime = default_vrf_management(device, tmp_path, routing=case == "routing_protocol",
                                     address="192.0.2.1" if case == "target_on_the_svi" else
                                     MANAGEMENT.split("/")[0])
    if case == "session_from_the_svi":
        device.ssh_source = "192.0.2.2"
    if case == "routed_session":
        device.ssh_source = "203.0.113.40"
    if case == "specific_route":
        device.lines.insert(device.lines.index("ip route 0.0.0.0/0 203.0.113.1") + 1,
                            "ip route %s/32 192.0.2.2" % ADMIN_HOST)
        device.saved = list(device.lines)
    if case == "writer_not_seen":
        # only a session of another account (not one of Admin) is established: the write account is not seen
        answer = device.query

        def query(command, *args, **kwargs):
            text = answer(command, *args, **kwargs)
            return text.replace('"netops-admin"', '"operator"') if command == "show users detail | json" else text

        device.query = query
    preview = execute.preview(runtime, "lab-ceos", peer(peer_address))
    assert (preview["result"], preview["reason_codes"]) == ("rejected", ["port_management_vlan"]), preview
    assert not device.applied_blocks and device.lines == device.saved


# ---- a stored peer address outside the subnet: the undo could not write it back ------------------------------------
#
# EOS keeps such a line with the measured warning; a change that repairs or removes it would be confirmed, but its
# undo would have to write the old address again and fail on the warning (eos_l2_dependency after the change). The
# preview refuses it before anything is sent and says why.


def stored_outside_peer(device):
    device.insert("mlag configuration", "   local-interface " + LOCAL, "   peer-address 198.51.100.9",
                  "   peer-link Port-Channel200", "!")
    device.saved = list(device.lines)


@pytest.mark.parametrize("item", [
    pytest.param(lambda: peer("192.0.2.2"), id="repair"),
    pytest.param(lambda: change("mlag-peer", "global", {"peer-address": None}), id="remove"),
])
def test_a_change_whose_undo_would_write_the_stored_outside_peer_again_is_refused(tmp_path, item):
    device = lab("192.0.2.1/30")
    stored_outside_peer(device)
    runtime = make_runtime(tmp_path, device, firmware=device.firmware, simulate_unmeasured_profiles=True)
    preview = execute.preview(runtime, "lab-ceos", item())
    assert (preview["result"], preview["reason_codes"]) == ("rejected", ["eos_l2_dependency"]), preview
    assert preview["reasons"][0].startswith("the MLAG peer settings before the change cannot be restored"), preview
    assert "Peer address must be in local-interface's subnet" in preview["reasons"][0]
    assert not device.applied_blocks and device.lines == device.saved


def test_adding_only_the_local_interface_to_a_stored_peer_address_is_refused_in_the_preview(tmp_path):
    """a valid stored peer address without a local interface; the request only sets the local
    interface. The undo would remove it again and leave the peer address without a local interface, which EOS answers
    with a warning and the planner of the undo refuses, so the change is refused already in the preview."""
    device = lab("192.0.2.1/30")
    device.insert("mlag configuration", "   peer-address 192.0.2.2", "   peer-link Port-Channel200", "!")
    device.saved = list(device.lines)
    runtime = make_runtime(tmp_path, device, firmware=device.firmware, simulate_unmeasured_profiles=True)
    item = change("mlag-peer", "global", {"local-interface": LOCAL})
    preview = execute.preview(runtime, "lab-ceos", item)
    assert (preview["result"], preview["reason_codes"]) == ("rejected", ["eos_l2_dependency"]), preview
    assert preview["reasons"][0].startswith("the MLAG peer settings before the change cannot be restored"), preview
    assert "Local interface must have an IP address configured" in preview["reasons"][0]
    assert not device.applied_blocks and device.lines == device.saved


def test_a_change_from_a_valid_stored_peer_is_written_and_undone(tmp_path):
    device = lab("192.0.2.1/29")
    device.insert("mlag configuration", "   local-interface " + LOCAL, "   peer-address 192.0.2.2",
                  "   peer-link Port-Channel200", "!")
    device.saved = list(device.lines)
    stored = sorted(row.strip() for row in device.section())
    runtime = make_runtime(tmp_path, device, firmware=device.firmware, simulate_unmeasured_profiles=True)
    preview = execute.preview(runtime, "lab-ceos", peer("192.0.2.3"))
    assert preview["result"] == "ready", preview
    assert preview["commands"] == ["configure terminal", "mlag configuration", "peer-address 192.0.2.3", "end"]
    record = execute.apply(runtime, "lab-ceos", peer("192.0.2.3"), expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", (record.get("reason"), record["steps"])
    reason = "Restore the measured baseline"
    undo = execute.preview_undo(runtime, record["change_id"], reason, issue=True)
    assert undo["result"] == "ready", undo
    restored = execute.undo(runtime, record["change_id"], reason, expected_plan_sha256=undo["plan_sha256"])
    assert restored["result"] == "confirmed", (restored.get("reason"), restored["steps"])
    # the fake keeps the rewritten line first; the order of the lines in the section is not part of the state
    assert sorted(row.strip() for row in device.section()) == stored
