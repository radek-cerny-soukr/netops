"""Refuse unsafe port changes when IOS or NX-OS cannot establish the preconditions."""

import pytest

from netops_admin import execute, gate
from netops_admin.access import AccessError
from test_ios_ios_port_maintenance import BOUNCE, POE, PORT, codes, cycle, device_with, ios_cycle, runtime_for
from test_ios_port_guard import new_reads, preview, refused, setup
from test_nxos_nxos_routing_admin import (
    DHCP_CONFIG, RELAY_KEY, RELAY_QUERY, ReplayMeasuredChanges, layer3_request, make_runtime, measured,
)
from test_port_guard import enforcing, recorded


@pytest.mark.parametrize("failure", ["timeout", "invalid-prefix"])
def test_management_route_unreadable_blocks_bounce(tmp_path, monkeypatch, failure):
    device, runtime, port, answers, peer = setup("ios", tmp_path, monkeypatch)
    warn = preview(runtime, BOUNCE, port, port)
    assert warn["result"] == "ready"
    route = f"show ip route {peer}"
    query = device.query

    def read(command):
        if command == route and failure == "timeout":
            raise TimeoutError("route lookup timed out")
        return query(command)

    monkeypatch.setattr(device, "query", read)
    if failure == "invalid-prefix":
        answers[route] = answers["show ip route 0.0.0.0"].replace("0.0.0.0/0", "0.0.0.0/99")
    with recorded(monkeypatch, device) as commands, gate.use(enforcing(warn)):
        result = preview(runtime, BOUNCE, port, port)
    refused(result, "port_management_path_unreadable")
    assert route in result["reasons"][0]
    # The independent STP check still runs. No next-hop lookup or port command may follow.
    assert new_reads(commands) == [route, "show spanning-tree root"]
    assert not device.applied_blocks and not device.sent_lines


def test_unrecognized_power_state_blocks_poe_cycle(tmp_path):
    device = device_with("switchport mode access", poe={"device": True})
    runtime = runtime_for(tmp_path, device)
    command = f"show power inline {PORT}"
    device.query_override[command] = "Interface Admin Oper\nGi1/3 sideways on x 4 60.0\n"
    assert codes(ios_cycle.preview, runtime, "lab-ios", POE, cycle(POE, impact=PORT)) == ["poe_state_unreadable"]
    assert device.queries[-1] == command
    assert not device.sent_lines and device.timer is None


@pytest.mark.parametrize("command, detail", [
    ("show interface vlan 3900", "SVI operational state"),
    ("show users", "current SSH session source or VRF"),
    (RELAY_QUERY, "DHCP relay readback"),
])
def test_svi_or_relay_read_failure_prevents_change(tmp_path, monkeypatch, command, detail):
    device = ReplayMeasuredChanges()
    device.set_svi_readback(up=True)
    runtime = make_runtime(tmp_path, device)

    def fail_read(read):
        def query(asked):
            if asked == command:
                raise AccessError("connection lost")
            return read(asked)
        return query

    monkeypatch.setattr(device, "query", fail_read(device.query))
    monkeypatch.setattr(device, "check_query", fail_read(device.check_query))
    with recorded(monkeypatch, device) as commands:
        result = execute.preview(runtime, "lab-nxos", layer3_request("dhcp-relay", RELAY_KEY, {}))
    refused(result, "port_usage_unreadable")
    assert detail in result["reasons"][0]
    assert commands[-1] == command
    assert not device.applied_blocks and device.clean()


@pytest.mark.parametrize("command, capture, detail", [
    (RELAY_QUERY, "relay-default-table", "DHCP relay IPv4 address"),
    (DHCP_CONFIG, "relay-default-config", "configured DHCP relay IPv4 address"),
])
def test_invalid_relay_address_prevents_change(tmp_path, monkeypatch, command, capture, detail):
    device = ReplayMeasuredChanges()
    runtime = make_runtime(tmp_path, device)
    malformed = measured(capture).replace(RELAY_KEY.split(":")[1], "192.0.2.999")
    if command == RELAY_QUERY:
        device.check_override = {command: malformed}
    else:
        device.interactive_answers[command] = malformed
    with recorded(monkeypatch, device) as commands:
        result = execute.preview(runtime, "lab-nxos", layer3_request("dhcp-relay", RELAY_KEY, {}))
    refused(result, "port_usage_unreadable")
    assert detail in result["reasons"][0]
    assert commands[-1] == command
    assert not device.applied_blocks and device.clean()
