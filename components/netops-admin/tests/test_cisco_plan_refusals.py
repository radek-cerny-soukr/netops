"""Refuse Cisco plans when the existing state cannot be restored or the input is unsafe."""

import pytest

from fake_ios import FakeIos
from fake_nxos import FakeNxos
from netops_admin import execute
from test_cisco_preflight_failures import trace_reads
from test_cisco_routing_profiles import request
from test_ios import make_runtime as ios_runtime
from test_nxos import make_runtime as nxos_runtime


def refused(tmp_path, device, req, code, reason):
    if isinstance(device, FakeNxos):
        last = "show rollback log verify"
        device.saved = device._config()
        runtime, name = nxos_runtime(tmp_path, device), "lab-nxos"
    else:
        last = "show archive config differences nvram:startup-config system:running-config"
        device.saved = list(device.lines)
        runtime, name = ios_runtime(tmp_path, device), "lab-ios"
    before = device.snapshot()
    with pytest.MonkeyPatch.context() as patch:
        reads = trace_reads(patch, device)
        preview = execute.preview(runtime, name, req)
    assert reads[-1] == ("query", last)
    assert preview["result"] == "rejected", preview.get("reasons")
    assert preview["reason_codes"] == [code], preview["reasons"]
    assert reason in preview["reasons"][0]
    assert not device.applied_blocks and not device.saves
    assert device.snapshot() == before


@pytest.mark.parametrize("line,reason", [
    ("spanning-tree vlan 20-10 priority 4096", "ambiguous or unsupported VLAN statement"),
    ("no spanning-tree vlan 20-10", "cannot interpret disabled STP VLANs"),
])
def test_bad_stp_range(tmp_path, line, reason):
    device = FakeIos("iosvl2")
    device.lines.insert(device.lines.index("end"), line)
    req = request("stp-vlan-priority", "10", {"priority": 8192}, op="update", impact=True)
    refused(tmp_path, device, req, "port_usage_unreadable", reason)


def test_unrestorable_port_mtu(tmp_path):
    device = FakeIos("iosvl2")
    device.lines.insert(device.lines.index("interface " + device.port) + 1, " mtu auto")
    req = request("link-profile", device.port, {"mtu": 1600}, op="update")
    refused(tmp_path, device, req, "port_usage_unreadable", "ambiguous or unsupported configured mtu")


def test_storm_falling_threshold_above_rising(tmp_path):
    device = FakeIos("iosvl2")
    req = request("l2-guard", device.port, {"broadcast": "10 15"}, op="update")
    refused(tmp_path, device, req, "port_usage_unreadable", "invalid storm-control percentage")


@pytest.mark.parametrize("table,key,changes,line,code,reason", [
    ("management-ssh", "global", {"login-attempts": "2"}, "ip ssh authentication-retries 99",
     "action_unsupported", "cannot be restored exactly"),
    ("acl-network-object", "Clients", {"members": "192.0.2.0/24"},
     "object-group network Clients\n 192.0.2.7 255.255.255.0",
     "configuration_outside_profile", "unsupported member"),
    ("acl-network-object", "Clients", {"members": "192.0.2.0/24"},
     "object-group network Clients\n host 192.0.2.999",
     "configuration_outside_profile", "canonical IPv4 prefix"),
    ("vrf-interface", "Loopback60", {"vrf": "Tenant"},
     "ip vrf Tenant\n!\ninterface Loopback60\n description No address",
     "cisco_routing_scope", "requires one static primary IPv4 address"),
    ("vrf-interface", "Loopback60", {"vrf": "Tenant"},
     "ip vrf Tenant\n!\ninterface Loopback60\n ip address 192.0.2.1 255.255.255.255\n!\n"
     "interface Loopback61\n ip vrf forwarding Tenant\n ip address 192.0.2.999 255.255.255.255",
     "cisco_routing_scope", "unreadable IPv4 address"),
])
def test_ios_unrestorable_scope(tmp_path, table, key, changes, line, code, reason):
    device = FakeIos("iosv")
    end = device.lines.index("end")
    device.lines[end:end] = [*line.splitlines(), "!"]
    req = request(table, key, changes, op="update", impact=table == "vrf-interface")
    refused(tmp_path, device, req, code, reason)


def test_invalid_trap_receiver(tmp_path):
    device = FakeIos("iosv")
    req = request("snmpv3-host", "192.0.2.999", {"user": "monitor"})
    refused(tmp_path, device, req, "action_unsupported", "canonical unicast IPv4 address")


@pytest.mark.parametrize("table,key,op,changes,lines,code,reason", [
    ("dhcp-pool", "Guests", "update", {"default-router": "192.0.2.1"},
     ["ip dhcp pool Guests", " network 192.0.2.0 255.255.255.0", " dns-server 192.0.2.999"],
     "configuration_outside_profile", "invalid dns-server"),
    ("dhcp-exclusion", "192.0.2.21", "create", {},
     ["ip dhcp excluded-address 192.0.2.20 192.0.2.10"],
     "ios_dhcp_readback_unreadable", "configuration readback"),
    ("dhcp-exclusion", "192.0.2.20-192.0.2.10", "create", {}, [],
     "value_invalid", "invalid DHCP address, range or option format"),
])
def test_bad_dhcp_scope(tmp_path, table, key, op, changes, lines, code, reason):
    device = FakeIos("iosv")
    end = device.lines.index("end")
    device.lines[end:end] = lines
    refused(tmp_path, device, request(table, key, changes, op=op), code, reason)


def test_incomplete_qualified_helper(tmp_path):
    device = FakeIos("iosv")
    port = "GigabitEthernet0/2"
    device.lines.insert(device.lines.index("interface " + port) + 1, " ip helper-address vrf blue")
    req = request("dhcp-relay", port + ":192.0.2.10")
    refused(tmp_path, device, req, "ios_dhcp_readback_unreadable", "configuration readback")


@pytest.mark.parametrize("platform,port,attachment,reason", [
    ("ios", "GigabitEthernet0/2", " ip access-group ", "unsupported interface access-group configuration"),
    ("nxos", "Ethernet1/48", "  ip port access-group ", "ACL attachment is ambiguous"),
])
def test_conflicting_acl_bindings(tmp_path, platform, port, attachment, reason):
    device = FakeNxos() if platform == "nxos" else FakeIos("iosv")
    lines = device.body if platform == "nxos" else device.lines
    start = lines.index("interface " + port) + 1
    lines[start:start] = [attachment + "First in", attachment + "Second in"]
    req = request("interface-access-group", port + ":ipv4:in", {"acl": "Third"}, op="update")
    refused(tmp_path, device, req, "configuration_outside_profile", reason)


@pytest.mark.parametrize("table,key,changes,lines,reason", [
    ("static-route", "198.51.100.0/24", {"distance": 10},
     ["ip route 198.51.100.0/24 192.0.2.1 name CUSTOM"], "outside the single-next-hop profile"),
    ("l3-interface", "loopback900", {"ipv4-address": "192.0.2.20/32"},
     ["interface loopback900", "  ip address 192.0.2.999/32"], "outside the single-address profile"),
    ("ip-access-list", "ipv4:Clients", {"rules": "10 permit ip any any"},
     ["ip access-list Clients", "  10 deny ip any any log"], "ACL has settings or entries outside the profile"),
])
def test_nxos_unrestorable_object(tmp_path, table, key, changes, lines, reason):
    device = FakeNxos()
    device.body.extend(lines)
    req = request(table, key, changes, op="update")
    refused(tmp_path, device, req, "configuration_outside_profile", reason)


@pytest.mark.parametrize("table,key,changes,code,reason", [
    ("l3-interface", "loopback900", {"ipv4-address": "192.0.2.999/32"},
     "value_invalid", "must be a usable unicast"),
    ("ip-access-list", "ipv4:Clients", {"rules": "10 deny ip any any log"},
     "nxos_acl_unsupported", "use distinct ACE sequence numbers"),
])
def test_nxos_invalid_create_request(tmp_path, table, key, changes, code, reason):
    req = request(table, key, changes, op="create")
    refused(tmp_path, FakeNxos(), req, code, reason)


def test_nxos_route_with_host_bits(tmp_path):
    req = request("static-route", "198.51.100.7/24", {"next-hop": "192.0.2.250"})
    refused(tmp_path, FakeNxos(), req, "value_invalid", "network prefix without host bits")
