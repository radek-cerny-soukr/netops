"""Cisco preflight and recovery must stop on untrustworthy transport replies."""

from ipaddress import IPv4Address

import pytest

from netops_admin import execute, plugin_host
from netops_admin.errors import Rejected
from netops_admin.access import AccessError
from test_cisco_identity import apply, snmp_request
from test_cisco_port_settings import equipment
from test_cisco_snmp_user_save import Killed, SavingIos, names, on_save, raises
from test_ios import make_runtime, request
from test_ios_ios_targeted_clear import ARP, G67Ios, fixture


def trace_reads(monkeypatch, device):
    """Keep the order across both accounts, including calls that raise."""
    reads = []

    def track(name, method):
        def read(*args, **kwargs):
            reads.append((name, args[0] if args else None))
            return method(*args, **kwargs)
        return read

    for name in ("snapshot", "query", "check_query", "query_status", "check_query_status"):
        if hasattr(device, name):
            monkeypatch.setattr(device, name, track(name, getattr(device, name)))
    return reads


def snmp_create(tmp_path):
    device = SavingIos("iosvl2")
    runtime = make_runtime(tmp_path, device)
    subject = device, runtime, "lab-ios", lambda **fields: request(device, **fields)
    return subject, snmp_request(subject)


def test_lost_snapshot_before_snmp_write(tmp_path, monkeypatch):
    subject, req = snmp_create(tmp_path)
    device, runtime, name, _ = subject
    snapshot = device.snapshot
    failures = []

    def disconnected():
        # The final scope check follows creation of the operation journal.
        if list(runtime.store.operations.glob("*.json")):
            failures.append(True)
            raise AccessError("connection closed")
        return snapshot()

    monkeypatch.setattr(device, "snapshot", disconnected)
    reads = trace_reads(monkeypatch, device)
    record = apply(subject, req)
    assert record["result"] == "rejected"
    assert record["reason_codes"] == ["secret_readback_unverified"]
    assert record["reason"] == "the SNMP user scope could not be verified"
    assert failures == [True] and reads[-1] == ("snapshot", None)
    assert "change_start" not in names(record)
    assert not device.applied_blocks and not device.has_user() and not device.saves


def test_lost_snapshot_during_snmp_recovery(tmp_path, monkeypatch):
    subject, req = snmp_create(tmp_path)
    device, runtime, name, _ = subject
    on_save(device, raises(Killed()))
    with pytest.raises(Killed):
        apply(subject, req)
    assert device.has_user() and not device.saves
    writes = len(device.applied_blocks)
    monkeypatch.setattr(device, "snapshot", raises(TimeoutError()))
    reads = trace_reads(monkeypatch, device)
    record, = execute.recover(runtime, name)
    assert record["result"] == "unknown"
    assert record["reason_codes"] == ["secret_readback_unverified"]
    assert record["reason"] == "interrupted SNMP user operation could not be verified"
    assert runtime.store.blocked(name)
    assert reads == [("snapshot", None)]
    assert len(device.applied_blocks) == writes and not device.saves


@pytest.mark.parametrize("platform,method,prefix,code", [
    ("nxos", "query_status", "show cdp neighbors interface ", "nxos_l2_read_timeout"),
    ("iosxe", "check_query_status", "show storm-control ", "ios_port_read_timeout"),
])
def test_port_check_timeout(tmp_path, monkeypatch, platform, method, prefix, code):
    device, runtime, name, key, build = equipment(tmp_path, monkeypatch, platform)
    if platform == "iosxe":
        device.replay_iol_l2_image = True
        req = build(table="l2-guard", key=key, changes={"broadcast": "1.25"})
    else:
        req = build(table="port-discovery", key=key, changes={"cdp": "disabled"})
    original = getattr(device, method)

    def timeout(command):
        if command == prefix + key:
            raise TimeoutError
        return original(command)

    monkeypatch.setattr(device, method, timeout)
    reads = trace_reads(monkeypatch, device)
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "rejected"
    assert preview["reason_details"] == [{"code": code, "command": prefix + key}]
    assert reads[-1] == (method, prefix + key)
    assert not device.applied_blocks


@pytest.mark.parametrize("fault,reason", [
    ("disconnect", "a Cisco port or VLAN read failed"),
    ("peer", "the current SSH session source is not recognised"),
    ("socket", "the current SSH session VRF is not recognised"),
])
def test_unverified_management_path(tmp_path, monkeypatch, fault, reason):
    device, runtime, name, key, build = equipment(tmp_path, monkeypatch, "nxos")
    commands = []
    socket = "show sockets connection tcp foreign 192.0.2.36"

    def interactive(spec, inspect, *, check=False):
        def read(command):
            reads.append(("interactive", command))
            commands.append(command)
            if fault == "disconnect":
                raise AccessError("disconnected")
            if command == "show users":
                peer = "192.0.2.999" if fault == "peer" else "192.0.2.36"
                return f"operator pts/2 ({peer}) session=ssh *\n"
            assert command == socket
            return "tcp ESTABLISHED 0 192.0.2.10(22)\n  management 0 192.0.2.999(4321)\n"

        return inspect(read)

    reads = trace_reads(monkeypatch, device)
    monkeypatch.setattr(device, "with_interactive_reader", interactive)
    req = build(table="port-discovery", key=key, changes={"cdp": "disabled"})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "rejected"
    assert preview["reason_codes"] == ["port_usage_unreadable"]
    assert preview["reasons"] == [reason]
    assert reads[-1] == ("interactive", commands[-1])
    assert commands == (["show users", socket] if fault == "socket" else ["show users"])
    assert not device.applied_blocks


@pytest.mark.parametrize("fault,code", [
    ("arp", "clear_readback_unreadable"),
    ("tcp", "clear_scope_unverified"),
])
def test_invalid_address_blocks_arp_clear(tmp_path, monkeypatch, fault, code):
    answer = fixture("arp-before")
    if fault == "arp":
        answer = answer.replace("192.0.2.1 ", "192.0.2.999 ")
    device = G67Ios("iolxe", ARP, answer)
    runtime = make_runtime(tmp_path, device)
    if fault == "tcp":
        tcp = device.query("show tcp brief")
        device.query_override["show tcp brief"] = tcp + "\nA 192.0.2.7.22 192.0.2.999.5000 ESTAB\n"
    reads = trace_reads(monkeypatch, device)
    req = request(device, op="clear", table="iparp", key="192.0.2.1",
                  changes={"vrf": "blue"}, endpoint_impact="192.0.2.1")
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "rejected"
    assert preview["reason_codes"] == [code]
    if fault == "tcp":
        assert reads[-1] == ("query", "show tcp brief")
    else:
        assert reads[-1] == ("check_query_status", ARP)
    assert not device.clears and not device.applied_blocks


def test_incomplete_ios_descriptor_stops_recursive_lookup():
    commands = []

    def read(command):
        commands.append(command)
        return 0, ('Routing entry for 192.0.2.0/24\n  Known via "static", distance 1\n'
                   '  Routing Descriptor Blocks:\n  * 198.51.100.1\n    Route metric is 0, traffic share count is')

    rib = plugin_host.cisco_layer("plan.cisco_ios_rib")
    with pytest.raises(Rejected, match="recognizable IPv4 route descriptors") as refused:
        rib.resolve(read, "192.0.2.36", None)
    assert refused.value.reason_codes == ["cisco_routing_read_unreadable"]
    assert commands == ["show ip route 192.0.2.36"]


def test_bad_nxos_hop_stops_recursive_lookup():
    commands = []

    def read(command):
        commands.append(command)
        return ('IP Route Table for VRF "management"\n192.0.2.0/24, ubest/mbest: 1/0\n'
                '    *via 198.51.100.999, [1/0], 00:01:00, static\n')

    adapter = plugin_host.cisco_layer("adapter.exec_nxos")
    with pytest.raises(Rejected, match="route to 192.0.2.36 in VRF management") as refused:
        adapter._route_exits(read, IPv4Address("192.0.2.36"), "management")
    assert refused.value.reason_codes == ["port_usage_unreadable"]
    assert commands == ["show ip route 192.0.2.36 vrf management | no-more"]
