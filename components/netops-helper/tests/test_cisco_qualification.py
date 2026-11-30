"""Regression replay of Cisco operational output from 2026-11-27."""

import re
from dataclasses import replace
from pathlib import Path

import pytest

from netops_helper import engine, port_vlan, tables

from conftest import _target

REAL = Path(__file__).parent / "fixtures/real"
FIXTURES = REAL / "cisco_ios_xe/qualification-1.0.14"
ERROR_FIELDS = ("rx_errors", "crc", "tx_errors", "discards_in", "discards_out")


def body(name):
    return (FIXTURES / f"{name}.out").read_text()


@pytest.mark.parametrize("profile,model,deleted", [
    ("cisco_ios", "iosv", {"GigabitEthernet0/3.900", "GigabitEthernet0/3.901"}),
    ("cisco_xe", "iol-xe", {"Ethernet0/2.80", "Ethernet0/3.164"}),
])
def test_deleted_interfaces_are_absent_from_brief_and_counters(profile, model, deleted):
    brief = body(f"{model}-interface-brief")
    details = body(f"{model}-interface-counters")
    for table, query, text, command, field in (
        ("interface", "ip_interfaces", brief, "show ip interface brief", "name"),
        ("ip_interface", "ip_interfaces", brief, "show ip interface brief", "interface"),
        ("interface_errors", "interfaces_details", details, "show interfaces", "port"),
        ("port_rates", "interfaces_details", details, "show interfaces", "port"),
    ):
        result = tables.parse(profile, table, query, text, command=command)
        assert result["status"] == "ok", result["unparsed"]
        names = {row[field] for row in result["records"]}
        assert names and not names.intersection(deleted)


def counters(row):
    return tuple(row[field] for field in ERROR_FIELDS)


def mark_counters(block, values):
    rx, crc, tx, drops_in, drops_out = values
    lines = (
        f"  Input queue: 0/40/{drops_in}/0 (size/max/drops/flushes); Total output drops: {drops_out}",
        f"     {rx} input errors, {crc} CRC, 0 frame, 0 overrun, 0 ignored",
        f"     {tx} output errors, 0 interface resets",
    )
    if " is deleted," in block.partition("\n")[0]:
        return block + "\n".join(lines) + "\n"
    patterns = (r"^ +Input queue:.*$", r"^ +\d+ input errors,.*$", r"^ +\d+ output errors,.*$")
    for pattern, line in zip(patterns, lines):
        block, count = re.subn(pattern, line, block, flags=re.MULTILINE)
        assert count == 1
    return block


@pytest.mark.parametrize("profile,model,neighbor,deleted", [
    ("cisco_ios", "iosv", "GigabitEthernet0/3", "GigabitEthernet0/3.900"),
    ("cisco_xe", "iol-xe", "Ethernet0/2", "Ethernet0/2.80"),
])
def test_deleted_block_counters_do_not_leak_into_neighbor(profile, model, neighbor, deleted):
    expected = (17, 13, 19, 23, 29)
    discarded = (101, 103, 107, 109, 113)
    marked = {neighbor: expected, deleted: discarded}
    blocks = re.split(r"(?m)(?=^\S+ is )", body(f"{model}-interface-counters").lstrip())[1:]
    assert [block.split()[0] for block in blocks[:2]] == [neighbor, deleted]
    for index, block in enumerate(blocks):
        name = block.split()[0]
        if name in marked:
            blocks[index] = mark_counters(block, marked[name])
    details = "".join(blocks)
    result = tables.parse(profile, "interface_errors", "interfaces_details", details, command="show interfaces")
    assert result["status"] == "ok", result["unparsed"]
    rows = {row["port"]: row for row in result["records"]}
    assert deleted not in rows
    assert counters(rows[neighbor]) == expected
    assert set(discarded).isdisjoint(value for row in result["records"] for value in counters(row))


def test_switch_svi_autostate_preserves_its_own_counters():
    physical, svi = re.split(r"(?m)(?=^Vlan99 is )", body("iol-l2-xe-interface-counters"))
    physical_values = (37, 31, 41, 43, 47)
    svi_values = (59, 53, 61, 67, 71)
    details = mark_counters(physical, physical_values) + mark_counters(svi, svi_values)
    result = tables.parse(
        "cisco_xe", "interface_errors", "interfaces_details", details, command="show interfaces",
    )
    assert result["status"] == "ok", result["unparsed"]
    rows = {row["port"]: row for row in result["records"]}
    assert set(rows) == {"Ethernet3/3", "Vlan99"}
    assert counters(rows["Ethernet3/3"]) == physical_values
    assert counters(rows["Vlan99"]) == svi_values


def test_iol_l2_xe_port_vlan_access_and_trunk_membership(monkeypatch):
    answers = {
        "show interfaces trunk": body("iol-l2-xe-trunk"),
        "show interfaces status": body("iol-l2-xe-interface-status"),
    }
    auth = replace(_target("cisco_xe", "interfaces_trunk"), enabled_queries=("interfaces_trunk", "interfaces"))
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_check_identity", lambda *args, **kwargs: ("show version", 0, ""))
    monkeypatch.setattr(engine, "read_from_device", lambda auth, profile, command: (0, answers[command]))

    result = engine.switch_read(auth, "port_vlan")
    assert result["status"] == "ok", result["unparsed"]
    assert result["coverage"]["complete"]
    rows = {row["port"]: row for row in result["records"]}
    trunk = rows["Ethernet3/3"]
    assert trunk["mode"] == "trunk"
    assert trunk["tagged_vlans"] == [20]
    assert trunk["native_vlan"] is None and trunk["access_vlan"] is None
    assert port_vlan.membership(trunk, 1) == {"carries_vlan": False, "tagging": None}
    access = rows["Ethernet2/3"]
    assert access["mode"] == "access"
    assert access["access_vlan"] == 10 and access["native_vlan"] is None
    assert access["tagged_vlans"] == []
    assert port_vlan.membership(access, 10) == {"carries_vlan": True, "tagging": "untagged"}


def test_nxos_replays_nonzero_error_counters():
    text = (REAL / "cisco_nxos/nexus9300v_9.3.12/interfaces_counters_errors.txt").read_text()
    result = tables.parse("cisco_nxos", "interface_errors", "interfaces_counters_errors", text,
                          command="show interface counters errors")
    assert result["status"] == "ok", result["unparsed"]
    rows = {row["port"]: row for row in result["records"]}
    assert len(rows) == 65
    assert counters(rows["Ethernet1/9"]) == (6755511143759872, 0, 10133210864287744, 0, 0)
    assert counters(rows["Ethernet1/10"]) == (0, 0, 0, 0, 0)


def test_ios_xe_bgp_peak_statistics_does_not_mark_live_peer_unparsed():
    result = tables.parse("cisco_xe", "bgp_peer", "bgp_summary", body("iol-xe-bgp-summary"))
    assert result["status"] == "ok", result["unparsed"]
    peer, = result["records"]
    assert peer["state"] == "Established"
    assert peer["remote_as"] == "65001"
    assert peer["prefixes"] == 3
