"""Pinned expectations of the table cell helpers (values taken once from the 1.0.23 role functions)."""
import re

import pytest

from netops_core.read import table_cells as cells

SYSTEM_PORTS = re.compile(r'(?:CPU|Cpu|Router|Switch|[Ss]up-eth\d+|Vl\d+|Vlan\d+|nve\d+.*|--)(?:\(R\))?')


def port(value):
    value = value.rstrip(',*')
    if value.startswith("Vlan") or value[:2] in ("Gi", "Et", "ge"):
        return value
    raise ValueError("not a port name")


def test_columns_and_cut_take_fixed_width_cells_from_the_header():
    header = "Port      Name        Status"
    starts = cells.columns(header, "Port", "Name", "Status")
    assert starts == [0, 10, 22]
    raw = "Gi0/1     uplink      up"
    assert [cells.cut(raw, starts, index) for index in range(3)] == ["Gi0/1", "uplink", "up"]


def test_columns_refuses_a_missing_header_name():
    with pytest.raises(ValueError):
        cells.columns("Port Name", "Status")


@pytest.mark.parametrize("value, patterns, expected", [
    ("Total Entries : 4", (r"total entries\s*:\s*\d+",), True),
    ("Total Entries : 4 extra", (r"total entries\s*:\s*\d+",), False),
    ("x", (), False),
    ("abc", (r"ab", r"ABC"), True),
])
def test_matches_is_a_full_case_insensitive_match(value, patterns, expected):
    assert cells.matches(value, patterns) is expected


@pytest.mark.parametrize("word, expected", [
    ("Dynamic", "dynamic"), ("D", "dynamic"), ("learned", "dynamic"), ("Learn", "dynamic"),
    ("static", "static"), ("Static-Mac", "static"), ("S", "static"), ("secure", "static"),
    ("Permanent", "permanent"), ("sticky", "sticky"),
])
def test_mac_type(word, expected):
    assert cells.mac_type(word) == expected


@pytest.mark.parametrize("via, expected", [
    ("connected GigabitEthernet0/1", "connected"), ("connected, GigabitEthernet0/1", "connected,"), ("Static", "static"), ("ospf 1", "ospf"), ("BGP 65000", "bgp"),
    ("isis", "isis"), ("local", "local"), ("Redistributed", "redistributed"), ("", None), (None, None),
])
def test_protocol_of(via, expected):
    assert cells.protocol_of(via) == expected


def test_optional_fields_joins_the_table_and_profile_registries_without_changing_them():
    optional = {"mac_entry": {"vlan_name"}}
    profile_optional = {"linux": {"interface": {"vlan_id"}, "mac_entry": {"extra"}}}
    assert cells.optional_fields(optional, profile_optional, "linux", "mac_entry") == {"vlan_name", "extra"}
    assert cells.optional_fields(optional, profile_optional, "linux", "interface") == {"vlan_id"}
    assert cells.optional_fields(optional, profile_optional, "other", "mac_entry") == {"vlan_name"}
    assert cells.optional_fields(optional, profile_optional, "other", "route") == set()
    assert optional == {"mac_entry": {"vlan_name"}} and profile_optional["linux"]["mac_entry"] == {"extra"}


def test_optional_fields_sees_a_later_registration():
    optional, profile_optional = {}, {}
    # the same call before the registration answers nothing, after it the later entries
    assert cells.optional_fields(optional, profile_optional, "cisco_nxos", "vrf") == set()
    assert cells.optional_fields(optional, profile_optional, "cisco_nxos", "lag_member") == set()
    optional["vrf"] = {"rd"}
    profile_optional.setdefault("cisco_nxos", {})["lag_member"] = {"flags"}
    assert cells.optional_fields(optional, profile_optional, "cisco_nxos", "vrf") == {"rd"}
    assert cells.optional_fields(optional, profile_optional, "cisco_nxos", "lag_member") == {"flags"}


def test_port_list_skips_system_ports_and_keeps_member_order():
    assert cells.port_list("Gi1, Gi2 CPU,Vlan10 Et3*", port, SYSTEM_PORTS) == ["Gi1", "Gi2", "Et3"]
    # the flag of a system port is cut before the system pattern decides (the port check would refuse `CPU*`)
    assert cells.port_list("CPU* Gi1", port, SYSTEM_PORTS) == ["Gi1"]
    assert cells.port_list("Router(R) --", port, SYSTEM_PORTS) == []
    assert cells.port_list("", port, SYSTEM_PORTS) == []


def test_port_list_passes_a_refusal_of_the_port_check():
    with pytest.raises(ValueError):
        cells.port_list("Gi1 bogus", port, SYSTEM_PORTS)


@pytest.mark.parametrize("cell, expected", [
    ("Vlan10, Ethernet1", "Vlan10"), ("ge-0/0/1.0 [x]", "ge-0/0/1.0"), ("  Gi1  ", "Gi1"), ("", None), (None, None), ("   ", None),
])
def test_interface_cell(cell, expected):
    def name(value):
        return value
    assert cells.interface_cell(cell, name) == expected


def test_interface_cell_passes_a_refusal_of_the_port_check():
    with pytest.raises(ValueError):
        cells.interface_cell("bogus x", port)
    assert cells.interface_cell("Vlan10, Ethernet1", port) == "Vlan10"
