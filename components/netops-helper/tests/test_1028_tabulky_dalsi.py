"""The small parsers of Extreme, Fortinet and Linux are in the plugins; the role keeps a call under the names that other
modules take, and asks the family where a platform has a part of its own."""

import ast
import re
from pathlib import Path

import pytest

from netops_helper import ip_interfaces, normalization, optics, plugin_host, port_vlan, route_ipv6, switch_dhcp, tables

SOURCE = Path(normalization.__file__).parent
# (platform, layer, module of the role, names that the role still calls, names that only the plugin has)
MOVED = (
    ("exos", "read.ip_interfaces_exos", "ip_interfaces", ("exos",), ()),
    ("fortinet", "read.ip_interfaces_fortinet", "ip_interfaces", ("fortinet",), ()),
    ("exos", "read.identity_exos", "normalization", ("exos_exit_250",), ("_EXOS_ERROR_MARKS",)),
    ("exos", "read.optics_exos", "optics", ("transceiver", "environment"),
     ("_METRICS", "_BY_LABEL", "_PORT", "_VALUE", "_HEAD", "_STATUS", "_UNASSIGNED", "_THRESHOLD", "_TEMP_HEAD",
      "_RANGE")),
    ("exos", "read.port_vlan_exos", "port_vlan", (), ("exos",)),
    ("exos", "read.routes_ipv6_exos", "route_ipv6", ("exos_routes",), ()),
    ("fortinet", "read.dhcp_fortinet", "switch_dhcp", ("summarize", "fortios_leases", "_lease"),
     ("_SECTION", "_HEADER", "_LEGEND", "_TIME", "_ROW", "_binding", "_LEASE_COLUMNS", "_LEASE_WIDTH", "_LEASE_EXPIRY")),
    ("exos", "read.dhcp_exos", "switch_dhcp", ("exos_leases",),
     ("_EXOS_LEASE_HEADER", "_EXOS_POOL", "_EXOS_PORTS", "_EXOS_LEASE")),
)
CALLS = [(platform, layer, module, name) for platform, layer, module, names, _ in MOVED for name in names]
GONE = [(platform, layer, module, name) for platform, layer, module, _, names in MOVED for name in names]


def _defined(module):
    found = {}
    for node in ast.parse((SOURCE / f"{module}.py").read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef):
            found[node.name] = node
        elif isinstance(node, ast.Assign):
            found.update((target.id, node) for target in node.targets if isinstance(target, ast.Name))
    return found


@pytest.mark.parametrize(("platform", "layer", "module", "name"), CALLS + GONE)
def test_the_plugin_has_the_name(platform, layer, module, name):
    assert hasattr(plugin_host.family_layer(platform, layer), name)


@pytest.mark.parametrize(("platform", "layer", "module", "name"), GONE)
def test_the_role_no_longer_has_the_name(platform, layer, module, name):
    assert name not in _defined(module)


@pytest.mark.parametrize(("platform", "layer", "module", "name"), CALLS)
def test_the_role_only_calls_the_plugin(platform, layer, module, name):
    *imports, last = _defined(module)[name].body
    assert all(isinstance(node, ast.ImportFrom) for node in imports)
    assert isinstance(last, ast.Return) and isinstance(last.value, ast.Call) and last.value.func.attr == name


@pytest.mark.parametrize("name", ["DHCP_BINDINGS_QUERY", "FORTIOS_LEASES_QUERY"])
def test_a_query_name_is_only_in_the_plugin(name):
    assert hasattr(plugin_host.family_layer("fortinet", "read.dhcp_fortinet"), name)
    assert not hasattr(switch_dhcp, name)


@pytest.mark.parametrize(("module", "function"), [
    ("normalization", "parse_identity"), ("normalization", "identity_supplements"), ("normalization", "output_status"),
    ("ip_interfaces", "join_queries"), ("ip_interfaces", "join"), ("port_vlan", "parse"), ("port_vlan", "read"),
    ("optics", "payload"),
])
def test_the_shared_step_names_no_platform_of_a_plugin(module, function):
    text = {node.value for node in ast.walk(_defined(module)[function]) if isinstance(node, ast.Constant)}
    assert text.isdisjoint({"exos", "linux", "fortinet"})


def test_the_identity_of_linux_accepts_a_tilde_and_the_one_of_exos_does_not():
    record = normalization.parse_identity("linux", "Linux host1 6.8.0~rc1-amd64 #1 SMP x86_64 GNU/Linux\n")
    assert (record["hostname"], record["os_version"]) == ("host1", "6.8.0~rc1-amd64")
    for profile in ("linux", "exos"):
        with pytest.raises(normalization.IdentityError, match="^identity_os_mismatch$"):
            normalization.parse_identity(profile, "Cisco IOS Software, Version 15.9\n")
    with pytest.raises(normalization.IdentityError, match="^identity_unsupported$"):
        normalization.parse_identity("fabric_engine", "x\n")


def test_the_supplements_of_the_identity():
    assert {profile: normalization.identity_supplements(profile) for profile in normalization.IDENTITY_PROFILES} == {
        "exos": ("switch",), "arista_eos": ("hostname",), "juniper_junos": ("hardware", "uptime"),
        "juniper_junos_els": ("hardware", "uptime"), "linux": (), "cisco_ios": (), "cisco_xe": (), "cisco_nxos": (),
        "fabric_engine": ()}


def test_the_additional_reads_of_the_addresses():
    enabled = ("routes", "links", "route_table", "vlan_summary")
    assert ip_interfaces.join_queries("linux", enabled) == ("links", "routes")
    assert ip_interfaces.join_queries("linux", ("routes",)) == ("routes",)
    assert ip_interfaces.join_queries("exos", enabled) == ("vlan_summary",)
    assert ip_interfaces.join_queries("cisco_ios", enabled) == ("route_table",)
    assert ip_interfaces.join_queries("arista_eos", enabled) == ()


def test_an_exos_address_is_a_record_of_the_role():
    rows, unknown = ip_interfaces.exos("ip_interface", "V10  192.0.2.1  /24  EUf---------  0\nnot a row\n")
    assert [(row["interface"], row["ip"], row["prefix_length"], row["admin_status"], row["oper_status"])
            for row in rows] == [("V10", "192.0.2.1", 24, "up", "up")]
    assert [item["line"] for item in unknown] == [2]


def test_the_port_state_of_exos_joins_only_known_ports():
    family = plugin_host.family_layer("exos", "read.port_vlan_exos")
    ports = {"1": port_vlan.row("1")}
    for item in ({"name": "1", "oper_status": "down"}, {"name": "2", "oper_status": "up"}):
        family.join_status(ports, item)
    assert ports == {"1": port_vlan.row("1", status="down")}
    assert family.STATUS_QUERY == "ports"
    assert port_vlan.parse("linux", "vlan_detail", "x") == ([], [])


def test_the_whole_fortios_ipv6_table_is_one_call_of_the_plugin():
    *imports, last = _defined("route_ipv6")["fortios_table"].body
    assert all(isinstance(node, ast.ImportFrom) for node in imports)
    assert isinstance(last, ast.Return) and last.value.func.attr == "plugin_call"
    assert last.value.args[0].value == "fortios_routes.fortios_table"
    rows, unknown = route_ipv6.fortios_table("route", "S   2001:db8:1::/64 [10/0] via 2001:db8::1, port1, 00:10:00\nx\n")
    assert [(row["prefix"], row["next_hop"], row["protocol"]) for row in rows] == [
        ("2001:db8:1::/64", "2001:db8::1", "static")]
    assert [item["line"] for item in unknown] == [2]


ROUTES = """Ori Destination                    Mtr  Flags        Duration
    Gateway                            Interface
#s   2001:db8:1::/64                   1    UG---S-um--f 0d:0h:1m:2s
     2001:db8::1                        v10
Total number of routes = {count}
"""


def test_exos_ipv6_routes_need_the_printed_count():
    rows, unknown = route_ipv6.exos_routes("route", ROUTES.format(count=1))
    assert [(row["prefix"], row["next_hop"], row["interface"], row["protocol"]) for row in rows] == [
        ("2001:db8:1::/64", "2001:db8::1", "v10", "static")]
    assert unknown == []
    rows, unknown = route_ipv6.exos_routes("route", ROUTES.format(count=2))
    assert rows == [] and [item["line"] for item in unknown] == [1, 2, 3, 4, 5]


LEASES = """VLAN "v10":
DHCP Address Range : 192.0.2.10->192.0.2.20
Ports DHCP Enabled : 1-2
IP            MAC                State     Lease Time Left
192.0.2.10    00:00:5E:00:53:01  Assigned  01:02:03
192.0.2.999   00:00:5E:00:53:02  Assigned  01:02:03
"""


def test_exos_leases_belong_to_the_selected_vlan():
    rows, unknown = switch_dhcp.exos_leases(LEASES, "show dhcp-server vlan v10")
    assert rows == [{"ip": "192.0.2.10", "mac": "00:00:5e:00:53:01", "interface": "v10", "lease_seconds": 3723,
                     "type": "dynamic"}]
    assert [item["line"] for item in unknown] == [6]
    assert switch_dhcp.exos_leases(LEASES, "show dhcp-server vlan v20")[0] == []


def test_a_fortios_lease_uses_the_address_check_of_the_role(monkeypatch):
    cells = "".join(value.ljust(20) for value in ("host1", "vendor", "", "", "1")) + "Fri Dec 25 10:00:00 2026"
    row = re.fullmatch(r"(\S+) (\S+)\t(.*)", "192.0.2.10 00:00:5E:00:53:01\t" + cells)
    lease = switch_dhcp._lease("port1", row, 20)
    assert (lease["ip"], lease["mac"], lease["hostname"], lease["server_id"]) == (
        "192.0.2.10", "00:00:5e:00:53:01", "host1", 1)
    monkeypatch.setattr(switch_dhcp, "_ipv4", lambda value: False)
    assert switch_dhcp._lease("port1", row, 20) is None


def test_only_the_platform_of_the_plugin_has_a_temperature_summary():
    assert optics.payload("exos", "temperature", "", None) == {
        "environment": {"state": "empty", "temperatures": [], "missing_fields": []}}
    assert optics.payload("exos", "version", "x", None) == {}
    assert optics.payload("linux", "temperature", "x", None) == {}


def test_the_tables_take_the_functions_of_the_role():
    assert tables.QUERY_PARSERS["exos", "ip_interface", "ipconfig"] is ip_interfaces.exos
    assert tables.QUERY_PARSERS["exos", "route", "ipv6_route_table"] is route_ipv6.exos_routes
    assert tables.QUERY_PARSERS["fortinet", "route", "ipv6_routing_table"] is route_ipv6.fortios_table
