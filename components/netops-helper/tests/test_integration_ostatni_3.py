"""Routes, interface addresses, response envelope and sanitizer of the role.

Behaviour is pinned by the stable tests of the parsers (`test_ip_interfaces`, `test_fortios_routes`, `test_fortios_ipv6_*`,
`test_normalization`) and by the pins 1.0.23 of the Core; here: what the role no longer defines, and that the
rule runs in the Fortinet plugin or the Core when the role asks for it.
"""
import ast
from datetime import datetime
from pathlib import Path

import pytest

from netops_core.read import ip_interfaces as core_interfaces, normalization as core_normalization
from netops_helper import ip_interfaces, normalization, plugin_host, route_ipv6, tables

SOURCES = Path(__file__).parents[1] / "src" / "netops_helper"

OUTPUT = """== [ port1 ]
name: port1   mode: static    ip: 192.0.2.1 255.255.255.0   status: up    netbios-forward: disable
== [ port2 ]
name: port2   mode: static    ip: 0.0.0.0 0.0.0.0   status: down    netbios-forward: disable
"""


def defined(module):
    tree = ast.parse((SOURCES / f"{module}.py").read_text(encoding="utf-8"))
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return names


@pytest.fixture(autouse=True)
def fresh_host():
    plugin_host.host.cache_clear()
    yield
    plugin_host.host.cache_clear()


@pytest.fixture
def asked(monkeypatch):
    """The capabilities that the role asks the plugin for (the call itself is not replaced)."""
    names = []
    real = plugin_host.plugin_call

    def spy(name, platform, request=None, **context):
        names.append(name)
        return real(name, platform, request, **context)
    monkeypatch.setattr(plugin_host, "plugin_call", spy)
    return names


def test_the_role_defines_no_longer_the_fortios_route_rules():
    assert defined("route_ipv6").isdisjoint({
        "NO_ROUTE", "_VRF", "_ENTRY", "_KNOWN", "_UPDATE", "_CONNECTED", "_prefix", "FORTIOS_CODES",
        "_FORTIOS_LEGEND_ITEM", "_FORTIOS_HEADINGS", "_FORTIOS_ROW"})
    assert not hasattr(route_ipv6, "_prefix")


def test_the_role_defines_no_longer_the_enc_rule():
    names = defined("sanitize")
    assert names.isdisjoint({"FORTI_ENC", "_FORTI_ENC_VALUE", "_FORTI_ENC_END", "_FORTI_ENC_SEPARATOR",
                             "_FORTI_ENC_FREE_TEXT", "_FORTI_ENC_LABEL", "_forti_enc_value", "_forti_enc"})


def test_a_system_interface_listing_is_parsed_by_the_plugin(asked):
    rows, unknown = ip_interfaces.fortinet("ip_interface", OUTPUT)
    assert [(row["interface"], row["ip"], row["prefix_length"], row["admin_status"]) for row in rows] == [
        ("port1", "192.0.2.1", 24, "up")]
    assert unknown == []
    assert "fortios_routes.fortinet" in asked


def test_the_address_record_is_the_core_one_over_the_record_shape_of_the_role(monkeypatch):
    calls = []
    assert ip_interfaces._address is core_interfaces.address

    def observe(row, ip, vrf, *, tables):
        calls.append((row, ip, vrf, tables))
        return core_interfaces.address(row, ip, vrf, tables=tables)

    monkeypatch.setattr(ip_interfaces, "_address", observe)
    row = {"interface": "Vlan10", "admin_status": "up", "oper_status": "up"}
    assert ip_interfaces.address(row, "192.0.2.5 255.255.255.0") == core_interfaces.address(
        row, "192.0.2.5 255.255.255.0", tables=tables)
    assert calls == [(row, "192.0.2.5 255.255.255.0", None, tables)]
    assert ip_interfaces.address(row, "192.0.2.5/24")["vlan_id"] == 10
    assert ip_interfaces.address({**row, "interface": "10"}, "192.0.2.5")["vlan_id"] is None


NO_ROUTE = "% Network not in table\n"
CONNECTED = """Routing table for VRF=0
Routing entry for 2001:db8::/64
  Known via "connected", distance 0, metric 0, best
  Last update 00:10:00 ago
  * directly connected, port1
"""
UNKNOWN_SHAPE = "Routing entry for 2001:db8::/64\n  Known via \"static\", distance 10, metric 0, best\n"


def test_a_connected_ipv6_lookup_is_the_record_of_the_plugin(asked):
    rows, unknown = route_ipv6.routes("route", CONNECTED)
    assert unknown == [] and [(row["prefix"], row["interface"], row["protocol"], row["vrf"]) for row in rows] == [
        ("2001:db8::/64", "port1", "connected", "default")]
    assert route_ipv6.routes("route", NO_ROUTE) == ([], [])
    assert "fortios_routes.routes" in asked


def test_an_unrecognized_shape_is_returned_whole_as_unparsed_never_as_an_empty_table():
    rows, unknown = route_ipv6.routes("route", UNKNOWN_SHAPE)
    assert rows == [] and [item["line"] for item in unknown] == [1, 2]


def test_blank_means_nothing_but_the_prompt_framing(asked):
    assert route_ipv6.blank("\n  \n") is True
    assert route_ipv6.blank(NO_ROUTE) is False
    assert "fortios_routes.blank" in asked


def test_the_whole_ipv6_table_of_a_fortigate_is_parsed_by_the_plugin(asked):
    text = ("Codes: K - kernel, C - connected, S - static, R - RIP, O - OSPF,\n"
            "       B - BGP\n"
            "C   2001:db8::/64 [0/0] via ::, port1, 00:10:00\n")
    rows, unknown = route_ipv6.fortios_table("route", text)
    assert [(row["prefix"], row["next_hop"], row["interface"], row["protocol"]) for row in rows] == [
        ("2001:db8::/64", None, "port1", "connected")]
    assert unknown == []
    assert "fortios_routes.fortios_table" in asked


def test_the_envelope_is_the_core_one_with_the_time_of_the_role(monkeypatch):
    stamps = []
    assert normalization._response_envelope is core_normalization.response_envelope

    def observe(*args, **kwargs):
        stamps.append(kwargs["captured_at"])
        return core_normalization.response_envelope(*args, **kwargs)

    monkeypatch.setattr(normalization, "_response_envelope", observe)
    before = datetime.now().astimezone()
    envelope = normalization.response_envelope("fortinet", "ok", [{"query": "version"}])
    captured = envelope.pop("captured_at")
    assert stamps == [captured]
    assert datetime.fromisoformat(captured).tzinfo is not None
    assert datetime.fromisoformat(captured) >= before.replace(microsecond=0)
    assert envelope == {k: v for k, v in core_normalization.response_envelope(
        "fortinet", "ok", [{"query": "version"}], captured_at=captured).items() if k != "captured_at"}
    with pytest.raises(ValueError, match="unknown result status"):
        normalization.response_envelope("fortinet", "bogus", [])
    assert "response_envelope" in defined("normalization")
    assert normalization.response_envelope("fortinet", "ok", [], identity_coverage=False)["coverage"] == {
        "complete": False, "parsed_fields": [], "missing_fields": []}


def test_exos_lease_selectors_without_fortinet(monkeypatch):
    from netops_helper.clients import capture
    capture.lease_scopes.cache_clear()
    monkeypatch.setattr(plugin_host, "capability", lambda name, *a, **k: pytest.fail(name))
    assert capture.lease_selectors("extreme_exos", {"vlans": ["v1", "v2"]}, "v2") == ({"vlan": "v2"},)
