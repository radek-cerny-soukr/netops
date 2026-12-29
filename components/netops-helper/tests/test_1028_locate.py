"""The endpoint location asks the module of a family for the steps that only this family has; the common course stays in the role."""

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_helper import engine, locate, normalization

SOURCE = Path(engine.__file__).parent
PLUGINS = Path(importlib.import_module("netops_core.plugins").__file__).parent
COMMON = ("engine_locate", "locate", "locate_wifi", "endpoint_worker")
FILES = {
    "cisco": PLUGINS / "cs/read/family_cisco_locate.py",
    "fortinet": SOURCE / "family_fortinet_locate.py",
    "fortinet plugin": PLUGINS / "ft/read/locate.py",
    "exos": PLUGINS / "xt/read/locate_exos.py",
    "linux": PLUGINS / "lx/read/locate_linux.py",
    "ruckus": PLUGINS / "ru/read/locate_ruckus.py",
}
# What each family did inside the common functions before the move.
MOVED = {
    "cisco": ("def c9800_client", "def c9800_port", "CONTROLLER_IMAGE", "c9800_client_detail", "bounded_queries"),
    "fortinet": ("exec.FortinetReader", "fortios_vdom.contextual", "_vdom_context_read", "fortiswitch_ports.read_vlan",
                 '"locate_scope"', '"strip_redrawn_echo"', "fortios_vdom.VdomRefused", "('resolve_name',", "('verify_lease',"),
    "fortinet plugin": ("def _enrollment", "_LEASE_HEADER", "_LEASE_EXPIRY", "def _lease_rows"),
    "exos": ("33.6.1.14", "exos_exit_250", "'dns_lookup'", "'lag_summary'"),
    "linux": ("'bridge_fdb'", "host-facing interface"),
    "ruckus": ("def ruckus_read(", "summarize_ruckus", "def _ruckus_candidate", "'access_points'"),
}
LEASES = ("lan\n IP MAC-Address Hostname VCI SSID AP SERVER-ID Expiry\n"
          "192.0.2.1\t00:00:5e:00:53:01\t" + "client".ljust(100) + "1".ljust(20) + "Fri Dec 25 10:00:00 2026\n")
MAC = "00:00:5e:00:53:01"


def target(platform, *queries, types=("switch",), **inventory):
    return SimpleNamespace(alias="device-a", host="192.0.2.9", ssh_platform=platform, device_types=types,
                           enabled_queries=queries, read_inventory=inventory)


def _text(path):
    return path.read_text(encoding="utf-8") if path.is_file() else ""


@pytest.mark.parametrize("name,part", [(name, part) for name, parts in MOVED.items() for part in parts])
def test_the_step_of_a_family_left_the_common_course(name, part):
    assert part in _text(FILES[name])
    assert [module for module in COMMON if part in _text(SOURCE / (module + ".py"))] == []


@pytest.mark.parametrize("module", COMMON)
def test_the_common_course_compares_no_platform(module):
    names = {"fortinet", "exos", "linux", "ruckus_unleashed"}
    compared = [ast.unparse(node) for node in ast.walk(ast.parse(_text(SOURCE / (module + ".py"))))
                if isinstance(node, ast.Compare)
                and any(isinstance(item, ast.Constant) and item.value in names for item in ast.walk(node))]
    assert compared == []


def test_the_readers_keep_their_queries():
    linux = target("linux", "neighbors", "bridge_fdb", "arp_table", types=("switch", "router"))
    assert locate.l3_queries(linux) == ("neighbors",) and locate.mac_reader(linux)
    switch = target("exos", "arp_table", "ipv6_neighbors", "bridge_fdb", types=("switch", "router"))
    assert locate.l3_queries(switch) == ("arp_table", "ipv6_neighbors") and not locate.mac_reader(switch)


@pytest.mark.parametrize("platform,queries,served", [
    ("ruckus_unleashed", ("clients", "access_points"), True), ("ruckus_unleashed", ("clients",), False),
    ("exos", ("clients", "access_points"), False)])
def test_a_ruckus_controller_needs_both_reads(platform, queries, served):
    assert locate.ruckus_reader(target(platform, *queries)) is served


@pytest.mark.parametrize("platform,served", [("fortinet", True), ("fortiadc", False), ("ruckus_zoneflex", False)])
def test_a_family_states_whether_it_serves_the_location(platform, served):
    assert locate.endpoint_target(target(platform)) is served


@pytest.mark.parametrize("types,queries,read", [
    (("firewall",), ("managed_switch_mac",), True), (("switch",), ("managed_switch_mac",), False),
    (("firewall",), (), False)])
def test_the_plugin_decides_who_reads_managed_switches(types, queries, read):
    assert locate.managed_switch_reader(target("fortinet", *queries, types=types)) is read


def test_only_switch_engine_reads_an_enrolled_dns_name():
    reads = [("dns", "dns_lookup", {"name": "client.example"})]
    enrolled = dict(diagnostic_names=("client.example",))
    assert list(locate.name_reads(target("exos", "dns_lookup", **enrolled), "client.example")) == reads
    assert list(locate.name_reads(target("exos", "dns_lookup", **enrolled), "other.example")) == []
    assert list(locate.name_reads(target("cisco_ios", "dns_lookup", **enrolled), "client.example")) == []


@pytest.mark.parametrize("extra,status,unparsed", [("", "ok", 0), ("unknown\n", "unparsed", 1)])
def test_a_lease_table_is_read_by_the_plugin(extra, status, unparsed):
    found = locate.parse_name_read("fortinet", "dhcp_lease", "dhcp_leases", LEASES + extra, "ok", {"interface": "lan"})
    assert found["records"] == [{"ip": "192.0.2.1", "mac": MAC, "hostname": "client"}]
    assert (found["status"], found["coverage"]["unparsed_lines"]) == (status, unparsed)


@pytest.mark.parametrize("queries,expected,read", [
    (("lag_summary",), ({"1:1"}, True), ("lag", "lag_summary")), ((), ({"1:1"}, False), ("aggregate",))])
def test_only_show_sharing_covers_every_aggregate(queries, expected, read):
    asked = []

    def capture(auth, *request):
        asked.append(request)
        return [{"name": "1:1"}], True

    assert locate.family("exos").lag_ports(target("exos", *queries), capture, locate.physical) == expected
    assert asked == [read]


def test_exit_250_is_a_warning_of_switch_engine_only():
    warnings = locate.family("exos").exit_warnings
    assert warnings(engine, "exos", 250, "Port 1\n", "show ports") == ("exit_status_250",)
    assert warnings(engine, "exos", 0, "Port 1\n", "show ports") == ()
    assert not hasattr(locate.family("cisco_ios"), "exit_warnings")


@pytest.mark.parametrize("platform", ["cisco_ios", "linux", "arista_eos"])
def test_a_family_without_measured_builds_states_no_support(platform):
    assert engine._locate_firmware(platform, "version") is None


def test_an_unreadable_exos_identity_is_an_unknown_version():
    with pytest.raises(normalization.IdentityError):
        normalization.parse_identity("exos", "unreadable")
    found = engine._locate_firmware("exos", "unreadable")
    assert found["status"] == "unknown" and found["tested_versions"] == ["33.6.1.14", "33.7.1.6"]
