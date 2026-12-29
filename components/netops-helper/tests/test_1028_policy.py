"""The rules of the query catalogue by vendor: the family file or the plugin decides, the read policy keeps the order."""

import ast
import importlib
from pathlib import Path
import subprocess
import sys

import pytest

from netops_core import registry
from netops_core.api import Family
from netops_helper import read_policy
from netops_helper.query_catalog import READ_QUERIES
from netops_helper.query_catalog.model import NO_SLOTS, Query, Slot

SOURCE = Path(read_policy.__file__).resolve().parent
PLATFORMS = frozenset(read_policy.PLATFORM_MAP.values())
MOVED = {
    "junos": ("_JUNOS_LOG_COMMANDS", "_JUNOS_FILTER_KEYWORDS", "_JUNOS_PLATFORMS", "_JUNOS_SUFFIX"),
    "extreme": ("_EXOS_LOG_COMMANDS", "_FABRIC_ENGINE_COMMANDS"),
}
HOOKS = {
    "cisco": ("validate_slot", "refuse_reserved", "reviewed_command", "reviewed_show", "render"),
    "eos": ("refuse_reserved", "fixed_command", "reviewed_command", "log_interface_filter"),
    "junos": ("validate_slot", "refuse_reserved", "inspected_command", "reviewed_command", "render", "rendered_slot"),
    "extreme": ("validate_slot", "validate_inventory", "fixed_command", "reviewed_command", "reviewed_show",
                "valid_log_value", "render"),
    "linux": ("fixed_command",),
    "ruckus": ("refuse_reserved", "fixed_command", "reviewed_command", "validate_query"),
}


def family(name):
    if name in ("cisco", "eos", "junos"):
        packages = {"cisco": "netops_core.plugins.cs.read",
                    "eos": "netops_core.plugins.ar.read", "junos": "netops_core.plugins.ju.read"}
        return importlib.import_module(f"{packages[name]}.family_{name}_policy")
    return registry.layer(Family[name.upper()], f"read.read_policy_{name}")


def tree(module):
    return ast.parse((SOURCE / module).read_text(encoding="utf-8"))


@pytest.mark.parametrize(("name", "symbol"), [(name, symbol) for name, names in MOVED.items() for symbol in names])
def test_a_moved_constant_is_only_in_the_family(name, symbol):
    assert hasattr(family(name), symbol)
    assert not hasattr(read_policy, symbol)


@pytest.mark.parametrize(("name", "hook"), [(name, hook) for name, hooks in HOOKS.items() for hook in hooks])
def test_the_family_answers_for_its_part(name, hook):
    assert callable(getattr(family(name), hook))


@pytest.mark.parametrize("function", [
    "_validate_slot", "validate_query_inventory", "_validate_query_command", "_validate_query_catalogs",
    "_valid_log_window_value", "render_read_query", "_render_slots"])
def test_the_shared_step_names_no_platform(function):
    found = [node for node in tree("read_policy.py").body
             if isinstance(node, ast.FunctionDef) and node.name == function]
    assert len(found) == 1
    named = {node.value for node in ast.walk(found[0])
             if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    assert not named & PLATFORMS


def test_the_role_model_defines_no_fortinet_slots():
    defined = {node.target.id for node in tree("query_catalog/model.py").body if isinstance(node, ast.AnnAssign)}
    assert defined and not [name for name in defined if name.startswith("FORTI")]
    slots = READ_QUERIES["fortinet"]["wifi_ap_status"].slots
    assert [(name, slot.inventory, slot.kind) for name, slot in slots.items()] == [
        ("wtp_id", "wtp_ids", "fortios_wtp_id")]


def test_importing_the_role_model_activates_no_plugin():
    subprocess.run([sys.executable, "-B", "-c", """
import sys
import netops_helper.query_catalog.model
loaded = [name for name in sys.modules if name.startswith('netops_core.plugins')]
assert not loaded, loaded
"""], check=True)


@pytest.mark.parametrize(("kind", "value", "expected"), [
    ("vlan_id", "4094", "4094"), ("mac_literal", "0000.5e00.5355", "00:00:5e:00:53:55"),
    ("fabric_engine_vlan", "4059", "4059"), ("fabric_engine_vrf", "blue", "blue"),
    ("junos_log_severity", "7", "7"), ("junos_dns_name", "host.example.com", "host.example.com"),
    ("nxos_log_count", "1000", "1000"), ("eos_log_minutes", "9999", "9999"), ("exos_log_source", "nvram", "nvram"),
])
def test_accepted_slot_values(kind, value, expected):
    assert read_policy._validate_slot(value, kind) == expected


@pytest.mark.parametrize(("kind", "value", "message"), [
    ("vlan_id", "4095", "invalid typed vlan_id value"),
    ("nxos_acl_name", "summ", "reserved NX-OS ACL selector"),
    ("fabric_engine_vlan", "4060", "invalid typed fabric_engine_vlan value"),
    ("fabric_engine_vrf", "ALL", "invalid typed fabric_engine_vrf value"),
    ("junos_log_severity", "8", "log severity must be one digit from 0 to 7"),
    ("junos_vlan_name", "det", "reserved Junos VLAN selector"),
    ("junos_firewall_filter", "ver", "reserved Junos firewall filter selector"),
    ("eos_lacp_interface", "Port-Channel1", "lacp_peer_interface needs a member Ethernet interface"),
    ("ruckus_wlan_name", "All", "reserved WLAN selector"),
    ("nxos_log_count", "1001", "invalid typed nxos_log_count value"),
    ("exos_log_severity", "fatal", "invalid typed exos_log_severity value"),
])
def test_refused_slot_values(kind, value, message):
    with pytest.raises(ValueError, match=message):
        read_policy._validate_slot(value, kind)


@pytest.mark.parametrize(("platform", "command", "foreign"), [
    ("cisco_nxos", "dir bootflash:", "cisco_ios"),
    ("cisco_xe", "show file systems", "cisco_nxos"),
    ("cisco_nxos", "show configuration session summary", "cisco_xe"),
    ("arista_eos", "ping {name} repeat 1", "exos"),
    ("exos", "nslookup {name}", "arista_eos"),
    ("exos", "show log configuration", "cisco_ios"),
    ("juniper_junos_els", "show log messages | last 200 | no-more", "arista_eos"),
    ("ruckus_unleashed", "ping {address}", "cisco_ios"),
    ("ruckus_unleashed", "show config", "arista_eos"),
    ("ruckus_zoneflex", "get version", "ruckus_unleashed"),
    ("linux", "hostname", "exos"),
])
def test_a_reviewed_command_belongs_to_its_platform(platform, command, foreign):
    read_policy._validate_query_command(platform, command)
    with pytest.raises(RuntimeError):
        read_policy._validate_query_command(foreign, command)


@pytest.mark.parametrize(("platform", "command", "message"), [
    ("ruckus_zoneflex", "get station", "ZoneFlex query is outside the reviewed read commands"),
    ("fabric_engine", "show version", "Fabric Engine query is outside the reviewed ACLI templates"),
    ("linux", "id", "Linux query is outside the reviewed templates"),
    ("juniper_junos", "show version", "Junos query must have one fixed paging suffix"),
    ("juniper_junos", "show version | match x | no-more", "Junos query contains an extra pipe"),
])
def test_the_family_keeps_its_refusal(platform, command, message):
    with pytest.raises(RuntimeError, match=message):
        read_policy._validate_query_command(platform, command)


def test_the_catalogue_check_keeps_the_family_limits():
    def check(platform, **changes):
        read_policy._validate_query_catalogs({platform: {"x": Query("show clock", NO_SLOTS, "Read x.", **changes)}})
    check("cisco_ios", pty=True)
    for platform in ("cisco_xe", "arista_eos"):
        with pytest.raises(RuntimeError, match="query pty is reserved"):
            check(platform, pty=True)
    slots = {"interface": Slot("interfaces", "interface")}
    with pytest.raises(RuntimeError, match="ZoneFlex reads take no caller parameters"):
        read_policy._validate_query_catalogs({"ruckus_zoneflex": {"x": Query("get version", slots, "Read x.")}})


def test_the_inventory_check_keeps_the_family_rules():
    check = read_policy.validate_query_inventory
    with pytest.raises(ValueError, match="Fabric Engine refuses GlobalRouter by name"):
        check("fabric_engine", (), {"vrfs": ("GlobalRouter",)})
    check("exos", (), {"vrfs": ("GlobalRouter",)})
    for platform in ("fortinet", "fortiadc", "arista_eos", "exos", "juniper_junos", "juniper_junos_els"):
        check(platform, (), {"diagnostic_names": ("host.example.com",)})
    with pytest.raises(ValueError, match="enrolled diagnostic DNS names exist only on"):
        check("cisco_ios", (), {"diagnostic_names": ("host.example.com",)})


def test_only_the_sniffer_recipe_lets_the_interface_any_stay_enrolled():
    queries = tuple(name for name, query in read_policy.READ_QUERIES["fortinet"].items()
                    if any(slot.kind == "fortios_physical_interface" for slot in query.slots.values()))
    assert queries
    read_policy.validate_query_inventory("fortinet", queries, {
        "interfaces": ("any",), "diagnostic_recipes": ("sniffer",)})
    for recipes in ((), ("ping",)):
        with pytest.raises(ValueError, match="enrolled interface is invalid"):
            read_policy.validate_query_inventory("fortinet", queries, {
                "interfaces": ("any",), "diagnostic_recipes": recipes})


@pytest.mark.parametrize(("platform", "query", "parameters", "inventory", "expected"), [
    ("cisco_ios", "mac_table_address", {"mac": "00:00:5e:00:53:55"}, {}, "0000.5e00.5355"),
    ("fortinet", "bgp_prefix_paths", {"prefix": "192.0.2.0/24"}, {"lookup_prefixes": ("192.0.2.0/24",)}, "192.0.2.0/24"),
    ("exos", "log_history", {"source": "nvram", "severity": "warning", "begin_date": "2026-12-01",
                             "begin_time": "00:00:00", "end_date": "2026-12-02", "end_time": "00:00:00"}, {},
     "12/01/2026"),
    ("juniper_junos", "interface_firewall_filter", {"interface": "ge-0/0/1.0"}, {"interfaces": ("ge-0/0/1.0",)},
     "ge-0/0/1 unit 0"),
])
def test_the_rendered_command_keeps_the_family_form(platform, query, parameters, inventory, expected):
    assert expected in read_policy.render_read_query(platform, query, parameters, inventory)[1]
