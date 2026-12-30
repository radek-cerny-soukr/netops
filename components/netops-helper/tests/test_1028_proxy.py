"""The proxy asks the family modules for vendor rules; the refusals and the costs of a read stay the same."""

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_helper import plugin_host, proxy, tables
from netops_helper.read_policy import PLATFORM_MAP

SOURCE = Path(proxy.__file__).resolve().parent
PLATFORMS = set(PLATFORM_MAP) | set(PLATFORM_MAP.values())
# The guess of switch_read before the target is known: its order spans the families.
GUESSED = {"exos", "arista_eos", "cisco_nxos", "cisco_ios"}
FUNCTIONS = {
    "_refused_slot": set(), "_read_command": set(), "_config_diff_mode": set(), "_config_branch": set(),
    "_authorize": set(), "_role_rate_cost": set(), "_validate_role_arguments": set(),
}
FAMILY_FILES = ("family_cisco_proxy", "family_eos_proxy", "family_junos_proxy")


def functions(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}


@pytest.mark.parametrize("name", FUNCTIONS)
def test_the_common_function_names_no_platform(name):
    parts = [functions(SOURCE / "proxy.py")[name]]
    named = {node.value for part in parts for node in ast.walk(part)
             if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    assert named & PLATFORMS == FUNCTIONS[name]


def test_platform_guesses_belong_to_family_layers():
    layers = (proxy._ar, proxy._extreme, plugin_host.cs_layer("read.proxy"))
    named = {node.value for layer in layers
             for node in ast.walk(functions(Path(layer.__file__))["guess_platform"])
             if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    assert named & PLATFORMS == GUESSED


def test_the_family_files_never_import_the_proxy():
    packages = {"family_cisco_proxy": "netops_core.plugins.cs.read",
                "family_eos_proxy": "netops_core.plugins.ar.read",
                "family_junos_proxy": "netops_core.plugins.ju.read"}
    for name in FAMILY_FILES:
        path = Path(importlib.import_module(packages.get(name, "netops_helper") + "." + name).__file__)
        assert path.is_file(), name
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").endswith("proxy") and "proxy" not in {a.name for a in node.names}, name
            elif isinstance(node, ast.Import):
                assert not any(a.name.endswith(".proxy") for a in node.names), name


def test_the_plugins_hold_the_rules_of_their_family():
    ruckus, extreme = plugin_host.ru_layer("read.proxy_ruckus"), plugin_host.xt_layer("read.proxy_extreme")
    assert ruckus.CONFIG_PLATFORMS == ("ruckus_unleashed",)
    assert extreme.CONFIG_PLATFORMS == ("exos",)
    assert proxy._costs.TRIAGE_IDENTITY == {"fortinet": "system_status"}


def section(platform, queries=(), role="read-only", requests=30, **inventory):
    return SimpleNamespace(
        catalog_platform=lambda: platform, ssh_platform=platform, enabled_queries=tuple(queries), account_role=role,
        read_inventory={name: tuple(items) for name, items in inventory.items()}, device_types=("switch",),
        rate_limit={"requests": requests, "window_seconds": 60}, sftp_roots=(), fortios_rest_credential=None,
        fortios_rest_port=443, fortios_rest_certificate_sha256=None,
        egress={"tcp_ports": (22,), "tcp_port_ranges": (), "udp_ports": (), "udp_port_ranges": (),
                "allow_dns": False, "allow_icmp": False, "tls_server_names": ()})


ENTRY = SimpleNamespace(name="device", address="192.0.2.1", port=22)


def refusal(tool, args, target):
    """The class and the details of the refusal of one read, or None for a permitted read."""
    try:
        proxy.Proxy._authorize_tool(tool, args, ENTRY, target)
    except proxy.ProxyError as error:
        return type(error).__name__, error.data
    return None


def scope(field):
    return "PolicyScopeError", {"field": field}


def argument(field, hint):
    return "ToolArgumentsError", {"field": field, "hint": hint}


DOMAIN = "domain applies only to Switch Engine triage_port"


@pytest.mark.parametrize(("tool", "args", "target", "expected"), [
    ("switch_read", {"table": "vlan"}, section("ruckus_zoneflex", role="admin-bounded"), scope("account_role")),
    ("switch_read", {"table": "vlan"}, section("cisco_ios", role="admin-bounded"), scope("account_role")),
    ("switch_read", {"table": "vlan"}, section("cisco_xe", role="admin-bounded"), scope("account_role")),
    ("config_read", {"platform": "exos"}, section("cisco_ios"), scope("platform")),
    ("config_read", {"platform": "exos"}, section("exos"), scope("config_access")),
    ("config_read", {"platform": "exos"}, section("exos", config_access=("read",)), None),
    ("config_read", {"platform": "cisco_xe"}, section("cisco_ios", config_access=("read",)), scope("platform")),
    ("config_read", {"platform": "ruckus_unleashed"}, section("ruckus_unleashed", config_access=("read",)), None),
    ("config_diff", {"platform": "arista_eos"}, section("arista_eos", config_access=("read",)), scope("config_access")),
    ("fortios_diagnostics", {"recipe": "ping"}, section("exos"), scope("platform")),
    ("triage_health", {}, section("ruckus_unleashed", ("version",)), scope("enabled_queries")),
    ("triage_health", {}, section("fabric_engine", ("version",)), None),
    ("triage_vpn", {"tunnel": "a"}, section("cisco_ios", ("version",)), scope("platform")),
    ("wifi_triage", {}, section("exos"), scope("platform")),
    ("wifi_triage", {}, section("cisco_xe"), argument("mac", "Catalyst 9800 requires one client MAC")),
    ("wifi_triage", {"name": "a"}, section("ruckus_unleashed"), argument("name", "Ruckus Unleashed requires mac or ip")),
    ("wifi_triage", {"ip": "192.0.2.9"}, section("ruckus_unleashed", ("system_info", "clients")), None),
    ("triage_flow", {"src": "192.0.2.2", "dst": "192.0.2.3"}, section("cisco_xe", ("version",)),
     argument("interface", "interface is required for Cisco triage_flow")),
    ("triage_port", {"interface": "Gi1/0/1", "domain": "s1"}, section("cisco_ios", ("version",)),
     argument("domain", DOMAIN)),
    ("triage_port", {"interface": "ge-0/0/1", "domain": "s1"}, section("juniper_junos_els", ("interface_details",)),
     argument("domain", DOMAIN)),
    ("triage_port", {"interface": "ge-0/0/1"}, section("juniper_junos_els", ("interface_details",)), scope("interfaces")),
    ("triage_port", {"interface": "Ethernet1", "domain": "s1"},
     section("arista_eos", ("stp_interface_detail",), interfaces=("Ethernet1",)), argument("domain", DOMAIN)),
    ("triage_port", {"interface": "1"}, section("exos", ("stp_port_detail",), interfaces=("1",)), scope("services")),
    ("triage_port", {"interface": "1"}, section("exos", ("stp_port_detail",), interfaces=("1",), services=("s0",)), None),
    ("triage_port", {"interface": "1", "domain": "s1"},
     section("exos", ("stp_port_detail",), interfaces=("1",), services=("s0",)), scope("services")),
    ("triage_port", {"interface": "1/1"}, section("fabric_engine", ("port_state", "port_name"), interfaces=("1/1",)), None),
    ("triage_port", {"interface": "1/1"}, section("fabric_engine", ("port_state", "lag"), interfaces=("1/1",)),
     scope("enabled_queries")),
    ("triage_port", {"interface": "1/1", "domain": "s1"},
     section("fabric_engine", ("port_state", "port_name"), interfaces=("1/1",)), argument("domain", DOMAIN)),
    ("triage_port", {"interface": "1/1"}, section("fabric_engine", ("port_state", "port_name")), scope("interfaces")),
    ("triage_port", {"interface": "1/1"}, section("fabric_engine", interfaces=("1/1",)), scope("enabled_queries")),
    ("triage_port", {"interface": "1"}, section("juniper_junos"), scope("platform")),
    ("triage_port", {"interface": "1"}, section("cisco_nxos"), scope("platform")),
    ("triage_port", {"interface": "1"}, section("ruckus_unleashed"), scope("platform")),
    ("triage_routing", {"address": "192.0.2.9"}, section("juniper_junos", ("route_lookup",)), scope("enabled_queries")),
    ("triage_nxos_path", {"interface": "Ethernet1/1", "address": "192.0.2.9"}, section("cisco_ios"), scope("platform")),
    ("locate_endpoint", {"endpoint": "192.0.2.9"}, section("ruckus_unleashed"), scope("enabled_queries")),
    ("ssh_read", {"platform": "fabric_engine", "query": "snapshot"}, section("fabric_engine", ("snapshot",)),
     scope("config_access")),
    ("ssh_read", {"platform": "juniper_junos", "query": "log_history"}, section("juniper_junos", ("log_history",)),
     scope("enabled_queries")),
    ("ssh_read", {"platform": "cisco_xe", "query": "log_history"}, section("cisco_xe", ("log_history",)),
     scope("enabled_queries")),
    ("ssh_read", {"platform": "fortiadc", "query": "certificate_inventory"},
     section("fortiadc", ("certificate_inventory",)), scope("fortios_rest_certificate_sha256")),
])
def test_the_proxy_keeps_the_refusal(tool, args, target, expected):
    assert refusal(tool, args, target) == expected


@pytest.mark.parametrize(("platform", "args", "field"), [
    ("fortinet", {"table": "vlan", "mac": "00:00:5e:00:53:01"}, "table"),
    ("fabric_engine", {"table": "vlan", "mac": "00:00:5e:00:53:01"}, "mac"),
    ("cisco_xe", {"table": "neighbor_l3", "interface": "Vlan1", "address_family": "ipv4"}, "interface"),
    ("cisco_nxos", {"table": "lag_member"}, "interface"),
])
def test_a_refused_table_selector_names_its_field(platform, args, field):
    with pytest.raises(ValueError) as caught:
        tables.request(platform, args["table"], mac=args.get("mac"), interface=args.get("interface"),
                       address_family=args.get("address_family"), enabled_queries=())
    assert refusal("switch_read", args, section(platform)) == argument(field, str(caught.value))


@pytest.mark.parametrize(("tool", "args", "target", "cost"), [
    ("ssh_read", {"platform": "fabric_engine", "query": "version"}, section("fabric_engine"), 2),
    ("ssh_read", {"platform": "fabric_engine", "query": "vlan"}, section("fabric_engine"), 6),
    ("ssh_read", {"platform": "ruckus_unleashed", "query": "clients"}, section("ruckus_unleashed", ("system_info",)), 2),
    ("ssh_read", {"platform": "juniper_junos", "query": "log_history"}, section("juniper_junos"), 2),
    ("ssh_read", {"platform": "cisco_ios", "query": "log_history"}, section("cisco_ios"), 2),
    ("ssh_read", {"platform": "cisco_ios", "query": "version"}, section("cisco_ios"), 1),
    ("vpc_compare", {}, section("cisco_nxos", requests=3), 3),
    ("locate_endpoint", {"endpoint": "192.0.2.9"}, section("ruckus_unleashed"), 2),
    ("locate_endpoint", {"endpoint": "192.0.2.9"}, section("exos"), 8),
    ("switch_read", {"table": "vlan"}, section("fabric_engine"), 6),
    ("switch_read", {"table": "interface"}, section("exos", ("vlan_detail", "ports_description")), 3),
    ("switch_read", {"table": "dhcp_binding"}, section("exos", vlans=("a", "b")), None),
    ("switch_read", {"table": "route", "ip": "192.0.2.9"}, section("cisco_ios", ("route_table",)), 2),
    ("switch_read", {"table": "vlan"}, section("cisco_xe", ("interfaces_trunk",)), 2),
    ("switch_read", {"table": "redundancy_status"}, section("cisco_nxos", ("reset_reason",)), 2),
    ("switch_read", {"table": "ip_interface", "vrf": "a"}, section("cisco_nxos", ("route_table_vrf",)), 2),
    ("switch_read", {"table": "mac_entry"}, section("juniper_junos_els", ("vlans",)), 2),
    ("switch_read", {"table": "mac_entry"}, section("juniper_junos", ("vlans",)), 1),
    ("config_read", {"platform": "exos"}, section("exos"), 3),
    ("config_read", {"platform": "ruckus_unleashed"}, section("ruckus_unleashed", ("system_info",)), 2),
    ("config_read", {"platform": "arista_eos"}, section("arista_eos"), 2),
    ("config_read", {"platform": "cisco_nxos", "snapshot_id": "a"}, section("cisco_nxos"), 0),
    ("config_diff", {"platform": "exos", "base_snapshot": "saved:a", "other_snapshot": "running"}, section("exos"), 5),
    ("config_diff", {"platform": "juniper_junos", "base_snapshot": "candidate", "other_snapshot": "running"},
     section("juniper_junos"), 3),
    ("config_diff", {"platform": "cisco_xe", "base_snapshot": "startup", "other_snapshot": "running"},
     section("cisco_xe"), 5),
    ("config_diff", {"platform": "cisco_nxos", "base_snapshot": "startup", "other_snapshot": "running"},
     section("cisco_nxos"), 7),
])
def test_the_proxy_keeps_the_cost(tool, args, target, cost):
    if cost is None:
        from netops_helper.clients.capture import lease_selectors
        cost = 2 * len(lease_selectors("exos", target.read_inventory, None))
    assert proxy.Proxy._rate_cost(tool, None, target, args) == cost


@pytest.mark.parametrize(("kind", "refused", "accepted"), [
    ("junos_vlan_name", "det", "Users"), ("junos_firewall_filter", "reg", "edge"), ("ruckus_wlan_name", "ALL", "Guest"),
])
def test_the_reserved_words_of_a_slot_stay_refused(kind, refused, accepted):
    assert proxy._refused_slot(refused, kind) is True
    assert proxy._refused_slot(accepted, kind) is False


@pytest.mark.parametrize(("platform", "base", "other", "mode"), [
    ("exos", "saved", "running", "live"), ("juniper_junos_els", "candidate", "running", "live"),
    ("cisco_nxos", "startup", "running", "startup_running"), ("exos", "startup", "running", "snapshots"),
    ("ruckus_unleashed", "a", "b", "snapshots"),
])
def test_the_mode_of_a_comparison_stays(platform, base, other, mode):
    assert proxy._config_diff_mode({"platform": platform, "base_snapshot": base, "other_snapshot": other}) == mode


CAPTURE = {"include_all": True, "section": "all"}


@pytest.mark.parametrize(("platform", "changed", "field"), [
    ("ruckus_unleashed", {}, None), ("ruckus_unleashed", {"section": "wlan"}, "section"),
    ("ruckus_unleashed", {"approve_baseline": True}, "approve_baseline"), ("exos", {"section": "vlan"}, "section"),
    ("exos", {"approve_baseline": True}, None), ("cisco_ios", {"section": "vlan"}, "include_all"),
    ("cisco_ios", {"section": "vlan", "include_all": False}, None),
])
def test_the_arguments_of_a_capture_keep_their_refusal(platform, changed, field):
    arguments = {"platform": platform, **CAPTURE, **changed}
    if field is None:
        assert proxy._config_branch("config_read", arguments, None) is None
        return
    with pytest.raises(proxy.ToolArgumentsError) as caught:
        proxy._config_branch("config_read", arguments, None)
    assert caught.value.data["field"] == field


def test_proxy_uses_slot_rules_without_duplicate_exports():
    assert not hasattr(proxy, "SAFE_FORTIADC_OBJECT_VALUE")
    assert not hasattr(proxy, "_canonical_fortios_interface")
    assert proxy._SLOT_RULES.canonicalizers["fortios_interface"] is proxy._family.slots.canonical_fortios_interface
