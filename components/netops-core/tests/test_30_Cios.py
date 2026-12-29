"""The IOS and IOS XE planner in the Cisco package, isolated from the roles and from modules that are not there yet."""

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from netops_core.plugins import cs

PLANNER = Path(cs.__file__).parent / "plan" / "ios.py"
OFFERED = """
ACTION_TABLES ALREADY_ACTIVE BANNER BATCH_TABLES BOUNCE_TABLE BUILDING C9800_VERSION_LINE CLEAR_COUNTER_NAMES
CLEAR_FIRMWARE CLEAR_MAC CLEAR_TABLES CLOCK ClearTarget DEFAULT_VLAN DHCP_EXCLUSION DHCP_EXCLUSION_LINE DHCP_POOL
DHCP_POOL_LINE DHCP_RELAY DHCP_RESERVATION DHCP_TABLES ETHERNET Entry L3_TABLE LAG MANAGEMENT_VRF_NAME MEMBER_ACCESS
MEMBER_TABLE MONTHS NO_PENDING OPERATIONAL_MODE PLATFORMS POE_CYCLE_TABLE POE_TABLE POE_TABLES PORT_ACTION_TABLES
PORT_CHANNEL RESERVED_VLANS ROUTE_TABLE STATE_TABLES SUBINTERFACE SVI TIMER VLAN_DATABASE VOLATILE_HEADER VRF_NAME
WIRELESS_CLIENT WIRELESS_FIRMWARE absent archive archive_events archive_outcome batch_interface batch_scope
batch_snapshot canonical_address cdp_name cdp_ports cdp_rows cef_egress clear_active clear_counter_age
clear_entry_identity clear_fdb_is_empty clear_interface clear_mac_address clear_observation clear_snapshot_digest
clear_target clear_unreadable cli_error description_row dhcp_exclusion_range dhcp_interface dhcp_readback
dhcp_relay_active dhcp_relay_entries dhcp_unreadable disruptive encapsulation_state etherchannel_port group_members
interface_networks ip_interface_addresses ip_interface_state ip_interfaces ipv6_interface_state is_iol_l2 learned_macs
lldp_ports lldp_rows load member_groups member_rest_digest member_scope_digest member_snapshot_after member_state
poe_after poe_row prechecks privilege refused render_member render_poe render_state route_key route_name
session_addresses session_pairs session_peers short_name snapshot_after static_route_state status_row switchport
switchport_membership switchport_operational_mode table_rows unreadable unsaved users version vlan_database vlan_exists
vlan_macs vlan_numbers vlan_text vrf_of with_vlan_database
""".split()

# Only the isolated subprocess replaces dependencies, and only those whose file does not exist yet.
SETUP = """
import importlib
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

from netops_core import api, host, plugins, registry
from netops_core.api import Family
from netops_core.domain import Role
from netops_core.plugins import cs

ROLES = {"netops_helper", "netops_auditor", "netops_admin"}
MISSING = {
    "plan.ios_acl": dict(ACL="ip-access-list", BINDING="interface-access-group",
                         TABLES=frozenset(("ip-access-list", "interface-access-group"))),
    "plan.ios_services": dict(TABLES=frozenset(("system-services",))),
    "plan.cisco_port_auth": dict(REAUTH="port-reauthentication"),
    "plan.cisco_management_auth": dict(CLEAR="vty-session"),
}


def replace_missing(names):
    for name, members in names.items():
        if Path(cs.__file__).parent.joinpath(*name.split(".")).with_suffix(".py").is_file():
            continue
        module = ModuleType(cs.__name__ + "." + name)
        vars(module).update(members)
        sys.modules[module.__name__] = module
        parent, _, child = module.__name__.rpartition(".")
        setattr(importlib.import_module(parent), child, module)


replace_missing(MISSING)


def running(*lines):
    return "\\n".join(("Building configuration...", "", "Current configuration : 100 bytes", "version 15.2",
                      "hostname switch", *lines, "end", ""))


FIRMWARE = "15.2(20200924:215240)"
"""
ROLE_VALUES = """
from netops_admin import errors, switch_values

ios = registry.layer(Family.CISCO, "plan.ios")
ios.bind_vlan(numbers=switch_values.vlan_numbers, text=switch_values.vlan_text)
ios.bind_route(key=switch_values.route_key, name=switch_values.route_name)
"""


def run(body, *arguments):
    done = subprocess.run([sys.executable, "-B", "-c", SETUP + body, *arguments], capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0, done.stderr


def test_layer_loads_without_roles_or_other_plugins():
    run("""
ios = registry.layer(Family.CISCO, "plan.ios")
assert ios is sys.modules[cs.__name__ + ".plan.ios"] is cs.module("plan.ios")
missing = [name for name in json.loads(sys.argv[1]) if not hasattr(ios, name)]
assert not missing, missing
assert not ROLES.intersection(name.partition(".")[0] for name in sys.modules)
assert not [name for name in sys.modules if name.startswith("netops_core.plugins.")
            and not (name + ".").startswith(cs.__name__ + ".")]
assert "PACKAGES" not in vars(plugins) and "cs" in plugins.PACKAGE_NAMES
assert registry._package(Family.CISCO) is cs
# These modules load at their first use.
assert not {cs.__name__ + name for name in (".plan.cisco_routing", ".plan.cisco_port_settings")} & set(sys.modules)
""", json.dumps(OFFERED))


def test_source_imports_only_core_and_its_own_package():
    tree = ast.parse(PLANNER.read_text(encoding="utf-8"))
    absolute = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and not node.level}
    absolute |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    assert not [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.level]
    assert {name for name in absolute if not name.startswith("netops")} == {
        "__future__", "dataclasses", "hashlib", "ipaddress", "re"}
    assert {name for name in absolute if name.startswith("netops")} == {
        "netops_core.api", "netops_core.host", "netops_core.plan_state", "netops_core.port_protection",
        *(cs.__name__ + "." + name for name in (
            "plan.ios_acl", "plan.ios_services", "plan.cisco_management_auth", "plan.cisco_port_auth",
            "plan.cisco_port_settings", "plan.cisco_routing", "adapter.cisco_identity"))}


@pytest.mark.parametrize("first", ["import", "registry"])
def test_import_and_registry_share_the_module(first):
    run("""
def direct():
    return importlib.import_module(cs.__name__ + ".plan.ios")


def layer():
    return registry.layer(Family.CISCO, "plan.ios")


first, second = (direct, layer) if sys.argv[1] == "import" else (layer, direct)
planner = first()
assert planner is second() is sys.modules[cs.__name__ + ".plan.ios"]
original = planner.short_name
for one, other in ((direct(), layer()), (layer(), direct())):
    replacement = object()
    one.short_name = replacement
    assert other.short_name is replacement
    one.short_name = original
assert "PACKAGES" not in vars(plugins)
""", first)


def test_host_values_receive_the_arguments_and_convert_refusals():
    run("""
ios = registry.layer(Family.CISCO, "plan.ios")
kept = {name: getattr(ios, name) for name in ("vlan_numbers", "vlan_text", "route_key", "route_name")}
calls = {"vlan_numbers": ("1-3",), "vlan_text": ({1, 2},), "route_key": ("192.0.2.0/24",),
         "route_name": (None, "192.0.2.0/24")}
for name, arguments in calls.items():
    try:
        kept[name](*arguments)
    except host.HostUnavailable as error:
        assert name in str(error)
    else:
        raise AssertionError(name)

seen = []


def service(name):
    def call(*args, **kwargs):
        seen.append((name, args, kwargs, host.on_role_side()))
        return name
    return call


ios.bind_vlan(numbers=service("vlan_numbers"), text=service("vlan_text"))
ios.bind_route(key=service("route_key"), name=service("route_name"))
for name, arguments in calls.items():
    # A name imported before the binding uses the bound service as well.
    assert kept[name] is getattr(ios, name) and kept[name](*arguments) == name
assert seen == [(name, arguments, {}, False) for name, arguments in calls.items()]

seen.clear()
assert ios._line("allowed-vlans", None) == "switchport trunk allowed vlan vlan_text"
assert [row[:2] for row in seen] == [("vlan_numbers", ("all",)), ("vlan_text", ("vlan_numbers",))]


class Refusal(Exception):
    pass


def refuse(value):
    assert host.on_role_side()
    raise Refusal("no")


def to_api(error):
    return api.Rejected([str(error)], reason_codes=[api.VALUE_INVALID]) if isinstance(error, Refusal) else error


def to_role(error):
    return Refusal(error.reasons, error.reason_codes)


ios.bind_vlan(numbers=refuse, text=service("vlan_text"))
planner = host.ConvertingObject(ios, to_role, to_api=to_api, host=lambda: None, role=Role.ADMIN)
try:
    planner.vlan_numbers("x")
except Refusal as error:
    assert error.args == (["no"], [api.VALUE_INVALID])
    assert isinstance(error.__cause__, api.Rejected)
else:
    raise AssertionError("no refusal")
""")


def test_shared_values_stay_in_the_role():
    run(ROLE_VALUES + """
assert switch_values.VRF_NAME.pattern == ios.VRF_NAME.pattern and switch_values.VRF_NAME.flags == ios.VRF_NAME.flags
for source in (switch_values, ios):
    assert source.vlan_numbers("1-3,7") == {1, 2, 3, 7}
    assert source.vlan_numbers("none") == set() and source.vlan_numbers("ALL") == set(range(1, 4095))
    assert source.vlan_text({7, 3, 2, 1}) == "1-3,7"
    assert source.vlan_text(()) == "none" and source.vlan_text(range(1, 4095)) == "all"
    vrf, network = source.route_key("vrf:blue:192.0.2.0/24")
    assert (vrf, str(network)) == ("blue", "192.0.2.0/24")
    assert source.route_name(vrf, network) == "vrf:blue:192.0.2.0/24"
    assert source.route_name(None, network) == "192.0.2.0/24"
for call, value, reason in (
        ("vlan_numbers", "x", "allowed-vlans must be all, none or comma separated VLAN numbers/ranges"),
        ("vlan_numbers", "9-2", "VLAN ranges must lie in 1..4094"),
        ("route_key", "vrf:1:192.0.2.0/24", "route key must be [vrf:<name>:]<network>/<length>"),
        ("route_key", "192.0.2.1/24", "route key must be [vrf:<name>:]<network>/<length> without host bits"),
        ("route_key", "2001:DB8::/32", "route key must be written as 2001:db8::/32")):
    try:
        getattr(switch_values, call)(value)
    except errors.Rejected as error:
        assert error.reasons == [reason] and error.reason_codes == [errors.VALUE_INVALID]
    else:
        raise AssertionError(value)
""")


def test_planning_with_the_values_of_the_role():
    run(ROLE_VALUES + """
snapshot = ios.load(running("interface Ethernet0/1", " switchport mode trunk",
                            " switchport trunk allowed vlan 10-12", " switchport trunk allowed vlan add 20"), FIRMWARE)
snapshot.platform = "ios"
assert snapshot.entries("vlan-membership")["Ethernet0/1"].attributes == {"mode": "trunk", "allowed-vlans": "10-12,20"}
assert snapshot.references("vlan", "11") == ["Ethernet0/1"] and snapshot.references("vlan", "13") == []
assert ios.render_state(ios.ROUTE_TABLE, "vrf:blue:192.0.2.0/24", {"next-hop": "198.51.100.1"},
                        {"next-hop": "198.51.100.2", "distance": "5"}) == [
    "configure terminal", "ip route vrf blue 192.0.2.0 255.255.255.0 198.51.100.2 5",
    "no ip route vrf blue 192.0.2.0 255.255.255.0 198.51.100.1", "end"]
assert ios.CLEAR_TABLES == ("port-counters", "fdb", "iparp", "neighbor-discovery", "port-reauthentication",
                            "vty-session")
for text, firmware, kind, code in (
        (running(), None, api.Rejected, api.ADMIN_CONFIGURATION_INVALID),
        ("", FIRMWARE, api.SnapshotRejected, api.ANSWER_UNREADABLE),
        (running(), "15.9(3)M12", api.SnapshotRejected, api.ADMIN_CONFIGURATION_INVALID)):
    try:
        ios.load(text, firmware)
    except api.Rejected as error:
        assert type(error) is kind and error.reason_codes == [code]
    else:
        raise AssertionError(firmware)
""")


def test_modules_loaded_at_first_use_receive_the_same_arguments():
    run("""
seen = []


def record(name, answer):
    def call(*args):
        seen.append((name, args))
        return answer(*args) if callable(answer) else answer
    return call


# Recorders on this module's side of the call. A module that exists keeps everything else.
for name in ("plan.cisco_routing", "plan.cisco_port_settings", "adapter.cisco_identity"):
    replace_missing({name: {}})
routing, ports, identity = (importlib.import_module(cs.__name__ + "." + name) for name in (
    "plan.cisco_routing", "plan.cisco_port_settings", "adapter.cisco_identity"))
routing.registered = record("registered", lambda platform, table: table == "routed")
routing.digest = record("routing.digest", "routing")
routing.snapshot_after = record("routing.after", "after")
identity.supports = record("supports", lambda platform, table: table == "identity")
identity.rest_digest = record("identity.digest", "identity")
ports.TABLES = ("ports",)
ports.rest_digest = record("ports.digest", "ports")
ports.digest_lines = record("digest_lines", lambda lines, volatile: lines)

ios = registry.layer(Family.CISCO, "plan.ios")
text = running("interface Ethernet0/1", " description old")
snapshot = ios.load(text, FIRMWARE)
snapshot.platform = "ios"
common = ("ios", snapshot)
asked = [("registered", ("ios", "routed"))]
assert snapshot.rest_digest("routed", "k") == "routing"
assert seen == [*asked, ("routing.digest", (*common, "routed", "k"))]
seen.clear()
assert snapshot.rest_digest("identity", "k") == "identity"
assert seen == [("registered", ("ios", "identity")), ("supports", ("ios", "identity")),
                ("identity.digest", (*common, "identity", "k", ios.VOLATILE_HEADER))]
seen.clear()
assert snapshot.rest_digest("ports", "k") == "ports"
assert seen[-1] == ("ports.digest", (*common, "ports", "k", ios.VOLATILE_HEADER))
seen.clear()
assert len(snapshot.rest_digest("interface", "Ethernet0/1")) == 64
assert seen[-1] == ("digest_lines", (snapshot.lines, ios.VOLATILE_HEADER))
seen.clear()
plan = {"key": "k", "table": "routed", "platform": "ios", "firmware": FIRMWARE, "predicted": {"after": None}}
assert ios.snapshot_after(text, plan) == "after"
assert seen[0] == asked[0] and seen[1][0] == "routing.after"
assert isinstance(seen[1][1][0], ios.Snapshot) and seen[1][1][1] is plan
""")
