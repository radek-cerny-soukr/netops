"""Direct network plan contracts for native EOS."""

import importlib.util
import ipaddress
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ar.plan import (
    eos, eos_acl, eos_bgp, eos_dhcp, eos_forwarding_profiles, eos_l2, eos_l3, eos_routing,
)


def test_network_plans_import_without_roles_or_other_plugins():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ar.plan import (
    eos_acl, eos_bgp, eos_dhcp, eos_forwarding_profiles, eos_l2, eos_l3, eos_routing,
)
assert eos_bgp.eos_routing is eos_routing
assert "netops_core.plugins.ar.plan.eos" not in sys.modules
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert not plugins._ROLES and not {"PLUGINS", "PACKAGES"}.intersection(vars(plugins))
assert all(name.split(".")[2] == "ar" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def test_acl_attachment_checks_vrf_and_replaces_without_detaching():
    blocks = [SimpleNamespace(header="ip access-list " + name, children=["   10 deny ip any any"])
              for name in ("OLD", "NEW")]
    snapshot = SimpleNamespace(interfaces={"Ethernet1"}, interface_lines=lambda name: ["vrf blue"], blocks=blocks)
    args = (eos_acl.BINDING, "Ethernet1:ipv4:in", {"acl": "OLD"}, {"acl": "NEW"})
    with pytest.raises(Rejected) as refused:
        eos_acl.prechecks(snapshot, *args, {"vrf": ["BLUE"]})
    assert refused.value.reason_codes == ["port_management_interface"]
    assert refused.value.reasons == ["the ACL interface belongs to a protected VRF"]
    eos_acl.prechecks(snapshot, *args, {})
    assert eos_acl.render(*args) == ["configure terminal", "interface Ethernet1", "ip access-group NEW in", "end"]


def test_bgp_peer_and_parent_undo():
    key = "65000:192.0.2.1"
    state = {"remote-as": "65001", "route-map-out": "OUT", "route-map-in": "IN"}
    assert eos_bgp.render(key, None, state) == [
        "router bgp 65000", "neighbor 192.0.2.1 remote-as 65001", "neighbor 192.0.2.1 route-map IN in",
        "neighbor 192.0.2.1 route-map OUT out", "exit"]
    assert eos_bgp.render(key, state, None) == ["router bgp 65000", "no neighbor 192.0.2.1", "exit"]
    assert eos_bgp.render(key, state, None, drop_parent=True) == ["no router bgp 65000"]
    with pytest.raises(Rejected) as refused:
        eos_bgp.target("0:192.0.2.1")
    assert refused.value.reason_codes == ["eos_routing_unsupported"]
    assert refused.value.reasons == ["use a valid local AS and IPv4 neighbor as AS:ADDRESS"]


def test_dhcp_relay_and_pool_undo():
    assert eos_dhcp.render(eos_dhcp.RELAY, "Vlan10:192.0.2.1", {}, {"vrf": "blue"}) == [
        "configure terminal", "interface Vlan10", "no ip helper-address 192.0.2.1",
        "ip helper-address 192.0.2.1 vrf blue", "end"]
    args = (eos_dhcp.POOL, "192.0.2.0/24", {}, None)
    assert eos_dhcp.render(*args) == ["configure terminal", "dhcp server", "no subnet 192.0.2.0/24", "end"]
    assert eos_dhcp.render(*args, drop_parent=True) == ["configure terminal", "no dhcp server", "end"]


def test_vrf_protection_precedes_deletion():
    profile = eos_forwarding_profiles
    with pytest.raises(Rejected) as refused:
        profile.prechecks(None, profile.VRF, "blue", "delete", {}, None, None, {"vrf": ["Blue"]})
    assert refused.value.reason_codes == ["port_protected"]
    assert refused.value.reasons == ["VRF blue is protected"]
    assert profile.render(profile.VRF, "blue", {}, None) == ["configure terminal", "no vrf instance blue", "end"]


def test_stp_prediction_uses_shared_vlan_callbacks(monkeypatch):
    numbers, text = Mock(return_value={10, 11}), Mock(return_value="11")
    monkeypatch.setattr(eos, "vlan_numbers", numbers, raising=False)
    monkeypatch.setattr(eos, "vlan_text", text, raising=False)
    snapshot = SimpleNamespace(lines=["spanning-tree vlan-id 10-11 priority 8192", "end"])
    plan = {"table": eos_l2.STP_VLAN, "key": "10", "predicted": {"after": None}}
    assert eos_l2.snapshot_after(snapshot, plan) == "spanning-tree vlan-id 11 priority 8192\nend"
    numbers.assert_called_once_with("10-11")
    text.assert_called_once_with({11})


def test_static_route_uses_host_conversions_and_adds_before_removing():
    # Keep bindings local to this test.
    layer = importlib.util.module_from_spec(eos_l3.__spec__)
    eos_l3.__spec__.loader.exec_module(layer)
    network = ipaddress.ip_network("192.0.2.0/24")
    key = "vrf:blue:192.0.2.0/24"
    parse, name = Mock(return_value=("blue", network)), Mock(return_value=key)
    layer.bind_route(key=parse, name=name)
    route = "ip route vrf blue 192.0.2.0/24"
    snapshot = SimpleNamespace(blocks=[SimpleNamespace(header=route + " 198.51.100.1")])
    before = layer.entries(snapshot, layer.ROUTE, eos.Entry)[key].attributes
    name.assert_called_once_with("blue", network)
    assert before == {"next-hop": "198.51.100.1"}
    assert layer.render(layer.ROUTE, key, before, {"next-hop": "198.51.100.2", "distance": "5"}) == [
        "configure terminal", route + " 198.51.100.2 5", "no " + route + " 198.51.100.1", "end"]
    assert parse.call_args_list == [call(key), call(key)]


def test_ospf_network_changes_area_in_both_directions():
    key = "1:192.0.2.0/24"
    before, after = {"area": "0"}, {"area": "1"}
    assert eos_routing.render(eos_routing.OSPF_NETWORK, key, before, after) == [
        "router ospf 1", "no network 192.0.2.0/24 area 0", "network 192.0.2.0/24 area 1", "exit"]
    assert eos_routing.render(eos_routing.OSPF_NETWORK, key, after, before) == [
        "router ospf 1", "no network 192.0.2.0/24 area 1", "network 192.0.2.0/24 area 0", "exit"]
