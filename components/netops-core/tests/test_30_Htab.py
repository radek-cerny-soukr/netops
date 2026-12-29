"""The table layer is importable on its own and binds in the shared parser order."""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest

from netops_core import plugins, registry
from netops_core.api import Family


# Explicit export inventory, also checked in an archive without the migration map.
EXPORTS = """
CISCO_OPERATIONAL_TABLES IOS_FORWARDING_PROFILES IOS_FORWARDING_TABLES IOS_ND_CACHE_TIMER IOS_ROUTE_CODES
IOS_ROUTE_DETAIL NXOS_BGP_WRAPPED_COUNTERS NXOS_LOOKUPS NXOS_NEIGHBOR_QUERIES NXOS_SCOPED_TABLES
NXOS_VRF_TABLE_QUERIES SYSTEM_PORTS _CISCO_FIELDS _CISCO_IOS_PROFILES _CISCO_NXOS _CISCO_PROFILES
_EVPN_MAC_IP_HEADERS _EVPN_PATH_ATTRIBUTES _IOS_IKE_V1_HEADER _IOS_IKE_V2_HEADER _IOS_IPSEC_COUNTER
_IOS_IPSEC_DETAIL _IOS_NAT_COUNTS _IOS_NAT_DETAIL _IOS_NAT_HEADER _IOS_PREFIX _IOS_QOS_CLASS
_IOS_QOS_COUNTERS _IOS_QOS_DETAILS _IOS_QOS_NAT_VPN_PARSERS _IOS_QOS_POLICER_ACTION _IOS_QOS_POLICER_COUNTER
_IOS_QOS_POLICER_LIMIT _IOS_QOS_POLICER_RATES _IOS_QOS_POLICY _IOS_QOS_PORT _NVE_DETAIL_FIELDS
_NVE_PEER_HEADER _NVE_VNI_HEADER _NXOS_ACL_FAMILIES _NXOS_CAPACITY_ACL _NXOS_CAPACITY_SECTION
_NXOS_QOS_INTERFACE _NXOS_QOS_SLOT _NXOS_QUEUE_COUNTERS _NXOS_QUEUE_TRAFFIC _NXOS_TCAM_ROW _QFP_CPP
_QFP_DIRECTION _QFP_DROP_HEADER _QFP_DROP_ROW _QFP_PROCESSING _QFP_SEPARATOR _QFP_TRAFFIC _QFP_WINDOWS
_XE_FED_COLUMNS _binding _ios_acl_rows _ios_acl_rows__handle _ios_forwarding_request
_ios_forwarding_request__enabled _ios_forwarding_scope _ios_ikev1 _ios_ikev2 _ios_ipsec _ios_nat_endpoint
_ios_nat_statistics _ios_nat_translations _ios_qos_policer _ios_qos_policy _ios_qos_queues _ios_scoped_mac
_ios_scoped_neighbors _ios_security_empty _nxos_acl _nxos_acl__finished _nxos_bgp_address_only
_nxos_dhcp_bindings _nxos_evpn_prefix _nxos_evpn_prefix__handle _nxos_evpn_summary _nxos_lacp
_nxos_mac_scope _nxos_neighbor_scope _nxos_neighbor_scope__nd_line _nxos_nve_interface
_nxos_nve_interface__handle _nxos_optics _nxos_overlay_rows _nxos_overlay_rows__handle _nxos_pfc
_nxos_pfc__handle _nxos_qos_policy _nxos_qos_policy__handle _nxos_qos_queues _nxos_qos_queues__handle
_nxos_stp _nxos_tcam _nxos_tcam__handle _qfp_drops _qfp_utilization _xe_fed_qos_queues arp_rows
arp_rows__handle bgp_peers bgp_peers__handle capabilities cisco cisco_lldp ios_qos_nat_vpn_diagnostics
ios_security_diagnostic ios_xe_qfp_diagnostic ipv6_table lag_summary lag_summary__handle mac_ios
mac_ios__handle mac_nxos mac_nxos__handle neighbor_line neighbors nxos_join_wrapped_peers
nxos_ospfv3_neighbors nxos_overlay_diagnostics ospf_neighbors ospf_neighbors__handle parse_nxos_forwarding
parse_nxos_qos_hardware route_ios route_ios__handle route_ios__prefix_of route_ios_table
route_ios_table__handle route_ios_table__hop route_ios_table__prefix_of route_nxos route_nxos__handle
route_nxos__protocol services status_table stp_tree vlan_sections
""".split()

IOS, XE, NX = "cisco_ios", "cisco_xe", "cisco_nxos"


def check_isolated():
    cs = registry.layer(Family.CISCO, "read.tables")
    assert not [name for name in EXPORTS if not hasattr(cs, "tables__" + name)]
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
    assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
        "netops_core.plugins.cs", "netops_core.plugins.cs.read", "netops_core.plugins.cs.read.tables"}
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES

    mac = "0000.5e00.5301"
    text = f"10 {mac} DYNAMIC Gi1/1"
    host = SimpleNamespace(
        BINDINGS={}, PARSERS={}, QUERY_PARSERS={}, PROFILE_OPTIONAL_FIELDS={}, OPTIONAL_FIELDS={},
        FIELDS={"lag_member": ("port", "extra")}, port=Mock(return_value="Gi1/1"),
        record=Mock(return_value={"port": "Gi1/1"}), normalize_mac=Mock(return_value="00:00:5e:00:53:01"),
        scan=Mock(side_effect=lambda text, handle: (handle(text, text.strip()), [])),
        lag_summary=Mock(return_value=([], [])), _ios_ports=SimpleNamespace(
            register=Mock(), OPTIONAL={name: {name} for name in ("stp_topology", "stp_port_counters", "optics_port")}),
        _triage_routing=Mock(IOS_TABLES={"ipv6_route_table": "route"}), ip_interfaces=Mock())
    cs.register_parsers(host)
    assert list(host.BINDINGS) == list(host.PARSERS) == [IOS, XE, NX]
    assert host.BINDINGS[IOS] == host.BINDINGS[XE] == host.BINDINGS[NX]
    assert len({id(mapping) for mapping in host.BINDINGS.values()}) == 3
    assert host.PARSERS[IOS] is host.PARSERS[XE] is cs.tables__cisco
    assert host.PARSERS[IOS]("mac_entry", text) == ([{"port": "Gi1/1"}], [])
    host.normalize_mac.assert_called_once_with(mac)
    host.port.assert_called_once_with("Gi1/1")
    host.record.assert_called_once_with("mac_entry", mac="00:00:5e:00:53:01", vlan_id=10, type="dynamic", port="Gi1/1")
    host.scan.assert_called_once_with(text, cs.tables__mac_ios__handle)
    cs.tables__cisco("lag", "summary", style="eos")
    host.PARSERS[NX]("lag", "summary")
    assert host.lag_summary.call_args_list == [call("summary", "eos"), call("summary", "nxos")]

    queries, optional = host.QUERY_PARSERS, host.PROFILE_OPTIONAL_FIELDS
    cs.register_ports(host)
    host._ios_ports.register.assert_called_once_with(host)
    assert optional[NX]["lag_member"] == {"extra"}
    assert optional[NX]["stp_topology"] is host._ios_ports.OPTIONAL["stp_topology"]
    assert queries[NX, "lldp_neighbor", "lldp_neighbor_interface"] is host.PARSERS[NX]
    cs.register_routes(host)
    ios = queries[IOS, "route", "ipv6_route_table"]
    assert ios is queries[XE, "route", "ipv6_route_table"]
    assert not {"netops_core.plugins.cs.read.route_ipv6", "netops_core.plugins.cs.read.ios_ports"} & sys.modules.keys()
    routes, ports = Mock(), Mock()
    with patch.object(registry, "layer", side_effect=[routes, routes, ports, ports]) as load:
        ios("route", "ios")
        queries[NX, "route", "ipv6_route_lookup_vrf"]("route", "nx")
        queries[NX, "stp_topology", "stp_detail"]("stp_topology", "tree")
        queries[NX, "optics_port", "interface_transceiver"]("optics_port", "sensors")
        assert load.call_args_list == [call(Family.CISCO, "read.route_ipv6")] * 2 + [
            call(Family.CISCO, "read.ios_ports")] * 2
    routes.route_ipv6__ios_table.assert_called_once_with("route", "ios")
    routes.route_ipv6__nxos.assert_called_once_with("route", "nx")
    ports.stp.assert_called_once_with("stp_topology", "tree", nxos=True)
    ports._optics_rows.assert_called_once_with("optics_port", "sensors", nxos=True)
    assert not plugins._ROLES and "PACKAGES" not in vars(plugins)


def check_registration():
    cs = registry.layer(Family.CISCO, "read.tables")
    ar = registry.layer(Family.ARISTA, "read.htab")
    ju = registry.layer(Family.JUNIPER, "read.htab")
    events = []
    before = {}

    def trace(module, name):
        original = getattr(module, name)

        def observe(*args, **kwargs):
            events.append(name)
            if name == "register_parsers":
                host = args[0]
                before.update({key: getattr(host, key) for key in (
                    "BINDINGS", "PARSERS", "QUERY_PARSERS", "FIELDS", "OPTIONAL_FIELDS",
                    "PROFILE_OPTIONAL_FIELDS", "TABLE_PARSERS")})
                assert IOS not in host.BINDINGS
            if name == "bind_parsers":
                assert kwargs["parse_cisco"] is cs.tables__cisco
                assert list(before["BINDINGS"])[-3:] == [IOS, XE, NX]
            if name == "BINDINGS":
                assert args[0] is before["BINDINGS"][IOS]
            if name == "register_tables":
                assert "arista_eos" in args[0] and "port_rates" not in args[0][IOS]
            if name == "register_ports":
                assert "interface_errors" in before["TABLE_PARSERS"]
                assert "cdp_neighbor" in before["BINDINGS"][IOS] and "linux" in before["BINDINGS"]
                assert "poe_budget" in before["BINDINGS"]["exos"]
                assert "port_rates" in before["BINDINGS"]["arista_eos"]
                assert "port_rates" not in before["BINDINGS"][IOS]
            if name == "register_routes":
                assert "port_rates" in before["BINDINGS"][IOS]
            if name == "register_operational":
                assert (XE, "route", "ipv6_route_table") in before["QUERY_PARSERS"]
            return original(*args, **kwargs)

        setattr(module, name, observe)

    for name in ("register_parsers", "register_ports", "register_routes", "register_operational"):
        trace(cs, name)
    for name in ("bind_parsers", "BINDINGS", "register_ipv6_routes", "register_eos_ports"):
        trace(ar, name)
    trace(ju, "register_tables")
    from netops_helper import tables

    assert events == ["register_parsers", "bind_parsers", "BINDINGS", "register_ipv6_routes", "register_tables",
                      "register_eos_ports", "register_ports", "register_routes", "register_operational"]
    assert all(getattr(tables, name) is obj for name, obj in before.items())
    assert all("port_rates" not in tables.BINDINGS[key] for key in ("juniper_junos", "juniper_junos_els"))
    assert tables.QUERY_PARSERS[IOS, "route", "ipv6_route_table"] is tables.QUERY_PARSERS[XE, "route", "ipv6_route_table"]
    assert (NX, "supervisor_reset_history", "reset_reason") in cs.tables__services()["CISCO_OPERATIONAL_TABLES"]
    assert ar.cisco("lag", "1 Po1(SU) LACP Gi1/1(P)") == cs.tables__cisco("lag", "1 Po1(SU) LACP Gi1/1(P)", style="eos")
    assert tables.arp_rows("Internet 192.0.2.1 - 0000.5e00.5301 ARPA Vlan1", "ios")[0][0]["type"] == "interface"
    assert tables.bgp_peers("192.0.2.1 4 64512 1 1 0 0 0 1d 3", "nxos")[0][0]["prefixes"] == 3
    assert tables.ospf_neighbors("OSPF Process ID 1 VRF default", "nxos") == ([], [])
    assert tables.neighbor_line("2001:db8::1 0 - INCMP Vlan10", "ios")["state"] == "INCMP"
    # Each scan owns its continuation state. A second capture must not inherit the first header.
    peer = "nve1 192.0.2.1 Up CP 1d --"
    header = "Interface Peer-IP State LearnType Uptime Router-Mac"
    rows, unknown, complete = cs.tables___nxos_overlay_rows("nve_peers", header + "\n" + peer)
    assert complete and not unknown and rows[0]["peer_ip"] == "192.0.2.1"
    assert cs.tables___nxos_overlay_rows("nve_peers", peer) == ([], [{"line": 1, "text": peer}], False)
    routes, unknown = cs.tables__route_ios_table("S 192.0.2.0/24\n  [1/0] via 198.51.100.1, Vlan10")
    assert not unknown and routes[0]["next_hop"] == "198.51.100.1"
    assert tables.services().QUERY_PARSERS is before["QUERY_PARSERS"]
    assert tables.services().IOS_FORWARDING_TABLES is cs.tables__IOS_FORWARDING_TABLES
    assert Family.CISCO in registry.native_families()


@pytest.mark.parametrize("check", ["isolated", "registration"])
def test_tables(check):
    subprocess.run([sys.executable, "-B", __file__, check], check=True, timeout=120)


if __name__ == "__main__":
    {"isolated": check_isolated, "registration": check_registration}[sys.argv[1]]()
