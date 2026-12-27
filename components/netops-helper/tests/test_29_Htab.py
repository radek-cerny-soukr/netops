"""Exercise each native table layer in a fresh process without loading the Helper."""

import subprocess
import sys
from types import SimpleNamespace

import pytest


def record(table, **values):
    return values


def check_arista():
    from netops_core.plugins.ar.read import htab
    from netops_core.plugins.ar.read.query_catalog.arista import QUERIES

    profile = "arista_eos"
    assert htab.READ_QUERIES[profile] is QUERIES
    assert htab.PARSERS[profile] is htab.eos
    ios = {"lldp_neighbor": "lldp_neighbors", "lag": "lag_summary"}
    bindings = htab.BINDINGS(ios)
    assert bindings[profile] == {"lldp_neighbor": "lldp_neighbors_detail", "lag": "lag_summary"}
    assert ios["lldp_neighbor"] == "lldp_neighbors"
    parsers = {}
    htab.register_ipv6_routes(parsers, record)
    assert list(parsers) == [(profile, "route", name) for name in (
        "ipv6_route_table", "ipv6_route_table_vrf", "ipv6_route_lookup", "ipv6_route_lookup_vrf")]
    assert all(parser is record for parser in parsers.values())
    fields, optional = {}, {}
    htab.register_eos_ports(fields=fields, bindings=bindings, query_parsers=parsers,
                            profile_optional_fields=optional, scan=list, port=str, record=record)
    assert parsers[profile, "port_rates", "interfaces_counters_rates"] is parsers[
        profile, "stp_port_counters", "stp_interface_detail"]
    assert (profile, "mac_entry", "mac_table_interface") not in parsers
    assert "rx_pps" in optional[profile]["port_rates"]

    ask = SimpleNamespace(profile=profile, table="mac_entry", ip=None, vlan_id=2, mac=None,
                          managed_switch=None, interface=None, enabled_queries=("mac_table",))
    ports = htab.services(lambda value, kind: value, str)
    assert htab.port_tables(ports, ask) == ("mac_table", {}, {"vlan_id": 2})
    ask.ip = "192.0.2.1"
    with pytest.raises(ValueError, match="filter does not apply to this table"):
        htab.port_tables(ports, ask)
    ask.table, ask.address_family = "route", "ipv6"
    assert htab.routing_query(ask) == ("ipv6_route_lookup",)
    ctx = SimpleNamespace(profile=profile, table="route", query="ipv6_route_lookup", state="empty",
                          facts={"blank_lookup": True})
    assert htab.parse_state(ctx)
    assert ctx.state == "unparsed" and ctx.facts["blank_lookup"]
    ctx.table = "stp_port_counters"
    assert htab.partial_rows(ctx)
    assert not htab.partial_rows(SimpleNamespace(profile="cisco_ios", table=ctx.table))
    calls = []
    htab.switch_sources(profile, lambda *args, **kw: calls.append((args, kw)))
    assert calls == [(("interfaces_counters_discards",), {"optional_query": True})]
    assert htab.bgp_header("Neighbor V AS MsgRcvd MsgSent InQ OutQ Up/Down State PfxRcd PfxAcc PfxAdv")
    assert htab.bgp_peers("192.0.2.1 4 64512 1 1 0 0 1d Estab 3 2 1", True)[-1] == "3"


def check_juniper():
    from netops_core.plugins.ju.read import htab, junos_non_els
    from netops_core.plugins.ju.read.query_catalog.junos import ELS_QUERIES, JUNOS_QUERIES
    from netops_core.read.query import Query

    profile, els = "juniper_junos", "juniper_junos_els"
    assert tuple(htab.READ_QUERIES) == (profile, els)
    assert htab.READ_QUERIES[profile] is JUNOS_QUERIES and htab.READ_QUERIES[els] is ELS_QUERIES
    candidates = htab.CANDIDATES[profile]
    assert len(candidates) == 5 and not candidates.keys() & (JUNOS_QUERIES.keys() | ELS_QUERIES.keys())
    assert all(isinstance(item, Query) and item.visibility == "opaque" for item in candidates.values())
    private = {}

    def register(platform, table, query, *, parser, evidence):
        assert platform == profile and callable(parser) and evidence.strip()
        private.setdefault((platform, table), []).append(query)

    htab.register_non_els(register, port_list=list, port=str, record=record, scan=list, normalize_mac=str)
    assert [query for queries in private.values() for query in queries] == [
        "non_els_srx_vlans", "non_els_mx_vlans", "non_els_srx_mac", "non_els_mx_mac", "non_els_stp_ports"]
    ask = SimpleNamespace(profile=profile, table="mac_entry", enabled_queries=())
    assert htab.query_override(private, ask, {}) == (None,)
    ask.enabled_queries = ("non_els_srx_mac", "non_els_mx_mac")
    assert htab.query_override(private, ask, {}) == (None,)
    ask.enabled_queries = ("non_els_srx_mac",)
    assert htab.query_override(private, ask, {}) == ask.enabled_queries
    with pytest.raises(ValueError, match="reports VLAN names, not ids"):
        htab.query_override(private, ask, {"vlan_id": 2})
    assert junos_non_els.matches_identity(ask.enabled_queries[0], {"model": "srx240"})
    assert not junos_non_els.matches_identity(ask.enabled_queries[0], {"model": "mx80"})
    ask.profile = els
    assert htab.query_override(private, ask, {}) is None
    calls = []
    for key in (profile, els):
        htab.switch_sources(key, lambda *args, **kw: calls.append((args, kw)))
    assert calls == [(("vlans",), {"required": False, "optional_query": True})]

    bindings = {"cisco_ios": {"vlan": "vlans", "mac_entry": "mac_table", "stp_port": "stp_tree"}}
    families, parsers = {}, {}
    htab.register_tables(bindings, families)
    assert families[profile] is families[els] is htab.junos
    assert not {"vlan", "mac_entry", "stp_port"} & bindings[profile].keys()
    assert bindings[els]["stp_port"] == "stp_interfaces"
    htab.register_ip_ospf(bindings, parsers, dict.fromkeys(families, record), record=record, name=str)
    assert len(parsers) == 6
    ospf = parsers[profile, "ospf_neighbor", "ospfv3_neighbors"]
    for key in families:
        assert parsers[key, "ip_interface_v6", "interfaces"] is record
        assert parsers[key, "ospf_neighbor", "ospfv3_neighbors_interface"] is ospf
    rows, unknown = ospf("ospf_neighbor", "192.0.2.1 ge-0/0/1 Full 1 32\nNeighbor-address 2001:db8::1")
    assert not unknown and rows == [{"neighbor_id": "192.0.2.1", "address": "2001:db8::1",
                                     "interface": "ge-0/0/1", "state": "full", "address_family": "ipv6"}]
    ask.table, ask.address_family = "bgp_peer", "ipv6"
    filters = {}
    assert htab.routing_query(ask, "bgp_summary", filters) == ("bgp_summary",)
    assert filters == {"address_family": "ipv6"}


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_isolated_layer(family):
    subprocess.run([sys.executable, "-B", __file__, family], check=True, timeout=120)


if __name__ == "__main__":
    from netops_core import plugins

    family = sys.argv[1]
    {"ar": check_arista, "ju": check_juniper}[family]()
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
    assert all(name.split(".")[2] == family for name in sys.modules if name.startswith("netops_core.plugins."))
