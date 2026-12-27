"""Junos network planning in isolation from role bindings."""

import subprocess
import sys

import pytest

from netops_core import api
from netops_core.plugins.ju.plan import junos, junos_dhcp as dhcp, junos_filter as fltr
from netops_core.plugins.ju.plan import junos_g140 as link, junos_routing as routing, junos_srx as srx


def test_network_plans_import_in_isolation():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ju.plan import junos_dhcp, junos_filter, junos_g140, junos_routing, junos_srx

assert junos_dhcp.TABLES == ("dhcp-pool", "dhcp-reservation", "dhcp-relay-server", "dhcp-relay-group")
assert junos_filter.TABLES == ("firewall-filter", "filter-binding")
assert junos_g140.TABLES == ("lag", "rstp", "rstp-interface")
assert junos_routing.TABLES == ("ospf-interface", "ospf3-interface", "prefix-list", "route-policy",
                               "bgp-group", "bgp-neighbor")
assert junos_srx.TABLES == ("security-zone", "address-book-address", "address-book-set", "security-policy",
                           "nat-source-rule", "nat-destination-pool", "nat-destination-rule", "ipsec-vpn")
assert junos_srx.FAILOVER == "chassis-cluster-failover"
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"ju"}
assert "netops_core.plugins.ju.plan.junos_profile_leaves" not in sys.modules
assert "netops_core.plugins.ju.adapter.junos_clear" not in sys.modules
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def test_dhcp_relay_keeps_the_group_and_checks_impact():
    path = "forwarding-options dhcp-relay server-group Main"
    snapshot = junos.load(f"set version 1\nset {path} 192.0.2.1\n"
                          "set forwarding-options dhcp-relay group Edge active-server-group Main\n", "1")
    before = dhcp.entries(snapshot, dhcp.SERVER)["Main"].attributes
    after = dhcp.canonical_changes(dhcp.SERVER, {"servers": "192.0.2.10 192.0.2.2"})
    assert dhcp.render(dhcp.SERVER, "Main", before, after) == [
        f"set {path} 192.0.2.2", f"set {path} 192.0.2.10", f"delete {path} 192.0.2.1",
    ]
    args = snapshot, dhcp.SERVER, "Main", before, after, {}
    with pytest.raises(api.Rejected) as refused:
        dhcp.prechecks(*args, None, False)
    assert refused.value.reason_codes == ["endpoint_impact_required"]
    assert refused.value.reasons == ["changing DHCP on a configured service needs endpoint_impact for Main"]
    assert dhcp.prechecks(*args, "Main", False) == []


def test_filter_term_replacement_restores_evaluation_order():
    path = "firewall family inet filter Edge term Allow"
    before = {"terms": "Allow,-,-,accept End,-,-,discard"}
    after = {"terms": "Allow,-,Hits,accept End,-,-,discard"}
    assert fltr.render(fltr.FILTER, "Edge@inet", before, after) == [
        f"delete {path}", f"set {path} then count Hits", f"set {path} then accept", f"insert {path} before term End",
    ]
    with pytest.raises(api.Rejected) as refused:
        fltr.canonical_changes(fltr.FILTER, "Edge@inet", {"terms": "A,-,-,accept A,-,-,discard"})
    assert refused.value.reason_codes[0] is api.VALUE_INVALID
    assert refused.value.reasons == ["invalid Junos firewall attribute: invalid or duplicate firewall term"]


def test_aggregate_capacity_is_reserved_first_and_released_last():
    snapshot = junos.load("set version 1\n", "1")
    after = {"members": "ge-0/0/2 ge-0/0/1"}
    reservation = link.capacity_plan(snapshot, "ae2", after, None)
    assert reservation == {"before": None, "after": "3"}
    start = ["set cli screen-width 1024", "configure exclusive", "show | compare | no-more"]
    end = ["show | compare rollback 0 | no-more", 'commit confirmed 10 comment "netops-change"',
           "exit configuration-mode"]
    count = "chassis aggregated-devices ethernet device-count"
    assert link.render(link.LAG, "ae2", None, after, reservation) == [
        *start, f"set {count} 3", "set interfaces ge-0/0/1 ether-options 802.3ad ae2",
        "set interfaces ge-0/0/2 ether-options 802.3ad ae2", *end,
    ]
    inverse = link.capacity_plan(junos.load(f"set version 1\nset {count} 3\n", "1"), "ae2", None, reservation)
    assert link.render(link.LAG, "ae2", after, None, inverse) == [
        *start, "delete interfaces ge-0/0/1 ether-options 802.3ad", "delete interfaces ge-0/0/2 ether-options 802.3ad",
        "delete interfaces ae2", f"delete {count}", *end,
    ]


def test_routing_preserves_bgp_policy_order_in_both_directions():
    path = "protocols bgp group Edge import"
    before = {"import": "Local"}
    after = routing.canonical_changes(routing.GROUP, {"import": "Transit  Local"})
    assert routing.render(routing.GROUP, "Edge", before, after) == [
        f"delete {path}", f"set {path} [ Transit Local ]",
    ]
    assert routing.render(routing.GROUP, "Edge", after, before) == [f"delete {path}", f"set {path} Local"]


def test_srx_policy_inverse_restores_the_original_position():
    base = "security policies from-zone Inside to-zone Outside policy"
    snapshot = junos.load(f"set version 1\nset {base} First then permit\nset {base} Last then deny\n", "1")
    args = snapshot, srx.POLICY, "Inside@Outside@First"
    state = {"source-addresses": "any", "destination-addresses": "any", "applications": "any", "action": "permit"}
    assert srx.render(*args, state, None) == [f"delete {base} First"]
    assert srx.render(*args, None, state) == [
        f"set {base} First match source-address any", f"set {base} First match destination-address any",
        f"set {base} First match application any", f"set {base} First then permit",
        f"insert {base} First before policy Last",
    ]
