"""Cross-family table registration, parser state and authorized reads."""

import pytest

from netops_core import registry
from netops_core.api import Family
from conftest import _target
from netops_helper import engine, plugin_host, route_ipv6, sources, tables


@pytest.mark.parametrize("style,vrf", [("ios", None), ("nxos", None), ("fortinet", "default")])
@pytest.mark.parametrize("cell,state,prefixes", [
    ("0", "Established", 0), ("17", "Established", 17), ("Idle", "Idle", None),
    ("Idle  (Admin)", "Idle(admin)", None), ("Estab", "Established", None),
])
def test_state_or_prefix_cell(style, vrf, cell, state, prefixes):
    text = "192.0.2.1 4 64512 1 1 0 0 0 1d " + cell
    rows, unknown = tables.bgp_peers(text + "\nnew format", style)
    assert unknown == [{"line": 2, "text": "new format"}]
    assert rows == [tables.record("bgp_peer", neighbor="192.0.2.1", remote_as="64512",
                                  state=state, prefixes=prefixes, vrf=vrf)]


def test_vrf_and_neighbor_count_are_scoped_to_the_summary():
    peer = "192.0.2.1 4 64512 1 1 0 0 0 1d 4"
    text = "\n".join(f"VRF {label} BGP router identifier 192.0.2.2, local AS number 64513\n"
                     f"{peer}\nTotal number of neighbors 1" for label in ("0", "default(0)", "blue(7)"))
    rows, unknown = tables.bgp_peers(text, "fortinet")
    assert not unknown and [row["vrf"] for row in rows] == ["default", "default", "blue"]
    rows, unknown = tables.bgp_peers(text, "ios")
    assert [row["vrf"] for row in rows] == [None] * 3
    assert [item["line"] for item in unknown] == [3, 6, 9]


def test_advertised_column_resets_at_each_vrf_and_capture():
    heading = "Neighbor V AS MsgRcvd MsgSent InQ OutQ Up/Down State PfxRcd PfxAcc"
    peer = "192.0.2.1 4 64512 1 1 0 0 1d Estab 3 2"
    text = f"{heading} PfxAdv\n{peer} 1\nBGP summary information for VRF blue\n{peer}\n{heading}\n{peer} 1"
    rows, unknown = tables.bgp_peers(text, "eos")
    assert [(row["vrf"], row["prefixes"]) for row in rows] == [("default", 3), ("blue", 3)]
    assert unknown == [{"line": 6, "text": peer + " 1"}]
    assert tables.bgp_peers(peer + " 1", "eos")[0] == []


@pytest.mark.parametrize("row,version", [
    ("192.0.2.2 0 0000.5e00.5301 Ethernet1", 4),
    ("2001:db8::2 0 0000.5e00.5301 Ethernet1", 6),
])
def test_neighbor_legends_leave_unknown_rows_visible(row, version):
    text = "Legend:\nnot learned: sample\nFlags: entries\nCC - sample\n" + row + "\nZZ - unknown"
    assert tables.ipv6_table(text) is (version == 6)
    rows, unknown = tables.neighbors(text, "eos")
    assert len(rows) == 1 and rows[0]["ip"] == row.split()[0]
    assert unknown == [{"line": 6, "text": "ZZ - unknown"}]


def test_cisco_services_and_prefixed_exports():
    cs = registry.layer(Family.CISCO, "read.tables")
    assert tables.IOS_FORWARDING_PROFILES is cs.tables__IOS_FORWARDING_PROFILES
    for name in ("IOS_FORWARDING_TABLES", "NXOS_LOOKUPS", "NXOS_SCOPED_TABLES"):
        assert getattr(tables.services(), name) is getattr(cs, "tables__" + name)
    for name in ("cisco_lldp", "route_ios", "route_nxos", "_ios_acl_rows", "parse_nxos_forwarding",
                 "parse_nxos_qos_hardware", "nxos_overlay_diagnostics", "ios_security_diagnostic",
                 "ios_qos_nat_vpn_diagnostics", "ios_xe_qfp_diagnostic"):
        assert callable(getattr(cs, "tables__" + name))
    parse_acl = plugin_host.host().tables.ios_acl_rows
    assert parse_acl is cs.tables___ios_acl_rows
    rows, unknown = parse_acl("Extended IP access list sample\n  10 permit ip any any (3 matches)")
    assert not unknown and rows[0]["rules"] == [{"sequence": 10, "rule": "permit ip any any", "hits": 3}]


def test_table_registration_and_route_coverage():
    services = tables.services()
    for name in ("BINDINGS", "PARSERS", "QUERY_PARSERS", "TABLE_PARSERS"):
        assert getattr(services, name) is getattr(tables, name)
    assert tables.PARSERS["exos"] is tables.exos
    assert list(tables.BINDINGS)[:4] == ["exos", "cisco_ios", "cisco_xe", "cisco_nxos"]
    assert list(tables.PROFILE_OPTIONAL_FIELDS)[:3] == ["fortinet", "fortiadc", "linux"]
    assert "trunk" in tables.optional_fields("linux", "interface") - tables.optional_fields("exos", "interface")
    assert "vlan_id" in tables.optional_fields("fortiadc", "neighbor_l3") - tables.optional_fields("fortinet", "neighbor_l3")
    assert {"oper_status", "admin_status"} <= tables.optional_fields("fortinet", "ip_interface_v6")
    routes = [("exos", "route", name) for name in ("ipv6_route_table", "ipv6_route_table_vr")]
    lookup = ("fortinet", "route", "ipv6_route_lookup")
    assert route_ipv6.QUERIES == {*routes, lookup, *registry.layer(Family.ARISTA, "read.hdiag").QUERIES}
    assert [key for key in tables.QUERY_PARSERS if key in routes] == routes
    assert all(tables.QUERY_PARSERS[key] is route_ipv6.exos_routes for key in routes)
    assert tables.QUERY_PARSERS[lookup] is route_ipv6.routes
    for key in [*routes, lookup]:
        result = tables.parse(*key, "")
        assert result["status"] == "unparsed" and not result["coverage"]["complete"]


@pytest.fixture
def planned(request):
    allowed, used = [], []
    request.addfinalizer(engine._bind_read_context(engine._PLANNED_SOURCES, (allowed, used)))
    return allowed, used


@pytest.mark.parametrize("authorized", [True, False])
def test_planned_membership_needs_its_own_source(monkeypatch, planned, authorized):
    allowed, used = planned
    membership = sources.session_scope(sources.source("fortinet", "interface_vlan_ids"))
    if authorized:
        allowed.append(membership)
    auth = _target("fortinet", "system_status")
    monkeypatch.setattr(engine, "_overview_ssh", lambda *args: {
        "ok": True, "interface_vdoms": {"port1": "root"}, "vdom": "root", "vdom_mode": "multiple"})
    args = {"platform": "fortinet", "query": "system_status"}
    if not authorized:
        with pytest.raises(engine.PolicyScopeError, match="outside its authorized plan"):
            engine._read_planned_ssh(auth, args)
        assert not used
    else:
        engine._read_planned_ssh(auth, args)
        assert used == [{**membership, "data_scope": {"vdom_mode": "multiple", "vdom": "root",
                                                      "data_scope": "all_vdoms", "projection": "interface_membership"}}]


@pytest.mark.parametrize("serial,vdom,code", [
    ("S00000000002", "root", "identity_unverified"),
    ("S00000000001", "blue", "vdom_membership_unverified"),
])
def test_planned_identity_must_match_both_headings(monkeypatch, planned, serial, vdom, code):
    def read(*args):
        engine._READ_SCOPE.get()["scope"] = {"vdom_mode": "multiple", "vdom": "root"}
        return 0, f"Managed Switch : {serial} 0\n Vdom: {vdom}\n"

    monkeypatch.setattr(engine, "_verified_read", read)
    monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: ("fortinet", "show", None))
    query = "managed_switch_lldp"
    result = engine.normalized_query.__wrapped__(_target("fortinet", query), "fortinet", query, "lldp_neighbor",
                                                 {"managed_switch": "S00000000001"})
    assert result["error_code"] == code and code in result["warnings"]
    assert not result["records"] and not result["coverage"]["complete"]


def test_companion_limit_counts_bytes_and_keeps_the_audit(monkeypatch):
    commands, audit = [], []
    replies = iter(["VLAN 10\n", "ééé"])
    monkeypatch.setattr(engine, "_SSH_CAPTURE_MAX_BYTES", 13)
    monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: ("fortinet", "show", None))
    monkeypatch.setattr(engine, "_verified_read", lambda auth, platform, cmd: (0, commands.append(cmd) or next(replies)))
    monkeypatch.setattr(engine, "record", lambda event, **fields: audit.append((event, fields)))
    query = "local_switch_vlans"
    result = engine.normalized_query(_target("fortinet", query), "fortinet", query, "port_vlan")
    assert result["status"] == "truncated" and not result["records"]
    assert commands == ["show", "get system interface"]
    assert [fields["status"] for event, fields in audit] == ["started", "failed"]
    assert audit[0][1]["operation_id"] == audit[1][1]["operation_id"]


def test_diagnose_refusal_is_specific_to_the_command(monkeypatch):
    reply = "Parsing error at 'netlink'. err=1\nCommand fail. Return code is -284 (CLI parsing error.)"
    monkeypatch.setattr(engine, "_verified_read", lambda *args: (0, reply))
    query = "interface_state_all"
    auth = _target("fortiadc", query)
    for command in ("diagnose netlink interface list", "get system interface"):
        monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: ("fortiadc", command, None))
        result = engine.normalized_query.__wrapped__(auth, "fortiadc", query, "interface")
        assert (result.get("reason") == "diagnose_not_permitted") == command.startswith("diagnose ")
        if command.startswith("diagnose "):
            assert result["status"] == result["error_code"] == "permission_denied"
