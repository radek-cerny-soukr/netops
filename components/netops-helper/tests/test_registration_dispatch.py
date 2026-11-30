"""Dispatch slots of the FortiLink tables and EXOS routing tables, and the extracted complete table read."""

import pytest

from netops_helper import engine, switch_pages, tables
from netops_helper.auth import TargetAuth

SERIAL = "S108ENTF00000001"
REFUSED = "managed_switch applies only to FortiOS managed-switch tables"


@pytest.mark.parametrize("table", sorted(tables.MANAGED_TABLES))
def test_unbound_fortilink_tables_are_refused_exactly_as_before(table, monkeypatch):
    monkeypatch.delitem(tables.MANAGED_BINDINGS, table, raising=False)
    monkeypatch.delitem(tables.MANAGED_READERS, table, raising=False)
    # A table that is not yet a normalized table (stp_bridge, transceiver) keeps its earlier refusal too.
    with pytest.raises(ValueError, match=REFUSED if table in tables.FIELDS else "unknown normalized table"):
        tables.request("fortinet", table, managed_switch=SERIAL)
    assert not tables.managed_served(table)


def test_local_fortigate_tables_keep_their_bindings():
    assert tables.BINDINGS["fortinet"]["lag"] == "lacp_detail"
    assert tables.BINDINGS["fortinet"]["stp_port"] == "local_stp_ports"


def test_a_bound_fortilink_table_dispatches_only_with_its_parser(monkeypatch):
    monkeypatch.setitem(tables.MANAGED_BINDINGS, "stp_port", "managed_switch_port_vlans")
    with pytest.raises(ValueError, match=REFUSED):
        tables.request("fortinet", "stp_port", managed_switch=SERIAL)
    monkeypatch.setitem(tables.QUERY_PARSERS, ("fortinet", "stp_port", "managed_switch_port_vlans"),
                        lambda table, text: ([], []))
    assert tables.request("fortinet", "stp_port", managed_switch=SERIAL) == (
        "managed_switch_port_vlans", {"managed_switch": SERIAL}, {})
    with pytest.raises(ValueError, match="filter"):
        tables.request("fortinet", "stp_port", vlan_id="10", managed_switch=SERIAL)
    with pytest.raises(ValueError):
        tables.request("fortinet", "stp_port", managed_switch="port1")
    # The FortiGate-local binding is untouched.
    assert tables.BINDINGS["fortinet"]["stp_port"] == "local_stp_ports"


def auth(platform, *queries):
    return TargetAuth(alias="switch-a", host="192.0.2.10", port=22, login="reader", secret="reader-secret-value",
                      host_key_fingerprint="SHA256:" + "A" * 43, ssh_platform=platform, enabled_queries=queries,
                      read_inventory={"managed_switches": (SERIAL,)})


@pytest.fixture
def audit_operations(monkeypatch, tmp_path):
    from netops_core.audit import Recorder
    from netops_helper import audit
    path = tmp_path / "operations.jsonl"
    monkeypatch.setattr(audit, "_RECORDER", Recorder(path, "helper"))
    return path


def test_a_multi_read_fortilink_table_runs_its_reader_in_the_complete_read(monkeypatch, audit_operations):
    seen = {}

    def reader(target, parameters, read):
        seen.update(parameters)
        return {"status": "ok", "records": [{"name": "trunk-1", "protocol": "lacp", "status": "up", "members": ["port1"]}],
                "unparsed": [], "warnings": [], "sources": [], "coverage": {"complete": True}}

    monkeypatch.setitem(tables.MANAGED_BINDINGS, "lag", "managed_switch_port_vlans")
    monkeypatch.setitem(tables.MANAGED_READERS, "lag", reader)
    result = engine._switch_table(auth("fortinet", "managed_switch_port_vlans"), "lag", managed_switch=SERIAL)
    assert seen == {"managed_switch": SERIAL}
    assert result["ok"] and result["managed_switch"] == SERIAL and result["records"][0]["name"] == "trunk-1"
    assert audit_operations.read_text().count("_switch_table") == 2


def test_switch_read_is_the_page_of_the_complete_table(monkeypatch, tmp_path):
    from netops_core.audit import Recorder
    from netops_helper import audit
    monkeypatch.setattr(audit, "_RECORDER", Recorder(tmp_path / "operations.jsonl", "helper"))
    rows = [{"name": f"port{index}", "description": None, "admin_status": "up", "oper_status": "up", "speed": None,
             "vlan_id": None, "trunk": None, "mac": None, "mtu": None} for index in range(1, 40)]

    def read(target, profile, query, table, parameters=None):
        return {"status": "ok", "records": [dict(row) for row in rows], "unparsed": [], "warnings": [],
                "sources": [{"query": query}], "coverage": {"complete": True, "missing_fields": []}}

    monkeypatch.setattr(engine, "normalized_query", read)
    target = auth("linux", "links")
    complete = engine._switch_table(target, "interface")
    assert complete["ok"] and len(complete["records"]) == 39
    page = engine.switch_read(target, "interface", limit=10, offset=5)
    assert page == switch_pages.page(complete, ("records", "unparsed"), limit=10, offset=5, max_bytes=16_000)
    assert [row["name"] for row in page["records"]] == [f"port{index}" for index in range(6, 16)]
    with pytest.raises(ValueError):
        engine.switch_read(target, "interface", limit=0)


def test_exos_routing_tables_are_served_only_with_their_parsers(monkeypatch):
    parsers = {key: tables.QUERY_PARSERS[key] for key in (
        ("extreme_exos", "ospf_neighbor", "ospf_neighbors"),
        ("extreme_exos", "ospf_neighbor", "ospfv3_neighbors"),
        ("extreme_exos", "bgp_peer", "bgp_summary"),
    )}
    for key in parsers:
        monkeypatch.delitem(tables.QUERY_PARSERS, key)
    assert tables.request("extreme_exos", "ospf_neighbor")[0] is None
    with pytest.raises(ValueError, match="address_family"):
        tables.request("extreme_exos", "ospf_neighbor", address_family="ipv6")
    for table, query in (("ospf_neighbor", "ospf_neighbors"), ("bgp_peer", "bgp_summary")):
        key = ("extreme_exos", table, query)
        monkeypatch.setitem(tables.QUERY_PARSERS, key, parsers[key])
    assert tables.request("extreme_exos", "ospf_neighbor")[0] == "ospf_neighbors"
    assert tables.request("extreme_exos", "ospf_neighbor", address_family="ipv4")[0] == "ospf_neighbors"
    assert tables.request("extreme_exos", "bgp_peer")[0] == "bgp_summary"
    with pytest.raises(ValueError, match="address_family"):
        tables.request("extreme_exos", "ospf_neighbor", address_family="ipv6")
    key = ("extreme_exos", "ospf_neighbor", "ospfv3_neighbors")
    monkeypatch.setitem(tables.QUERY_PARSERS, key, parsers[key])
    assert tables.request("extreme_exos", "ospf_neighbor", address_family="ipv6")[0] == "ospfv3_neighbors"
    with pytest.raises(ValueError, match="address_family"):
        tables.request("extreme_exos", "bgp_peer", address_family="ipv6")
