"""Junos read contracts with only Core types and explicitly supplied parsers."""

import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core.domain_schema import ReadResult, Scope
from netops_core.plugins.ju.read import junos_management, junos_non_els, junos_poe, junos_redundancy
from netops_core.plugins.ju.read.overview import junos as overview
from netops_core.plugins.ju.read.query_catalog import junos as catalog
from netops_core.read.query import Query, Slot


def test_read_in_a_clean_process_does_not_build_a_registry():
    script = """
import sys
from netops_core import plugins
from netops_core.domain_schema import Scope
from netops_core.plugins.ju.read import junos_management, junos_non_els, junos_poe, junos_redundancy
from netops_core.plugins.ju.read.overview import junos
from netops_core.plugins.ju.read.query_catalog import junos as catalog

assert junos.plan(Scope(junos_non_els.PROFILE, (), {}))[0].query == "version"
assert junos_management.log_window is catalog.log_window
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES
assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"ju"}
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def test_catalog_preserves_shared_entries_order_and_profile_boundaries():
    common = catalog.COMMON_QUERIES
    assert list(catalog.JUNOS_QUERIES) == [*common, *catalog.SRX_QUERIES]
    assert list(catalog.ELS_QUERIES)[:len(common)] == list(common)
    assert not catalog.SRX_QUERIES.keys() & catalog.ELS_QUERIES.keys()
    for queries, count in ((catalog.JUNOS_QUERIES, 93), (catalog.ELS_QUERIES, 99)):
        assert len(queries) == count
        assert all(queries[name] is query for name, query in common.items())
        assert all(isinstance(query, Query) for query in queries.values())
        assert all(isinstance(slot, Slot) for query in queries.values() for slot in query.slots.values())
        assert not any(name.startswith("non_els_") for name in queries)
    assert catalog.ELS_QUERIES["poe_controller"].visibility == "opaque"
    assert "poe_controller" not in catalog.JUNOS_QUERIES


def test_management_projects_only_the_requested_path():
    xml = ("<rpc-reply><configuration><system><authentication-order>radius</authentication-order>"
           "</system></configuration></rpc-reply>")
    assert junos_management.config_projection("authentication_order", xml) == [{"method": "radius", "inactive": False}]
    with pytest.raises(ValueError, match="^unrecognized Junos configuration path$"):
        junos_management.config_projection("dns_resolvers", xml)


def test_log_window_excludes_end_and_reports_truncation():
    clock, zone = junos_management.device_clock("Current time: 2026-01-02 12:00:00 UTC")
    params = {"start": "2026-01-02T10:00:00", "end": "2026-01-02T11:00:00"}
    entry = "Jan  2 10:00:00 node event: start\n"
    text = "Jan  2 09:00:00 node event: before\n" + entry + "Jan  2 11:00:00 node event: end\n"
    for truncated in (False, True):
        raw, coverage = junos_management.log_history(text, params, clock, zone, truncated=truncated)
        assert raw == entry
        assert coverage["complete"] is not truncated
        assert (coverage["scanned_lines"], coverage["matched"]) == (3, 1)


@pytest.mark.parametrize(("model", "switch", "bridge"), [
    ("SRX240H2", True, False), ("EX4200-24T", True, False), ("MX480", False, True),
    ("vMX", False, True), ("SRX240-POE", False, False), (None, False, False),
])
def test_private_sources_require_matching_model(model, switch, bridge):
    for suffix in ("mac", "vlans"):
        assert junos_non_els.matches_identity("non_els_srx_" + suffix, {"model": model}) is switch
        assert junos_non_els.matches_identity("non_els_mx_" + suffix, {"model": model}) is bridge
    assert junos_non_els.matches_identity("non_els_stp_ports", {"model": model}) is (switch or bridge)


def test_private_tables_bind_only_their_own_parsers_in_order():
    registered = {}

    def register(profile, table, query, *, parser, evidence):
        assert profile == "juniper_junos" and evidence and callable(parser)
        assert query not in registered
        registered[query] = table, parser

    def scan(text, handle):
        assert handle("Name Tag Interfaces", "Name Tag Interfaces") == []
        return [handle(text, text)], []

    assert junos_non_els.register(register, str.upper, port_list=str.split, port=str, scan=scan,
                                  record=lambda table, **fields: (table, fields), normalize_mac=str.lower) is None
    assert [(query, table) for query, (table, _) in registered.items()] == [
        ("non_els_srx_vlans", "vlan"), ("non_els_mx_vlans", "vlan"), ("non_els_srx_mac", "mac_entry"),
        ("non_els_mx_mac", "mac_entry"), ("non_els_stp_ports", "stp_port"),
    ]
    assert registered["non_els_srx_vlans"][1]("vlan", "blue 10 ge-0/0/1") == (
        [("vlan", {"name": "blue", "vlan_id": 10, "ports": ["ge-0/0/1"]})], [])
    assert registered["non_els_stp_ports"][1]("stp_port", "stp") == "STP"


def test_poe_capture_and_profile_gate():
    text = "Interface Admin Oper Max Priority Power Class\nge-0/0/1 Enabled ON 30W High 2.5W 3\nbad"
    assert junos_poe.payload("juniper_junos", "poe_interfaces", text, "ok", _number=float) == {}
    data = junos_poe.payload("juniper_junos_els", "poe_interfaces", text, "ok", _number=float)["poe"]
    assert data["state"] == "partial" and data["unparsed_lines"] == [3]
    assert data["records"][0]["power_w"] == 2.5
    assert junos_poe.parse("poe_interfaces", text, "truncated", _number=float) == {
        "state": "truncated", "records": [], "unparsed_lines": [],
    }


def test_redundancy_parser_order_and_simulation_refusal():
    assert list(junos_redundancy.PARSERS.items()) == [
        ("routing_engine_switchover", junos_redundancy.switchover),
        ("mclag_interfaces", junos_redundancy.mc_ae), ("mclag_iccp", junos_redundancy.iccp),
    ]
    refusal = junos_redundancy.NO_VIRTUAL_CHASSIS
    assert junos_redundancy.simulation_refused("virtual_chassis", 0, refusal)
    assert not junos_redundancy.simulation_refused("virtual_chassis", 1, refusal)


@pytest.mark.parametrize(("platform", "kind", "extra", "poe"), [
    ("juniper_junos", "router", [], []),
    ("juniper_junos", "firewall", ["chassis_cluster_status"], []),
    ("juniper_junos_els", "switch", ["virtual_chassis", "virtual_chassis_ports"], ["poe_controller"]),
])
def test_overview_plan_and_refused_reads(platform, kind, extra, poe):
    scope = Scope(platform, (), {"interfaces": ("ge-0/0/1", "lo0")}, (kind,))
    specs = overview.plan(scope)
    assert [s.query for s in specs] == [
        "version", "routing_engine", "interfaces", *extra, "environment", *poe, "licenses", "uptime",
        "interface_details",
    ]
    assert specs[-1].parameters == {"interface": "ge-0/0/1"}
    if poe:
        assert specs[4].requires == ("virtual_chassis",)
    reads = {s.id: ReadResult(s, "refused", reason="permission_denied") for s in specs}
    facts = overview.assemble(scope, reads, normalization=SimpleNamespace(), triage_health=SimpleNamespace(),
                              tables=SimpleNamespace(), port_errors=SimpleNamespace(), _number=float)
    assert not facts.answered_reads
    assert facts.fields["interfaces"]["with_errors"] is None
