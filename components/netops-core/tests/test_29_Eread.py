"""Direct EOS read contracts, without a Helper host or a plugin registry."""

from functools import partial
import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core.domain_schema import ReadResult, Scope
from netops_core.plugins.ar.read import eos_chassis, eos_ports, switch_mlag_eos, switch_mlag_eos_interfaces
from netops_core.plugins.ar.read.overview import eos
from netops_core.plugins.ar.read.query_catalog import arista
from netops_core.read import tables
from netops_core.read.query import Query, Slot


def test_read_layer_in_a_clean_process():
    script = """
import sys
from netops_core import plugins
from netops_core.domain_schema import Scope
from netops_core.plugins.ar.read import eos_chassis, eos_ports, switch_mlag_eos, switch_mlag_eos_interfaces
from netops_core.plugins.ar.read.overview import eos
from netops_core.plugins.ar.read.query_catalog import arista

assert eos.plan(Scope("arista_eos", (), {}))[0].query == "version"
assert arista.QUERIES["version"].command == "show version"
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert all(name.split(".")[2] == "ar" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_catalogue_and_chassis_order():
    queries = arista.QUERIES
    assert len(queries) == 138
    assert all(isinstance(query, Query) for query in queries.values())
    assert tuple(queries)[:3] == tuple(eos_chassis.PARSERS) == (
        "supervisor_redundancy", "chassis_modules", "supervisor_file_replication",
    )
    assert tuple(eos_chassis.PARSERS.values()) == (eos_chassis.status, eos_chassis.modules, eos_chassis.replication)
    assert queries["dns_lookup"].slots["name"] == Slot("diagnostic_names", "eos_dns_name")
    assert tuple(queries)[-2:] == ("log_messages_last", "log_messages_range")
    assert tuple(queries["log_messages_range"].slots) == (
        "begin_date", "begin_time", "end_date", "end_time", "severity", "interface",
    )
    for name in arista.LOG_WINDOW_QUERIES:
        assert queries[name].filter_slots == queries[name].optional_slots == {"interface"}


def test_replication_tracks_source_lines_and_unknown_records():
    def scan(text, handle, *, record_lines):
        assert record_lines is lines
        header, columns, row = text.splitlines()
        assert handle(header, header) == handle(columns, columns) == []
        parsed = handle(row, row)
        assert handle(row, row) is None
        record_lines.append(3)
        return [parsed], [{"line": 4, "text": row}]

    lines = []
    text = "0 files unsynchronized, 1 files synchronized, 0 files failed, 1 files total.\n" \
           "File Status Last Synchronized\nconfig Synchronized"
    rows, complete = eos_chassis.replication(text, lines, scan=scan)
    assert rows == [{"file": "config", "status": "Synchronized", "last_synchronized": None}]
    assert lines == [3] and not complete


def test_mac_selection_and_local_filters():
    calls = []

    def validate(value, kind):
        calls.append((value, kind))
        return value

    request = partial(eos_ports.request, _validate_slot=validate, port=str.upper)
    assert eos_ports.mac_queries("8", "mac", None) == ["mac_table_address", "mac_table_vlan", "mac_table"]
    assert request("mac_entry", "8", "mac", "Et1") == (
        "mac_table_interface", {"interface": "Et1"}, {"vlan_id": 8, "mac": "mac", "port": "ET1"},
    )
    assert calls == [("8", "vlan_id"), ("mac", "mac_literal"), ("Et1", "eos_switchport_interface")]
    assert request("mac_entry", "8", "mac", None, {"mac_table", "mac_table_vlan"}) == (
        "mac_table_vlan", {"vlan_id": "8"}, {"vlan_id": 8, "mac": "mac"},
    )
    with pytest.raises(ValueError, match="^filter does not apply to this table$"):
        request("port_rates", "8", None, None)


def test_registration_shares_one_parser_and_keeps_mac_separate():
    fields, bindings, parsers, optional = {}, {"arista_eos": {}}, {}, {}

    def scan(text, handle):
        return handle(text, text), []

    assert eos_ports.register(
        fields=fields, bindings=bindings, query_parsers=parsers, profile_optional_fields=optional,
        scan=scan, port=str.upper, record=partial(tables.record, SimpleNamespace(FIELDS=fields)),
    ) is None
    assert fields == eos_ports.FIELDS and bindings["arista_eos"] == eos_ports.BINDINGS
    assert optional["arista_eos"] == eos_ports.OPTIONAL
    assert tuple(parsers) == tuple(("arista_eos", table, query) for table, query in (
        *eos_ports.BINDINGS.items(), ("port_rates", "interface_counters_rates"),
        ("stp_port_counters", "stp_interface_detail"),
    ))
    parse = parsers["arista_eos", "igmp_mrouter", "igmp_snooping_mrouter"]
    assert all(parser is parse for parser in parsers.values())
    assert parse("igmp_mrouter", "8 Et1(dynamic), Cpu") == ([
        {"vlan_id": 8, "port": "ET1", "learned": "dynamic"},
        {"vlan_id": 8, "port": "Cpu", "learned": None},
    ], [])


def test_mlag_member_capture_state():
    text = "No MLAG ports configured"
    assert switch_mlag_eos_interfaces.summarize(text) == {"state": "measured", "members": [], "missing_fields": []}
    assert switch_mlag_eos.payload("arista_eos", "mlag_interfaces", text, "truncated") == {
        "mlag_members": {"state": "partial", "members": [], "missing_fields": ["capture"]},
    }
    assert switch_mlag_eos.payload("exos", "mlag_interfaces", text) == {}


def test_overview_plan_and_standalone_evidence():
    scope = Scope("arista_eos", ("mlag_interfaces",), {})
    plan = eos.plan(scope)
    assert tuple(spec.id for spec in plan) == (
        "version", "cpu", "interfaces", "mlag_detail", "mlag_interfaces", "interfaces_counters_errors",
        "environment", "poe",
    )
    assert plan[4].requires == ("mlag_detail",)
    assert eos.plan(Scope("arista_eos", (), {})) == plan[:4] + plan[5:]
    reads = {spec.id: ReadResult(spec, "refused", reason="permission_denied") for spec in plan}
    reads["version"] = ReadResult(plan[0], "ok", text="version")
    reads["mlag_detail"] = ReadResult(plan[3], "ok", text=(
        "MLAG status:\nstate: Disabled\nMLAG ports:\ndisabled: 0\nconfigured: 0\ninactive: 0\n"
        "active-partial: 0\nactive-full: 0"
    ))
    reads["poe"] = ReadResult(plan[-1], "refused", reason="unparsed", text="% Invalid input at line 1")

    def identity(profile, text):
        assert (profile, text) == ("arista_eos", "version")
        return {"model": "cEOSLab", "os_version": "4.36.1F-48405728.4361F", "uptime": "1 day and 5 minutes"}

    facts = eos.assemble(scope, reads, parse_identity=identity, normalize_port=None,
                         load_tables=None, tabular=None, triage_health=None)
    assert facts.fields["uptime_seconds"] == 86700
    assert facts.fields["redundancy"] == [
        {"kind": "mlag", "state": "standalone", "members": [], "read_ids": ["mlag_detail"]},
    ]
    assert facts.answered_reads == {"poe": "not_applicable"}
    assert facts.incomplete_reads == ()


def test_overview_reads_tables_only_for_answered_queries():
    calls = []

    def load_tables():
        calls.append("interfaces")
        return (lambda table, text, style: ([{"name": "Et1"}], [])), str.strip, {"connected"}

    def tabular(profile, text):
        calls.append("errors")
        assert profile == "arista_eos"
        return [{"port": "Et1"}], []

    scope = Scope("arista_eos", (), {})
    plan = eos.plan(scope)
    reads = {spec.id: ReadResult(spec, "refused", reason="permission_denied") for spec in plan}
    assemble = partial(eos.assemble, parse_identity=None, triage_health=None, load_tables=load_tables,
                       normalize_port=lambda name: {"name": name, "kind": "physical"}, tabular=tabular)
    assert assemble(scope, reads).fields["interfaces"]["admin_up_down"] is None
    assert calls == []
    reads["interfaces"] = ReadResult(plan[2], "ok", text="Port Status     Vlan Duplex Speed\nEt1  notconnect 1    auto   auto")
    reads["interfaces_counters_errors"] = ReadResult(plan[4], "ok", text="Port FCS Rx Tx\nEt1 2 0 0")
    facts = assemble(scope, reads)
    assert calls == ["interfaces", "errors"]
    interfaces = facts.fields["interfaces"]
    assert interfaces["admin_up_down"] == [{"name": "Et1", "read_ids": ["interfaces"]}]
    assert interfaces["with_errors"][0]["counters"] == {"crc": 2, "rx_errors": 0, "tx_errors": 0}
    assert facts.incomplete_reads == ("interfaces_counters_errors",)
