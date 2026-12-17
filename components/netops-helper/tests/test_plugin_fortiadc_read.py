"""Parity with the Helper using the FortiADC family suites' documented captures."""

from datetime import date
from functools import partial

import pytest

from netops_core.plugins.ft.read import fortiadc_diagnostics as diagnostics
from netops_helper import config_fortiadc, fortiadc_diagnostics as original, fortios_diagnostics, read_policy
from netops_helper.overview import fortiadc, model
from overview_pins import check_pin
from test_fortiadc_operational import STATUS, captured, enrollment
from test_network_overview_fortiadc import QUERIES, adc, h5, overview_device


@pytest.mark.parametrize("queries", [QUERIES, ("interface_list", "interface_state")])
def test_plan_and_wire_commands(queries):
    inventory = {"interfaces": ("port2", "port1", "port1")}
    scope = model.Scope("fortiadc", queries, inventory)
    plan = fortiadc.plan(scope)
    check_pin(f"fortiadc-plan-{queries[0]}", plan)
    if "interface_summary" in queries:
        step = next(item for item in plan if item.query == "interface_summary")
        assert step.cost == 2 and step.parameters == {}
        assert read_policy.render_read_sequence("fortiadc", step.query, step.parameters, inventory)[1] == (
            "get system interface", "diagnose hardware get deviceinfo nic-detail")
    else:
        steps = [item for item in plan if item.query == "interface_state"]
        assert [item.parameters for item in steps] == [{"interface": "port1"}, {"interface": "port2"}]
        assert [read_policy.render_read_query("fortiadc", item.query, item.parameters, inventory)[1]
                for item in steps] == ["diagnose netlink interface list port1", "diagnose netlink interface list port2"]


@pytest.mark.parametrize("empty", [False, True])
def test_overview_through_helper(monkeypatch, h5, empty):
    from netops_core import domain_schema
    monkeypatch.setattr(domain_schema, "expiry_state", partial(domain_schema.expiry_state, today=date(2026, 12, 15)))
    answers, _ = adc(monkeypatch)
    if empty:
        answers["get system performance"] = ""
    assemble = fortiadc.assemble
    compared = []

    def compare(scope, reads):
        facts = assemble(scope, reads)
        check_pin(f"fortiadc-facts-{empty}", facts)
        compared.append(facts)
        return facts

    monkeypatch.setattr(fortiadc, "assemble", compare)
    row, = h5(overview_device("fortiadc", QUERIES))
    assert len(compared) == 1 and row["model"] == "FortiADC-KVM"
    assert (row["memory"] is None) == empty


@pytest.mark.parametrize("complete", [True, False])
@pytest.mark.parametrize("fixture", ["traffic-groups-detail-empty", "traffic-groups-detail-vendor"])
def test_traffic_group_detail(fixture, complete):
    text = captured(fixture)
    result = diagnostics.traffic_group_detail(text, complete=complete)
    assert result == original.traffic_group_detail(text, complete=complete)
    assert result["complete"] is complete


def test_window_and_inventory_refusals():
    for validate in (original.validate, partial(diagnostics.validate, valid_log_stamp=fortios_diagnostics.valid_log_stamp)):
        args = (original.RECIPE, "", "", 1, 5, 4000)
        validate(*args, since="2024-02-29 12:00:00")
        with pytest.raises(ValueError, match="requires valid"):
            validate(*args, since="2023-02-29 12:00:00")
    auth = enrollment("packet_capture")
    for authorize in (original.authorize_capture, partial(diagnostics.authorize_capture,
                                                          enrolled_lookup=read_policy.enrolled_lookup)):
        authorize(auth, "192.0.2.81", "port1")
        with pytest.raises(ValueError, match="capture address is not enrolled"):
            authorize(auth, "192.0.2.82", "port1")


def test_capture_command_and_refusal():
    class Terminal:
        def __init__(self):
            self.commands = []

        def command(self, command, *args):
            self.commands.append(command)
            if command == "get system status":
                return STATUS
            return captured("nd-refused").replace("'netlink'", "'sniffer'")

    args = ("port1", "192.0.2.81", 1, 5)
    shell = Terminal()
    result = diagnostics.run_capture(shell, *args, verify_identity=config_fortiadc.verify_identity)
    assert result == original.run_capture(Terminal(), *args)
    assert result["state"] == "permission_denied"
    assert shell.commands == ["get system status", "diagnose sniffer packet port1 'host 192.0.2.81' 4 1 a"]
