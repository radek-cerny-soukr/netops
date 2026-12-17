"""The Fortinet triages that the Helper asks for through its plugin host: the capabilities it needs."""

from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.plugins.ft.read import triage_flow, triage_routing, triage_wifi
from netops_core.registry import Registry


def call(name, request=None, services=None):
    resources = PluginResources("edge", services=services)
    with Registry(Role.HELPER).pin(Operation(Role.HELPER, "fortios", name), nullcontext(resources)) as invoke:
        return invoke(request)


@pytest.mark.parametrize("name, value", [
    ("triage_wifi.Services", triage_wifi.Services), ("triage_flow.FlowServices", triage_flow.FlowServices),
    ("triage_routing.RoutingServices", triage_routing.RoutingServices),
    ("triage_routing.member_interface", triage_routing.member_interface)])
def test_the_helper_reads_the_classes_and_rules_of_the_triages_itself(name, value):
    assert call(name) is value


@pytest.mark.parametrize("name", ["triage_routing", "triage_flow", "triage_vpn", "triage_wifi"])
def test_the_helper_selects_every_triage_it_runs(name):
    assert name in {operation.name for operation in Registry(Role.HELPER).operations if operation.os == "fortios"}


def test_the_vpn_triage_takes_the_reads_of_the_caller_and_checks_the_tunnel():
    services = SimpleNamespace(read=lambda query, parameters=None: {"ok": False}, clock=lambda: None)
    with pytest.raises(ValueError, match="invalid_argument: tunnel must match"):
        call("triage_vpn", {"tunnel": "bad name"}, services)
