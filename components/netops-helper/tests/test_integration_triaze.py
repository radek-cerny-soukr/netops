"""The FortiOS triages of the role after the rewiring to the Fortinet plugin (routing, VPN, flow, Wi-Fi).

Behaviour is pinned by the stable tests of each triage (`test_triage_routing`, `test_triage_vpn`, `test_triage_flow*`,
`test_triage_wifi`) and by the pins 1.0.23 of the Core; here: what the role no longer defines, that the triage runs in
the plugin when the role asks for it, and that the plugin's refusals reach the role's runner as the role's own.
"""
import ast
from pathlib import Path

import pytest

from netops_helper import plugin_host, triage_flow, triage_health, triage_routing, triage_wifi, wifi_parse, wifi_policy, wifi_relevance

SOURCES = Path(__file__).parents[1] / "src" / "netops_helper"


def defined(module):
    tree = ast.parse((SOURCES / f"{module}.py").read_text(encoding="utf-8"))
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return names


@pytest.fixture(autouse=True)
def fresh_host():
    plugin_host.host.cache_clear()
    yield
    plugin_host.host.cache_clear()


@pytest.fixture
def asked(monkeypatch):
    """The capabilities that the role asks the plugin for (the call itself is not replaced)."""
    names = []
    real = plugin_host.plugin_call

    def spy(name, platform, request=None, **context):
        if name in {"triage_routing", "triage_vpn", "triage_flow"}:
            from dataclasses import fields
            assert platform == "fortios"
            if name == "triage_routing":
                assert set(request) == {"read", "clock", "address", "alias"}
                assert not context
            elif name == "triage_vpn":
                assert set(request) == {"tunnel"}
                assert set(context) == {"services"}
                assert set(vars(context["services"])) == {"read", "clock"}
            else:
                assert set(context) == {"services", "target"}
                assert set(request) == {"src", "dst", "proto", "port", "source_port"}
                assert {f.name for f in fields(context["services"])} == {
                    "read", "clock", "route_lookup", "policy_routes", "vdom_mode", "well_formed",
                    "firmware_support", "read_sessions", "policy_route_evidence", "policy_route_match"}
        names.append(name)
        return real(name, platform, request, **context)
    monkeypatch.setattr(plugin_host, "plugin_call", spy)
    return names


def vpn(read, clock, tunnel):
    from types import SimpleNamespace
    return plugin_host.triage_call("triage_vpn", {"tunnel": tunnel}, services=SimpleNamespace(read=read, clock=clock))


def refused_identity(query, parameters):
    return {"ok": False, "reason": "timeout"}


def test_the_role_defines_no_longer_the_routing_evaluation():
    assert defined("triage_routing").isdisjoint({"_evaluate", "_member_interface", "_fib_interfaces", "_source"})


def test_the_routing_triage_runs_in_the_plugin(asked):
    with pytest.raises(triage_health.UnsupportedPlatform, match="the identity read failed"):
        triage_routing.run(refused_identity, lambda: None, "192.0.2.1", "fw")
    assert "triage_routing" in asked


def test_the_plugin_refusal_is_the_role_refusal_of_the_same_text():
    with pytest.raises(triage_health.UnsupportedPlatform) as raised:
        plugin_host.triage_call("triage_routing", dict(read=refused_identity, clock=lambda: None, address="192.0.2.1",
                                                       alias="fw"))
    assert str(raised.value) == "config_platform_not_supported: the identity read failed"


def test_the_role_defines_no_longer_the_vpn_evaluation():
    assert not (SOURCES / "triage_vpn.py").exists()


def test_the_vpn_triage_runs_in_the_plugin(asked):
    with pytest.raises(triage_health.UnsupportedPlatform, match="the identity read failed"):
        vpn(lambda query, parameters=None: {"ok": False, "reason": "timeout"}, lambda: None, "tunnel-1")
    assert "triage_vpn" in asked


def test_the_vpn_triage_refuses_a_tunnel_name_in_the_plugin():
    with pytest.raises(ValueError, match="invalid_argument: tunnel must match"):
        vpn(refused_identity, lambda: None, "bad name;")


def test_the_role_defines_no_longer_the_flow_evaluation():
    assert defined("triage_flow").isdisjoint({
        "assumptions", "identity", "_source", "_interfaces", "policy_route_selection", "_read"})


def test_the_flow_triage_runs_in_the_plugin(asked):
    flow = triage_flow.validate("198.51.100.200", "192.0.2.123", 443, "tcp", 34567)
    with pytest.raises(triage_health.UnsupportedPlatform, match="the identity read failed"):
        triage_flow.run(refused_identity, lambda: None, flow, "fw")
    assert "triage_flow" in asked


def test_the_wifi_triage_runs_in_the_plugin_over_the_services_of_the_role(monkeypatch):
    calls = []
    real = plugin_host.plugin_call

    def spy(name, platform, request=None, **context):
        if name == "triage_wifi":
            assert platform == "fortios"
            assert set(context) == {"services"}
            assert set(request) == {"read", "clock", "mac", "ip", "alias", "live", "name", "event_read",
                                    "thresholds", "sample_live", "enabled_queries", "neighbor_read", "pause", "monotonic"}
        calls.append((name, context))
        return real(name, platform, request, **context)
    monkeypatch.setattr(plugin_host, "plugin_call", spy)
    with pytest.raises(triage_health.UnsupportedPlatform, match="the identity read failed"):
        triage_wifi.run(refused_identity, lambda: None, "00:00:5e:00:53:37", None, "fw")
    (name, context), = [call for call in calls if call[0] == "triage_wifi"]
    from dataclasses import fields
    services = context["services"]
    rules = plugin_host.family_layer("fortinet", "read.wifi_events")
    assert {f.name for f in fields(services)} == {
        "health", "checked_thresholds", "valid_mac", "valid_ip", "source", "summarize", "arp_rows",
        "rest_failure_fields", "event_order", "relevant", "context_status", "observation_signal", "group_bssid",
        "compact_event", "significant_history", "event_lines", "rssi_unavailable", "rssi_detail",
        "locate_not_correlated", "locate_detail"}
    assert (services.valid_mac, services.valid_ip, services.arp_rows, services.significant_history,
            services.compact_event, services.source, services.event_order) == (
        triage_wifi.valid_mac, triage_wifi.valid_ip, rules.arp_rows, rules.significant_history,
        rules.compact_event, triage_wifi._source, rules._event_order)
    assert (services.summarize, services.checked_thresholds, services.relevant, services.group_bssid) == (
        wifi_parse.summarize, wifi_policy.thresholds, wifi_relevance.relevant, wifi_relevance.group_bssid)
    assert services.event_lines == rules.EVENT_LINES and services.rssi_detail == rules.RSSI_DETAIL
    assert services.health.firmware_support is plugin_host.host().triage_health.firmware_support
    assert set(vars(services.health)) == {"firmware_support", "firmware_fields", "missing_read", "utc"}


def test_the_wifi_triage_checks_its_arguments_in_the_plugin():
    with pytest.raises(ValueError, match="invalid_argument: exactly one of mac"):
        triage_wifi.run(refused_identity, lambda: None, None, None, "fw")


@pytest.mark.parametrize("name", ["Unparsed", "UnsupportedPlatform"])
def test_api_refusals(monkeypatch, name):
    from netops_core import api

    def refuse(*args, **kwargs):
        raise getattr(api, name)("read refused")

    monkeypatch.setattr(plugin_host, "plugin_call", refuse)
    with pytest.raises(getattr(triage_health, name), match="^read refused$"):
        plugin_host.triage_call("triage_vpn", {})


def test_role_callback_failure_propagates():
    error = RuntimeError("read failed")

    def read(*args):
        raise error

    with pytest.raises(RuntimeError) as raised:
        vpn(read, lambda: None, "tunnel-1")
    assert raised.value is error


def test_other_family_does_not_dispatch(asked):
    from datetime import datetime, timezone
    from netops_core.plugins.ju.read.hdiag import run_junos_routing
    with pytest.raises(triage_health.UnsupportedPlatform, match="Junos identity read failed"):
        triage_health._parse(run_junos_routing, "juniper_junos", refused_identity,
                             lambda: datetime.now(timezone.utc), "192.0.2.1")
    assert not asked
