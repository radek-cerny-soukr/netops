"""Diagnostic layers in fresh processes, with no Helper host or device."""

from datetime import datetime, timezone
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest


def check_overview(rules, profiles, key):
    from netops_core.domain_schema import ReadSpec, Scope

    assert tuple(rules.ADAPTERS.items()) == tuple((profile, key) for profile in profiles)
    assert rules.IDENTITY_QUERIES == dict.fromkeys(profiles, "version")
    assert tuple(rules._LOADERS) == (key,)
    assert f"{rules.__package__}.overview.{key}" not in sys.modules
    module = rules._LOADERS[key]()
    for profile in profiles:
        plan = module.plan(Scope(profile, (), {}))
        assert all(isinstance(step, ReadSpec) for step in plan)
        assert plan[0].query == "version" and not plan[0].requires
        assert ("virtual_chassis" in [step.query for step in plan]) == (profile == "juniper_junos_els")


def check_eos_port():
    from netops_core.plugins.ar.read import hdiag, hpage

    interface = "Ethernet1"
    params = {"interface": interface}
    tables = ("interface", "port_vlan", "interface_errors", "stp_port_counters", "mac_entry")
    raw = ("lldp_neighbors_interface", "lacp_peer_interface", "mlag_interfaces", "interface_poe",
           "interface_optics", "interfaces_errdisabled")
    hdiag.bind_port(lambda item: item.get("untrusted_device_output", ""), lambda name: {"name": name})
    events = Mock()
    events.request.side_effect = lambda profile, table, **kw: (table,)
    events.parse.return_value = {"status": "permission_denied"}
    events.record_table.return_value = {"status": "empty", "coverage": {"complete": True}}
    events.ssh_read.return_value = {"ok": True, "rc": 0}
    auth = SimpleNamespace(alias="switch", ssh_platform="arista_eos", enabled_queries=())

    def run(domain="s0"):
        return hpage.triage_port(auth, interface, domain, ssh_read_state=events.state, request=events.request,
                                 parse=events.parse, record_table=events.record_table,
                                 switch_read=events.switch_read, ssh_read=events.ssh_read)

    with pytest.raises(ValueError, match="domain applies only to Switch Engine triage_port"):
        run("s1")
    assert not events.mock_calls
    result = run()
    assert result["missing"] == [*tables, *raw] and result["verdict"] == "incomplete"
    assert result["evidence"]["mlag_interfaces"] == {
        "ok": False, "status": "permission_denied", "query": "mlag_interfaces"}
    assert not events.switch_read.called and not events.ssh_read.called
    events.reset_mock()
    auth.enabled_queries = tables + raw
    result = run()
    assert tuple(result["evidence"]) == tables + raw
    assert events.mock_calls[0] == call.state(auth, auth.ssh_platform, "stp_interface_detail", params)
    assert events.switch_read.call_args_list == [
        call(auth, table, interface=interface, limit=500, max_bytes=48000) for table in tables]
    assert events.ssh_read.call_args_list == [
        call(auth, auth.ssh_platform, query, args, 0, 16000)
        for query, args in zip(raw, (params, params, None, params, params, None), strict=True)]
    assert result["missing"] == ["port_vlan"]
    assert result["evidence"]["interface_optics"]["status"] == "not_present"
    assert result["evidence"]["interfaces_errdisabled"]["status"] == "empty"


def check_eos():
    from netops_core.plugins.ar.read import hdiag as rules

    check_overview(rules, ("arista_eos",), "eos")
    summary = rules.eos_health_payload("ntp_status", "NTP is disabled.", "truncated")["ntp_summary"]
    assert summary["enabled"] is False and summary["state"] == "incomplete"
    assert summary["unparsed_lines_text"] == []
    assert rules.QUERIES == {("arista_eos", "route", name) for name in (
        "ipv6_route_table", "ipv6_route_table_vrf", "ipv6_route_lookup", "ipv6_route_lookup_vrf")}
    routes = Mock(return_value=([], []))
    rules.bind_routing(lambda: SimpleNamespace(route_eos=routes))
    assert rules.eos_routes("route", "Displaying 0 of 0 IPv6 routing table entries") == ([], [])
    line = "C 2001:db8::/64"
    routes.return_value = ([{"prefix": "2001:db8:1::/64"}], [])
    assert rules.eos_routes("route", "header\n" + line)[1] == [{"line": 2, "text": line}]
    assert rules.eos_bgp_summary("BGP is disabled for VRF default")["state"] == "not_applicable"


def check_junos():
    from netops_core.plugins.ju.read import hdiag as rules

    check_overview(rules, ("juniper_junos", "juniper_junos_els"), "junos")
    rules.bind_health(lambda profile, text: {"os_version": "26.2R1.7", "model": "ex9214"},
                      lambda support: {"firmware_support": support})
    clock = Mock(return_value=datetime(2026, 1, 1, tzinfo=timezone.utc))
    read = Mock(return_value={"ok": False})
    with pytest.raises(rules.UnsupportedPlatform, match="config_platform_not_supported: the Junos identity read failed"):
        rules.run_junos_health("juniper_junos", read, clock)
    read.assert_called_once_with("version", None)
    assert not clock.called
    read.reset_mock()
    answer = {"ok": True, "content_sha256": "0" * 64, "text": "No alarms currently active"}
    read.side_effect = [answer, {"ok": False, "reason": "timeout"}, dict(answer, text="unknown"),
                        answer, answer, dict(answer, text="associd=0 status=0000 x, sync_ntp, stratum=2,")]
    result = rules.run_junos_health("juniper_junos_els", read, clock)
    assert read.call_args_list == [call(q, None) for q in (
        "version", "routing_engine", "environment", "system_alarms", "chassis_alarms", "ntp_status")]
    assert result["missing"] == [{"step": "routing_engine", "reason": "timeout"},
                                 {"step": "environment", "reason": "unparsed"}]
    assert result["coverage"] == {"environment": {"unparsed_lines_text": ["unknown"]}}
    assert result["checked"] == ["version", "system_alarms", "chassis_alarms", "ntp_status"]
    assert result["verdict"] == "incomplete" and result["firmware_support"]["status"] == "tested"
    read.reset_mock()
    read.side_effect = [answer, dict(answer, text=""), dict(answer, text="OSPF is not running"),
                        dict(answer, text="BGP is not running")]
    rules.bind_routing(lambda: SimpleNamespace(route_junos=None, ospf_neighbors=None,
                                               junos_bgp_peers=lambda text: ([], [])))
    result = rules.run_junos_routing("juniper_junos", read, clock, "192.0.2.1")
    assert read.call_args_list == [call("version", None), call("route_lookup", {"address": "192.0.2.1"}),
                                   call("ospf_neighbors", None), call("bgp_summary", None)]
    assert result["verdict"] == "fault_found" and result["findings"][0]["rule"] == "no_active_route"


def check_junos_port_and_flow():
    from netops_core.plugins.ju.read import hdiag as rules

    rules.bind_port(lambda item: item.get("untrusted_device_output", ""), Mock())
    read = Mock(return_value={"ok": False, "status": "permission_denied"})
    port = "ge-0/0/1"
    result = rules.run_junos_port(port, read)
    queries = ["interface_details", "ethernet_switching_interface", "stp_interface_detail", "lacp_interface",
               "poe_interfaces", "interface_optics", "lldp_neighbors_interface"]
    assert read.call_args_list == [call(q, None if q == "poe_interfaces" else {"interface": port}) for q in queries]
    assert result["missing"] == queries and result["verdict"] == "incomplete"
    hits = "Index From zone To zone Name Policy count\n1 trust dmz allow 0\n"
    assert not rules.srx_policy_hits(hits)["complete"]
    assert rules.srx_policy_hits(hits + "Number of policies: 1")["complete"]
    session = ("Session ID: 1, Policy name: allow, Timeout: 60,\n"
               "In: 192.0.2.1/1000 --> 192.0.2.2/80;tcp, If: ge-0/0/1\n")
    assert not rules.srx_sessions(session + "Total sessions: 1")["complete"]
    reply = "Out: 192.0.2.2/80 --> 192.0.2.3/2000;tcp, If: ge-0/0/2\n"
    result = rules.srx_sessions(session + reply + "Total sessions: 1")
    assert result["complete"] and result["records"][0]["translation"] == {
        "src": {"address": "192.0.2.3", "port": 2000}}


@pytest.mark.parametrize("case", ["eos", "eos_port", "junos", "junos_port_and_flow"])
def test_isolated_diagnostics(case):
    subprocess.run([sys.executable, "-B", __file__, case], check=True, timeout=120)


if __name__ == "__main__":
    from netops_core import plugins

    case = sys.argv[1]
    family = "ar" if case.startswith("eos") else "ju"
    globals()["check_" + case]()
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
    assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {family}
