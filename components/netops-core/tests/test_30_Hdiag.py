"""Diagnostic contracts in fresh interpreters, without registering the Cisco family."""

from datetime import datetime, timezone
from inspect import unwrap
import re
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import ANY, Mock, call

import pytest


@pytest.mark.parametrize("case", ["exports", "health", "routing", "flow", "engine"])
def test_diagnostics(case):
    subprocess.run([sys.executable, "-B", __file__, case], check=True, timeout=120)


def dependency(name, **members):
    """Supply only siblings used by this case, in this child process."""
    path = "netops_core.plugins.cs." + name
    module = ModuleType(path)
    vars(module).update(members)
    sys.modules[path] = module
    return module


def exports(rules):
    expected = {
        "engine_triage": """
            _TRIAGE_VANTAGE _family _role_steps _serving _triage_read _triage_vantage triage_flow triage_health
            triage_port triage_routing triage_wifi""",
        "triage_flow": """
            NXOS_PATH_REQUIRED _cisco_acl_evidence _cisco_cef _cisco_ingress_acl _cisco_ingress_vrf
            _cisco_policy_maps _cisco_route_map _cisco_route_map__block _nxos_fib nxos_path_plan nxos_path_run
            run_cisco_flow""",
        "triage_health": """
            C9800_HA_QUERIES IOS_HEALTH_QUERIES IOS_HEALTH_TESTED NXOS_HEALTH_QUERIES XE_HEALTH_QUERIES
            XE_HEALTH_TESTED _NXOS_CPU _NXOS_LOAD _NXOS_MEMORY _NXOS_MODULE _NXOS_NTP_PEER _NXOS_NTP_STATUS
            _NXOS_PROCESS _NXOS_TREND _XE_CPU _XE_FAN _XE_NTP_CANDIDATE _XE_NTP_HEADER _XE_NTP_LEGEND
            _XE_NTP_PEER _XE_NUMBER _XE_POOL _XE_POWER _XE_TEMP nxos_cpu_trend nxos_environment nxos_modules
            nxos_ntp nxos_resources run_ios_health run_nxos xe_cpu xe_environment xe_memory xe_ntp_associations
            xe_ntp_status xe_platform_resources""",
        "triage_routing": """
            CISCO_RUNBOOK_TESTED CiscoRunbook CiscoRunbook____init__ CiscoRunbook__capture CiscoRunbook__found
            CiscoRunbook__lines CiscoRunbook__result CiscoRunbook__unknown IOS_TABLES _CISCO_LINK
            cisco_interface_line cisco_route cisco_runbook_plan ios_read ios_vrf_interfaces
            ios_vrf_interfaces__handle ios_vrf_routes ios_vrfs ios_vrfs__handle nxos_path_route run_cisco_port
            run_cisco_routing""",
    }
    names = {source + "__" + name for source, group in expected.items() for name in group.split()}
    assert len(names) == 82
    assert {name for name in vars(rules) if name.startswith(tuple(expected))} == names
    for name in names:
        assert getattr(rules, name) is not None
    for name in ("__init__", "capture", "lines", "found", "unknown", "result"):
        assert getattr(rules, "triage_routing__CiscoRunbook__" + name) is getattr(rules.triage_routing__CiscoRunbook, name)


def health(rules):
    from netops_core.read.normalization import IdentityError

    host = Mock()
    rules.bind(lambda: host)
    clock = Mock(return_value=datetime.now(timezone.utc))
    host.triage_health.firmware_fields.side_effect = lambda value: {"firmware_support": value}
    release = rules.triage_health__XE_HEALTH_TESTED[0]
    dependency("identity.c9800", CONTROLLER_IMAGE=re.compile("controller"), DOCUMENTED_RELEASES=(release,))
    ha = Mock(return_value={"ha": {"state": "degraded"}, "sources": [], "missing": []})
    dependency("read.hwifi", triage_wifi__c9800_ha=ha)
    for profile, queries in (("cisco_ios", rules.triage_health__IOS_HEALTH_QUERIES),
                             ("cisco_xe", rules.triage_health__XE_HEALTH_QUERIES),
                             ("cisco_nxos", rules.triage_health__NXOS_HEALTH_QUERIES)):
        host.reset_mock()
        identity = {"model": "router", "os_version": release, "uptime": "up"}
        host.normalization.parse_identity.return_value = identity
        answer = dict(ok=True, query="version", content_sha256="digest", total_bytes=10, text="controller")
        read = Mock(side_effect=[answer, *[{"ok": False, "reason": "timeout"} for _ in queries[1:]]])
        if profile == "cisco_nxos":
            result = rules.triage_health__run_nxos(read, clock)
        else:
            result = rules.triage_health__run_ios_health(profile, read, clock, check_c9800_ha=profile == "cisco_xe")
        assert read.call_args_list == [call(query) for query in queries]
        host.normalization.parse_identity.assert_called_once_with(profile, "controller")
        host.triage_health.firmware_fields.assert_called_once_with(result["firmware_support"])
        assert [item["step"] for item in result["missing"]] == list(queries[1:])
        if profile == "cisco_xe":
            ha.assert_called_once_with(read, release)
            assert result["findings"] == [{"rule": "c9800_ha_degraded", "query": "c9800_redundancy"}]
    assert ha.call_count == 1
    host.normalization.parse_identity.side_effect = IdentityError("identity_unparsed")
    read = Mock(return_value=answer)
    assert rules.triage_health__run_nxos(read, clock)["verdict"] == "incomplete"
    read.assert_called_once_with("version")


def routing(rules):
    host = Mock()
    rules.bind(lambda: host)
    t = host.tables
    t.parse.return_value = {"records": [{"name": "blue"}]}
    assert rules.triage_routing__ios_read("vrfs", "raw", {"vrf": "blue"}, "ok") == {
        "normalized": {"records": [{"name": "blue", "vrf": "blue"}]}}
    t.parse.assert_called_once_with("cisco_ios", "vrf", "vrfs", "raw", status="ok")
    t.record.side_effect = lambda table, **row: row
    t.port.side_effect = str.lower
    t.scan.side_effect = lambda text, handle: ([handle(line, line) for line in text.splitlines()], [])
    rows, unknown = rules.triage_routing__ios_vrfs("vrf", "blue 1:2 Gi1\nGi2")
    assert not unknown and rows == [{"name": "blue", "rd": "1:2", "interfaces": ["gi1", "gi2"]}]
    t.scan.assert_called_once_with("blue 1:2 Gi1\nGi2", ANY)
    assert rules.triage_routing__ios_vrfs__handle(t, "vrf")("", "Gi3") is None
    ip = "192.0.2.1"
    rows, unknown = rules.triage_routing__ios_vrf_interfaces("ip_interface", "Gi1 " + ip + " blue up")
    assert rows == [{"interface": "gi1", "ip": ip, "vrf": "blue", "oper_status": "up"}] and not unknown
    parsers = dependency("read.tables", tables__route_ios=Mock(return_value=([], [])),
                         tables__route_nxos=Mock(return_value=([], [])), tables__stp_tree=Mock(return_value=([], [])))
    rules.triage_routing__ios_vrf_routes("route", "Routing Table: blue\nraw")
    parsers.tables__route_ios.assert_called_once_with("raw")
    sla = Mock(return_value={"complete": False, "unparsed_lines_text": ["sla"]})
    dependency("read.fhrp", xe_ip_sla=sla)
    plan = rules.triage_routing__cisco_runbook_plan("triage_routing", {"address": ip, "sla_id": 1})
    assert plan == [("version", {}), ("route_lookup", {"address": ip}), ("ip_sla_statistics", {})]
    host.normalization.output_status.return_value = "ok"
    read = Mock(side_effect=lambda q, p: dict(ok=True, complete=True, rc=0, untrusted_device_output=q))
    book = rules.triage_routing__CiscoRunbook(read, plan, "cisco_ios")
    rules.triage_routing__run_cisco_routing(book, ip, None, 1)
    assert read.call_args_list == [call(*item) for item in plan[1:]]
    assert host.normalization.output_status.call_args_list == [
        call(q, rc=0, profile="cisco_ios") for q, _ in plan[1:]]
    sla.assert_called_once_with("ip_sla_statistics")
    assert book.result()["verdict"] == "incomplete"
    book = rules.triage_routing__CiscoRunbook(read, rules.triage_routing__cisco_runbook_plan(
        "triage_port", {"interface": "Gi1"}), "cisco_ios")
    rules.triage_routing__run_cisco_port(book, "Gi1")
    parsers.tables__stp_tree.assert_called_once_with("stp_tree", "ios")


def flow(rules):
    host = Mock()
    host.tables.port.return_value = "Port-channel1"
    host.normalization.normalize_port.side_effect = lambda port: {"name": port}
    host.tables.ios_acl_rows.return_value = [], []
    rules.bind(lambda: host)
    ip = "192.0.2.1"
    plan = rules.triage_flow__nxos_path_plan("Po1", ip)
    assert [query for query, _ in plan] == [
        "version", "interface_details", "route_lookup", "stp_interface_detail", "lldp_neighbor_interface",
        "forwarding_ipv4_route", "ipv4_access_lists_summary", "arp_table", "vpc_status"]
    host.tables.port.assert_called_once_with("Po1")
    read = Mock(return_value={"ok": False})
    assert not rules.triage_flow__nxos_path_run(read, "Po1", ip)["ok"]
    read.assert_called_once_with("version", None)
    dependency("read.tables", tables__route_ios=Mock(return_value=([], [])))
    plan = rules.triage_routing__cisco_runbook_plan("triage_flow", {"interface": "Gi1", "dst": ip})
    assert [key for key, _ in plan] == [
        "version", "ip_interface_details", "route_lookup", "cef_lookup", "ip_policy", "route_maps", "ipv4_access_lists"]
    answers = {
        "ip_interface_details": "Gi1 is up, line protocol is up\nIPv4 WCCP Redirect exclude is disabled\nInbound access list is acl",
        "ip_policy": "Interface Route map\nGi1 blue",
        "route_maps": "route-map blue, permit, sequence 1\nMatch clauses:\nSet clauses:\nPolicy routing matches: 1 packets, 2 bytes",
    }
    read = Mock(side_effect=lambda q, p: dict(ok=True, complete=True, _capture_state="ok",
                                              untrusted_device_output=answers.get(q, q)))
    book = rules.triage_routing__CiscoRunbook(read, plan, "cisco_ios")
    rules.triage_flow__run_cisco_flow(book, "Gi1", ip)
    assert read.call_args_list == [call(*item) for item in plan[1:]]
    assert book.findings["route_map"]["status"] == "clauses_observed"
    host.tables.ios_acl_rows.assert_called_once_with("ipv4_access_lists")
    host.normalization.normalize_port.assert_called_with("Gi1")


def engine(rules):
    from netops_core import api

    log = dependency("read.log_cisco", EOS_SEVERITIES=("debugging",), _HELPER_NOTE=re.compile("note"))
    fhrp = dependency("read.fhrp", xe_ip_sla=Mock())
    platform = "cisco_xe"
    tools = ("triage_health", "triage_routing", "triage_flow", "wifi_triage", "triage_port")
    family = dependency("read.family_cisco_triage", PLATFORMS={platform}, DIAGNOSTICS={key: {platform} for key in tools},
                        CLASSIFIED_OUTPUT=True)
    from netops_helper import engine as shared, engine_triage as steps, triage_flow, triage_health, triage_port, triage_wifi

    assert triage_health.EOS_SEVERITIES is log.EOS_SEVERITIES and triage_health._HELPER_NOTE is log._HELPER_NOTE
    assert triage_health.xe_ip_sla is fhrp.xe_ip_sla
    assert triage_health.C9800_HA_QUERIES is rules.triage_health__C9800_HA_QUERIES
    assert triage_flow.nxos_path_plan is rules.triage_flow__nxos_path_plan
    assert rules.engine_triage___serving(platform, "triage_flow") is family
    assert rules.engine_triage___serving(platform, "unknown") is None
    events = Mock()
    rules.engine_triage___role_steps = Mock(wraps=rules.engine_triage___role_steps)
    assert steps._serving(platform, "triage_health") is family
    rules.engine_triage___role_steps.assert_called_once_with()
    auth = SimpleNamespace(ssh_platform=platform, alias="router")
    family.vantage_name = events.vantage
    events.vantage.return_value = "triage_health_xe"
    assert steps._triage_vantage(auth, "triage_health")["sees"] == rules.engine_triage___TRIAGE_VANTAGE["triage_health_xe"][1]
    events.vantage.assert_called_once_with(platform, "triage_health")
    family.health_profile = events.profile
    run = Mock()
    events.profile.return_value = 1, run
    shared._run_triage = events.run
    family.routing_runbook = events.route
    family.triage_flow = events.flow
    family.triage_wifi = events.wifi
    family.triage_port = events.port
    events.reset_mock()
    src, dst = "192.0.2.1", "192.0.2.2"
    unwrap(steps.triage_health)(auth)
    unwrap(steps.triage_routing)(auth, dst, "blue", 1)
    unwrap(steps.triage_flow)(auth, src, dst, 443, "tcp", interface="Gi1")
    unwrap(steps.triage_wifi)(auth, "client", summary=True)
    unwrap(steps.triage_port)(auth, "Gi1")
    assert events.mock_calls == [
        call.profile(auth, triage_health, ANY), call.run(auth, run, ANY, "triage_health", identity_query="version"),
        call.route(shared, auth, dst, "blue", 1),
        call.flow(shared, auth, "Gi1", triage_flow.validate(src, dst, 443, "tcp")),
        call.wifi(shared, auth, triage_wifi, "client", None, True, None, 100, 0),
        call.port(shared, auth, triage_port, "Gi1", "s0")]
    events.reset_mock()
    shared._ssh_read_state = events.state
    events.state.return_value = platform, "command", None
    shared.read_from_device = events.read
    events.read.return_value = 0, "output"
    shared._redact_output = events.clean
    events.clean.return_value = "safe"
    steps.normalization.output_status = events.status
    events.status.return_value = "permission_denied"
    assert rules.engine_triage___triage_read(auth, platform, "version")["reason"] == "permission_denied"
    assert events.mock_calls == [call.state(auth, platform, "version", None, None), call.read(auth, platform, "command"),
                                 call.clean("output", auth), call.status("safe", rc=0, profile=platform, command="command")]
    for error in (api.Unparsed, api.UnsupportedPlatform):
        with pytest.raises(getattr(triage_health, error.__name__)) as refused:
            triage_health._parse(Mock(side_effect=error("reason")))
        assert refused.value.args == ("reason",) and isinstance(refused.value.__cause__, error)


if __name__ == "__main__":
    from netops_core import plugins, registry
    from netops_core.api import Family

    layer = registry.layer(Family.CISCO, "read.hdiag")
    assert "cs" in plugins.PACKAGE_NAMES
    assert not any(name.startswith(("netops_helper", "netops_admin", "netops_auditor")) for name in sys.modules)
    assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
        "netops_core.plugins.cs", "netops_core.plugins.cs.read", layer.__name__}
    assert not plugins._ROLES and "PACKAGES" not in vars(plugins)
    globals()[sys.argv[1]](layer)
    if sys.argv[1] != "engine":
        assert not any(name.startswith(("netops_helper", "netops_admin", "netops_auditor")) for name in sys.modules)
        assert not any(name.startswith("netops_core.plugins.") and not name.startswith("netops_core.plugins.cs")
                       for name in sys.modules)
    assert "cs" in plugins.PACKAGE_NAMES
