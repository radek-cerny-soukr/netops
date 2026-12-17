"""Rules of the FortiADC server load-balancing triage in the Fortinet plugin.

SLB_LOAD is a shortened FortiADC 7.6.7 excerpt with renamed objects. VS_STAT is measured output. Other data is synthetic.
The plugin module is pure: parsers, rules and verdict take text or parsed data and perform no device I/O.
"""

from __future__ import annotations

import ast
import importlib
import ipaddress
from pathlib import Path

import pytest

rules = importlib.import_module("netops_core.plugins.ft.read.triage_slb")

SLB_LOAD = (
    'vdom name is  root\n'
    '\tvirtual-server VS_APP_HTTP\n'
    '\t\treal-server POOL_APP\n'
    '\t\tid:1, status 1, weight 0\n'
    '\t\tid:2, status 1, weight 0\n'
    '\tvirtual-server VS_SECOND\n'
    '\t\treal-server POOL_SECOND\n'
    '\t\tid:1, status 1, weight 0'
)
VS_STAT = (
    'vdom name is root\n'
    '\tvirtual-server: VS_APP_HTTP, availability:HEALTHY\n'
    '\t\tAPP Response: 0\n'
    '\t\tClient RTT: 1\n'
    '\t\tConcurrent Connections: 0\n'
    '\t\tInbound Throughput: 0\n'
    '\t\tOutbound Throughput: 0\n'
    '\t\tRequests: 0\n'
    '\t\tServer RTT: 1\n'
    '\t\treal-server-pool: POOL_APP\n'
    '\t\tid:1, hc_state: UP, last-state-change-time: 2026-10-30 00:48:28\n'
    '\t\t\tAPP Response: 0\n'
    '\t\t\tConcurrent Connections: 0\n'
    '\t\t\tInbound Throughput: 0\n'
    '\t\t\tOutbound Throughput: 0\n'
    '\t\t\tRequests: 0\n'
    '\t\t\tServer RTT: 1\n'
    '\t\tid:2, hc_state: UP, last-state-change-time: 2026-10-30 00:37:05\n'
    '\t\t\tAPP Response: 0\n'
    '\t\t\tConcurrent Connections: 0\n'
    '\t\t\tInbound Throughput: 0\n'
    '\t\t\tOutbound Throughput: 0\n'
    '\t\t\tRequests: 0\n'
    '\t\t\tServer RTT: 1'
)
TLS = (
    'VS client-side SSL statistics:\n'
    '\t# of succeeded HANDSHAKEs: 399, average latency 0(us)\n'
    '\t# of failed HANDSHAKEs: 1( 0%)\n'
    '\t# of SSL init: 400, # of failed SSL init: 0, # of SSL close: 400, # of SSL free: 400\n'
    'VS server-side SSL statistics for server with id 1:\n'
    '\t# of succeeded HANDSHAKEs: 0, average latency 0(us)\n'
    '\t# of failed HANDSHAKEs: 0( 0%)\n'
)
DOS_ALLOC = "[vs: VS_APP_HTTP]: Alloced num 0\n================Only show 150 items================"
DOS_ACCESS = "[vs: VS_APP_HTTP]: Total access alloc node = 7\n================Only show 150 items================"
VS = "VS_APP_HTTP"
POOL = "POOL_APP"
HC = "config system health-check\n  edit HC_HTTP_APP\n    set type http\n    set port 80\n    set interval 10\n  next\nend\n"


def vs_config(status="enable", extra=""):
    return ("config load-balance virtual-server\n  edit VS_APP_HTTP\n    set status %s\n"
            "    set type l7-load-balance\n    set load-balance-pool POOL_APP\n%s"
            "    config content-rewriting\n    end\n  next\nend\n" % (status, extra))


def pool_config(statuses=("enable", "enable"), checks="    set health-check-ctrl enable\n    set health-check-list HC_HTTP_APP\n"):
    members = "".join(
        "      edit %d\n        set real-server RS_%d\n        set pool_member_service_port 80\n"
        "        set status %s\n      next\n" % (index, index, status)
        for index, status in enumerate(statuses, 1))
    return ("config load-balance pool\n  edit POOL_APP\n%s    config pool_member\n%s    end\n  next\nend\n"
            % (checks, members))


def vs_stat(states=("UP", "UP"), availability="HEALTHY"):
    text = VS_STAT.replace("availability:HEALTHY", "availability:" + availability)
    first, second, rest = text.split("hc_state: UP")
    return first + "hc_state: " + states[0] + second + "hc_state: " + states[1] + rest


SOURCES = {name: {"query": name} for name in (
    "vs_config", "pool_config", "slb_vs_stat", "slb_load", "tls_handshake_stats", "waf_config",
    "waf_signature_status", "dos_access", "dos_alloc")}


def chain(status="enable", members=("enable", "enable"), states=("UP", "UP"), availability="HEALTHY",
          checks=None, **extra):
    pool = rules.pool_config(pool_config(members, **({} if checks is None else {"checks": checks})), POOL)
    return {
        "virtual_server": VS,
        "vs": {"config": rules.virtual_server_config(vs_config(status), VS),
               "runtime": rules.parse_vs_stat(vs_stat(states, availability), VS, "root")},
        "pool": {"name": POOL, "config": pool, "selection": "pool"},
        "real_servers": {"RS_1": "192.0.2.11", "RS_2": "192.0.2.12"},
        **extra,
    }


def ids(findings):
    return [finding["id"] for finding in findings]


def test_plugin_module_imports_only_the_standard_library():
    path = Path(rules.__file__)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    modules |= {item.name for node in ast.walk(tree) if isinstance(node, ast.Import) for item in node.names}
    assert not any(node.level for node in ast.walk(tree) if isinstance(node, ast.ImportFrom))
    assert modules == {"__future__", "ipaddress", "re", "shlex", "typing"}


def test_constants_keep_the_rate_plan_of_the_read():
    assert rules.RATE_COST == 21
    assert rules.STATIC_PLAN == rules.RATE_COST
    assert rules.SCHEDULE_PLAN == 12 + 2 * rules.MAX_SCHEDULE_ENTRIES <= rules.RATE_COST
    assert rules.CONTENT_ROUTING_PLAN <= rules.RATE_COST
    assert rules.REQUIRED_STEPS == ("vs_config", "pool_config", "slb_vs_stat", "system_performance")


def test_measured_vs_stat_is_read_literally():
    parsed = rules.parse_vs_stat(VS_STAT, VS, "root")
    assert parsed["availability"] == "HEALTHY"
    assert parsed["counters"]["Concurrent Connections"] == 0 and parsed["counters"]["Client RTT"] == 1
    assert [pool["name"] for pool in parsed["pools"]] == [POOL]
    assert [(m["id"], m["hc_state"], m["last_state_change"]) for m in parsed["pools"][0]["members"]] == [
        (1, "UP", "2026-10-30 00:48:28"), (2, "UP", "2026-10-30 00:37:05")]


def test_vs_stat_member_that_never_changed_state_has_no_time():
    text = VS_STAT.replace("last-state-change-time: 2026-10-30 00:48:28", "last-state-change-time: ")
    members = rules.parse_vs_stat(text, VS, "root")["pools"][0]["members"]
    assert members[0]["last_state_change"] is None and members[1]["last_state_change"] == "2026-10-30 00:37:05"


def test_vs_stat_without_pool_is_marked_and_nothing_may_follow():
    text = "vdom name is root\n\tvirtual-server: VS_APP_HTTP, availability:DEAD\n\t\tRequests: 0\nno rs for this vs"
    parsed = rules.parse_vs_stat(text, VS, "root")
    assert parsed["no_rs"] is True and parsed["pools"] == [] and parsed["availability"] == "DEAD"
    with pytest.raises(rules.TriageParseError):
        rules.parse_vs_stat(text + "\n\t\treal-server-pool: P", VS, "root")


def test_vs_overview_requires_every_counter_and_never_infers_zero():
    one = VS_STAT
    assert [item["virtual_server"] for item in rules.parse_vs_overview(one, "root")] == [VS]
    with pytest.raises(rules.TriageParseError):
        rules.parse_vs_overview(one.replace("\t\tRequests: 0\n", "", 1), "root")
    with pytest.raises(rules.TriageParseError):
        rules.parse_vs_overview(one + "\n" + one.split("\n", 1)[1], "root")


def test_measured_slb_load_selects_only_the_asked_virtual_server():
    assert rules.parse_slb_load(SLB_LOAD, VS) == {"present": True, "pools": [{"name": POOL, "members": [
        {"id": 1, "status": 1, "weight": 0}, {"id": 2, "status": 1, "weight": 0}]}]}
    assert rules.parse_slb_load(SLB_LOAD, "VS_OTHER") == {"present": False, "pools": []}
    assert rules.parse_slb_load(SLB_LOAD + "\n\tvirtual-server EMPTY\nno rs for this vs", "EMPTY") == {
        "present": True, "pools": [], "no_rs": True}


def test_tls_and_dos_counters_are_literal():
    parsed = rules.parse_tls_stats(TLS)
    assert (parsed["client"]["succeeded"], parsed["client"]["failed"]) == (399, 1)
    assert [(side["server_id"], side["succeeded"], side["failed"]) for side in parsed["servers"]] == [(1, 0, 0)]
    assert rules.parse_dos(DOS_ALLOC, VS) == {"metric": "Alloced num", "value": 0}
    assert rules.parse_dos(DOS_ACCESS, VS) == {"metric": "Total access alloc node", "value": 7}
    assert rules.parse_key_values("CPU usage: 2%\nMemory usage: 41%\n") == {"CPU usage": "2%", "Memory usage": "41%"}


def test_configuration_parsers_return_the_configured_values():
    vs = rules.virtual_server_config(vs_config(), VS)
    assert (vs["status"], vs["type"], vs["pool"], vs["schedule_pool_list"]) == ("enable", "l7-load-balance", POOL, [])
    pool = rules.pool_config(pool_config(("enable", "disable")), POOL)
    assert pool["health_check"] == ["HC_HTTP_APP"]
    assert [(m["id"], m["real_server"], m["status"]) for m in pool["members"]] == [(1, "RS_1", "enable"), (2, "RS_2", "disable")]
    assert rules.health_check_config(HC, "HC_HTTP_APP") == {"type": "http", "port": "80", "interval": "10"}
    real = "config load-balance real-server\n edit RS_1\n set ip 192.0.2.11\n next\nend\n"
    assert rules.real_server_address(real, "RS_1") == "192.0.2.11"


@pytest.mark.parametrize("address", ["0.0.0.0", "255.255.255.255", str(ipaddress.IPv4Address(0xE0000001)), "192.0.2.011", "::1", ""])
def test_real_server_address_must_be_plain_unicast_ipv4(address):
    text = "config load-balance real-server\n edit RS_1\n set ip %s\n next\nend\n" % address
    with pytest.raises(rules.TriageParseError):
        rules.real_server_address(text, "RS_1")


@pytest.mark.parametrize("parser,text", [
    (lambda t: rules.parse_vs_stat(t, VS, "root"), VS_STAT.replace("hc_state: UP", "hc_state: up", 1)),
    (lambda t: rules.parse_vs_stat(t, VS, "root"), VS_STAT + "\n\t\tid:3, state DOWN"),
    (lambda t: rules.parse_vs_stat(t, VS, "root"), VS_STAT.replace("vdom name is root", "vdom name is other")),
    (lambda t: rules.parse_vs_stat(t, VS, "root"), VS_STAT.replace("virtual-server: VS_APP_HTTP", "virtual-server: VS_X")),
    (lambda t: rules.parse_vs_stat(t, VS, "root"), ""),
    (lambda t: rules.parse_slb_load(t, VS), SLB_LOAD + "\n\t\tid:3, status DOWN"),
    (lambda t: rules.parse_slb_load(t, VS), SLB_LOAD.replace("vdom name is", "domain")),
    (lambda t: rules.parse_tls_stats(t), TLS.replace("# of failed HANDSHAKEs", "# of bad HANDSHAKEs")),
    (lambda t: rules.parse_dos(t, VS), DOS_ALLOC.replace("Alloced num", "Blocked num")),
    (lambda t: rules.parse_dos(t, VS), DOS_ALLOC.replace("VS_APP_HTTP", "VS_X")),
    (lambda t: rules.virtual_server_config(t, VS), vs_config().replace("    set status enable\n", "")),
    (lambda t: rules.virtual_server_config(t, VS), vs_config().replace("edit VS_APP_HTTP", "edit VS_X")),
    (lambda t: rules.virtual_server_config(t, VS), vs_config()[:-4]),
    (lambda t: rules.pool_config(t, POOL), pool_config().replace("      edit 1", "      edit one")),
    (lambda t: rules.pool_config(t, POOL), pool_config().replace("set real-server RS_1", 'set real-server "RS_1')),
    (lambda t: rules.pool_config(t, POOL), pool_config().replace("config load-balance pool", "config load-balance real-server")),
    (lambda t: rules.health_check_config(t, "HC_HTTP_APP"), HC.replace("set port 80", "set port 80 81")),
    (lambda t: rules.parse_key_values(t), "CPU usage 2%"),
])
def test_unknown_shapes_are_refused_not_guessed(parser, text):
    with pytest.raises(rules.TriageParseError):
        parser(text)


def test_healthy_chain_has_no_finding():
    assert rules.evaluate(chain(), SOURCES, "adc") == ([], [], [])


def test_disabled_and_unavailable_virtual_server_are_findings():
    findings, hypotheses, steps = rules.evaluate(chain(status="disable", availability="DEAD"), SOURCES, "adc")
    assert ids(findings) == ["F-VS-DISABLED", "F-VS-AVAIL"]
    assert [finding["fact"] for finding in findings] == ["status disable", "availability:DEAD"]
    assert hypotheses == [] and steps == []


def test_member_down_names_the_checks_and_plans_two_diagnostics():
    findings, hypotheses, steps = rules.evaluate(chain(states=("UP", "DOWN")), SOURCES, "adc")
    assert ids(findings) == ["F-MEMBER-DOWN"]
    assert findings[0]["object"] == "POOL_APP id 2"
    assert findings[0]["fact"] == ("real-server RS_2, hc_state: DOWN, last-state-change-time: 2026-10-30 00:37:05, "
                                   "health-check HC_HTTP_APP")
    assert [finding["id"] for finding in findings] == ["F-MEMBER-DOWN"]
    assert hypotheses == [{"text": "backend service or health check path fails for 1 member(s)",
                           "based_on": ["F-MEMBER-DOWN"]}]
    assert [(step["tool"], step["arguments"]["recipe"], step["arguments"]["address"]) for step in steps] == [
        ("fortios_diagnostics", "health_check_verify", "192.0.2.12"), ("fortios_diagnostics", "ping", "192.0.2.12")]
    assert steps[0]["arguments"] == {"target": "adc", "recipe": "health_check_verify", "interface": "",
                                     "address": "192.0.2.12", "health_check": "HC_HTTP_APP", "count": 3, "timeout": 20}


def test_all_members_down_and_disabled_member_and_missing_health_check():
    findings, _, _ = rules.evaluate(chain(states=("DOWN", "DOWN")), SOURCES, "adc")
    assert ids(findings) == ["F-MEMBER-DOWN", "F-MEMBER-DOWN", "F-POOL-ALL-DOWN"]
    findings, _, steps = rules.evaluate(chain(members=("enable", "disable")), SOURCES, "adc")
    assert ids(findings) == ["F-MEMBER-DISABLED"] and findings[0]["fact"] == "status disable" and steps == []
    findings, _, _ = rules.evaluate(chain(members=("disable", "disable")), SOURCES, "adc")
    assert ids(findings).count("F-POOL-ALL-DOWN") == 1 and findings[-1]["layer"] == "config"
    findings, _, _ = rules.evaluate(chain(checks="    set health-check-ctrl disable\n"), SOURCES, "adc")
    assert ids(findings) == ["F-NO-HC"]


def test_member_without_known_address_gets_no_diagnostic_step():
    value = chain(states=("DOWN", "UP"))
    value["real_servers"] = {}
    findings, _, steps = rules.evaluate(value, SOURCES, "adc")
    assert ids(findings) == ["F-MEMBER-DOWN"] and steps == []


def test_member_ids_must_agree_between_config_stat_and_load():
    value = chain()
    value["vs"]["runtime"]["pools"][0]["members"].pop()
    findings, _, _ = rules.evaluate(value, SOURCES, "adc")
    assert ids(findings) == ["F-MISMATCH"] and findings[0]["layer"] == "config"
    value = chain(load=rules.parse_slb_load(SLB_LOAD.replace("\t\tid:2, status 1, weight 0\n", "", 1), VS))
    findings, _, _ = rules.evaluate(value, SOURCES, "adc")
    assert ids(findings) == ["F-MISMATCH"] and findings[0]["layer"] == "runtime"
    assert findings[0]["fact"] == "slb_load present True, member ids [1], config member ids [1, 2]"


def test_tls_dos_and_waf_findings_are_reported_as_facts():
    value = chain(tls={"runtime": rules.parse_tls_stats(TLS)},
                  dos={"runtime": {"dos_access": rules.parse_dos(DOS_ACCESS, VS)}},
                  waf={"config": {"profile": "WAF_A"}, "runtime": {"status": "ok"}})
    findings, hypotheses, _ = rules.evaluate(value, SOURCES, "adc")
    assert ids(findings) == ["F-TLS-FAIL", "F-DOS", "F-WAF", "F-WAF"]
    assert findings[0]["fact"] == "client-side failed HANDSHAKEs: 1, succeeded: 399"
    assert findings[1]["fact"] == "Total access alloc node 7"
    assert hypotheses == [{"text": "TLS negotiation fails for part of the clients or real servers",
                           "based_on": ["F-TLS-FAIL"]}]


def test_schedule_selection_names_candidates_and_never_an_active_pool():
    value = chain(availability="DEAD")
    value["pool"] = {**value["pool"], "selection": "schedule", "candidates_complete": True,
                     "references": [{"name": "POOL_B", "relation": "configured_candidate"}]}
    value["vs"]["config"]["schedule_pool_list"] = ["SP_A"]
    value["vs"]["runtime"]["pools"].append({"name": "POOL_STALE", "members": []})
    findings, hypotheses, _ = rules.evaluate(value, SOURCES, "adc")
    assert ids(findings)[:3] == ["F-VS-AVAIL", "F-POOL-BY-SCHEDULE", "F-POOL-NOT-CANDIDATE"]
    assert "candidate pools POOL_B" in findings[1]["fact"] and "schedule-pool-list SP_A" in findings[1]["fact"]
    assert findings[2]["object"] == "POOL_STALE"
    assert hypotheses[-1]["based_on"] == ["F-VS-AVAIL", "F-POOL-BY-SCHEDULE"]


def test_content_routing_never_takes_the_stored_pool_as_candidate_runtime():
    value = chain(availability="HEALTHY")
    value["pool"] = {"name": None, "config": None, "selection": "content_routing", "candidates_complete": True,
                     "references": [{"name": "POOL_B", "relation": "configured_candidate"}]}
    value["vs"]["config"]["content_routing_list"] = ["CR_A", "CR_B"]
    findings, _, steps = rules.evaluate(value, SOURCES, "adc")
    assert ids(findings) == ["F-POOL-BY-CONTENT", "F-POOL-NOT-CANDIDATE"]
    assert "content-routing-list CR_A CR_B" in findings[0]["fact"] and findings[1]["object"] == POOL and steps == []


def test_pool_runtime_members_join_by_pool_name_and_id():
    pools = [{"name": "A", "members": [{"id": 1}]}, {"name": "B", "members": [{"id": 1}, {"id": 2}]}]
    assert rules.pool_runtime_members(pools, "B") == {1: {"id": 1}, 2: {"id": 2}}
    assert rules.pool_runtime_members(pools, "C") is None and rules.pool_runtime_members(None, "A") is None
    assert rules.pool_runtime_members(pools, None) is None


def test_content_routing_and_schedule_entries_keep_their_literal_fields():
    entry = ("config load-balance content-routing\n  edit CR_A\n    set type l7-content-routing\n"
             "    set load-balance-pool POOL_B\n    config match-condition\n      edit 1\n"
             "        set object http-host-header\n        set type string\n        set content app.example\n"
             "      next\n    end\n  next\nend\n")
    parsed = rules.content_routing_config(entry, "CR_A")
    assert parsed["pool"] == "POOL_B" and parsed["conditions"] == [
        {"id": 1, "content": "app.example", "object": "http-host-header", "type": "string"}]
    with pytest.raises(rules.TriageParseError):
        rules.content_routing_config(entry.replace("l7-content-routing", "other"), "CR_A")
    group = ("config system schedule-group\n  edit SG\n    config schedule-member\n      edit 1\n"
             "        set type daily-recurring\n        set starttime-of-startdate 08:00\n      next\n    end\n  next\nend\n")
    assert rules.schedule_group_config(group, "SG") == {"members": [
        {"id": 1, "fields": {"type": "daily-recurring", "starttime-of-startdate": "08:00"}}]}
    with pytest.raises(rules.TriageParseError):
        rules.schedule_group_config(group.replace("daily-recurring", "sometimes"), "SG")
    pool = "config load-balance schedule-pool\n  edit SP\n    set schedule SG\n    set load-balance-pool POOL_B\n  next\nend\n"
    assert rules.schedule_pool_config(pool, "SP") == {"schedule": "SG", "pool": "POOL_B"}


def test_verdict_needs_every_required_step():
    executed = set(rules.REQUIRED_STEPS)
    assert rules.verdict([], [], executed) == "no_fault_in_checked_data"
    for step in sorted(executed):
        assert rules.verdict([], [], executed - {step}) == "incomplete"
    assert rules.verdict([{"id": "F-DOS"}, {"id": "F-WAF"}, {"id": "F-NO-HC"}], [], executed) == "no_fault_in_checked_data"
    assert rules.verdict([{"id": "F-MEMBER-DOWN"}], [], executed) == "fault_found"
    missing = [{"step": "tls_handshake_stats", "reason": "permission_denied"}]
    assert rules.verdict([], missing, executed) == "incomplete"
    assert rules.verdict([{"id": "F-MEMBER-DOWN"}], missing, executed) == "incomplete"
    assert rules.FAULT_RULES >= {"F-MEMBER-DOWN", "F-POOL-ALL-DOWN"} and rules.MISSING_REASONS >= {"timeout"}
