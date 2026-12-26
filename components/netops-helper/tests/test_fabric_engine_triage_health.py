"""triage_health of Fabric Engine through the proxy and engine on the recorded replies of four switches (see TRIAGE).

The log bodies were withheld from the captures and the virtual captures have no `poe_main`; both replies are supplied
here. A read-only account cannot read the boot flags: every switch answers here with the refusal recorded with such an
account on the virtual switch. Faults are the recorded replies with one changed value."""

import json

import pytest

from netops_core import session
from netops_core.plugins.xt.identity import fabric_engine, fabric_engine_ssh
from netops_helper import derived_visibility, disclosure, engine, plugin_host
from test_fabric_engine_public import CATALOG, FIXTURES, LOG_TAIL, PLATFORM, TRIAGE, VM, Wire, public  # noqa: F401

HW_4220, HW_5320, NODE_A, NODE_B = (
    "triage_9.3.3.0/hw_4220", "triage_9.3.3.0/hw_5320", "triage_9.3.1/node_a", "triage_9.3.1/node_b")
QUERIES = ("khi_performance_cpu", "khi_performance_memory", "khi_resource_scaling", "sys_info_power", "sys_info_fan",
           "temperature", "poe_main", "port_state", "port_errors_all", "log_messages")
LOW_CPU = json.loads((FIXTURES / "hw-5320-cpu-9.3.3.0.json").read_text())["khi_performance_cpu"]["text"]
VERIFIED = [fabric_engine.SYS_INFO, "enable", fabric_engine.BOOT_FLAGS, "show cli username observer",
            fabric_engine.SOFTWARE]
COMMANDS = {query: CATALOG.QUERIES[query].command for query in QUERIES}


class Sessions(Wire):
    opened = 0

    def __call__(self, *args, **options):
        self.opened += 1
        return super().__call__(*args, **options)


def replies(node, **changed):
    found = {query: TRIAGE[node][query]["text"] for query in (*QUERIES, "version", "software") if query in TRIAGE[node]}
    found.setdefault("poe_main", TRIAGE[node]["poe_port"]["text"])
    found["log_messages"] = LOG_TAIL
    found["boot_flags"] = VM["boot_flags_readonly"]["text"]
    for query, change in changed.items():
        if isinstance(change, tuple):
            assert found[query].count(change[0]) >= 1
            change = found[query].replace(*change, 1)
        found[query] = change
    return found


@pytest.fixture
def triage(public, monkeypatch):
    def run(node, *, queries=("version", *QUERIES), call=engine.triage_health, **changed):
        auth = public("triage_health", queries=list(queries))
        wire = Sessions(output={CATALOG.QUERIES[query].command: text for query, text in replies(node, **changed).items()})
        monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
        return call(auth), wire

    return run


def reasons(result):
    return {item["step"]: item["reason"] for item in result["missing"]}


@pytest.mark.parametrize("node, model, ports, poe", [
    (HW_4220, "4220-12P-4X", 16, True), (HW_5320, "5320-48T-8XE", 53, False),
    (NODE_A, "5520-24T", 26, False), (NODE_B, "5520-24T", 26, False),
])
def test_a_healthy_switch_is_read_in_one_session(triage, node, model, ports, poe):
    result, wire = triage(node)
    assert wire.opened == 1
    assert wire.commands == [*VERIFIED, *COMMANDS.values()]
    assert result["missing"] == [] and result["findings"] == [] and result["coverage"] == {}
    assert result["warnings"] == ["security_mode_unverified"]
    assert "security mode" in result["vantage"]["does_not_see"]
    assert result["ok"] and result["complete"] and result["verdict"] == "no_fault_in_checked_data"
    assert result["target"] == "device-a" and result["identity"]["model"] == model
    assert result["identity"]["build"] and result["firmware_support"]["status"] in {"tested", "untested"}
    assert result["port_errors_all"]["ports"] == ports
    assert result["poe_main"]["applicable"] is poe
    assert result["ntp"] == {"synchronized": None, "reason": "not_readable_with_read_only_account"}
    assert "time synchronization" in result["vantage"]["does_not_see"]
    assert [item["query"] for item in result["sources"]] == ["version", "software", *QUERIES]
    assert {item["status"] for item in result["sources"]} <= {"ok", "not_applicable"}


def test_a_switch_whose_cpu_stayed_below_ten_percent_is_complete(triage):
    """The CPU reply is the whole recorded reply of the 5320, see hw-5320-cpu-9.3.3.0.json in PROVENANCE."""
    result, _ = triage(HW_5320, khi_performance_cpu=LOW_CPU)
    assert result["missing"] == [] and result["coverage"] == {} and result["complete"]
    assert result["verdict"] == "no_fault_in_checked_data"
    assert result["khi_performance_cpu"] == [{
        "slot": 1, "current_percent": 7, "average_5_minutes_percent": 4, "high_water_5_minutes_percent": 7,
        "high_water_5_minutes_at": "12/25/26 13:17:17"}]


def test_a_low_high_water_mark_without_its_time_stays_incomplete(triage):
    result, _ = triage(HW_5320, khi_performance_cpu=LOW_CPU.replace("7  (12/25/26 13:17:17)", "7  (12/25/26"))
    assert reasons(result) == {"khi_performance_cpu": "unparsed"} and result["verdict"] == "incomplete"
    assert "high_water_5_minutes_percent" not in result["khi_performance_cpu"][0]


def test_the_facts_are_those_of_the_switch(triage):
    result, _ = triage(HW_4220)
    assert result["khi_performance_cpu"][0]["average_5_minutes_percent"] == 5
    assert result["khi_performance_memory"][0]["current_percent"] == 45
    assert {"section": "Services", "resource": "Private VLANs", "current": 1, "maximum": 5, "available": 4,
            "usage_percent": 20} in result["khi_resource_scaling"]
    # Counters since the last clear are facts, not findings.
    assert [(row["port"], row["discards"]) for row in result["port_errors_all"]["with_counts"]] == [
        ("1/11", 19), ("1/12", 995129)]
    assert result["log_messages"]["lines"] == 5
    assert "Adjacency with core-sw2" in result["log_messages"]["untrusted_device_output"]
    assert "KvLogged" not in repr(result)


def test_the_response_has_the_shape_of_the_other_systems(triage):
    result, _ = triage(HW_4220)
    assert {"target", "ok", "captured_at", "identity", "firmware_support", "sources", "missing", "coverage", "complete",
            "findings", "verdict", "vantage", "warnings"} == set(result) - {"ntp", *QUERIES}


@pytest.mark.parametrize("query, change, rule", [
    ("sys_info_power", (" UP     370", " DOWN   370"), "hardware_alarm"),
    ("sys_info_fan", ("OK  ", "FAIL"), "hardware_alarm"),
    ("temperature", ("0            39         64", "0            64         64"), "temperature_warning"),
    ("temperature", ("2            39        N/A         68", "2            68        N/A         68"), "temperature_alarm"),
    ("khi_performance_cpu", ("average utilization: 5 ", "average utilization: 90 "), "sustained_cpu_utilization_high"),
    ("khi_performance_memory", ("Current utilization: 45", "Current utilization: 90"), "memory_utilization_high"),
    ("poe_main", (": NORMAL", ": FAULT"), "poe_status_abnormal"),
    ("poe_main", (": 3 Watts", ": 100 Watts"), "poe_power_usage_high"),
])
def test_a_fault_reported_by_the_switch_is_a_finding(triage, query, change, rule):
    result, _ = triage(HW_4220, **{query: change})
    assert result["missing"] == []
    assert result["findings"] == [{"query": query, "rule": rule}] and result["verdict"] == "fault_found"


def test_values_below_the_limits_are_no_finding(triage):
    result, _ = triage(HW_4220, temperature=("0            39         64", "0            63         64"),
                       khi_performance_cpu=("average utilization: 5 ", "average utilization: 89 "),
                       khi_resource_scaling=("4              20 %", "4             100 %"),
                       poe_main=(": 3 Watts", ": 99 Watts"))
    assert result["findings"] == [] and result["verdict"] == "no_fault_in_checked_data"


@pytest.mark.parametrize("query", QUERIES)
def test_a_reply_cut_by_the_transport_does_not_look_healthy(triage, query):
    text = replies(HW_4220)[query]
    cut = fabric_engine_ssh.Result(2, text.encode(), "", "t0", "t1", complete=False)
    result, wire = triage(HW_4220, **{query: cut})
    expected = {query: "unparsed", **({"port_errors_all": "port_list_unverified"} if query == "port_state" else {})}
    assert reasons(result) == expected
    assert result["ok"] and not result["complete"] and result["verdict"] == "incomplete"
    assert wire.commands == [*VERIFIED, *COMMANDS.values()]


def test_a_port_table_cut_between_rows_is_found_by_the_port_list(triage):
    text = replies(HW_4220)["port_errors_all"]
    result, _ = triage(HW_4220, port_errors_all=text[:text.index("1/16 ")])
    assert reasons(result) == {"port_errors_all": "unparsed"} and result["verdict"] == "incomplete"
    assert result["port_errors_all"]["ports"] == 15


def test_a_damaged_row_is_named_and_the_rest_kept(triage):
    result, _ = triage(HW_5320, sys_info_fan=("1         2         LOW ", "1         ?         LOW "))
    assert reasons(result) == {"sys_info_fan": "unparsed"}
    assert len(result["sys_info_fan"]) == 1
    assert len(result["coverage"]["sys_info_fan"]["unparsed_lines_text"]) == 1


def test_a_damaged_port_list_is_named_and_does_not_verify_the_counters(triage):
    result, _ = triage(HW_4220, port_state=("1/16       up  ", "1/16       ??  "))
    assert reasons(result) == {"port_state": "unparsed", "port_errors_all": "port_list_unverified"}
    [line] = result["coverage"]["port_state"]["unparsed_lines_text"]
    assert line.startswith("1/16")


@pytest.mark.parametrize("query", QUERIES)
def test_a_refused_command_does_not_stop_the_others(triage, query):
    result, wire = triage(HW_4220, **{query: "% Invalid input detected at '^' marker.\n"})
    expected = {query: "unsupported", **({"port_errors_all": "port_list_unverified"} if query == "port_state" else {})}
    assert reasons(result) == expected and result["verdict"] == "incomplete"
    assert query not in result
    assert wire.opened == 1 and wire.commands == [*VERIFIED, *COMMANDS.values()]


def test_a_lost_session_leaves_the_rest_unread(triage):
    lost = session.SessionError("withheld transport text", code="disconnected")
    result, wire = triage(HW_4220, temperature=lost)
    unread = QUERIES[QUERIES.index("temperature"):]
    assert wire.opened == 1 and wire.commands[-1] == COMMANDS["temperature"]
    assert [item["step"] for item in result["missing"]] == list(unread)
    assert set(reasons(result).values()) == {"transport_error"}
    assert result["ok"] and result["verdict"] == "incomplete" and result["failed_step"] == "temperature"
    assert result["error_code"] and all(item["error_code"] and item["error"] for item in result["missing"])
    assert result["sys_info_fan"] and not set(unread) & set(result)
    assert "withheld" not in repr(result)


@pytest.mark.parametrize("code, state", [("disconnected", "transport_error"), ("idle_timeout", "timeout"),
                                         ("incomplete_output", "incomplete")])
@pytest.mark.parametrize("flags, before", [("boot_flags_readonly", ["security_mode_unverified"]), ("boot_flags", [])])
def test_a_session_lost_at_the_logout_is_only_a_warning(triage, public, monkeypatch, code, state, flags, before):
    whole, _ = triage(HW_4220, boot_flags=VM[flags]["text"])

    def lost(self, *_):
        raise session.SessionError("withheld transport text", code=code)

    monkeypatch.setattr(Sessions, "__exit__", lost)
    result, wire = triage(HW_4220, boot_flags=VM[flags]["text"])
    assert wire.commands == [*VERIFIED, *COMMANDS.values()]
    assert whole.get("warnings", []) == before
    assert result["warnings"] == [*before, "logout_source_" + state]
    same = (set(whole) | set(result)) - {"captured_at", "warnings"}
    assert {name: result.get(name) for name in same} == {name: whole.get(name) for name in same}
    assert result["verdict"] == "no_fault_in_checked_data" and "withheld" not in repr(result)
    # ssh_read names the same loss with the same code.
    auth = public("triage_health", queries=["version", *QUERIES])
    single = engine.ssh_read(auth, PLATFORM, "temperature", None, 0, 1000)
    assert single["ok"] and single["normalized"]["warnings"][-1] == "logout_source_" + state


@pytest.mark.parametrize("code, state", [("disconnected", "transport_error"), ("idle_timeout", "timeout"),
                                         ("incomplete_output", "incomplete")])
def test_the_strict_mode_keeps_the_warning_of_a_session_lost_at_the_logout(triage, monkeypatch, code, state):
    def lost(self, *_):
        raise session.SessionError("withheld transport text", code=code)

    monkeypatch.setattr(Sessions, "__exit__", lost)
    monkeypatch.setattr(disclosure, "mode", lambda target: disclosure.STRICT)
    strict, _ = triage(HW_4220, call=lambda auth: derived_visibility.call("device-a", engine.triage_health, auth))
    assert strict["warnings"] == ["security_mode_unverified", "logout_source_" + state]
    assert strict["verdict"] == "no_fault_in_checked_data" and "withheld" not in repr(strict)


def test_the_whole_check_has_one_time_limit(triage, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(engine, "time", type("Clock", (), {
        "__getattr__": lambda self, name: getattr(__import__("time"), name), "monotonic": lambda self: now[0]})())
    original = Sessions.run

    def slow(self, command):
        now[0] += 50
        return original(self, command)

    monkeypatch.setattr(Sessions, "run", slow)
    result, wire = triage(HW_4220)
    assert len(wire.commands) - 1 == 6  # 295 seconds; `enable` takes no time here
    assert [item["step"] for item in result["missing"]] == list(QUERIES[2:])
    assert set(reasons(result).values()) == {"timeout"}
    assert engine._SSH_READ_DEADLINE.get() is None


def test_a_failed_connection_is_a_failed_identity_read(public, monkeypatch):
    auth = public("triage_health", queries=["version", *QUERIES])

    def refused(*args, **options):
        raise session.SessionError("withheld transport text", code="timeout")

    monkeypatch.setattr(fabric_engine_ssh, "open_session", refused)
    result = engine.triage_health(auth)
    assert result["ok"] is False and result["failed_step"] == "version" and result["error_code"] == "timeout"
    assert result["verdict"] == "incomplete" and reasons(result) == {"version": "timeout"}


def test_another_product_is_not_checked(triage):
    result, wire = triage(HW_4220, version="SysDescr : 5520 Switch Engine (33.7.1.0)\n")
    assert result["ok"] is False and reasons(result) == {"version": "unparsed"} and result["verdict"] == "incomplete"
    assert wire.commands == [fabric_engine.SYS_INFO]


def test_an_account_of_another_role_reads_nothing_more(public, monkeypatch):
    auth = public("triage_health", queries=["version", *QUERIES])
    wire = Sessions(output={CATALOG.QUERIES[query].command: text for query, text in replies(HW_4220).items()})
    wire.output["show cli username observer"] = VM["account_admin"]["text"].replace("administrator", "observer")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.triage_health(auth)
    assert wire.commands == VERIFIED
    assert reasons(result) == dict.fromkeys(("account", *QUERIES), "permission_denied")
    assert result["identity"]["model"] == "4220-12P-4X" and result["verdict"] == "incomplete"


# The first is the recorded reply to a read-only account.
UNVERIFIED = {"refused": VM["boot_flags_readonly"]["text"],
              "cut": fabric_engine_ssh.Result(2, VM["boot_flags"]["text"].encode(), "", "t0", "t1", complete=False)}


@pytest.mark.parametrize("reply", UNVERIFIED)
@pytest.mark.parametrize("node", [HW_4220, HW_5320, NODE_A, NODE_B])
def test_an_unverified_security_mode_is_named_and_does_not_change_the_verdict(triage, node, reply):
    result, wire = triage(node, boot_flags=UNVERIFIED[reply])
    verified, _ = triage(node, boot_flags=VM["boot_flags"]["text"])  # recorded with an administrator account
    assert result["warnings"] == ["security_mode_unverified"] and "warnings" not in verified
    assert result["vantage"]["does_not_see"].endswith(verified["vantage"]["does_not_see"])
    assert "security mode" in result["vantage"]["does_not_see"]
    assert "security mode" not in verified["vantage"]["does_not_see"]
    same = set(verified) - {"captured_at", "vantage"}
    assert {name: result[name] for name in same} == {name: verified[name] for name in same}
    assert result["missing"] == [] and result["complete"] and result["verdict"] == "no_fault_in_checked_data"
    assert set(QUERIES) - {"port_state"} <= set(result) and wire.commands == [*VERIFIED, *COMMANDS.values()]


def test_a_proven_enhanced_security_mode_is_refused(triage):
    result, wire = triage(HW_4220, boot_flags="flags enhancedsecure-mode jitc\n")
    assert reasons(result) == dict.fromkeys(("account", *QUERIES), "unsupported") and result["verdict"] == "incomplete"
    assert wire.commands == VERIFIED and "warnings" not in result


def test_a_query_outside_the_policy_is_not_sent(triage):
    enabled = [query for query in QUERIES if query != "log_messages"]
    result, wire = triage(HW_4220, queries=("version", *enabled))
    assert reasons(result) == {"log_messages": "permission_denied"} and result["verdict"] == "incomplete"
    assert wire.commands == [*VERIFIED, *(COMMANDS[query] for query in enabled)]


def test_the_strict_mode_keeps_the_diagnosis_and_hides_the_log(triage, monkeypatch):
    fan = {"sys_info_fan": ("OK  ", "FAIL")}
    standard, _ = triage(HW_4220, **fan)
    monkeypatch.setattr(disclosure, "mode", lambda target: disclosure.STRICT)
    strict, _ = triage(HW_4220, call=lambda auth: derived_visibility.call("device-a", engine.triage_health, auth), **fan)
    assert strict["warnings"] == ["security_mode_unverified"]
    same = set(standard) - {"captured_at", "log_messages"}
    assert {name: strict[name] for name in same} == {name: standard[name] for name in same}
    assert strict["log_messages"]["lines"] == standard["log_messages"]["lines"]
    assert "core-sw2" not in repr(strict)


def test_the_progress_reaches_the_planned_number_of_reads(triage):
    seen = []
    token = engine.progress.bind(lambda done, total, message: seen.append((done, total)))
    try:
        triage(HW_4220)
    finally:
        engine.progress.unbind(token)
    assert seen == [(number, 12) for number in range(13)]


def test_an_unfinished_reply_does_not_confirm_a_switch_without_poe(triage):
    text = TRIAGE[HW_5320]["poe_main"]["text"]
    cut = fabric_engine_ssh.Result(2, text.encode(), "", "t0", "t1", complete=False)
    result, _ = triage(HW_5320, poe_main=cut)
    assert reasons(result) == {"poe_main": "unparsed"} and result["verdict"] == "incomplete"
    assert "poe_main" not in result


def test_a_session_reads_queries_with_parameters(public, monkeypatch):
    """The interface for the next diagnostic."""
    steps = plugin_host.xt_layer("read.triage_run_fabric_engine")
    auth = public("triage_health", queries=["version", "port_errors", "poe_port"])
    port = {"interface": "1/1"}
    command = CATALOG.QUERIES["port_errors"].command.format(**port)
    wire = Sessions(output={command: VM["port_errors"]["text"], fabric_engine.BOOT_FLAGS: VM["boot_flags"]["text"],
                            CATALOG.QUERIES["poe_port"].command: TRIAGE[HW_4220]["poe_port"]["text"]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    read = steps.session_reads(engine, auth, "triage_port", [
        ("port_errors", port), ("port_l1", port), ("poe_port", {})])
    assert wire.opened == 1 and wire.commands == [*VERIFIED, command, CATALOG.QUERIES["poe_port"].command]
    assert read("version")["identity"]["model"] and read("account")["ok"]
    assert read("port_errors")["status"] == "ok" and read("port_errors")["rows"][0]["port"] == "1/1"
    assert read("poe_port")["read_state"] == "ok"
    assert read("port_l1") == {"ok": False, "reason": "permission_denied"}
