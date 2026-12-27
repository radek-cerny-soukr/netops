"""The number of logins of the Helper tools on Ruckus Unleashed, and what ends or refuses the shared login.

The product code runs whole, down to `ssh` on a real terminal; the client itself is a script that prints the prompts,
the echo and the refusal of a second privileged user as measured on an R610 on Ruckus Unleashed 200.15.6.212.27.
"""

from dataclasses import replace
import json
import time
from threading import Event

import pytest

from conftest import _calls, _write_client
from history_support import exos, history, structured  # noqa: F401
from netops_core import security_modes
from netops_core.plugins.ru.read import table_read_ruckus
from netops_core.transport_read import PlannedCommands, PlannedCostExceeded
from netops_helper import disclosure, engine
from netops_helper.auth import EgressPolicy, PolicyScopeError
from netops_helper.overview.runner import Budget
from netops_helper.sources import session_scope, source
from test_network_overview_linux import h5  # noqa: F401
from test_network_overview_ruckus import FIXTURES, device as overview_target
from test_wireless_mesh_ruckus import QUERIES as HEALTH, capture
from test_wireless_path_ruckus import (
    AP_MAC, CLIENT_MAC, HOME_AP, HOME_CLIENT, TRIAGE_QUERIES, WIRELESS_PATH, _clean_state, ruckus_target,  # noqa: F401
    triage_answers,
)

HEALTH_QUERIES = tuple(HEALTH)[:-1]
OVERVIEW_COMMANDS = ["show sysinfo", "show ethinfo", "show ap all"]
WIFI_COMMANDS = ["show sysinfo", "show current-active-clients mac " + CLIENT_MAC, "show ap mac " + AP_MAC,
                 "show wlan all", "show performance station mac " + CLIENT_MAC,
                 "show performance ap-radio2-4 mac " + AP_MAC, "show ethinfo"]
BUSY = "A privileged user is already logged in. Please try again later or use {force} option to login."
BUSY_ERROR = ("Another user is logged in to the privileged CLI of the access point, which admits one such user at a "
              "time; end that session or repeat the read later")

CLIENT = '''#!/usr/bin/env python3
import json, os, signal, sys, tty
from pathlib import Path

base = Path(@BASE@)
plan = json.loads((base / "plan.json").read_text())


def note(text):
    with open(base / "log.txt", "a") as log:
        log.write(text + "\\n")


def hung_up(*_):
    note("closed")
    os._exit(0)


def out(text):
    sys.stdout.write(text)
    sys.stdout.flush()


signal.signal(signal.SIGHUP, hung_up)
tty.setraw(0)
note("login")
out("Please login: ")
sys.stdin.readline()
out("\\r\\nPassword: ")
sys.stdin.readline()
out("\\r\\nWelcome to the Ruckus Unleashed Network Command Line Interface\\r\\nruckus> ")
while True:
    line = sys.stdin.readline()
    if not line:
        hung_up()
    line = line.rstrip("\\n")
    if line == "enable":
        out("enable\\r\\n" + (plan["busy"] + "\\r\\nruckus> " if plan["busy"] else "ruckus# "))
        continue
    note(line)
    fault = plan["faults"].get(line)
    if fault == "drop":
        note("closed")
        sys.exit(0)
    out(("show something else" if fault == "echo" else line) + "\\r\\n"
        + plan["answers"][line].replace("\\n", "\\r\\n") + "\\r\\nruckus# ")
'''


@pytest.fixture
def unit(wire, tmp_path, monkeypatch):
    """Install the client; answers `plan` (to change it before a call) and the lines the device saw."""
    base = tmp_path / "unleashed"
    base.mkdir()
    _write_client(wire["binaries"], "ssh", CLIENT.replace("@BASE@", repr(str(base))))
    monkeypatch.setattr(engine, "_lane_directory", lambda: tmp_path / "lanes")
    engine._HOST_KEY_LINE_CACHE.clear()

    def prepare(answers, *, busy="", faults=None):
        bodies = {}
        for command, answer in answers.items():
            head, _, rest = answer.lstrip("\n").partition("\n")
            bodies[command] = rest if head.strip() == command else answer
        (base / "plan.json").write_text(json.dumps({"answers": bodies, "busy": busy, "faults": faults or {}}))

    def seen():
        log = base / "log.txt"
        return log.read_text().splitlines() if log.exists() else []

    yield prepare, seen
    engine._HOST_KEY_LINE_CACHE.clear()


def health_answers():
    return {HEALTH[query]: capture(HEALTH[query]) for query in HEALTH_QUERIES}


def overview_answers():
    return {command: (FIXTURES / "ruckus_wireless_path" / ("ruckus-" + command.replace(" ", "_") + ".out")).read_text()
            for command in OVERVIEW_COMMANDS}


def one_login(commands):
    return ["login", *commands, "closed"]


def test_triage_health_logs_in_once(unit, wire):
    prepare, seen = unit
    prepare(health_answers())
    result = engine.triage_health(ruckus_target(*HEALTH_QUERIES))
    assert result["checked"] == list(HEALTH_QUERIES) and result["missing"] == []
    assert seen() == one_login([HEALTH[query] for query in HEALTH_QUERIES])
    # The host key was read and compared with the pin once, before the login.
    assert len(_calls(wire)) == 1


def test_wifi_triage_logs_in_once(unit):
    prepare, seen = unit
    prepare(triage_answers())
    result = engine.triage_wifi(ruckus_target(*TRIAGE_QUERIES), mac=CLIENT_MAC)
    assert result["chain"]["association"]["status"] == "associated"
    assert set(result["checked"]) >= {"system_info", "client_detail", "access_point", "wlans"}
    sent = seen()
    assert sent == one_login(sent[1:-1])
    # No command is repeated and the slow configuration listing is not read.
    assert len(set(sent)) == len(sent) and set(sent[1:-1]) <= set(WIFI_COMMANDS)


def test_network_overview_logs_in_once(unit, h5):
    prepare, seen = unit
    prepare(overview_answers())
    row, = h5(overview_target())
    assert row["model"] == "r610" and [read["status"] for read in row["reads"]] == ["ok"] * 3
    assert seen() == one_login(OVERVIEW_COMMANDS)


def test_the_next_call_logs_in_again(unit):
    prepare, seen = unit
    prepare(health_answers())
    target = ruckus_target(*HEALTH_QUERIES)
    for _ in range(2):
        assert engine.ssh_read(target, "ruckus_unleashed", "ethernet_info", {}, 0, 16_000)["ok"]
    assert seen().count("login") == seen().count("closed") == 2


@pytest.mark.parametrize("fault, code", [("drop", "disconnected"), ("echo", "transport_failure")])
def test_a_lost_login_is_not_opened_again(unit, fault, code):
    """After a dropped connection or an answer of another command nothing more is sent, and the reads are missing."""
    prepare, seen = unit
    prepare(health_answers(), faults={"show ethinfo": fault})
    result = engine.triage_health(ruckus_target(*HEALTH_QUERIES))
    assert seen() == one_login(["show sysinfo", "show ap all", "show ethinfo"])
    assert result["checked"] == ["system_info", "access_points"] and result["verdict"] == "incomplete"
    assert [(item["step"], item["reason"], item.get("error_code")) for item in result["missing"]] == [
        (step, "transport_error", code) for step in ("ethernet_info", "events_activities", "mesh_topology")]
    assert result["chain"]["ethernet"]["ports"] is None


def test_an_answer_that_mentions_the_prompt_is_read_to_its_end(unit):
    prepare, _ = unit
    text = "Port 0:\n  Comment= ruckus# is the prompt\n  Interface= eth0"
    prepare({"show ethinfo": text})
    with engine._RUCKUS.operation(target := ruckus_target("ethernet_info")):
        assert engine._pty_read(target, "ruckus_unleashed", "show ethinfo") == (None, text)


def test_a_second_privileged_user_is_reported_at_once(unit, h5):
    prepare, seen = unit
    started = time.monotonic()
    prepare(health_answers(), busy=BUSY)
    health = engine.triage_health(ruckus_target(*HEALTH_QUERIES))
    assert health["ok"] is False and health["verdict"] == "incomplete"
    assert [item for item in health["missing"] if "error" in item] == [
        {"step": query, "reason": "transport_error", "error_code": "privileged_user_active", "error": BUSY_ERROR}
        for query in HEALTH_QUERIES]
    assert seen() == ["login", "closed"]

    wifi = engine.triage_wifi(ruckus_target(*TRIAGE_QUERIES), mac=CLIENT_MAC)
    assert (wifi["ok"], wifi["error_code"], wifi["failed_step"], wifi["error"]) == (
        False, "privileged_user_active", "system_info", BUSY_ERROR)

    read = engine.ssh_read(ruckus_target("ethernet_info"), "ruckus_unleashed", "ethernet_info", {}, 0, 16_000)
    assert read["ok"] is False and read["error"].endswith(BUSY_ERROR)

    row, = h5(overview_target())
    # Every read of the overview names the cause, not a missing right of the account or an unverified product.
    assert [(read["id"], read["status"]) for read in row["reads"]] == [
        ("system_info", "failed"), ("ethernet_info", "not_run"), ("access_points", "not_run")]
    assert {item["reason"] for item in row["missing"] if "read_id" in item} == {"privileged_user_active"}
    assert (row["status"], row["reachability"]) == ("partial", "reachable")
    assert seen().count("login") == seen().count("closed") == 4
    # Four calls, each of which waited 30 seconds for the prompt before.
    assert time.monotonic() - started < 20


def test_the_strict_overview_keeps_the_reason_of_a_second_privileged_user(unit, h5, monkeypatch):
    prepare, _ = unit
    prepare({}, busy=BUSY)
    monkeypatch.setattr(disclosure, "DEFAULT", disclosure.Input({"schema": security_modes.SCHEMA}))
    row, = h5(overview_target())
    assert "strict_coverage" in row
    assert {item["reason"] for item in row["missing"] if "read_id" in item} == {"privileged_user_active"}


def test_a_history_capture_with_a_second_privileged_user_stays_pending(unit, history):
    """The unit was not measured, so it is offered again like after a timeout, only without the wait."""
    prepare, seen = unit
    device = exos("controller", 10)
    device["platform"] = device["helper"]["ssh_platform"] = "ruckus_unleashed"
    device["helper"].update(account_role="admin-bounded", role_boundary="catalogue", device_types=[],
                            enabled_queries=["system_info", "clients"])
    device["legacy_ssh"] = "rsa-sha1"
    history.configure(device)
    prepare({}, busy=BUSY)
    started = time.monotonic()
    result = structured(history.call("history_capture", {"targets": ["controller"], "kinds": ["wifi_clients"]}))
    measured, = result["devices"][0]["units"]
    assert (measured["status"], measured["reason"]) == ("failed", "timeout")
    assert result["pending"] == [{"target": "controller", "kind": "wifi_clients", "reason": "timeout"}]
    assert result["status"] == "partial"
    assert seen() == ["login", "closed"] and time.monotonic() - started < 20


LOCATE_COMMANDS = ["show current-active-clients all", "show ap all"]


def locate_answers():
    return {command: (WIRELESS_PATH / ("ruckus-" + command.replace(" ", "_").replace("-", "_") + ".out")).read_text()
            for command in LOCATE_COMMANDS}


def test_locate_endpoint_logs_in_once_and_audits_both_reads(unit, monkeypatch):
    prepare, seen = unit
    prepare(locate_answers())
    audited = []
    monkeypatch.setattr(engine, "record", lambda event, **fields: audited.append(
        (event, fields["status"], fields.get("query"))))
    result = engine._locate_endpoint_run([ruckus_target("clients", "access_points")], HOME_CLIENT)
    assert result["wireless"]["ap"]["mac"] == HOME_AP and result["reads"] == 2
    assert seen() == one_login(LOCATE_COMMANDS)
    assert [entry for entry in audited if entry[0] == "ruckus_read"] == [
        ("ruckus_read", status, query) for query in ("clients", "access_points") for status in ("started", "ok")]


def test_locate_endpoint_names_a_second_privileged_user(unit):
    prepare, seen = unit
    prepare(locate_answers(), busy=BUSY)
    result = engine._locate_endpoint_run([ruckus_target("clients", "access_points")], HOME_CLIENT)
    assert result["verdict"] == "incomplete" and result["wireless"]["status"] == "not_verified"
    assert [item["reason"] for item in result["missing"] if item["table"] == "clients"] == ["privileged_user_active"]
    assert seen() == ["login", "closed"]


def test_a_configuration_read_names_a_second_privileged_user(unit):
    prepare, seen = unit
    prepare({}, busy=BUSY)
    target = ruckus_target("config_settings", "system_info", inventory={"config_access": ("read",)})
    target = replace(target, egress=EgressPolicy(addresses=(target.host,), tcp_ports=(target.port,)))
    result = engine.config_read(target, "ruckus_unleashed", "all", True)
    assert (result["ok"], result["complete"], result["error_code"], result["error"]) == (
        False, False, "privileged_user_active", BUSY_ERROR)
    assert seen() == ["login", "closed"]


def test_the_session_counter_the_command_charge_and_the_cancellation_hold(unit):
    prepare, seen = unit
    prepare(health_answers())
    target = ruckus_target(*HEALTH_QUERIES)
    cancelled = Event()
    budget, counter = Budget(time.monotonic() + 30, cancelled), PlannedCommands(2)
    for variable, value in ((engine._OVERVIEW_BUDGET, budget), (engine._PLANNED_COMMANDS, counter),
                            (engine._PLANNED_SOURCES, ((), []))):
        variable.set(value)
    try:
        with engine._RUCKUS.operation(target):
            read = lambda command: engine._pty_read(target, "ruckus_unleashed", command)  # noqa: E731
            read("show sysinfo")
            read("show ethinfo")
            with pytest.raises(PlannedCostExceeded):
                read("show ap all")
            assert (budget.sessions, counter.sent) == (1, 2)
            counter.limit = 5
            # A refused charge sent nothing, so the login stays usable; a cancelled call sends nothing more.
            read("show ap all")
            cancelled.set()
            with pytest.raises(TimeoutError):
                read("show mesh topology")
        assert budget.sessions == 1
    finally:
        for variable in (engine._OVERVIEW_BUDGET, engine._PLANNED_COMMANDS, engine._PLANNED_SOURCES):
            variable.set(None)
    assert seen() == one_login(["show sysinfo", "show ethinfo", "show ap all"])


def test_the_connection_lane_is_held_by_the_login_and_released_with_it(unit):
    prepare, _ = unit
    prepare(health_answers())
    target = ruckus_target(*HEALTH_QUERIES)
    lane = engine._lane_for(target.host, target.port).lock
    with engine._RUCKUS.operation(target):
        assert not lane.locked()
        engine._pty_read(target, "ruckus_unleashed", "show ethinfo")
        assert lane.locked()
    assert not lane.locked()


def test_the_planned_identity_is_evidence_only_after_the_unit_answered_it(unit):
    prepare, seen = unit
    target = ruckus_target("system_info", "clients")
    identity = session_scope(source("ruckus_unleashed", "system_info"))

    def planned(*allowed):
        used = []
        token = engine._PLANNED_SOURCES.set((list(allowed), used))
        try:
            table_read_ruckus.planned_identity(engine, target, "ruckus_unleashed", "system_info")
        except (PolicyScopeError, TimeoutError) as refusal:
            return used, type(refusal)
        finally:
            engine._PLANNED_SOURCES.reset(token)
        return used, None

    prepare(health_answers())
    assert planned() == ([], PolicyScopeError) and seen() == []
    prepare(health_answers(), busy=BUSY)
    assert planned(identity) == ([], TimeoutError) and seen() == ["login", "closed"]
    prepare(health_answers())
    assert planned(identity) == ([identity], None)
