"""ZoneFlex NTP, Telnet and HTTP: the whole Admin path over the fake ssh client of test_zoneflex_admin.

The answers are the measured frames of fixtures/ruckus_zoneflex/families.json; a state or fault derived from them is
named in the test.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from netops_admin import config, enrollment, execute, family_ruckus, gate, plugin_host, profiles
from netops_admin.errors import Rejected
from netops_core.plugins.ru.adapter import zoneflex_compensation as compensation
from netops_core.plugins.ru.adapter import zoneflex_execution as execution
from netops_core.plugins.ru.plan import zoneflex_admin as profile
from netops_core.session import SessionError
from test_admin_gate import accept
from test_fabric_engine_mcp_workflows import admin  # noqa: F401 (fixture)
from test_zoneflex_admin import confirmed_change, enrolled, request, zoneflex  # noqa: F401 (fixture)
from test_zoneflex_families import CASES, captures, lab  # noqa: F401 (fixtures)

ACCESS = "management-access"
BOTH = {"telnet": "disable", "http": "disable"}
NEW_PROFILES = ("ruckus-zoneflex-ntp.json", "ruckus-zoneflex-management-access.json")
# (system, exact version, main version, network manager) of every Linux system that Admin knows
LINUX_HOSTS = (("ubuntu", "26.04.1", "26.04", "netplan"), ("debian", "13.8", "13", "networkd"),
               ("raspberry-pi-os", "13.7", "13", "networkmanager"), ("proxmox-ve", "9.3.1", "9", "ifupdown2"),
               ("fedora", "45", "45", "networkmanager"))


@pytest.fixture
def paused(lab):  # noqa: F811
    """The lab with every wait after a write recorded as (seconds, commands sent before the wait)."""
    runtime, ap = lab
    pauses = []
    runtime.sleep = lambda seconds: pauses.append((seconds, len(ap.commands())))
    return runtime, ap, pauses


@pytest.fixture
def settling(monkeypatch):
    """The waits between two reads of a setting that settles."""
    waits = []
    executor = compensation.Executor
    monkeypatch.setattr(compensation, "Executor", lambda *args, **kwargs: executor(*args, **kwargs, wait=waits.append))
    return waits


def set_reply(ap, command, frame):
    ap.update(replies={**ap.state["replies"], command: frame})


def ask(changes, table=ACCESS, key=None, **kwargs):
    return request(table=table, key=key or table, changes=changes, **kwargs)


def apply(runtime, submission):
    preview = execute.preview(runtime, "ap", submission)
    assert preview["result"] == "ready", preview
    return lambda: execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])


def undo(runtime, record):
    preview = execute.preview_undo(runtime, record["change_id"], "restore", issue=True)
    assert preview["result"] == "ready", preview
    return lambda: execute.undo(runtime, record["change_id"], "restore", expected_plan_sha256=preview["plan_sha256"])


def states(ap, captures):  # noqa: F811
    """(telnet, http) as the AP holds them now."""
    replies = ap.state["replies"]
    return tuple(next(value for value in ("enable", "disable")
                      if replies["get " + name] == captures["writes"]["set %s %s" % (name, value)]["get " + name])
                 for name in ("telnet", "http"))


def assert_paused_after_every_http_write(ap, pauses):
    sent = [number for number, command in enumerate(ap.commands(), 1) if command.startswith("set http ")]
    assert pauses == [(5, number) for number in sent]


def refused(captures, name, command):  # noqa: F811
    return command + "\n" + captures["management_refused"][name]


# -- NTP -----------------------------------------------------------------------------------------------------------
def test_a_failed_ntp_confirmation_returns_the_address_on_both_servers(lab, captures):  # noqa: F811
    runtime, ap = lab
    run = apply(runtime, ask({"server": "192.0.2.20"}, "ntp"))
    # derived fault: the new session still shows the address before
    ap.fault("get ntp", 4, "stale", captures["before"]["get ntp"])
    result = run()
    assert (result["result"], result["reason_codes"]) == ("reverted", [compensation.VERIFY_FAILED])
    assert ap.writes() == ["set ntp server 192.0.2.20", "set ntp server 192.0.2.10"]
    assert ap.state["replies"] == captures["before"]


@pytest.mark.parametrize(("old", "new"), [
    ("NTP Server : 192.0.2.10", "NTP Server : ntp.example"),
    ("Backup NTP Server : 192.0.2.10", "Backup NTP Server : 192.0.2.11"),
    ("NTP Server : 192.0.2.10", "NTP Server : 0.0.0.0"),
], ids=["name", "backup-differs", "unset"])
def test_an_ntp_state_without_an_exact_return_is_refused(lab, captures, old, new):  # noqa: F811
    runtime, ap = lab
    set_reply(ap, "get ntp", captures["before"]["get ntp"].replace(old, new))
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", ask({"server": "192.0.2.20"}, "ntp"))
    assert caught.value.reason_codes == [profile.REASON_INVERSE]
    assert ap.writes() == []


@pytest.mark.parametrize("label", ["Active NTP Server", "Backup NTP Server", "NTP Sync Interval", "NTP enabled"])
@pytest.mark.parametrize("times", [0, 2])
def test_a_missing_or_repeated_ntp_line_is_a_read_error(lab, captures, label, times):  # noqa: F811
    runtime, ap = lab
    lines = captures["before"]["get ntp"].split("\n")
    line = next(line for line in lines if line.startswith(label))
    set_reply(ap, "get ntp", "\n".join(item for part in lines for item in ([part] * times if part == line else [part])))
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", ask({"server": "192.0.2.20"}, "ntp"))
    assert caught.value.reason_codes == [execution.READ_UNAVAILABLE]
    assert ap.writes() == []


def test_ntp_reads_other_spacing_and_ignores_only_the_clock():
    text = ("Device GMT time:x\nActive NTP Server:192.0.2.10\nBackup NTP Server  :  192.0.2.10\n"
            "NTP Sync Interval : 5 minutes\nNTP enabled : no\n")
    setting = profile.SETTINGS["ntp-server"]
    assert setting.parse(text) == "192.0.2.10"
    assert setting.parse(text + "NTP key : example\n") is None


# -- requests ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("table", "changes"), [
    ("ntp", {"server": "192.0.2.10"}), (ACCESS, {"telnet": "disable"}), (ACCESS, BOTH),
])
def test_values_the_ap_already_has_are_no_change(lab, captures, table, changes):  # noqa: F811
    runtime, ap = lab
    for name in ("telnet", "http"):
        set_reply(ap, "get " + name, captures["writes"]["set %s disable" % name]["get " + name])
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", ask(changes, table))
    assert caught.value.reason_codes == [profile.REASON_NO_CHANGE]
    assert ap.writes() == []


@pytest.mark.parametrize(("off", "on"), [("telnet", "http"), ("http", "telnet")])
def test_a_service_that_is_already_off_gets_no_step_and_no_return(lab, captures, off, on):  # noqa: F811
    runtime, ap = lab
    set_reply(ap, "get " + off, captures["writes"]["set %s disable" % off]["get " + off])
    record = apply(runtime, ask(BOTH))()
    assert record["result"] == "confirmed"
    assert undo(runtime, record)()["result"] == "confirmed"
    assert ap.writes() == ["set %s disable" % on, "set %s enable" % on]


@pytest.mark.parametrize(("table", "key", "changes"), [
    ("https", "https", {"https": "disable"}),
    (ACCESS, ACCESS, {"https": "disable"}),
    (ACCESS, ACCESS, {"http": "disable", "https": "disable"}),
])
def test_https_is_never_changed(lab, table, key, changes):  # noqa: F811
    runtime, ap = lab
    start = len(ap.commands())
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request(table=table, key=key, changes=changes))
    assert caught.value.reason_codes == [profile.REASON_FORBIDDEN]
    assert ap.commands(start) == [] and not profile.writable("set https disable")


@pytest.mark.parametrize(("table", "changes"), [("ntp", {"server": "192.0.2.20"}), (ACCESS, BOTH)])
def test_a_measured_family_is_tested_and_passes_the_default_gate(lab, table, changes):  # noqa: F811
    runtime, ap = lab
    with gate.use(gate.Input(document={})):
        preview = execute.preview(runtime, "ap", ask(changes, table))
    assert preview["result"] == "ready" and preview["gate_basis"] == "tested"
    assert preview["firmware_support"]["status"] == "tested"
    assert ap.writes() == []


@pytest.mark.parametrize(("changes", "table", "basis"), [
    ({"device-name": "ap-new"}, "device-name", "tested"), ({"server": "192.0.2.20"}, "ntp", "tested")])
def test_the_preview_shows_why_the_gate_allowed_the_change_and_the_real_model(lab, changes, table, basis):  # noqa: F811
    runtime, _ap = lab
    with gate.use(accept("104.0.0.0.1347", ["ap"], platform="ruckus_zoneflex")):
        preview = execute.preview(runtime, "ap", ask(changes, table))
    assert preview["result"] == "ready", preview
    assert preview["security_modes"] == {"admin_gate": "enforce", "gate_basis": basis, "disclosure": "strict"}
    assert preview["gate_basis"] == basis
    assert preview["firmware_support"]["model"] == preview["identity"]["model"] == "7055"


def test_the_profile_files_accept_the_values_of_a_request():
    for table, values in (("ntp", ("192.0.2.20", "0.0.0.0", "0.0.0.1", "ntp.example", "192.0.2.256")),
                          (ACCESS, ("disable", "enable", "disabled"))):
        shipped = profiles.load_profiles()["ruckus_zoneflex", table]
        settings = profile.FAMILIES[table].settings
        assert set(shipped.attributes) == {setting.attribute for setting in settings}
        for setting in settings:
            pattern = json.loads((profiles._role_directory() / ("ruckus-zoneflex-%s.json" % table)).read_text())[
                "attributes"][setting.attribute]["pattern"]
            for value in values:
                assert (re.search(pattern, value) is not None) is setting.requestable(value), value


# -- refusals of the AP --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("table", "changes", "name", "command"), [
    ("ntp", {"server": "192.0.2.20"}, "ntp", "set ntp server 192.0.2.20"),
    (ACCESS, {"telnet": "disable"}, "telnet", "set telnet disable"),
    (ACCESS, {"http": "disable"}, "http", "set http disable"),
])
def test_a_write_the_ap_refuses_is_proved_unchanged(paused, captures, settling, table, changes, name,  # noqa: F811
                                                    command):
    runtime, ap, pauses = paused
    run = apply(runtime, ask(changes, table))
    ap.fault(command, 1, "error", refused(captures, name, command))
    result = run()
    assert (result["result"], result["reason_codes"]) == ("reverted", [compensation.WRITE_REFUSED])
    assert ap.writes() == [command] and ap.state["replies"] == captures["before"]
    assert_paused_after_every_http_write(ap, pauses)


def test_a_refused_return_is_an_incident(lab, captures):  # noqa: F811
    runtime, ap = lab
    run = apply(runtime, ask({"telnet": "disable"}))
    ap.fault("get telnet", 4, "stale", captures["before"]["get telnet"])
    ap.fault("set telnet enable", 1, "error", refused(captures, "telnet", "set telnet enable"))
    result = run()
    assert result["result"] == "unknown" and result["device_blocked"] is True
    assert result["reason_codes"] == [compensation.INVERSE_REFUSED] == ["zoneflex_inverse_refused"]
    assert result["zoneflex_transaction"]["phase"] == compensation.INCIDENT


# -- the undo through the operator command -------------------------------------------------------------------------
@pytest.mark.parametrize(("changes", "forward", "back"), [
    ({"telnet": "disable"}, ["set telnet disable"], ["set telnet enable"]),
    ({"http": "disable"}, ["set http disable"], ["set http enable"]),
    (BOTH, ["set telnet disable", "set http disable"], ["set http enable", "set telnet enable"]),
], ids=["telnet", "http", "both"])
def test_operator_change_and_undo(paused, captures, tmp_path, monkeypatch, capsys, changes, forward, back):  # noqa: F811
    from netops_admin import cli

    runtime, ap, pauses = paused
    monkeypatch.setattr(cli, "build_runtime", lambda *_args, **_kwargs: runtime)
    monkeypatch.setattr(gate, "environment_input", lambda: gate._FALLBACK["input"])
    source = tmp_path / "request.json"
    source.write_text(json.dumps({"table": ACCESS, "op": "update", "key": ACCESS, "changes": changes,
                                  "reason": "close clear-text access", "user_request": "close clear-text access",
                                  "request_id": "zf-access-0001"}))

    def run(command, *args):
        code = cli.main([command, "--config", str(tmp_path / "admin.json"), *args], require_export=False)
        result = json.loads(capsys.readouterr().out)
        assert code == 0, result
        return result

    target = ("--device", "ap", "--request", str(source))
    preview = run("preview", *target)
    assert (preview["commands"], preview["inverse"]) == (forward, back)
    record = run("apply", *target, "--expect-plan-sha256", preview["plan_sha256"])
    assert record["result"] == "confirmed"
    change = ("--change-id", record["change_id"], "--reason", "restore")
    preview = run("undo", *change, "--preview")
    assert (preview["commands"], preview["inverse"]) == (back, forward)
    assert run("undo", *change, "--expect-plan-sha256", preview["plan_sha256"])["result"] == "confirmed"
    assert ap.writes() == forward + back and ap.state["replies"] == captures["before"]
    assert_paused_after_every_http_write(ap, pauses)


# -- the wait after set http ---------------------------------------------------------------------------------------
def test_a_lost_http_answer_waits_before_the_state_is_read(paused, captures, settling):  # noqa: F811
    runtime, ap, pauses = paused
    run = apply(runtime, ask({"http": "disable"}))
    ap.fault("set http disable", 1, "drop")  # the AP applied it
    result = run()
    assert (result["result"], result["reason_codes"]) == ("reverted", [compensation.WRITE_UNANSWERED])
    assert ap.writes() == ["set http disable", "set http enable"]
    assert ap.state["replies"] == captures["before"]
    assert_paused_after_every_http_write(ap, pauses)


def test_a_session_lost_with_the_write_unproved_also_waits(paused, captures, settling):  # noqa: F811
    runtime, ap, pauses = paused
    run = apply(runtime, ask({"http": "disable"}))
    ap.fault("set http disable", 1, "drop_before")  # disconnected, not applied: Admin cannot tell the two apart
    assert run()["result"] == "reverted"
    # the old value is no proof while a sent write may still take effect: the inverse writes the value it shows
    assert ap.writes() == ["set http disable", "set http enable"]
    assert_paused_after_every_http_write(ap, pauses)


def test_a_lost_answer_of_the_inverse_waits_and_recover_proves_the_return(paused, captures, settling):  # noqa: F811
    runtime, ap, pauses = paused
    run = apply(runtime, ask({"http": "disable"}))
    for nth in range(4, 8):  # the new session never shows the new value
        ap.fault("get http", nth, "stale", captures["before"]["get http"])
    ap.fault("set http enable", 1, "drop")
    result = run()
    assert result["status"] == "running" and result["reason_codes"] == [compensation.RECOVERY_REQUIRED]
    (settled,) = execute.recover(runtime, "ap")
    assert settled["result"] == "reverted" and ap.state["replies"] == captures["before"]
    assert ap.writes() == ["set http disable", "set http enable"]
    assert_paused_after_every_http_write(ap, pauses)


def test_a_lost_answer_of_the_undo_waits_and_turns_http_off_again(paused, captures, settling):  # noqa: F811
    runtime, ap, pauses = paused
    run = undo(runtime, apply(runtime, ask({"http": "disable"}))())
    ap.fault("set http enable", 1, "drop")
    assert run()["result"] == "reverted"
    assert ap.writes() == ["set http disable", "set http enable", "set http disable"]
    assert states(ap, captures) == ("enable", "disable")
    assert_paused_after_every_http_write(ap, pauses)


@pytest.fixture
def unsent(monkeypatch):
    """unsent(command): Core refuses the first attempt of the command before it is sent, as `busy`."""
    from netops_core.plugins.ru.identity.ruckus_zoneflex_ssh import ZoneFlexSession

    pending, write = [], ZoneFlexSession.write

    def held(self, command, allowed):
        if command not in pending:
            return write(self, command, allowed)
        pending.remove(command)
        with self._operation:  # another command of the session is in progress
            return write(self, command, allowed)

    monkeypatch.setattr(ZoneFlexSession, "write", held)
    return pending.append


def journal(record):
    return [step["state"] for step in record["zoneflex_transaction"]["steps"]]


def test_an_unsent_http_write_returns_only_telnet(paused, captures, settling, unsent):  # noqa: F811
    runtime, ap, pauses = paused
    run = apply(runtime, ask(BOTH))
    unsent("set http disable")
    result = run()
    assert (result["result"], result["reason_codes"]) == ("reverted", [compensation.WRITE_UNANSWERED])
    assert ap.writes() == ["set telnet disable", "set telnet enable"] and pauses == []
    assert ap.state["replies"] == captures["before"]
    assert journal(result) == [compensation.RETURNED, compensation.PENDING]


def test_a_write_core_does_not_allow_is_not_returned(paused, captures, settling, monkeypatch):  # noqa: F811
    runtime, ap, pauses = paused
    run = apply(runtime, ask({"http": "disable"}))
    monkeypatch.setattr(profile, "writable", lambda command: False)  # Core refuses it: invalid_command
    result = run()
    assert result["result"] == "reverted" and journal(result) == [compensation.PENDING]
    assert ap.writes() == [] and pauses == [] and ap.state["replies"] == captures["before"]


def test_recover_returns_only_the_sent_steps_of_a_stored_journal(paused, captures, settling, unsent):  # noqa: F811
    runtime, ap, _pauses = paused
    run = apply(runtime, ask(BOTH))
    unsent("set http disable")
    ap.fault("get telnet", 4, "incomplete")  # the first read of the return
    result = run()
    assert result["status"] == "running" and ap.writes() == ["set telnet disable"]
    (stored,) = [record for record in runtime.store.records() if record["change_id"] == result["change_id"]]
    assert journal(stored) == [compensation.VERIFIED, compensation.PENDING]
    (settled,) = execute.recover(runtime, "ap")
    assert settled["result"] == "reverted" and ap.state["replies"] == captures["before"]
    assert ap.writes() == ["set telnet disable", "set telnet enable"]


@pytest.mark.parametrize("position", [0, 1], ids=["first", "second"])
@pytest.mark.parametrize("case", [case for case in CASES if len(case[3]) == 2],
                         ids=[case[0] for case in CASES if len(case[3]) == 2])
def test_an_unsent_step_of_every_family_is_not_returned(lab, captures, settling, unsent, case, position):  # noqa: F811
    runtime, ap = lab
    table, key, changes, forward, inverse = case
    run = apply(runtime, ask(changes, table, key=key,
                             endpoint_impact=key if table in profile.IMPACT_TABLES else None))
    unsent(forward[position])
    result = run()
    assert result["result"] == "reverted"
    assert ap.writes() == ([] if position == 0 else [forward[0], inverse[1]])
    assert ap.state["replies"] == captures["before"]
    assert journal(result) == [compensation.RETURNED] * position + [compensation.PENDING] * (2 - position)


def test_an_unsent_inverse_stays_open_for_recover(paused, captures, settling, unsent):  # noqa: F811
    runtime, ap, _pauses = paused
    run = apply(runtime, ask({"telnet": "disable"}))
    ap.fault("get telnet", 4, "stale", captures["before"]["get telnet"])  # the new session shows the old value
    unsent("set telnet enable")
    result = run()
    assert result["status"] == "running" and journal(result) == [compensation.INVERSE_SENDING]
    (settled,) = execute.recover(runtime, "ap")
    assert settled["result"] == "reverted" and ap.state["replies"] == captures["before"]


@pytest.mark.parametrize(("code", "waits"), [
    ("invalid_command", []), ("busy", []), ("disconnected", [5]), ("timeout", [5]), (None, [5]),
])
def test_only_an_unsent_write_skips_the_wait(code, waits):
    class Shell:
        def write(self, command):
            raise SessionError("no answer", code=code)

    slept = []
    unsent = []
    writer = execution._PausedWriter(Shell(), slept.append, unsent.append)
    with pytest.raises(SessionError) as caught:
        writer.write("set http disable")
    assert caught.value.code == code and slept == waits
    with pytest.raises(SessionError):
        writer.write("set telnet disable")
    assert slept == waits
    assert unsent == ([] if waits else ["set http disable", "set telnet disable"])


# -- values that settle --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("empty", [False, True])
def test_http_is_read_again_until_it_shows_the_new_value(paused, captures, settling, empty):  # noqa: F811
    runtime, ap, _pauses = paused
    run = apply(runtime, ask({"http": "disable"}))
    old = "get http\nOK\n\r\x1b[Jrkscli: " if empty else captures["before"]["get http"]
    for nth in (3, 4):  # after the plan read and the baseline
        ap.fault("get http", nth, "stale", old)
    assert run()["result"] == "confirmed"
    assert settling == [2, 2] and ap.writes() == ["set http disable"]


def test_http_that_never_shows_the_new_value_is_returned(paused, captures, settling):  # noqa: F811
    runtime, ap, pauses = paused
    run = apply(runtime, ask({"http": "disable"}))
    ap.fault("set http disable", 1, "unconfirmed_ignored")
    result = run()
    assert (result["result"], result["reason_codes"]) == ("reverted", [compensation.WRITE_UNCONFIRMED])
    assert ap.writes() == ["set http disable", "set http enable"]
    assert ap.state["replies"] == captures["before"]
    assert_paused_after_every_http_write(ap, pauses)


def test_an_unreadable_http_state_is_settled_by_recover(paused, captures, settling):  # noqa: F811
    runtime, ap, _pauses = paused
    run = apply(runtime, ask(BOTH))
    for nth in (3, 4):  # the readback and the first read of the return
        ap.fault("get http", nth, "incomplete")
    result = run()
    assert result["status"] == "running" and result["reason_codes"] == [compensation.RECOVERY_REQUIRED]
    (settled,) = execute.recover(runtime, "ap")
    assert settled["result"] == "reverted" and ap.state["replies"] == captures["before"]


# -- a failed undo returns the state before the undo ---------------------------------------------------------------
@pytest.mark.parametrize(("failing", "writes"), [
    # the undo runs in reverse order: http first, telnet second
    ("telnet", ["set http enable", "set telnet enable", "set http disable"]),
    ("http", ["set http enable"]),
])
def test_a_refused_step_of_a_joint_undo_turns_both_services_off_again(paused, captures, settling,  # noqa: F811
                                                                      failing, writes):
    runtime, ap, pauses = paused
    run = undo(runtime, apply(runtime, ask(BOTH))())
    start = len(ap.commands())
    command = "set %s enable" % failing
    ap.fault(command, 1, "error", refused(captures, failing, command))
    result = run()
    assert (result["result"], result["reason_codes"]) == ("reverted", [compensation.WRITE_REFUSED])
    assert ap.writes(start) == writes and states(ap, captures) == ("disable", "disable")
    assert_paused_after_every_http_write(ap, pauses)


def test_a_lost_second_step_of_a_joint_undo_turns_both_services_off_again(paused, captures, settling):  # noqa: F811
    runtime, ap, _pauses = paused
    run = undo(runtime, apply(runtime, ask(BOTH))())
    start = len(ap.commands())
    ap.fault("set telnet enable", 1, "drop")
    assert run()["result"] == "reverted"
    assert ap.writes(start) == ["set http enable", "set telnet enable", "set telnet disable", "set http disable"]
    assert states(ap, captures) == ("disable", "disable")


def test_a_failed_ntp_undo_returns_the_address_before_the_undo(lab, captures):  # noqa: F811
    runtime, ap = lab
    run = undo(runtime, apply(runtime, ask({"server": "192.0.2.20"}, "ntp"))())
    ap.fault("set ntp server 192.0.2.10", 1, "drop")
    assert run()["result"] == "reverted"
    assert ap.writes()[-2:] == ["set ntp server 192.0.2.10", "set ntp server 192.0.2.20"]
    assert "Active NTP Server : 192.0.2.20\nBackup NTP Server : 192.0.2.20\n" in ap.state["replies"]["get ntp"]


def test_a_late_undo_does_not_use_the_next_preview(lab, captures):  # noqa: F811
    runtime, ap = lab
    change = apply(runtime, ask({"server": "192.0.2.20"}, "ntp"))()

    def preview():
        return execute.preview_undo(runtime, change["change_id"], "restore", issue=True)

    def run(shown):
        return execute.undo(runtime, change["change_id"], "restore", expected_plan_sha256=shown["plan_sha256"])
    first = preview()
    ap.fault("set ntp server 192.0.2.10", 1, "drop")
    assert run(first)["result"] == "reverted"
    second, writes = preview(), ap.writes()
    with pytest.raises(Rejected) as late:
        run(first)
    assert late.value.reason_codes == ["plan_changed"] and ap.writes() == writes
    assert first["request_id"] != second["request_id"]
    done = run(second)
    assert (done["result"], done["request_id"]) == ("confirmed", second["request_id"])
    writes = ap.writes()
    with pytest.raises(Rejected) as used:
        run(first)
    assert used.value.reason_codes == ["plan_changed"] and ap.writes() == writes
    assert run(second)["change_id"] == done["change_id"]


# -- stored plans and enrollment -----------------------------------------------------------------------------------
def test_a_stored_plan_with_a_command_outside_the_family_is_refused(lab):  # noqa: F811
    runtime, _ap = lab
    plan = json.loads(json.dumps(apply(runtime, ask({"http": "disable"}))()["plan"]))
    assert profile.check_plan(plan)
    for field, command in (("write", "set https disable"), ("inverse", "set ntp server 192.0.2.20")):
        forged = json.loads(json.dumps(plan))
        forged["steps"][0][field] = command
        forged["plan_sha256"] = profile.digest({k: v for k, v in forged.items() if k != "plan_sha256"})
        with pytest.raises(profile.Refused) as caught:
            profile.check_plan(forged)
        assert caught.value.reason_codes == ["state_unreadable"]


# the plan and the journal of an interrupted syslog change, written by NetOps 1.0.26 on the fake AP
RECORD_1_0_26 = json.loads(
    '{"plan":{"admin_version":"1.0.26","commands":["set syslog port 5514","set syslog ip 192.0.2.2"],"confirm_sec'
    'onds":120,"device":"ap","firmware":"104.0.0.0.1347","firmware_support":{"device_version":"104.0.0.0.1347","m'
    'essage":null,"model":null,"platform":"Ruckus ZoneFlex standalone","status":"tested","tested_versions":["104.'
    '0.0.0.1347"]},"format":"netops-admin-plan/1","host_key_fingerprint":"SHA256:odNU/rglE3SboTMYVQxSUFFSZJlo8t/H'
    'D/devNu1Yb0","identity":{"model":"7055","serial":"000000000001","version":"104.0.0.0.1347"},"inverse":["set '
    'syslog ip 0.0.0.0","set syslog port 514"],"key":"syslog","kind":"zoneflex-compensated","op":"update","plan_s'
    'ha256":"6c4271b9aead87e9d7cbaac54487b0179cbf24a98cb2e3170cf810511e5a8f27","platform":"ruckus_zoneflex","prec'
    'hecks":["identity 7055 104.0.0.0.1347 serial 000000000001","host key SHA256:odNU/rglE3SboTMYVQxSUFFSZJlo8t/H'
    'D/devNu1Yb0","account super","get syslog info == 514","get syslog info == <not specified>"],"predicted":{"af'
    'ter":{"syslog-ip":"192.0.2.2","syslog-port":"5514"},"before":{"syslog-ip":"<not specified>","syslog-port":"5'
    '14"}},"profile_sha256":"4ba5e1cd7e9e0c6491a6797b4373213ac744bc0eabe223f2f79fe4eb4b197b3d","return_mechanism"'
    ':"compensating return by Admin: snapshot and journal before the first write, the inverse in reverse order on'
    ' failure or a missed confirmation","rollback_evidence":"compensating return by Admin: snapshot and journal b'
    'efore the first write, the inverse in reverse order on failure or a missed confirmation","security_modes":{"'
    'admin_gate":"enforce","disclosure":"strict","gate_basis":"tested"},"steps":[{"after":"5514","before":"514","'
    'family":"syslog-port","inverse":"set syslog port 514","read":"get syslog info","target":"syslog","write":"se'
    't syslog port 5514"},{"after":"192.0.2.2","before":"<not specified>","family":"syslog-ip","inverse":"set sys'
    'log ip 0.0.0.0","read":"get syslog info","target":"syslog","write":"set syslog ip 192.0.2.2"}],"table":"sysl'
    'og","targets":[{"family":"syslog-port","target":"syslog"},{"family":"syslog-ip","target":"syslog"}]},"zonefl'
    'ex_transaction":{"identity":{"model":"7055","serial":"000000000001","version":"104.0.0.0.1347"},"phase":"wri'
    'ting","plan_sha256":"6c4271b9aead87e9d7cbaac54487b0179cbf24a98cb2e3170cf810511e5a8f27","reason":null,"steps"'
    ':[{"after":"5514","before":"514","family":"syslog-port","inverse":"set syslog port 514","read":"get syslog i'
    'nfo","state":"verified","target":"syslog","write":"set syslog port 5514"},{"after":"192.0.2.2","before":"<no'
    't specified>","family":"syslog-ip","inverse":"set syslog ip 0.0.0.0","read":"get syslog info","state":"sendi'
    'ng","target":"syslog","write":"set syslog ip 192.0.2.2"}],"window_seconds":120}}')


def test_a_plan_and_a_journal_of_1_0_26_stay_readable():
    plan = RECORD_1_0_26["plan"]
    steps = profile.check_plan(plan)
    assert plan["admin_version"] == "1.0.26" and [step.write for step in steps] == plan["commands"]
    restored = compensation.restore(RECORD_1_0_26["zoneflex_transaction"], plan_sha256=plan["plan_sha256"],
                                    identity=plan["identity"], steps=steps, window_seconds=plan["confirm_seconds"])
    assert [step["state"] for step in restored["steps"]] == [compensation.VERIFIED, compensation.SENDING]


@pytest.fixture
def shipped(tmp_path, monkeypatch):
    """shipped(new): the Admin profile directory with or without the two new ZoneFlex profiles; nothing else differs."""
    complete = profiles._role_directory()
    without = tmp_path / "profiles-without"
    shutil.copytree(Path(str(complete)), without, ignore=shutil.ignore_patterns(*NEW_PROFILES))
    names = {entry.name for entry in complete.iterdir()}
    assert names - {entry.name for entry in without.iterdir()} == set(NEW_PROFILES)
    return lambda new: monkeypatch.setattr(profiles, "_role_directory", lambda: complete if new else without)


def bindings(runtime, fe_runtime):
    """The enrollment binding of every platform, for Linux of every system."""
    linux = plugin_host.lx_layer("adapter.linux_admin")
    system = plugin_host.lx_layer("identity.system")
    found = {}
    for platform in config.ADMIN_PLATFORMS:
        device = config.Device(
            name="lab", platform=platform, address="192.0.2.1", port=22, host_key_fingerprint="SHA256:" + "A" * 43,
            vault="/vault.json", credential="writer", check_credential="reader", firmware="1", safeguard_seconds=120,
            confirm_margin_seconds=30, protected={})
        if platform == "fabric_engine":
            enrollment.run(fe_runtime, "example", None, fabric_engine=True)
            found[platform] = fe_runtime.store.enrollment("example")["binding"]
        elif platform == "linux":
            for name, version, major, manager in LINUX_HOSTS:
                host = system.Host({}, system.System(name, version, major), manager)
                found["linux " + name] = linux._binding(device, host, "writer", "reader")
        elif platform == "ruckus_zoneflex":
            found[platform] = family_ruckus.zoneflex_execution().binding(device)
        else:
            found[platform] = enrollment.binding(device, ("writer",), "1", runtime.config)
    return found


def test_the_new_profiles_change_only_the_zoneflex_enrollment(zoneflex, admin, shipped):  # noqa: F811
    runtime = zoneflex[0]
    shipped(False)
    before = bindings(runtime, admin[0])
    shipped(True)
    after = bindings(runtime, admin[0])
    assert set(before) == set(profiles.PLATFORMS) - {"linux"} | {"linux " + host[0] for host in LINUX_HOSTS}
    assert len(set(before.values())) == len(before)
    assert {platform for platform in before if before[platform] != after[platform]} == {"ruckus_zoneflex"}


def test_an_older_change_is_undone_after_a_new_enrollment(zoneflex, shipped):  # noqa: F811
    shipped(False)
    runtime, ap, _clock = enrolled(zoneflex)
    change = confirmed_change(runtime, ap)
    shipped(True)
    with pytest.raises(Rejected) as caught:
        execute.preview_undo(runtime, change["change_id"], "restore")
    assert caught.value.reason_codes == ["enrollment_required"]
    assert enrollment.run(runtime, "ap", None)["enrollment"] == "valid"
    assert undo(runtime, change)()["result"] == "confirmed"
