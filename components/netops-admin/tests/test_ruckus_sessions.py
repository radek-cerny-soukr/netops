"""One privileged SSH session per Unleashed operation: the logins and the reads of preview, apply, undo and recover for
every table, and what a kept session must not change (fake_ruckus_ssh: the real DeviceAccess and PTY against a simulated
AP). On the measured AP show config takes 18 seconds and show sysinfo 5, so the tests count each of them.
"""
from __future__ import annotations

import json
import re
import tempfile
import time

import pytest
from enrollment_helpers import certify
from fake_ruckus_e23 import FakeRuckusE23
from fake_ruckus_ssh import PASSWORD, RuckusSSH, configuration
from test_ruckus_new_profiles import (
    TRAP_ADDRESS, TRAP_COMMUNITY, TRAP_REF, USER, USER_PASSWORD, USER_REF, Device)
from test_ruckus_wireless_wlans import names, request, steps

from netops_admin import cli, config, execute, plugin_host
from netops_admin.access import AccessError, DeviceAccess, operation

TEST = "netops-wireless-wlans-test"
WLAN = "host02"  # its service is disabled
IDENTITY, LISTING, CONFIG = "show sysinfo", "show wlan all", "show config"
SNAPSHOT = [IDENTITY, LISTING]
RADIUS, AGENT_REF = "radius-auth", "SNMP_COMMUNITY_AGENT"
SECRETS = {TRAP_REF: TRAP_COMMUNITY, USER_REF: USER_PASSWORD, AGENT_REF: "Fictitious-agent-06"}
# table -> a change; the reads of its snapshot after the WLAN listing; the reads of the check account
CHANGES = {
    "wlan-tuning": (dict(op="update", key=WLAN, changes={"load-balancing": "enabled"}), [], [LISTING]),
    "wlan-roaming": (dict(op="update", key=WLAN, changes={"rrm-neigh-report": "disabled"}), [], [LISTING]),
    "wlan": (dict(op="update", key=WLAN, changes={"vlan": "31"}), [], [LISTING]),
    "dhcp-relay": (dict(op="create", key=TEST, changes={"first": "192.0.2.10"}), ["show dhcp all"], ["show dhcp all"]),
    "aaa-server": (dict(op="update", key=RADIUS, changes={"port": 1645}), ["show aaa all"], ["show aaa all"]),
    "local-user": (dict(op="create", key=USER, changes={"full-name": "ExampleUser", "role": "Default",
                                                        "password-ref": USER_REF}),
                   ["show aaa all", "show user all", "show role all"], ["show aaa all", "show user all", "show role all"]),
    "snmpv2-agent": (dict(op="update", key="agent", changes={"status": "enabled", "ro-community-ref": AGENT_REF}),
                     ["show aaa all", CONFIG], ["show aaa all"]),
    "snmp-trap": (dict(op="create", key="1", changes={"ip-addr": TRAP_ADDRESS, "community-ref": TRAP_REF}),
                  ["show aaa all", CONFIG], ["show aaa all"]),
}
# the tables that need the administrator section of show config before the write; no faster command shows it
ADMINISTRATOR = ("aaa-server", "local-user")


class Interrupted(BaseException):
    pass


@pytest.fixture
def ap(tmp_path, monkeypatch):
    programs = tmp_path / "bin"
    programs.mkdir()
    device = RuckusSSH(tmp_path, Device())
    device.programs(programs)
    monkeypatch.setenv("PATH", str(programs))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    yield device
    device.close()


def lab(tmp_path, ap, check_login="admin"):
    ap.accounts[check_login] = PASSWORD
    source = tmp_path / "admin.json"
    source.write_text(json.dumps(configuration(tmp_path, check_login=check_login, secrets=SECRETS,
                                               wlans=[TEST, WLAN, RADIUS, USER, "agent", "1"])))
    runtime = execute.Runtime(config.load_config(source), DeviceAccess, sleep=lambda _seconds: None, require_export=False)
    twin = FakeRuckusE23()  # the certificate reads a twin of the AP, so it logs in nowhere
    twin.check_credential.login = check_login
    return certify(runtime, twin, "ap")


def tuning(number=1, **changes):
    return request(table="wlan-tuning", op="update", key=WLAN, request_id="req-session-%04d" % number,
                   changes=changes or {"load-balancing": "enabled", "directed-threshold": "10"})


def approved(runtime, req):
    preview = execute.preview(runtime, "ap", req)
    assert preview["result"] == "ready", preview
    return execute.apply(runtime, "ap", req, expected_plan_sha256=preview["plan_sha256"])


def planned(commands):
    """The commands with the references of the plan in place of the typed secrets."""
    text = "\n".join(commands)
    for name, value in SECRETS.items():
        text = text.replace(value, "<vault-secret:%s>" % name)
    return re.sub(r"(?m)^rw-community .*$", "rw-community <generated-community>", text).split("\n")


def counted(ap, action):
    """The result of an action, the logins of its sessions in order and its commands."""
    logins, commands = len(ap.logins), len(ap.log)
    result = action()
    assert ap.finished() and ap.refused == 0
    return result, ap.logins[logins:], ap.commands(commands)


# check account -> the logins of a preview and of an apply. With one account the write runs in the session of the reads
# before it and one new session reads the result. The AP admits one privileged user, so two accounts take turns.
@pytest.mark.parametrize("check,previewed,applied", [
    ("admin", ["admin"], ["admin"] * 2),
    ("checker", ["admin", "checker"], ["admin", "checker", "admin", "admin", "checker"])])
def test_an_operation_logs_in_only_for_the_independent_readback(tmp_path, ap, check, previewed, applied):
    runtime = lab(tmp_path, ap, check)
    before = ap.device.values(WLAN)
    req = tuning()
    preview, logins, commands = counted(ap, lambda: execute.preview(runtime, "ap", req))
    assert preview["result"] == "ready", preview
    assert (logins, commands) == (previewed, [*SNAPSHOT, "show wlan all"])

    record, logins, commands = counted(
        ap, lambda: execute.apply(runtime, "ap", req, expected_plan_sha256=preview["plan_sha256"]))
    assert record["result"] == "confirmed", steps(record)
    assert logins == applied
    # the identity is read again before the write, not after it
    assert commands == [*SNAPSHOT, LISTING, *preview["commands"], LISTING, LISTING]
    log = ap.log[-len(commands):]
    written = log[commands.index(preview["commands"][-1])][0]
    assert all(number > written for number, _login, _command in log[-2:]) and log[-1][1] == check

    undo, logins, commands = counted(ap, lambda: execute.preview_undo(runtime, record["change_id"], "back"))
    assert undo["result"] == "ready" and (logins, commands) == (previewed, [*SNAPSHOT, "show wlan all"])
    undone, logins, _commands = counted(ap, lambda: execute.undo(runtime, record["change_id"], "back"))
    assert undone["result"] == "confirmed" and logins == applied
    assert ap.device.values(WLAN) == before


def test_recover_logs_in_for_the_return_and_for_its_readback(tmp_path, ap, monkeypatch):
    runtime = lab(tmp_path, ap)
    before = ap.device.values(WLAN)

    def interrupted(*_args, **_options):
        raise Interrupted()

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_persist", interrupted)
        with pytest.raises(Interrupted):
            approved(runtime, tuning())
    assert ap.finished() and ap.device.values(WLAN) != before
    # as an interruption before the confirmation leaves it
    record, = runtime.store.running("ap")
    record["steps"] = [step for step in record["steps"] if step["step"] != "confirm_start"]
    runtime.store.save(record)
    (settled,), logins, commands = counted(ap, lambda: execute.recover(runtime, "ap"))
    assert (settled["result"], settled["reason"]) == ("reverted", "interrupted"), steps(settled)
    assert logins == ["admin"] * 2
    assert commands == [*SNAPSHOT, LISTING, *settled["plan"]["inverse"], LISTING]
    assert ap.device.values(WLAN) == before


@pytest.mark.parametrize("check", ["admin", "checker"])
@pytest.mark.parametrize("table", CHANGES)
def test_a_slow_command_is_read_only_where_nothing_faster_holds_the_value(tmp_path, ap, table, check):
    runtime = lab(tmp_path, ap, check)
    change, listed, observed = CHANGES[table]
    req = request(table=table, request_id="req-session-reads", **change)
    prechecks = [CONFIG] if table in ADMINISTRATOR else []
    before = [*SNAPSHOT, *listed, *prechecks, *observed]
    after = [LISTING, *listed, *observed]
    both = ["admin"] if check == "admin" else ["admin", "checker"]
    written = ["admin"] * 2 if check == "admin" else ["admin", "checker", "admin", "admin", "checker"]

    preview, logins, commands = counted(ap, lambda: execute.preview(runtime, "ap", req))
    assert preview["result"] == "ready", preview
    assert (logins, commands) == (both, before)
    record, logins, commands = counted(
        ap, lambda: execute.apply(runtime, "ap", req, expected_plan_sha256=preview["plan_sha256"]))
    assert record["result"] == "confirmed", steps(record)
    assert planned(commands) == [*before, *preview["commands"], *after] and logins == written
    if CONFIG in after:
        # the check account reads the state that verifies the write, for both comparisons
        assert [login for _number, login, command in ap.log if command == CONFIG][-1] == check

    undo, logins, commands = counted(ap, lambda: execute.preview_undo(runtime, record["change_id"], "back"))
    assert undo["result"] == "ready" and (logins, commands) == (both, before), undo
    undone, logins, commands = counted(ap, lambda: execute.undo(runtime, record["change_id"], "back"))
    assert undone["result"] == "confirmed", steps(undone)
    assert commands == [*before, *undone["plan"]["commands"], *after] and logins == written


def test_only_the_deletion_of_a_wlan_reads_its_groups(tmp_path, ap):
    runtime = lab(tmp_path, ap)
    record, logins, commands = counted(ap, lambda: approved(runtime, request()))
    assert record["result"] == "confirmed" and len(logins) == 3 and CONFIG not in commands, steps(record)
    undone, logins, commands = counted(ap, lambda: execute.undo(runtime, record["change_id"], "back"))
    assert undone["result"] == "confirmed" and len(logins) == 2, steps(undone)
    # before the write that the WLAN can be recreated, after it that no group still names it
    assert commands == [*SNAPSHOT, CONFIG, LISTING, *undone["plan"]["commands"], LISTING, LISTING, CONFIG]
    assert TEST not in ap.device.wlans


def test_the_return_of_a_created_wlan_reads_its_groups_once(tmp_path, ap):
    runtime = lab(tmp_path, ap)
    ap.device.after_write = lambda device: device._set(device.wlans[TEST], "VLAN-ID", "77")
    record, _logins, commands = counted(ap, lambda: approved(runtime, request()))
    assert record["result"] == "reverted" and TEST not in ap.device.wlans, steps(record)
    assert commands.count(CONFIG) == 1 and commands.index(CONFIG) < commands.index("no wlan " + TEST)


def test_a_failed_check_account_does_not_stop_the_return(tmp_path, ap):
    runtime = lab(tmp_path, ap, "checker")
    before = dict(ap.device.agent)
    change, _listed, _observed = CHANGES["snmpv2-agent"]
    ap.fault(CONFIG, 3, "drop")  # the preview and the apply read it before the write, the check account after it
    record, _logins, _commands = counted(ap, lambda: approved(runtime, request(
        table="snmpv2-agent", request_id="req-session-check", **change)))
    assert record["result"] == "reverted" and "compensation_applied" in names(record), steps(record)
    assert ap.device.agent["Status"] == before["Status"] == "Disabled"
    # the check account ended without an answer, the write account read the state for the return
    assert [login for _number, login, command in ap.log if command == CONFIG][-2] == "admin"


def test_a_busy_privileged_mode_is_refused_at_once(tmp_path, ap):
    runtime = lab(tmp_path, ap)
    ap.privileged = "another administrator"
    started = time.monotonic()
    preview = execute.preview(runtime, "ap", tuning())
    assert time.monotonic() - started < 15  # the login limit is 30 seconds
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["ruckus_privileged_session_busy"], preview
    assert "privileged mode" in preview["reasons"][0] and (ap.refused, ap.log) == (1, [])
    assert ap.privileged == "another administrator"
    ap.privileged, ap.refused = None, 0
    assert approved(runtime, tuning(2))["result"] == "confirmed"


def foreign_after(ap, runtime, event, seconds):
    """The record of an approved change during which another user enters the privileged mode, and its commands."""
    preview = execute.preview(runtime, "ap", tuning())
    assert preview["result"] == "ready" and ap.finished(), preview
    commands, ap.foreign = len(ap.log), (event, seconds)
    record = execute.apply(runtime, "ap", tuning(), expected_plan_sha256=preview["plan_sha256"])
    assert ap.foreign is None and ap.refused, steps(record)
    return record, ap.commands(commands), preview["commands"]


@pytest.mark.parametrize("check", ["admin", "checker"])
def test_a_short_foreign_session_after_the_write_does_not_stop_the_check(tmp_path, ap, check):
    runtime = lab(tmp_path, ap, check)
    record, commands, written = foreign_after(ap, runtime, "write", 5)
    assert record["result"] == "confirmed", steps(record)
    # only the login is repeated
    assert commands == [*SNAPSHOT, LISTING, *written, LISTING, LISTING] and ap.refused > 1
    assert runtime.store.blocked("ap") is None


@pytest.mark.parametrize("check", ["admin", "checker"])
@pytest.mark.parametrize("result", ["reverted", "unknown"])
def test_a_foreign_session_longer_than_the_login_limit_leads_to_the_return(tmp_path, ap, monkeypatch, check, result):
    runtime = lab(tmp_path, ap, check)
    before = ap.device.values(WLAN)
    returned, step = result == "reverted", execute._step

    def ends_before_the_return(runtime, record, name, *detail):
        if returned and name == "compensation_start":
            ap.privileged = None
        return step(runtime, record, name, *detail)

    monkeypatch.setattr(execute, "_step", ends_before_the_return)
    monkeypatch.setattr(plugin_host.host().access, "LOGIN_TIMEOUT_SECONDS", 3.0)
    record, commands, written = foreign_after(ap, runtime, "write", None)
    assert (record["result"], record["reason"]) == (result, "postcheck unavailable"), steps(record)
    assert commands[3:] == [*written, *([LISTING, *record["plan"]["inverse"], LISTING] if returned else [])]
    assert (ap.device.values(WLAN) == before) == returned == (runtime.store.blocked("ap") is None)
    assert (ap.privileged is None) == returned


def test_a_write_login_refused_at_once_leaves_the_device_unblocked(tmp_path, ap):
    runtime = lab(tmp_path, ap, "checker")
    # the session of the check account ends before the write account logs in for the write
    record, commands, _written = foreign_after(ap, runtime, "checker", 5)
    assert (record["result"], record["reason"]) == ("reverted", "change failed"), steps(record)
    assert "compensation_not_needed" in names(record) and "config" not in commands
    assert runtime.store.blocked("ap") is None


def test_maintenance_reads_the_device_in_one_session(tmp_path, ap, capsys):
    runtime = lab(tmp_path, ap)
    current, image = tmp_path / "current.bak", tmp_path / "unleashed_r610_200.15.6.212.30.bl7"
    current.write_bytes(b"fictitious current backup")
    image.write_bytes(b"fictitious image")
    code, logins, commands = counted(ap, lambda: cli.main([
        "ruckus-maintenance", "upgrade", "--config", str(tmp_path / "admin.json"), "--device", "ap", "--image", str(image),
        "--target", "200.15.6.212.30", "--current-backup", str(current)]))
    document = json.loads(capsys.readouterr().out)
    assert code == 0 and document["result"] == "ready", document
    assert (logins, commands) == (["admin"], [IDENTITY, "show ap all"])

    # verify: a session for each round, none during the wait
    def wait(_seconds):
        assert ap.finished()

    maintenance = plugin_host.ru_layer("adapter.ruckus_maintenance")
    outcome, logins, commands = counted(ap, lambda: maintenance.run(
        DeviceAccess(runtime.config.devices["ap"]), "ap", "verify", plan=document["plan"], wait=30, sleep=wait))
    assert outcome["result"] == "unknown" and "not 200.15.6.212.30" in outcome["reason"]
    assert (logins, commands) == (["admin"] * 2, [IDENTITY, "show ap all"] * 2)


@pytest.mark.parametrize("line,action", [("load-balancing", "drop"), ("load-balancing", "lost"), ("end", "lost")])
def test_a_session_lost_during_the_write_is_returned_and_never_written_again(tmp_path, ap, line, action):
    runtime = lab(tmp_path, ap)
    before = ap.device.values(WLAN)
    ap.fault(line, 1, action)
    record, logins, commands = counted(ap, lambda: approved(runtime, tuning()))
    assert record["result"] == "reverted" and "change_failed" in names(record), steps(record)
    assert commands.count("load-balancing") == (action != "drop")
    # only a write whose end reached the AP has something to return
    returned = line == "end"
    assert ("compensation_applied" in names(record)) == returned and commands.count("no load-balancing") == returned
    # preview, apply, the state after the loss, the readback of the return
    assert len(logins) == 3 + returned
    assert ap.device.values(WLAN) == before


def test_a_refused_line_saves_nothing_of_its_context(tmp_path, ap):
    runtime = lab(tmp_path, ap)
    before = ap.device.values(WLAN)
    ap.device.refuse["directed-threshold"] = "The Directed MC/BC threshold is refused."
    record, _logins, commands = counted(ap, lambda: approved(runtime, tuning()))
    assert record["result"] == "reverted" and "load-balancing" in commands and "end" not in commands, steps(record)
    assert ap.device.values(WLAN) == before


def test_a_session_lost_during_a_read_refuses_the_preview_without_a_write(tmp_path, ap):
    runtime = lab(tmp_path, ap)
    ap.fault("show wlan all", 1, "drop")
    preview, _logins, commands = counted(ap, lambda: execute.preview(runtime, "ap", tuning()))
    assert preview["result"] == "rejected" and "could not be read before any change" in preview["reasons"][0]
    assert commands == ["show sysinfo"]
    assert approved(runtime, tuning(2))["result"] == "confirmed"


def test_an_answer_never_reaches_the_next_command(tmp_path, ap):
    runtime = lab(tmp_path, ap)
    access = DeviceAccess(runtime.config.devices["ap"])
    with operation(access):
        assert access.query("show sysinfo").splitlines()[0].strip() == "show sysinfo"
        # text after the prompt belongs to no command: the read that meets it fails and the next one logs in again
        ap.fault("show sysinfo", 1, "late")
        access.query("show sysinfo")
        with pytest.raises(AccessError, match="the answer does not belong to the command"):
            access.query("show dhcp all")
        assert "DHCP servers" in access.query("show dhcp all") and len(ap.logins) == 2
        # a value that looks like the prompt cuts the answer; the rest of it is dropped with the session
        ap.device._set(ap.device.wlans[WLAN], "Description", "before ruckus# after")
        cut = access.query("show wlan all")
        assert cut.endswith("before ruckus# ")
        assert "Version=" in access.query("show sysinfo") and len(ap.logins) == 3
    assert ap.finished()


@pytest.mark.parametrize("error", [AccessError, Interrupted])
def test_the_session_ends_with_the_operation(tmp_path, ap, error):
    access = DeviceAccess(lab(tmp_path, ap).config.devices["ap"])
    with pytest.raises(error):
        with operation(access):
            access.query("show sysinfo")
            assert ap.privileged is not None
            raise error("stopped")
    assert ap.finished()
    # outside an operation every read has its own session, as before
    access.query("show sysinfo"), access.query("show sysinfo")
    assert ap.finished() and len(ap.logins) == 3
