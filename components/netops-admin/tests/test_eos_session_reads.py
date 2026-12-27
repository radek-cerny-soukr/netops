"""EOS: the sessions of other administrators and the whole configuration, as the Admin reads them within an operation.

The answers were recorded on cEOS 4.36.1F with netops-admin and netops-ro logged in; the addresses are examples."""
import json

import pytest

from fake_eos import FakeEos
from netops_admin import access, execute, plugin_host
from netops_admin.errors import Rejected
from test_held_sessions import Lab
from test_junos_ssh_connections import series, wire

eos = plugin_host.family_layer("eos", "plan.eos")
exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")

CONFIGURATION = "show running-config"
BODY = "\n".join(FakeEos().lines).partition("\n")[2] + "\n"
HEADER = "! Command: show running-config"


def row(login, terminal, address="192.0.2.36"):
    return {"username": login, "role": "network-admin", "terminal": terminal, "state": "established",
            "sessionStartTime": 1798256932, "authMethod": "local", "remoteAddress": address, "service": "sshd"}


# One row stands for one SSH connection. The connection of the operation has the terminal "ssh" until its first kept
# session, then it keeps the name of that terminal, also after the session was logged out (show users drops the row).
EXEC, OWN = {"345": row("operator", "ssh")}, {"345": row("operator", "vty4")}
# show users of the same moment has the rows "1 vty 5 operator" and "2 vty 6 viewer"
TWO_LOGINS = {"273": row("operator", "vty5"), "274": row("viewer", "vty6")}


def listed(vtys, **parts):
    return {"serials": {}, "vtys": vtys, "nonInteractives": {}, **parts}


def configuration(session=None):
    text = HEADER + "\n" + BODY if session is None else session
    return {"command": CONFIGURATION, "status": 0,
            "stdout": "\n> show running-config\n%s at line 1\n%s" % (HEADER, BODY),
            "session": CONFIGURATION + "\r\n" + text.replace("\n", "\r\n") + "host05#"}


def lab(monkeypatch, *answers):
    return Lab(monkeypatch, "eos", list(answers))


def foreign(monkeypatch, document):
    text = document if isinstance(document, str) else json.dumps(document, indent=4) + "\n"
    device = lab(monkeypatch, {"command": exec_eos.QUERY_USERS, "status": 0, "stdout": text, "session": ""})
    with device.access.operation():
        return exec_eos.foreign_sessions(device.access, device.access.device)


@pytest.mark.parametrize("own", [EXEC, OWN])
@pytest.mark.parametrize("others,count", [
    ({}, 0), (TWO_LOGINS, 2),
    # another connection of the write account is somebody else, with a terminal or without one
    ({"273": row("operator", "vty5")}, 1), ({"273": row("operator", "ssh")}, 1),
    # the check account only reads; show users does not list its connection without a terminal either
    ({"274": row("viewer", "ssh")}, 0), ({"274": row("viewer", "vty6")}, 1),
    # show users does not list this one; the account of somebody else counts now
    ({"290": row("automation", "ssh", "192.0.2.90")}, 1),
])
def test_the_other_sessions_are_counted_from_one_fast_answer(monkeypatch, own, others, count):
    assert foreign(monkeypatch, listed({**own, **others})) == count


def test_a_console_and_an_unknown_session_count(monkeypatch):
    console = {"1": {"username": "operator", "terminal": "con0", "state": "established"}}
    assert foreign(monkeypatch, listed(OWN, serials=console)) == 1
    assert foreign(monkeypatch, listed(OWN, nonInteractives={"9": {}})) == 1
    assert foreign(monkeypatch, listed({**OWN, "300": {}})) == 1


@pytest.mark.parametrize("document", [
    "", "% Invalid input\n", [], {}, listed([]), listed({"277": "x"}), {"vtys": OWN}, {"serials": {}},
    # a list without the connection that reads it is not complete
    listed({}), listed({"274": row("viewer", "ssh")}), listed({"290": row("automation", "vty5")}),
])
def test_an_unreadable_list_is_never_no_session(monkeypatch, document):
    with pytest.raises(Rejected) as refused:
        foreign(monkeypatch, document)
    assert refused.value.reason_codes == ["device_answer_unreadable"]


def test_the_own_sessions_are_logged_out_before_the_list_and_not_before_the_guard_reads(monkeypatch):
    device = lab(monkeypatch, {"command": "show x", "status": 0, "stdout": "first\n", "session": "show x\r\nfirst\r\nhost05#"},
                 {"command": exec_eos.QUERY_USERS, "status": 0, "stdout": json.dumps(listed(OWN)), "session": ""})
    with device.access.operation():
        for _ in range(2):
            device.access.query("show x")
            device.access.check_query("show x")
        # the guard of the management path needs the address of both accounts
        device.access.query(exec_eos.QUERY_SSH_SESSIONS)
        assert not any(terminal.closed for terminal in device.sessions)
        assert len(device.access._ssh_connections) == 2
        assert exec_eos.foreign_sessions(device.access, device.access.device) == 0
        assert all(terminal.closed and terminal.sent[-1] == "exit" for terminal in device.sessions)
        assert len(device.access._ssh_connections) == 1


def test_the_kept_session_reads_the_configuration_and_both_ways_give_one_text(monkeypatch):
    device = lab(monkeypatch, configuration())
    with device.access.operation():
        first = device.access.snapshot()
        assert device.execs == [CONFIGURATION]  # the first command of a login
        second = device.access.snapshot()
        assert device.execs == [CONFIGURATION] and len(device.sessions) == 1
    assert first == second == HEADER + "\n" + BODY
    assert eos.load(second, None).lines[-2] == "end"


def damaged():
    lines = (HEADER + "\n" + BODY).split("\n")
    return {
        "cut off": "\n".join(lines[:len(lines) // 2]) + "\n",
        "no last line": "\n".join(lines[:-2]) + "\n",
        "no first line": "\n".join(lines[1:]),
        "empty": "",
    }


@pytest.mark.parametrize("damage", damaged())
def test_an_incomplete_configuration_of_the_kept_session_is_a_read_error(monkeypatch, damage):
    device = lab(monkeypatch, configuration(damaged()[damage]))
    with device.access.operation():
        device.access.query("show clock")
        with pytest.raises(access.AccessError, match="configuration is not complete"):
            device.access.snapshot()
    assert CONFIGURATION not in device.execs


@pytest.mark.parametrize("session", ["% Invalid input\n", HEADER + "\nbanner login\n\x1b[1mhost\nEOF\n" + BODY])
def test_a_refusal_and_a_control_character_are_read_by_the_exec_channel(monkeypatch, session):
    device = lab(monkeypatch, configuration(session))
    with device.access.operation():
        device.access.query("show clock")
        assert device.access.snapshot() == HEADER + "\n" + BODY
    assert device.execs[-1] == CONFIGURATION


def test_a_change_reads_the_configuration_over_an_exec_channel_only_after_a_login(tmp_path, monkeypatch):
    runtime, name, item, transport = wire(tmp_path, monkeypatch, "eos")
    run, execs = transport.run, []

    def noted(args, **options):
        if args[-1] == CONFIGURATION:
            execs.append(args[-1])
        return run(args, **options)

    transport.run = noted

    def count():
        whole, over_exec = transport.whole_configurations(), len(execs)
        execs.clear()
        return whole, over_exec

    assert series(runtime, name, item, count) == {
        "preview": (1, 1), "apply": (5, 2), "undo_preview": (1, 1), "undo": (5, 2)}


def test_a_change_journals_the_other_sessions(tmp_path, monkeypatch):
    runtime, name, item, transport = wire(tmp_path, monkeypatch, "eos")
    transport.device.foreign_users.append("operator")
    preview = execute.preview(runtime, name, item)
    record = execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed" and record["foreign_sessions"] == 1
