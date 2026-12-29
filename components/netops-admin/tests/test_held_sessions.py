"""The interactive session that an Admin operation keeps for its reads, replayed from recorded device answers."""
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from fortinet_ssh_fixture import BLOB, PUBLIC_KEY
from netops_admin import access, plugin_host
from netops_core import hostkey, session, ssh
from netops_core.vault import Credential

exec_ios = plugin_host.cisco_layer("adapter.exec_ios")
exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")

exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")

FIXTURES = Path(__file__).parent / "fixtures" / "held_session"
MATCH = session.Session._match
RW, RO = Credential("rw", "password", "fixture", "operator"), Credential("ro", "password", "fixture", "viewer")


def recorded(platform):
    return json.loads((FIXTURES / (platform + ".json")).read_text(encoding="utf-8"))


class Terminal:
    """One session of the recorded device; `chunks` changes how an answer arrives."""

    def __init__(self, lab, session_options):
        self.lab, self.options, self.sent, self.closed = lab, session_options, [], False
        self.pending = [b"\r\n" + lab.prompt]

    def send(self, line):
        if self.lab.lost:
            self.lab.lost -= 1
            raise session.SessionError("cannot write to the session")
        self.sent.append(line)
        if line in self.lab.answers:
            self.pending += self.lab.chunks(self.lab.answers[line]["session"].encode())
        else:
            self.pending.append(line.encode() + b"\r\n" + self.lab.prompt)

    def expect(self, patterns, _seconds, **_options):
        if self.sent[-1:] == ["exit"]:
            raise session.SessionError("the session ended", code="disconnected")
        buffer = b""
        while True:
            found = MATCH(None, buffer, patterns)
            if found is not None:
                index, cut = found
                self.pending.insert(0, buffer[cut:])
                return index, buffer[:cut]
            if not self.pending:
                raise session.SessionError("no answer", code="timeout")
            buffer += self.pending.pop(0)

    def close(self):
        self.closed = True


class Lab:
    def __init__(self, monkeypatch, platform, answers=None):
        self.answers = {item["command"]: item for item in answers or recorded(platform)}
        self.prompt = b"\rhost05# " if platform == "nxos" else b"host05#"
        for item in self.answers.values():   # the check account of IOS and EOS has another prompt character
            item["session"] = re.sub(r"host05>\Z", "host05#", item["session"])
        self.sessions, self.execs, self.lost, self.chunks = [], [], 0, lambda data: [data]
        monkeypatch.setattr(access.vault, "load", lambda *_a, **_k: SimpleNamespace(
            credential={"rw": RW, "ro": RO}.__getitem__))
        monkeypatch.setattr(session, "Session", self.open)
        monkeypatch.setattr(ssh, "run_command", self.run)
        monkeypatch.setattr(ssh._CommandSession, "connected", True)
        self.access = access.DeviceAccess(SimpleNamespace(
            name="lab", platform=platform, address="192.0.2.5", port=22, check_address=None, legacy_ssh=None,
            host_key=PUBLIC_KEY, host_key_fingerprint=hostkey.fingerprint_of(BLOB), vault="", credential="rw",
            check_credential="ro"))

    def open(self, *_args, **options):
        self.sessions.append(Terminal(self, options))
        return self.sessions[-1]

    def run(self, _host, _port, _login, _credential, _key, command, **_options):
        self.execs.append(command)
        item = self.answers.get(command, {"status": 0, "stdout": "ok\n"})
        return ssh.Result(item["status"], item["stdout"].encode(), "", "", "")


@pytest.mark.parametrize("platform", ["iosxe", "nxos", "eos"])
def test_the_kept_session_answers_like_an_exec_channel(monkeypatch, platform):
    lab = Lab(monkeypatch, platform)
    with lab.access.operation():
        lab.access.query("show clock")  # the first read opens the connection
        lab.execs.clear()
        for command, item in lab.answers.items():
            status, text = lab.access.query_status(command)
            expected = item["stdout"]
            if platform == "iosxe":
                # IOS prints two or three empty lines before an exec answer, which differ from call to call
                expected = expected.lstrip("\r\n")
            assert (status, text) == (item["status"], expected), command
    assert len(lab.sessions) == 1 and lab.sessions[0].closed
    # only the answers that the exec channel words differently are read by it
    assert set(lab.execs) == ({command for command, item in lab.answers.items() if item["status"]} - (
        set(lab.answers) if platform == "iosxe" else set()))
    if platform != "iosxe":
        assert lab.sessions[0].options["session"] is not None


@pytest.mark.parametrize("platform,setup", [
    ("ios", ["terminal length 0", "terminal width 0"]), ("nxos", ["terminal length 0", "terminal width 511"]),
    ("eos", ["terminal length 0", "terminal width 32767"])])
def test_only_the_session_is_set_up(monkeypatch, platform, setup):
    lab = Lab(monkeypatch, platform, answers=[{"command": "x", "session": "", "status": 0, "stdout": ""}])
    with lab.access.operation():
        for _ in range(3):
            lab.access.query("show clock")
    assert [line for line in lab.sessions[0].sent if not line.startswith(("!netops-", "show "))] == setup


def answer(lines, platform="ios"):
    prompt = "\rhost05# " if platform == "nxos" else "host05#"
    return [{"command": "show x", "status": 0, "stdout": "\n".join(lines) + "\n",
             "session": "show x\r\n" + "".join(line + "\r\n" for line in lines) + prompt}]


def test_a_line_that_equals_the_prompt_never_shortens_the_answer(monkeypatch):
    lab = Lab(monkeypatch, "ios", answer(["first", "host05#", "last"]))
    with lab.access.operation():
        assert lab.access.query("show x") == "first\r\nhost05#\r\nlast"
        # the same bytes, but the terminal pauses right behind the line that looks like the prompt
        lab.chunks = lambda data: [data[:data.index(b"host05#") + 7], data[data.index(b"host05#") + 7:]]
        with pytest.raises(access.AccessError, match="query failed"):
            lab.access.query("show x")


@pytest.mark.parametrize("platform", ["ios", "nxos", "eos"])
def test_a_paged_answer_is_never_an_answer(monkeypatch, platform):
    lab = Lab(monkeypatch, platform, answer(["first"], platform))
    lab.answers["show x"]["session"] = "show x\r\nfirst\r\n --More-- "
    with lab.access.operation():
        if platform == "ios":
            with pytest.raises(access.AccessError, match="paged"):
                lab.access.query("show x")
        else:
            lab.access.query("show clock")
            assert lab.access.query("show x") == "first\n" and lab.execs[-1] == "show x"


def test_a_lost_session_is_replaced_once_for_a_read(monkeypatch):
    lab = Lab(monkeypatch, "ios", answer(["first"]))
    with lab.access.operation():
        assert lab.access.query("show x") == "first"
        lab.lost = 1
        assert lab.access.query("show x") == "first"
        assert len(lab.sessions) == 2 and lab.sessions[0].closed
        lab.lost = 5
        with pytest.raises(access.AccessError):
            lab.access.query("show x")
        assert len(lab.sessions) <= 4


@pytest.mark.parametrize("platform,adapter", [("ios", exec_ios), ("nxos", exec_nxos), ("eos", exec_eos)],
                         ids=lambda value: "netops_admin.exec_eos" if value is exec_eos else None)
def test_a_write_line_is_sent_once_and_its_session_is_not_reused_after_a_refusal(monkeypatch, platform, adapter):
    lab = Lab(monkeypatch, platform, answer(["first"], platform))
    spec = adapter.prompt_spec("host05")
    prompt = "\rhost05(config)# " if platform == "nxos" else "host05(config)#"
    lab.answers["bad line"] = {"session": "bad line\r\n% Invalid input detected at '^' marker.\r\n\r\n" + prompt}
    first = "first" if platform == "ios" else "first\n"
    with lab.access.operation():
        lab.access.query("show clock")
        lab.access.query("show x")
        assert lab.access.apply(["configure terminal", "end"], spec) == 2
        assert lab.access.query("show x") == first and len(lab.sessions) == 1
        with pytest.raises(access.AccessError, match="line 2 was refused"):
            lab.access.apply(["configure terminal", "bad line"], spec)
        assert lab.sessions[0].closed
        assert lab.access.query("show x") == first and len(lab.sessions) == 2
    written = [line for terminal in lab.sessions for line in terminal.sent]
    assert written.count("bad line") == 1 and written.count("configure terminal") == 2


def test_a_session_lost_at_a_write_line_is_not_written_again(monkeypatch):
    spec = exec_ios.prompt_spec("host05")
    lab = Lab(monkeypatch, "ios", answer(["first"]))
    with lab.access.operation():
        lab.access.query("show x")
        send = Terminal.send

        def lose(terminal, line):
            if line == "configure terminal":
                terminal.sent.append(line)
                raise session.SessionError("the session ended", code="disconnected")
            send(terminal, line)

        monkeypatch.setattr(Terminal, "send", lose)
        with pytest.raises(access.AccessError, match="after 0 lines"):
            lab.access.apply(["configure terminal", "end"], spec)
    assert [line for terminal in lab.sessions for line in terminal.sent].count("configure terminal") == 1


def test_the_session_list_shows_no_other_session_of_the_operation(monkeypatch):
    for platform in ("ios", "eos"):
        lab = Lab(monkeypatch, platform, answer(["first"], platform))
        with lab.access.operation():
            for _ in range(2):
                lab.access.query("show x")
                lab.access.check_query("show x")
            opened = len(lab.sessions)
            assert opened == 2
            lab.access.query("show users")
            assert [terminal.closed for terminal in lab.sessions] == [platform != "ios", True]
            # logged out, not only disconnected: IOS still lists a session right after a bare disconnect
            assert lab.sessions[1].sent[-1] == "exit"


class SessionList(Terminal):
    """NX-OS lists every open session of an account and marks the asking one; a session that ended is gone."""

    HEAD = "NAME     LINE         TIME         IDLE          PID COMMENT\r\n"
    foreign, marks = [], True

    def send(self, line):
        super().send(line)
        if line == "show users":
            rows = ["%s pts/%d        Dec 26 04:30   .         %d (192.0.2.36) session=ssh%s\r\n" % (
                self.lab.logins[number], number, 24000 + number, " *" if terminal is self and self.marks else "")
                for number, terminal in enumerate(self.lab.sessions) if not terminal.closed]
            self.pending[-1] = ("show users\r\n" + self.HEAD + "".join(rows + self.foreign)).encode() + self.lab.prompt


def listing_lab(monkeypatch, foreign=(), marks=True):
    lab = Lab(monkeypatch, "nxos", answer(["first"], "nxos"))
    lab.logins, lab.execs_users = [], []
    monkeypatch.setattr(SessionList, "foreign", list(foreign))
    monkeypatch.setattr(SessionList, "marks", marks)

    def opened(_address, _port, _login, credential, *_args, **options):
        lab.logins.append(credential.login)
        lab.sessions.append(SessionList(lab, options))
        return lab.sessions[-1]

    monkeypatch.setattr(session, "Session", opened)
    return lab


FOREIGN = "operator pts/9        Dec 26 04:29 00:01       %d (192.0.2.36) session=ssh\r\n"


@pytest.mark.parametrize("check_reads", [0, 2, 3])
@pytest.mark.parametrize("foreign", [0, 1, 2])
def test_nxos_leaves_its_own_sessions_out_and_counts_another_login_of_the_same_account(monkeypatch, foreign, check_reads):
    """The other session has the account and the address of Admin itself; only its line and process differ."""
    lab = listing_lab(monkeypatch, [FOREIGN % (31000 + number) for number in range(foreign)])
    with lab.access.operation():
        for _ in range(2):
            lab.access.query("show x")
        for _ in range(check_reads):
            lab.access.check_query("show x")
        opened = len(lab.sessions)
        assert opened == (2 if check_reads == 3 else 1)   # one more read of the check account opens no session
        for _ in range(2):
            assert exec_nxos.foreign_sessions(lab.access, None) == foreign
        assert len(lab.sessions) == opened and not any(terminal.closed for terminal in lab.sessions)
    assert "show users" not in lab.execs


def test_nxos_logs_its_sessions_out_when_one_does_not_name_itself(monkeypatch):
    lab = listing_lab(monkeypatch, marks=False)
    lab.answers["show users"] = {"status": 0, "stdout": "NAME LINE\n", "session": ""}
    with lab.access.operation():
        lab.access.query("show x")
        lab.access.query("show x")
        lab.access.query("show users")
        assert lab.sessions[0].closed and lab.sessions[0].sent[-1] == "exit" and lab.execs[-1] == "show users"


def test_a_directory_is_read_in_the_kept_session(monkeypatch):
    lab = Lab(monkeypatch, "nxos", answer(["first"], "nxos"))
    lab.answers["dir bootflash:"] = {"status": 0, "stdout": "", "session": "dir bootflash:\r\n  12  Dec 26 04:29:00 2026  a.chk\r\n\rhost05# "}
    with lab.access.operation():
        lab.access.query("show clock")
        assert lab.access.query("dir bootflash:") == "  12  Dec 26 04:29:00 2026  a.chk\n"
    assert lab.execs == ["show clock"]


def test_the_switch_engine_lists_no_connection_of_the_check_account(monkeypatch):
    lab = Lab(monkeypatch, "exos", answer(["first"]))
    ended = []
    monkeypatch.setattr(ssh._CommandSession, "close", lambda connection, **_kwargs: ended.append(connection.credential))

    def run(_host, _port, _login, credential, _key, _command, *, session, **_options):
        session.target, session.credential = "sw", credential
        return ssh.Result(0, b"ok\n", "", "", "")

    monkeypatch.setattr(ssh, "run_command", run)
    with lab.access.operation():
        lab.access.query("show switch")
        lab.access.check_query("show switch")
        lab.access.query("show session")
        assert ended == [RO]
        assert lab.access._ssh_connections.keys() == {("192.0.2.5", RW.login)}


def test_the_login_of_a_managed_account_has_its_own_connection(monkeypatch):
    lab = Lab(monkeypatch, "nxos")
    options = []
    monkeypatch.setattr(ssh, "run_command", lambda *_a, **kwargs: options.append(kwargs) or ssh.Result(0, b"ok\n", "", "", ""))
    with lab.access.operation():
        lab.access.query("show clock")
        lab.access.cisco_password_query("operator", "another", "show clock")
    assert options[0]["session"] is not None and options[1]["session"] is None


def test_the_configuration_and_the_installer_of_nxos_stay_with_the_exec_channel(monkeypatch):
    lab = Lab(monkeypatch, "nxos")
    commands = ["show clock", "show running-config", "show install all impact nxos bootflash:next.bin"]
    with lab.access.operation():
        for command in commands:
            lab.access.query(command)
    assert lab.execs == commands and lab.sessions == []
