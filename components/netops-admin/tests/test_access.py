from __future__ import annotations

from types import SimpleNamespace

import pytest

from netops_admin import access, errors, plugin_host
from netops_admin.fortinet_execution import exec_fortios

cisco_accounts = plugin_host.cisco_layer("plan.cisco_accounts")
exec_ios = plugin_host.cisco_layer("adapter.exec_ios")

exec_exos = plugin_host.xt_layer("adapter.exec_exos")


class Shell:
    def __init__(self, answers):
        self.pending = answers.pop(0)
        self.answers = answers
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def discard(self, data):
        return len(data)

    def send(self, line):
        self.sent.append(line)
        self.pending += self.answers.pop(0) if self.answers else b""

    def expect(self, patterns, timeout):
        best = None
        for index, pattern in enumerate(patterns):
            found = self.pending.find(pattern)
            if found >= 0 and (best is None or found < best[1]):
                best = (index, found, pattern)
        if best is None:
            raise access.session.SessionError("timed out waiting for %r" % patterns)
        end = best[1] + len(best[2])
        data, self.pending = self.pending[:end], self.pending[end:]
        return best[0], data


def device_access(shell):
    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(legacy_ssh=None)
    handle._session = lambda **_options: shell
    return handle


@pytest.mark.parametrize("remaining_after_scan", [3, 0])
def test_query_budget_includes_host_key_scan(monkeypatch, remaining_after_scan):
    reader = device_access(None)
    reader.device = SimpleNamespace(name="fixture", platform="junos", address="192.0.2.1", port=22, legacy_ssh=None,
                                    host_key_fingerprint="SHA256:" + "A" * 43)
    reader.credential = object()
    reader._host_key_lines = {}
    remaining = 10
    reader.read_time_left = lambda: remaining
    timeouts = []

    def scan(address, port, fingerprint, timeout, *, legacy):
        nonlocal remaining
        timeouts.append(timeout)
        remaining = remaining_after_scan
        return "example public host key"

    def query(*args, timeout_seconds, **kwargs):
        timeouts.append(timeout_seconds)
        return SimpleNamespace(rc=0, stdout=b"valid response\n")

    monkeypatch.setattr(access.hostkey, "scan", scan)
    monkeypatch.setattr(access.ssh, "run_command", query)
    if remaining_after_scan:
        assert reader.query("show version").strip() == "valid response"
        assert timeouts == [10, 3]
    else:
        with pytest.raises(access.AccessError, match="no time left"):
            reader.query("show version")
        assert timeouts == [10]


def test_fortios_prompt_right_after_login_is_found():
    shell = Shell([b"FortiGate-60F $ ",
                   b"config firewall address\r\nFortiGate-60F (address) $ ",
                   b"end\r\nFortiGate-60F $ "])
    spec = exec_fortios.prompt_spec("FortiGate-60F")
    assert device_access(shell).apply(["config firewall address", "end"], spec) == 2


@pytest.mark.parametrize("prompts", [True, False])
def test_ios_local_account_deletion_confirms_only_when_prompted(prompts):
    command = "no username acceptance"
    answers = [b"Cisco# ", b"configure terminal\r\nCisco(config)#"]
    reply = b"no username acceptance\r\n"
    if prompts:
        answers.extend([reply + b"Remove the username? [confirm]", b"\r\nCisco(config)#"])
    else:
        answers.append(reply + b"Cisco(config)#")
    answers.append(b"end\r\nCisco#")
    shell = Shell(answers)
    device = device_access(shell)
    steps = ["configure terminal", command, "end"]
    plan = {"platform": "iosxe", "table": "local-account", "op": "delete", "commands": steps,
            cisco_accounts.FIELD: {}}
    spec = cisco_accounts.spec_for_write(device, exec_ios.prompt_spec("Cisco"), plan)

    assert device.apply(steps, spec) == len(steps)
    assert shell.sent == ["configure terminal", command, *([""] if prompts else []), "end"]


def test_exos_unsaved_marker_is_read_from_the_login_prompt():
    spec = exec_exos.prompt_spec("sw-lab")
    assert device_access(Shell([b"\r\n* sw-lab.1 # "])).login_prefix(spec) == b"*"
    assert device_access(Shell([b"\r\nsw-lab.1 # "])).login_prefix(spec) == b""


def test_exos_profile_body_and_prompted_save_are_sent_as_steps():
    spec = exec_exos.prompt_spec("sw-lab")
    shell = Shell([b"sw-lab.1 # ",
                   b"create upm profile p\r\nStart typing the profile\r\n",
                   b"delete vlan guest\r\n",
                   b".\r\n* sw-lab.2 # ",
                   b"save configuration\r\noverwrite it? (y/N) ",
                   b"Yes\r\nConfiguration saved.\r\nsw-lab.3 # "])
    steps = [("ask", "create upm profile p", b"Start typing"), ("raw", "delete vlan guest"), ".",
             ("ask", "save configuration", b"(y/N)"), "y"]
    assert device_access(shell).apply(steps, spec) == 5
    assert shell.sent == ["create upm profile p", "delete vlan guest", ".", "save configuration", "y"]


def test_exos_error_answer_stops_the_session():
    spec = exec_exos.prompt_spec("sw-lab")
    shell = Shell([b"sw-lab.1 # ",
                   b"delete vlan guest\r\n        ^\r\n%% Invalid input detected at '^' marker.\r\nsw-lab.2 # ",
                   b"never sent"])
    try:
        device_access(shell).apply(["delete vlan guest", "create vlan other tag 5"], spec)
    except access.AccessError as error:
        assert error.accepted_lines == 0 and "line 1" in str(error)
    else:
        raise AssertionError("an error answer must stop the session")
    assert shell.sent == ["delete vlan guest"]


@pytest.mark.parametrize("send_fails", [False, True])
def test_line_sent_reports_a_successful_send_even_without_a_reply(send_fails):
    class WriteShell(Shell):
        def send(self, line):
            if send_fails:
                raise access.session.SessionError("session closed before the line was sent")
            super().send(line)

    shell = WriteShell([b"sw-lab.1 # "])
    handle = device_access(shell)
    sent = []
    handle.line_sent = sent.append
    with pytest.raises(access.AccessError) as failure:
        handle.apply(["delete vlan guest"], exec_exos.prompt_spec("sw-lab"))
    assert failure.value.accepted_lines == 0
    assert sent == ([] if send_fails else [1])
    assert shell.sent == ([] if send_fails else ["delete vlan guest"])


def test_fortios_refusal_names_the_object_the_line_and_the_device_answer():
    spec = exec_fortios.prompt_spec("fw-lab")
    shell = Shell([b"fw-lab $ ",
                   b"config system accprofile\r\nfw-lab (accprofile) $ ",
                   b'edit "netops-sg-x-p"\r\nnew entry \'netops-sg-x-p\' added\r\nfw-lab (netops-sg-x-p) $ ',
                   b"set fwgrp read-write\r\nfw-lab (netops-sg-x-p) $ ",
                   b"next\r\nobject set operator error, -672 discard the setting\r\nCommand fail. Return code -672\r\n"
                   b"fw-lab (netops-sg-x-p) $ ",
                   b"never sent"])
    lines = ["config system accprofile", 'edit "netops-sg-x-p"', "set fwgrp read-write", "next", "end"]
    try:
        device_access(shell).apply(lines, spec)
    except access.AccessError as error:
        assert error.accepted_lines == 3
        assert str(error) == ('line 4 (config system accprofile, edit "netops-sg-x-p") was refused by the device:'
                              " object set operator error, -672 discard the setting | Command fail. Return code -672")
    else:
        raise AssertionError("an error answer must stop the session")
    assert shell.sent == lines[:4]


def test_the_check_account_uses_its_own_management_address(monkeypatch):
    calls, scans = [], []

    def run_command(address, port, login, credential, host_key_line, command, **options):
        calls.append((address, credential.login, host_key_line))
        return SimpleNamespace(rc=250 if credential.login == "netops-check" else 0, stdout=b"Port:\t10\n")

    def scan(address, port, pin, timeout, legacy=None):
        scans.append(address)
        return "%s ssh-rsa AAAA" % address

    monkeypatch.setattr(access.ssh, "run_command", run_command)
    monkeypatch.setattr(access.hostkey, "scan", scan)
    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(name="fixture", address="192.0.2.1", check_address="198.51.100.1", port=22,
                                    host_key_fingerprint="SHA256:x", legacy_ssh=None, platform="exos")
    handle.credential = SimpleNamespace(login="netops-rw")
    handle.check_credential = SimpleNamespace(login="netops-check")
    handle._host_key_lines = {}
    handle.check_query("show ports 10 information detail")
    handle.query("show switch")
    assert calls[0][:2] == ("198.51.100.1", "netops-check") and calls[0][2].startswith("198.51.100.1 ")
    assert calls[1][:2] == ("192.0.2.1", "netops-rw") and calls[1][2].startswith("192.0.2.1 ")
    assert scans == ["198.51.100.1", "192.0.2.1"]


def test_query_status_gives_the_exit_status_of_a_port_without_poe(monkeypatch):
    """Measured: show inline-power info ports N of a port without PoE ends with exit status 250."""
    answers = {"show inline-power info ports 13": (250, b"Port 13 is not inline-power capable\n", b""),
               "show inline-power info ports 10": (0, b"Port  State\n", b"")}

    def run_command(address, port, login, credential, host_key_line, command, **options):
        rc, stdout, stderr = answers[command]
        return SimpleNamespace(rc=rc, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(access.ssh, "run_command", run_command)
    monkeypatch.setattr(access.hostkey, "scan", lambda address, port, pin, timeout, legacy=None: "%s ssh-rsa AAAA" % address)
    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(name="fixture", address="192.0.2.1", check_address=None, port=22,
                                    host_key_fingerprint="SHA256:x", legacy_ssh=None, platform="exos")
    handle.credential = SimpleNamespace(login="netops-rw")
    handle._host_key_lines = {}
    handle.read_seconds = None
    rc, text = handle.query_status("show inline-power info ports 13")
    assert rc == 250 and "Port 13 is not inline-power capable" in text
    assert handle.query_status("show inline-power info ports 10")[0] == 0
    try:
        handle.query("show inline-power info ports 13")
    except access.AccessError as error:
        assert "exit status 250" in str(error)
    else:
        raise AssertionError("the plain query must keep refusing a non-zero exit status")


# measured (ref admin-exos-184 N01, x440-refusal-diagnostic.jsonl): the OpenSSH client of the runtime image writes
# this warning to stderr of every exec call to the X440
SSH_PQ_WARNING = (b"** WARNING: connection is not using a post-quantum key exchange algorithm.\r\n"
                  b"** This session may be vulnerable to \"store now, decrypt later\" attacks.\r\n"
                  b"** The server may need to be upgraded. See https://openssh.com/pq.html\r\n")


def stderr_access(monkeypatch, answers, platform="exos"):
    def run_command(address, port, login, credential, host_key_line, command, **options):
        rc, stdout, stderr = answers[command]
        return access.ssh.Result(rc=rc, stdout=stdout, said="", started_at="a", finished_at="b", stderr=stderr)

    monkeypatch.setattr(access.ssh, "run_command", run_command)
    monkeypatch.setattr(access.hostkey, "scan", lambda address, port, pin, timeout, legacy=None: "%s ssh-rsa AAAA" % address)
    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(name="fixture", address="192.0.2.1", check_address=None, port=22,
                                    host_key_fingerprint="SHA256:x", legacy_ssh=None, platform=platform)
    handle.credential = SimpleNamespace(login="netops-rw")
    handle.check_credential = SimpleNamespace(login="netops-check")
    handle._host_key_lines = {}
    return handle


def test_ssh_client_warning_on_stderr_keeps_the_poe_not_capable_code(monkeypatch):
    """Exit status 250, the single stdout line and the SSH client warning on stderr give poe_not_capable."""
    import pytest
    command = "show inline-power info ports 13"
    handle = stderr_access(monkeypatch, {command: (250, b"Port 13 is not inline-power capable\n", SSH_PQ_WARNING)})
    rc, text = handle.query_status(command)
    assert rc == 250 and text.split() == "Port 13 is not inline-power capable".split()
    assert "post-quantum" in handle.last_stderr and "post-quantum" not in text
    plan = {"key": "13", "prechecks": []}
    with pytest.raises(errors.NotInlinePower) as refused:
        exec_exos._poe_prechecks(handle, None, plan, "")
    assert refused.value.reason_codes == ["poe_not_capable"]
    assert plan["prechecks"] == []


def test_ssh_client_warning_on_stderr_does_not_reach_the_inline_power_table(monkeypatch):
    command = "show inline-power info ports 10"
    table = (b"Port      State            Class     Volts   Curr  Power  Fault\n"
             b"                                            (mA)   (Watts)\n"
             b"10        searching        ------     0.0      0   0.00  None\n")
    handle = stderr_access(monkeypatch, {command: (0, table, SSH_PQ_WARNING)})
    rc, text = handle.query_status(command)
    assert rc == 0 and "WARNING" not in text and "Port" in text


def test_stderr_only_answers_stay_joined_for_the_readers_that_need_them(monkeypatch):
    handle = stderr_access(monkeypatch, {"show switch": (0, b"", b"answer on stderr\n"),
                                         "show accounts": (0, b"", b"admin\n")})
    assert "answer on stderr" in handle.diagnose_query("show switch")
    assert "admin" in handle.own_query("show accounts")


# verification: the refusal exactly as the runtime engine image received it live on 2026-11-17 from X440 port 13 and
# X435 port 9 over a lab R/W account (EXOS 33.7.1.6-patch1-11): stdout "Port N is not inline-power capable", exit status 250,
# and the OpenSSH post-quantum warning on stderr. The replay goes through DeviceAccess._query, as the live call did.
def _replay(name):
    from pathlib import Path
    base = Path(__file__).resolve().parent / "fixtures" / "exos_port_poe" / name
    return (base.with_suffix(".stdout").read_bytes(), base.with_suffix(".stderr").read_bytes())



@pytest.mark.parametrize(("name", "port"), [("x440__441-ip-nopoe-exec", "13"), ("x435__441-ip-nopoe-exec", "9")])
def test_live_refusal_with_ssh_warning_replays_as_poe_not_capable(monkeypatch, name, port):
    from netops_admin import plugin_host
    exos = plugin_host.xt_layer("plan.exos")
    stdout, stderr = _replay(name)
    assert b"post-quantum" in stderr and stdout.strip() == ("Port %s is not inline-power capable" % port).encode()
    command = "show inline-power info ports %s" % port
    handle = stderr_access(monkeypatch, {command: (250, stdout, stderr)})
    rc, text = handle.query_status(command)
    assert rc == 250 and exos.poe_not_capable_answer(rc, text, port)
    plan = {"key": port, "prechecks": []}
    with pytest.raises(errors.NotInlinePower) as refused:
        exec_exos._poe_prechecks(handle, None, plan, "")
    assert refused.value.reason_codes == ["poe_not_capable"] and plan["prechecks"] == []
    # root cause of N01 (verification, source 72c1fca): the answer joined with stderr is not the single measured line,
    # so the detector refused it and the precheck fell through to the generic refusal
    joined = handle._query(handle.credential, command, any_status=True, with_stderr=True)
    assert not exos.poe_not_capable_answer(250, joined, port)


@pytest.mark.parametrize("name", ["x440__441-ip-nopoe-exec", "x435__441-ip-nopoe-exec"])
def test_live_refusal_with_another_exit_status_keeps_the_generic_refusal(monkeypatch, name):
    stdout, stderr = _replay(name)
    port = stdout.split()[1].decode()
    command = "show inline-power info ports %s" % port
    handle = stderr_access(monkeypatch, {command: (254, stdout, stderr)})
    with pytest.raises(Exception) as caught:
        exec_exos._poe_prechecks(handle, None, {"key": port, "prechecks": []}, "")
    assert not isinstance(caught.value, errors.NotInlinePower)


class LingerShell(Shell):
    def __init__(self, answers, code="disconnected", final=""):
        super().__init__(answers)
        self.lingered = []
        self.code = code
        self.final = final

    def expect(self, patterns, timeout):
        if list(patterns) == [access.LINGER_NEVER]:
            self.lingered.append(timeout)
            raise access.session.SessionError("no further reply", final=self.final, code=self.code)
        return super().expect(patterns, timeout)


@pytest.mark.parametrize(("code", "final", "completed"), [
    ("disconnected", "", True),
    ("disconnected", "Connection to 192.0.2.2 closed by remote host.", True),
    ("timeout", "", False),
    ("terminal", "", False),
    ("output_limit", "", False),
    ("disconnected", "client_loop: send disconnect: Broken pipe", True),
    ("disconnected", "client_loop: send disconnect: Permission denied", False),
    ("disconnected", "Timeout, server 192.0.2.2 not responding.", True),
    ("timeout", "Timeout, server 192.0.2.2 not responding.", False),
])
def test_a_linger_step_completes_only_on_peer_disconnect(code, final, completed):
    shell = LingerShell([b"sw-lab.1 # ",
                         b"reboot\r\n\rAre you sure you want to reboot the switch? (y/N) ",
                         b"Yes\r\n\r"], code, final)
    steps = [("ask", "reboot", b"(y/N) "), ("ask", "y", b"Yes\r\n"), ("linger", 60)]
    handle, spec = device_access(shell), exec_exos.prompt_spec("sw-lab")
    options_seen = []

    def open_session(**options):
        options_seen.append(options)
        return shell

    handle._session = open_session
    if completed:
        assert handle.apply(steps, spec) == 3
    else:
        with pytest.raises(access.AccessError) as failure:
            handle.apply(steps, spec)
        assert failure.value.accepted_lines == 2
    assert shell.sent == ["reboot", "y"] and shell.lingered == [60]
    assert options_seen == [{"keepalive": True}]


def test_ssh_keepalives_are_opt_in():
    args = ("192.0.2.2", 22, "admin", "/known_hosts")
    opted_in = access.session.argv(*args, keepalive=True)
    assert opted_in[4:8] == ["-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"]
    assert opted_in[:4] + opted_in[8:] == access.session.argv(*args)


def test_terminal_reports_wait_without_losing_the_delayed_disconnect_diagnostic(monkeypatch):
    from netops_core import transport_session as transport

    shell = object.__new__(transport.Session)
    shell._closed, shell._fd, shell._pending = False, 7, b"\r"
    shell.host, shell.seen_bytes, shell.max_transcript_bytes = "sw-lab", 0, 4096
    now = 0.0
    chunks = iter((b"client_loop: send disconnect: ", b"Broken pipe\r\n", b""))

    def select(readers, _writers, _errors, seconds):
        nonlocal now
        now += seconds
        return (readers if now >= 136.35 else []), [], []

    monkeypatch.setattr(transport, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(transport, "select", SimpleNamespace(select=select))
    monkeypatch.setattr(transport, "os", SimpleNamespace(read=lambda _fd, _size: next(chunks)))
    progress = []
    with pytest.raises(transport.SessionError) as failure:
        shell.expect([access.LINGER_NEVER], 240, on_wait=progress.append)
    assert failure.value.code == "disconnected"
    assert failure.value.final == "client_loop: send disconnect: Broken pipe"
    assert progress[0] == 0 and 136.35 < progress[-1] < 137


@pytest.mark.parametrize("step", [("linger", 0), ("linger", True), ("linger", access.LINGER_MAX_SECONDS + 1),
                                  ("linger", "60"), ("linger",), ("linger", 60, "x")])
def test_an_invalid_linger_step_is_refused_before_any_line(step):
    shell = LingerShell([b"sw-lab.1 # "])
    with pytest.raises(access.AccessError) as failure:
        device_access(shell).apply([step], exec_exos.prompt_spec("sw-lab"))
    assert "unknown session step" in str(failure.value) and shell.sent == [] and shell.lingered == []
