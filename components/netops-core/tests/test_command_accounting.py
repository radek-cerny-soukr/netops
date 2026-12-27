"""When a device command counts as sent and what keeps the limit of its reservation."""

import errno
import os
import re
import shutil
import socket
import sys
from types import SimpleNamespace

import pytest

from netops_core import ssh
from netops_core.plugins.ft.identity.dialog import _FortinetSession
from netops_core.plugins.ft.read import diagnostic_reads, exec as ft_exec
from netops_core.session import SessionError
from netops_core.transport_read import PlannedCommands, PlannedCostExceeded, sending, was_sent
from test_fortinet_session import PUBLIC_KEY
from test_session import PtySpawn, password_credential, session as pty_session


def test_a_command_that_did_not_leave_is_charged_but_not_reported():
    counter = PlannedCommands(2)
    for _ in range(2):
        with pytest.raises(OSError), sending(counter.charge):
            raise OSError("closed")
    with pytest.raises(PlannedCostExceeded) as caught, sending(counter.charge):
        pytest.fail("the limit counts the attempts")
    assert (counter.charged, counter.sent, counter.exceeded, caught.value.sent) == (2, 0, True, 0)


@pytest.mark.parametrize(("unsent", "sent"), [(True, 0), (False, 1)])
def test_a_failed_exchange_counts_unless_its_transport_names_it_unsent(unsent, sent):
    counter = PlannedCommands(1)
    error = SessionError("lost", code="disconnected")
    error.unsent = unsent
    with pytest.raises(SessionError), sending(counter.charge, sent=was_sent):
        raise error
    assert counter.sent == sent


def test_a_body_without_a_counter_runs():
    with sending(None), sending(lambda: None):
        pass


class Closed:
    """A session that the device closed: nothing can be written to it."""

    _last_prompt = b"sample # "

    def _refuse(self, *args, **options):
        error = SessionError("already closed")
        error.unsent = True
        raise error

    send = run = _refuse

    def close(self):
        pass


@pytest.mark.parametrize("method", ["command", "navigate", "exec_text", "leave"])
def test_a_closed_fortinet_shell_reports_no_command(method):
    counter = PlannedCommands(3)
    services = diagnostic_reads.ShellServices(lambda seconds: seconds, counter.charge, PlannedCostExceeded, None, None)
    shell = diagnostic_reads._FortiosDiagnosticShell(Closed(), services=services)
    call = getattr(shell, method)
    if method == "leave":
        call(shell.prompt)
    else:
        with pytest.raises(SessionError):
            call(*(("end",) if method == "navigate" else ("get system arp", 5)))
    assert (counter.charged, counter.sent) == (1, 0)


def test_a_closed_fortinet_session_reports_no_catalogue_command():
    counter = PlannedCommands(3)
    reader = SimpleNamespace(session=lambda platform: Closed())
    with pytest.raises(SessionError):
        ft_exec.fortinet_exec(reader, "fortinet", "get system status", read_timeout=lambda seconds: seconds,
                              timeout_seconds=5, charge_command=counter.charge, cli_refused=None)
    assert (counter.charged, counter.sent) == (1, 0)


@pytest.fixture
def client(tmp_path, monkeypatch):
    """A local SSH client that writes its own log (`-E`) or stderr, then the output, and fails with `rc`."""
    def install(closing="", *, output=b"", stderr=b"", rc=255):
        program = tmp_path / "ssh"
        program.write_text(
            f"#!{sys.executable}\nimport os, sys\n"
            "log = os.open(sys.argv[sys.argv.index('-E') + 1], os.O_WRONLY | os.O_CREAT) if '-E' in sys.argv else 2\n"
            f"os.write(1, {output!r})\nos.write(2, {stderr!r})\nos.write(log, {closing.encode()!r})\nsys.exit({rc})\n")
        program.chmod(0o700)
        monkeypatch.setattr(ssh, "SSH_BINARY", str(program))
    return install


def failed(**options):
    with pytest.raises(ssh.SshError) as caught:
        ssh.run_command("192.0.2.10", 22, "reader", password_credential(), f"192.0.2.10 {PUBLIC_KEY}", "show version",
                        **options)
    return caught.value


REFUSED = "ssh: connect to host 192.0.2.10 port 22: Connection refused\n"
LOST_EXCHANGE = "kex_exchange_identification: Connection closed by remote host\nConnection closed by 192.0.2.10 port 22\n"
BEFORE_LOGIN = (
    REFUSED,
    "ssh: connect to host 192.0.2.10 port 22: Network is unreachable\n",
    "ssh: Could not resolve hostname switch: Name does not resolve\n",
    LOST_EXCHANGE,
    "reader@192.0.2.10: Permission denied (password).\n",
)
UNPROVEN = (
    "Connection reset by 192.0.2.10 port 22\n",
    "Connection to 192.0.2.10 closed by remote host.\n",
    "Read from remote host 192.0.2.10: Connection timed out\n",
    "client_loop: send disconnect: Connection refused\n",
    "Host key verification failed.\n",
    "Unable to negotiate with 192.0.2.10 port 22: no matching cipher found.\n",
    "service: Connection refused\n",
    "something new\n",
    "",
)


@pytest.mark.parametrize(("closing", "unsent"), [
    *((closing, True) for closing in BEFORE_LOGIN), *((closing, False) for closing in UNPROVEN)])
def test_only_the_own_log_of_the_client_proves_that_the_command_did_not_leave(client, closing, unsent):
    client(closing)
    assert was_sent(failed(separate_client_log=True)) is not unsent


@pytest.mark.parametrize("closing", (*BEFORE_LOGIN, *UNPROVEN))
def test_the_shared_stderr_proves_nothing(client, closing):
    """The remote command writes there too, for example `service: Connection refused` with status 255."""
    client(closing)
    assert was_sent(failed())


def test_remote_stderr_beside_the_client_log_proves_nothing(client):
    client(stderr=REFUSED.encode())
    assert was_sent(failed(separate_client_log=True))


@pytest.mark.parametrize("consumed", [False, True])
@pytest.mark.parametrize("separate", [False, True])
def test_a_command_with_output_was_sent(client, separate, consumed):
    client(REFUSED, output=b"partial")
    taken = []
    error = failed(separate_client_log=separate, **({"stdout_consumer": taken.append} if consumed else {}))
    assert was_sent(error) and taken == ([b"partial"] if consumed else [])


def test_a_shared_connection_lost_after_the_command_proves_nothing(client, tmp_path):
    client(LOST_EXCHANGE)
    later = SimpleNamespace(options=lambda *args: ["-o", "ProxyCommand=/bin/false"])
    assert was_sent(failed(separate_client_log=True, session=later))
    first = SimpleNamespace(options=lambda *args: [])
    assert not was_sent(failed(separate_client_log=True, session=first))


def test_the_openssh_client_names_a_refused_connection_in_its_own_log(monkeypatch):
    if shutil.which("ssh") is None:
        pytest.skip("the OpenSSH client is required")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))  # bound but not listening, so the connection is refused
        port = reserve.getsockname()[1]
        with pytest.raises(ssh.SshError) as caught:
            ssh.run_command("127.0.0.1", port, "reader", password_credential(), f"[127.0.0.1]:{port} {PUBLIC_KEY}",
                            "show version", separate_client_log=True, timeout_seconds=20)
    assert caught.value.connection_refused and not was_sent(caught.value)


def test_a_client_that_did_not_start_sent_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(ssh, "SSH_BINARY", str(tmp_path / "missing"))
    error = failed()
    assert str(error) == "cannot run ssh to 192.0.2.10 (FileNotFoundError)" and not was_sent(error)


@pytest.mark.parametrize("consumed", [False, True])
def test_a_read_fault_of_a_running_client_is_no_failed_start(client, monkeypatch, consumed):
    client(output=b"partial", rc=0)
    read, taken, faults = os.read, [], []

    def broken(descriptor, size):
        if size != ssh.READ_CHUNK or faults:
            return read(descriptor, size)
        chunk = read(descriptor, size)
        if chunk == b"partial":
            monkeypatch.setattr(ssh.os, "read", lost)
        return chunk

    def lost(descriptor, size):
        faults.append(size)
        monkeypatch.setattr(ssh.os, "read", read)
        raise OSError(errno.EIO, "lost")

    monkeypatch.setattr(ssh.os, "read", broken)
    error = failed(**({"stdout_consumer": taken.append} if consumed else {}))
    assert faults and taken == ([b"partial"] if consumed else [])
    assert str(error) == "cannot run ssh to 192.0.2.10 (OSError)" and was_sent(error)


def test_a_wait_fault_of_a_running_client_is_no_failed_start(client, monkeypatch):
    client(output=b"partial", rc=0)
    wait, faults = ssh.subprocess.Popen.wait, []

    def broken(process, timeout=None):
        if not faults:
            faults.append(timeout)
            raise OSError(errno.ECHILD, "lost")
        return wait(process, timeout=timeout)

    monkeypatch.setattr(ssh.subprocess.Popen, "wait", broken)
    assert was_sent(failed()) and faults


def test_a_stopped_client_may_have_sent_the_command():
    def stopped(call, **options):
        raise ssh.subprocess.TimeoutExpired("ssh", 5)
    assert was_sent(failed(run=stopped))


def test_a_read_of_a_closed_session_says_nothing_about_the_line_sent_before():
    spawn = PtySpawn()
    handle = pty_session(spawn)
    handle.expect(["login: "], 10)
    handle.send("show version")
    handle.close()
    with pytest.raises(SessionError, match="already closed") as read:
        handle.expect(["ruckus> "], 1)
    with pytest.raises(SessionError, match="already closed") as write:
        handle.send("show version")
    assert was_sent(read.value) and not was_sent(write.value)


def test_a_fortinet_answer_from_a_closed_session_says_nothing_about_its_command():
    shell = object.__new__(_FortinetSession)
    shell._closed, shell._fd, shell._workspace, shell._owner, shell._pid = False, 1, None, None, None
    shell.host, shell._prompt_pattern, shell._last_prompt = "192.0.2.10", re.compile(rb"sample # "), b"sample # "
    shell._expected_prompt = lambda *args: b"sample # "
    shell.send = lambda command: None
    shell.close = lambda: None
    services = diagnostic_reads.ShellServices(lambda seconds: seconds, lambda: None, PlannedCostExceeded, None, None)
    reader = diagnostic_reads._FortiosDiagnosticShell(shell, services=services)
    shell._closed = True
    with pytest.raises(SessionError, match="already closed") as caught:
        reader.exec_text("get system arp", 5)
    assert was_sent(caught.value)
