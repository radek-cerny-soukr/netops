"""Verify that the real exec and PTY clients share one OpenSSH login."""

import os
import pwd
import shutil
import socket
import subprocess
import termios
import time

import pytest

from netops_core import session, ssh
from netops_core.vault import Credential


def _wait_until_raw(terminal):
    """Wait until the client has switched our terminal to raw mode.

    With a shared login the first client process writes the output to the terminal, while the new one switches it.
    Output written before the switch gets a second carriage return from the terminal (\\r\\r\\n).
    """
    deadline = time.monotonic() + 10
    while True:
        _, output, _, local, *_ = termios.tcgetattr(terminal._fd)
        if not output & termios.OPOST and not local & termios.ECHO:
            return
        assert time.monotonic() < deadline, "the client did not switch the terminal to raw mode"
        time.sleep(0.01)


def test_one_login_for_exec_and_pty(tmp_path):
    sshd = shutil.which("sshd")
    keygen = shutil.which("ssh-keygen")
    if sshd is None or keygen is None or shutil.which("ssh") is None:
        pytest.skip("OpenSSH client, key generator and sshd are required")

    host = "127.0.0.1"
    with socket.socket() as reserve:
        reserve.bind((host, 0))
        port = reserve.getsockname()[1]
    client, server = tmp_path / "client", tmp_path / "server"
    for path in (client, server):
        subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True)
    key_line = f"[{host}]:{port} " + " ".join(server.with_suffix(".pub").read_text().split()[:2])
    user = pwd.getpwuid(os.getuid()).pw_name
    settings = tmp_path / "sshd_config"
    settings.write_text("\n".join([
        f"ListenAddress {host}", f"Port {port}", f"HostKey {server}", f"PidFile {tmp_path / 'pid'}",
        f"AuthorizedKeysFile {client.with_suffix('.pub')}", "StrictModes no", "LogLevel VERBOSE",
        "PasswordAuthentication no", "KbdInteractiveAuthentication no", "UsePAM no",
        "PermitRootLogin prohibit-password", f"AllowUsers {user}",
    ]) + "\n")
    config_check = subprocess.run([sshd, "-t", "-f", str(settings)], capture_output=True, timeout=5)
    if b"Missing privilege separation directory:" in config_check.stderr:
        pytest.skip(config_check.stderr.decode().strip())
    assert config_check.returncode == 0, config_check.stderr.decode()
    log = tmp_path / "sshd.log"
    with subprocess.Popen([sshd, "-D", "-E", str(log), "-f", str(settings)],
                          stdin=subprocess.DEVNULL) as daemon:
        try:
            deadline = time.monotonic() + 5
            while not (log.exists() and "Server listening" in log.read_text()):
                assert daemon.poll() is None, log.read_text() if log.exists() else "sshd exited"
                assert time.monotonic() < deadline, "sshd did not bind"
                time.sleep(0.05)

            auth = Credential("loopback", "ssh-key", client.read_text(), user)
            with ssh.command_session() as control:
                first = ssh.run_command(host, port, user, auth, key_line, "printf first", session=control)
                assert first.stdout == b"first" and control.connected
                with session.Session(host, port, user, auth, key_line, legacy_ssh=None,
                                     timeout_seconds=10, session=control) as terminal:
                    _wait_until_raw(terminal)
                    terminal.send("printf '%s\\n' netops-multiplex-proof")
                    terminal.expect([b"\r\nnetops-multiplex-proof\r\n"], 10)
                last = ssh.run_command(host, port, user, auth, key_line, "printf last", session=control)
                assert last.stdout == b"last"
            assert log.read_text().count("Accepted publickey for ") == 1
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)
