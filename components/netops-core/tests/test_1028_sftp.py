"""The Extreme SFTP readers and writers live in the plugin; netops_core.sftp keeps the shared transport names."""

import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import pytest

from netops_core import hostkey, sftp, ssh, transport_sftp
from netops_core.plugins.xt.adapter import sftp_exos, sftp_fabric_engine
from test_session import key_credential

EXOS = (
    "EXOS_CONFIG_FILE", "EXOS_CONFIG_MAX_BYTES", "EXOS_POLICY_NAME", "EXOS_POLICY_MAX_BYTES", "_exos_batch",
    "read_exos_configuration", "_exos_policy_file", "read_exos_policy", "_policy_buffer", "put_exos_policy",
    "rename_exos_policy", "remove_exos_policy",
)
FABRIC_ENGINE = ("FABRIC_ENGINE_CONFIG_PATH", "read_fabric_engine_configuration")
HOST_KEY_LINE = "192.0.2.10 ssh-ed25519 Zml4dHVyZQ=="


def defined(module):
    names = set()
    for node in ast.parse(Path(module.__file__).read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return names


@pytest.mark.parametrize("module,name", [(sftp_exos, name) for name in EXOS]
                         + [(sftp_fabric_engine, name) for name in FABRIC_ENGINE])
def test_the_plugin_defines_the_name_and_core_does_not(module, name):
    assert name in defined(module) and name not in defined(sftp)


def test_core_hands_out_no_name_of_the_plugin():
    assert sftp.stat is transport_sftp.stat and sftp.SftpError is transport_sftp.SftpError
    # A test that still patches the internals of the transfer here must fail, not pass without an effect.
    for name in ("os", "subprocess", "hostkey", *EXOS, *FABRIC_ENGINE, "missing"):
        with pytest.raises(AttributeError, match=f"has no attribute '{name}'"):
            getattr(sftp, name)


def test_importing_sftp_loads_no_plugin():
    code = ("import sys\nimport netops_core.sftp\n"
            "print([m for m in sys.modules if m.startswith('netops_core.plugins')])")
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert (result.returncode, result.stdout.strip()) == (0, "[]"), result.stderr


FAKE_SFTP = r"""
from pathlib import Path
import sys

known_hosts = Path(next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("UserKnownHostsFile=")))
command = sys.stdin.read()
with open(LOG, "a") as log:
    log.write(repr((known_hosts.read_text().strip(), str(known_hosts.parent), command)) + "\n")
for line in command.splitlines():
    print("sftp> " + line, flush=True)
    verb, *operands = line.split()
    if verb == "ls":
        print(f"-rw------- 1 0 0 {SIZE} Dec 1 10:00 {operands[-1]}", flush=True)
    elif verb == "get":
        with open(operands[1], "wb") as output:
            output.write(PAYLOAD)
"""


@pytest.mark.parametrize("read,name,batches", [
    (sftp_exos.__dict__.get("read_exos_configuration"), "primary.cfg", ("ls", "get")),
    (sftp_fabric_engine.__dict__.get("read_fabric_engine_configuration"), "/intflash/config.cfg", ("ls+get+ls",)),
], ids=["exos", "fabric_engine"])
@pytest.mark.parametrize("extra", [0, 1], ids=["complete", "short"])
def test_a_read_goes_through_a_pinned_client_and_releases_every_workspace(tmp_path, monkeypatch, read, name, batches,
                                                                          extra):
    payload, log = b"configuration\n", tmp_path / "calls"
    client = tmp_path / "bin" / "sftp"
    client.parent.mkdir()
    client.write_text(f"#!{sys.executable}\nLOG, PAYLOAD, SIZE = {str(log)!r}, {payload!r}, {len(payload) + extra}\n"
                      + FAKE_SFTP)
    client.chmod(0o700)
    workspaces = tmp_path / "workspaces"
    workspaces.mkdir()
    monkeypatch.setenv("PATH", str(client.parent))
    monkeypatch.setattr(tempfile, "tempdir", str(workspaces))
    # The suite guards filesystem effects. Use an unnamed inode inside the test mount.
    monkeypatch.setattr(sftp_exos.os, "memfd_create", lambda *_: os.open(tmp_path, os.O_TMPFILE | os.O_RDWR, 0o600))
    target = ("192.0.2.10", 22, key_credential(), HOST_KEY_LINE, name)
    if extra:
        with pytest.raises(sftp.SftpError, match="incomplete"):
            read(*target)
    else:
        assert read(*target) == payload
    calls = [ast.literal_eval(line) for line in log.read_text().splitlines()]
    assert tuple("+".join(line.split()[0] for line in command.splitlines()) for _, _, command in calls) == batches
    assert {pinned for pinned, _, _ in calls} == {HOST_KEY_LINE}
    assert len({workspace for _, workspace, _ in calls}) == len(batches) and list(workspaces.iterdir()) == []


def test_steps_of_one_transfer_keep_their_order(monkeypatch):
    steps = []

    def record(owner, name):
        original = getattr(owner, name)

        def step(*args, **kwargs):
            steps.append(name)
            return original(*args, **kwargs)
        monkeypatch.setattr(owner, name, step)

    for owner, name in ((ssh, "_checked_credential"), (ssh, "_abandoned_removed"), (ssh, "_claimed"),
                        (hostkey, "known_hosts_file"), (ssh, "_prepared"), (ssh, "_released")):
        record(owner, name)

    def run(*_args, **_kwargs):
        steps.append("run")
        raise OSError

    monkeypatch.setattr(sftp_exos.subprocess, "run", run)
    with pytest.raises(sftp.SftpError, match="transfer is unavailable"):
        sftp_exos._exos_batch("192.0.2.10", 22, key_credential(), HOST_KEY_LINE, None, "ls\n")
    assert steps == ["_checked_credential", "_abandoned_removed", "_claimed", "known_hosts_file", "_prepared", "run",
                     "_released"]


class Connection:
    """The open SSH connection of an operation (netops_core.ssh.command_session) without a client process."""

    socket = "/run/netops/control"

    def __init__(self, connected=True, target="same"):
        self.connected, self.target, self.checked = connected, target, []

    def options(self, *target):
        self.checked.append(target)
        if self.target != "same":
            raise ssh.SshError("SSH command session target changed")
        return ["-S", self.socket, "-o", "ProxyCommand=/bin/false"]


def sftp_calls(monkeypatch, *codes):
    calls, left = [], list(codes)

    def run(call, **_kwargs):
        calls.append(call)
        return subprocess.CompletedProcess(call, left.pop(0), b"", b"")

    monkeypatch.setattr(sftp_exos.subprocess, "run", run)
    return calls


SHARED = ["-oControlPath=/run/netops/control", "-oProxyCommand=/bin/false"]


def test_a_read_uses_the_open_connection_of_the_operation(monkeypatch):
    calls, session, credential = sftp_calls(monkeypatch, 0), Connection(), key_credential()
    sftp_exos._exos_batch("192.0.2.10", 22, credential, HOST_KEY_LINE, "rsa-sha1", "ls\n", session=session)
    [call] = calls
    # the first value of an option counts in OpenSSH, so both stand before ControlPath=none and ProxyCommand=none
    assert call[:3] == ["sftp", *SHARED] and "ControlPath=none" in call and "StrictHostKeyChecking=yes" in call
    # the connection is taken only for the same target, account and pinned host key
    assert session.checked == [("192.0.2.10", 22, credential.login, HOST_KEY_LINE, "rsa-sha1", credential)]


@pytest.mark.parametrize("session", [None, Connection(target=None), Connection(connected=False)],
                         ids=["none", "not-opened-yet", "ended"])
def test_a_read_without_an_open_connection_logs_in_as_before(monkeypatch, session):
    calls = sftp_calls(monkeypatch, 0)
    sftp_exos._exos_batch("192.0.2.10", 22, key_credential(), HOST_KEY_LINE, None, "ls\n", session=session)
    assert not set(SHARED) & set(calls[0]) and "StrictHostKeyChecking=yes" in calls[0]


def test_a_refused_channel_falls_back_to_an_own_login(monkeypatch):
    calls = sftp_calls(monkeypatch, 255, 0)
    result = sftp_exos._exos_batch("192.0.2.10", 22, key_credential(), HOST_KEY_LINE, None, "ls\n", session=Connection())
    assert result.returncode == 0 and [call[1] == SHARED[0] for call in calls] == [True, False]


def test_a_connection_of_another_target_is_never_used(monkeypatch):
    calls = sftp_calls(monkeypatch)
    with pytest.raises(sftp.SftpError, match="target changed"):
        sftp_exos._exos_batch("192.0.2.10", 22, key_credential(), HOST_KEY_LINE, None, "ls\n",
                              session=Connection(target="other"))
    assert calls == []
