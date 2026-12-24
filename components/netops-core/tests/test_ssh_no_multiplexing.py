"""A connection without a command session is never shared, whatever the user's OpenSSH configuration asks for.

Linux Admin proves with two new logins that a change left the access working; a command sent through an open control
connection would prove nothing. The real OpenSSH client resolves the options that run_command built (ssh -G).
"""

import shutil
import subprocess
from types import SimpleNamespace

import pytest

from netops_core import ssh

HOST = "192.0.2.10"
HOST_KEY_LINE = HOST + " ssh-ed25519 cmVwbGFjZS1tZS1ob3N0LWtleS1tYXRlcmlhbC1B"

pytestmark = pytest.mark.skipif(shutil.which("ssh") is None, reason="the OpenSSH client resolves the options")


class Credential:
    login = "netops-admin"

    def __init__(self, kind):
        self.kind = kind

    def use(self):
        return "synthetic-test-value"


@pytest.fixture
def user_config(tmp_path):
    path = tmp_path / "config"
    path.write_text("Host *\n  ControlMaster auto\n  ControlPersist 10m\n  ControlPath %s/shared-%%C\n" % tmp_path)
    return str(path)


def resolved(call, config):
    """The settings of the client for a command line whose configuration file is config."""
    call = list(call)
    assert call.count(ssh.CONFIG_FILE) == 1 and call[call.index(ssh.CONFIG_FILE) - 1] == "-F"
    call[call.index(ssh.CONFIG_FILE)] = config
    answer = subprocess.run([call[0], "-G", *call[1:-1]], capture_output=True, text=True, timeout=30, check=True)
    return dict(line.partition(" ")[::2] for line in answer.stdout.splitlines())


def command_line(kind, session=None):
    """The command line run_command hands to the client."""
    calls = []

    def client(call, **_options):
        calls.append(call)
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    ssh.run_command(HOST, 22, None, Credential(kind), HOST_KEY_LINE, "id -un", run=client, session=session)
    return calls[0]


@pytest.mark.parametrize("kind", [ssh.KIND_KEY, ssh.KIND_PASSWORD])
def test_a_user_configuration_cannot_share_the_connection(user_config, kind):
    call = command_line(kind)
    settings = resolved(call, user_config)
    assert settings["controlmaster"] == "false"
    assert settings.get("controlpath", "none") == "none"
    # the same configuration does share a connection of a client without these options
    plain = [part for part in call if not part.startswith(("ControlMaster=", "ControlPath="))]
    plain = [part for index, part in enumerate(plain) if part != "-o" or plain[index + 1] != "-o"]
    shared = resolved(plain, user_config)
    assert shared["controlmaster"] == "auto" and "/shared-" in shared["controlpath"]


def test_a_command_session_still_shares_its_own_connection(user_config):
    # Junos and EOS run their commands through one control connection of the session, not of the user
    with ssh.command_session() as session:
        settings = resolved(command_line(ssh.KIND_KEY, session), user_config)
        assert settings["controlmaster"] == "true"
        assert settings["controlpath"] == str(session.socket)
