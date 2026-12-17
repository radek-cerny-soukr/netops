"""Compare the shared SSH path with the original Core entry points."""

import base64
from pathlib import Path

import pytest

from netops_core import hostkey, ssh
from netops_core.transport import SshProfile, SshTarget
from test_hostkey import FakeRun as Keyscan, OTHER_PIN
from test_ssh import (
    COMMAND, HOST, HOST_KEY_LINE, LEGACY_OPTIONS, LEGACY_PROFILE, LOGIN, MOMENT,
    PIN, PORT, FakeRun, key_credential, options_of, password_credential,
)

# Synthetic Ed25519 public key with the OpenSSH length prefixes.
BLOB = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + bytes(range(32))).decode()
KEY = "ssh-ed25519 " + BLOB


@pytest.mark.parametrize("credential", [key_credential, password_credential])
def test_one_scan_for_two_commands_matches_original_transport(credential):
    scan = Keyscan()
    target = SshTarget(HOST, PORT, PIN, SshProfile(False), timeout_seconds=7, keyscan=scan)
    direct = FakeRun()
    client = FakeRun()
    for command in (COMMAND, "status"):
        options = dict(timeout_seconds=4, now=lambda: MOMENT)
        expected = ssh.run_command(
            HOST, PORT, LOGIN, credential(), HOST_KEY_LINE, command, run=direct, **options
        )
        assert target.run_command(LOGIN, credential(), command, run=client, **options) == expected
        assert client.known_hosts == direct.known_hosts == HOST_KEY_LINE + "\n"
        assert client.argv()[-1] == command
        assert client.calls[-1]["kwargs"]["timeout"] == 4
        assert not Path(client.workspace).exists()
    assert len(scan.calls) == 1
    assert scan.calls[0]["kwargs"]["timeout"] == 7


def test_enrolled_key_is_bound_to_port_and_profile_without_scan():
    scan = Keyscan()
    client = FakeRun()
    profile = SshProfile(True, legacy_ssh=LEGACY_PROFILE, suppress_login_banner=True)
    target = SshTarget(HOST, 2222, hostkey.fingerprint_of(BLOB), profile, public_key=KEY, keyscan=scan)
    target.run_command(None, key_credential(), COMMAND, run=client)
    assert not scan.calls
    assert client.known_hosts == f"[{HOST}]:2222 {KEY}\n"
    assert set(LEGACY_OPTIONS) <= set(options_of(client.argv()))
    assert "LogLevel=ERROR" in options_of(client.argv())


@pytest.mark.parametrize("public_key", [None, KEY])
def test_required_key_never_falls_back_to_scan(public_key):
    scan = Keyscan()
    with pytest.raises(hostkey.HostKeyError):
        SshTarget(HOST, PORT, PIN, SshProfile(True), public_key=public_key, keyscan=scan)
    assert not scan.calls


def test_scan_rejects_mismatched_pin():
    with pytest.raises(hostkey.HostKeyError, match="no offered host key matches"):
        SshTarget(HOST, PORT, OTHER_PIN, SshProfile(False), keyscan=Keyscan())
