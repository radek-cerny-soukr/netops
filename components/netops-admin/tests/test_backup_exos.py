"""Admin CLI backup and extraction through the real bounded SFTP and encrypted storage paths."""

import hashlib
import json
import os
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock

import pytest

from netops_admin import cli
from netops_core import hostkey
from netops_core.plugins.xt.adapter import sftp_exos

SOURCE = (Path(__file__).parent / 'fixtures' / 'exos-switch-config-derived.cfg').read_bytes()
PIN = 'SHA256:' + 'd' * 43


@pytest.fixture
def operator(tmp_path, monkeypatch):
    destination = tmp_path / 'private'
    destination.mkdir(mode=0o700)
    monkeypatch.setenv('NETOPS_BACKUP_KEY', 'b0' * 32)
    monkeypatch.setenv('NETOPS_BACKUP_PASSWORD', 'fixture-secret')
    flags = ['backup-exos', '--host', '192.0.2.10', '--login', 'operator', '--ssh-sha256', PIN,
             '--file', 'primary.cfg', '--directory', str(destination), '--keep', '1']
    return destination, flags


@pytest.fixture
def wire(monkeypatch, tmp_path):
    calls = []
    state = {'payload': SOURCE, 'get_rc': 0, 'listed_size': None}

    def scan(host, port, pin, *_args, **_options):
        assert (host, port, pin) == ('192.0.2.10', 22, PIN)
        return '192.0.2.10 ssh-rsa Zml4dHVyZQ=='

    def run(argv, *, input, capture_output, timeout, env, pass_fds=()):
        assert argv[0] == 'sftp'
        assert argv.index('BatchMode=no') < argv.index('-b')
        assert 'StrictHostKeyChecking=yes' in argv
        assert os.stat(env['NETOPS_ASKPASS_FILE']).st_mode & 0o777 == 0o600
        Path(env['NETOPS_ASKPASS_FILE'] + '.used').touch(exist_ok=False)
        if input.startswith(b'ls -ln '):
            size = state['listed_size']
            size = len(state['payload']) if size is None else size
            calls.append('ls')
            listing = f'sftp> ls -ln primary.cfg\n-rw-rw-rw- ? 1001 1001 {size} Nov 18 10:00 primary.cfg\n'
            return CompletedProcess(argv, 0, listing.encode(), b'')
        assert input == f'get primary.cfg /proc/self/fd/{pass_fds[0]}\n'.encode()
        calls.append('get')
        os.pwrite(pass_fds[0], state['payload'], 0)
        return CompletedProcess(argv, state['get_rc'], b'', b'')

    monkeypatch.setattr(sftp_exos.hostkey, 'scan', scan)
    monkeypatch.setattr(sftp_exos.subprocess, 'run', run)
    # The suite guards filesystem effects. Use an unnamed inode inside the test mount.
    monkeypatch.setattr(sftp_exos.os, 'memfd_create', lambda *_: os.open(tmp_path, os.O_TMPFILE | os.O_RDWR, 0o600))
    return calls, state


def _invoke(capsys, args, rc=0):
    assert cli.main(args) == rc
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize('error,reason', [
    (hostkey.HostKeyUnavailable('no response'), 'backup_transport_failed'),
    (hostkey.HostKeyError('wrong key'), 'backup_identity_mismatch'),
])
def test_exos_scan_failure_stops_before_sftp(operator, wire, capsys, monkeypatch, error, reason):
    destination, flags = operator
    calls, _ = wire
    monkeypatch.setattr(hostkey, 'scan', Mock(side_effect=error))
    preview = _invoke(capsys, flags)
    result = _invoke(capsys, flags + ['--confirm', preview['plan_sha256']], 3)
    assert result['reason_codes'] == [reason]
    assert calls == [] and not list(destination.iterdir())


def test_preview_confirm_extract_and_keep_one(operator, wire, capsys):
    destination, flags = operator
    calls, _ = wire
    preview = _invoke(capsys, flags)
    assert preview['result'] == 'ready' and calls == [] and list(destination.iterdir()) == []
    apply = flags + ['--confirm', preview['plan_sha256']]
    archived = _invoke(capsys, apply)
    assert calls == ['ls', 'get'] and archived['retention_ok']
    first = destination / archived['artifact']
    assert first.stat().st_mode & 0o777 == 0o600
    assert SOURCE not in first.read_bytes()
    assert hashlib.sha256(first.read_bytes()).hexdigest() == archived['sha256']
    restored = destination / 'switch-config-restored.cfg'
    report = _invoke(capsys, ['backup-exos-unseal', '--input', str(first), '--output', str(restored)])
    assert report['bytes'] == len(SOURCE)
    assert restored.read_bytes() == SOURCE and restored.stat().st_mode & 0o777 == 0o600
    repeated = _invoke(capsys, apply)
    assert (destination / repeated['artifact']).is_file() and not first.exists()


@pytest.mark.parametrize('change,reason', [
    ({'listed_size': len(SOURCE) + 1}, 'backup_transport_failed'),
    ({'get_rc': 1}, 'backup_transport_failed'),
    ({'payload': SOURCE.removesuffix(b'</xos-configuration>')}, 'backup_incomplete'),
    ({'payload': SOURCE.replace(b'<xos-module-aaa />', b'')}, 'backup_incomplete'),
])
def test_refusal_preserves_previous_backup(operator, wire, capsys, change, reason):
    destination, flags = operator
    calls, state = wire
    preview = _invoke(capsys, flags)
    apply = flags + ['--confirm', preview['plan_sha256']]
    first = _invoke(capsys, apply)
    state.update(change)
    refusal = _invoke(capsys, apply, 3)
    assert refusal['reason_codes'] == [reason]
    assert list(destination.iterdir()) == [destination / first['artifact']]
    assert calls == ['ls', 'get', 'ls', 'get']


def _rsa_host_key():
    """An OpenSSH ssh-rsa public key ('<type> <base64>') and its SHA-256 pin, like the only host key of X435/X440."""
    import base64
    import struct

    def string(value):
        return struct.pack('>I', len(value)) + value

    blob = string(b'ssh-rsa') + string(b'\x01\x00\x01') + string(b'\x00' + b'\xc3' * 256)
    text = base64.b64encode(blob).decode('ascii')
    return 'ssh-rsa ' + text, hashlib.sha256(blob).digest()


def test_a_given_host_key_is_pinned_without_a_scan(operator, wire, capsys, monkeypatch):
    # backup-exos scanned ed25519, ecdsa and rsa: a switch with only an RSA host key logged two
    # exsshd.RejctConnKeyExchgFail per backup; with --host-key (the host_key of the device entry) nothing is scanned
    import base64

    destination, flags = operator
    calls, _ = wire
    public, digest = _rsa_host_key()
    pin = 'SHA256:' + base64.b64encode(digest).decode('ascii').rstrip('=')
    flags = [pin if flag == PIN else flag for flag in flags] + ['--host-key', public]

    def scan(*_args, **_options):
        raise AssertionError('the host key was scanned')

    monkeypatch.setattr(sftp_exos.hostkey, 'scan', scan)
    preview = _invoke(capsys, flags)
    assert preview['result'] == 'ready' and preview['plan']['host_key'] == public and calls == []
    archived = _invoke(capsys, flags + ['--confirm', preview['plan_sha256']])
    assert archived['result'] == 'confirmed' and calls == ['ls', 'get']
    assert (destination / archived['artifact']).is_file()


def test_a_host_key_that_does_not_match_the_pin_is_refused_before_any_contact(operator, wire, capsys):
    destination, flags = operator
    calls, _ = wire
    public, _digest = _rsa_host_key()
    refusal = _invoke(capsys, flags + ['--host-key', public], 3)
    assert refusal['reason_codes'] == ['backup_request_invalid']
    assert calls == [] and list(destination.iterdir()) == []


def test_without_a_host_key_the_plan_and_the_scan_stay_as_before(operator, wire, capsys):
    _destination, flags = operator
    preview = _invoke(capsys, flags)
    assert 'host_key' not in preview['plan']
