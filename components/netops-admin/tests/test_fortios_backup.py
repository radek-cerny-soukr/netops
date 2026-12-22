"""Local Admin CLI, with only the HTTPS wire replayed."""
import hashlib
from http.client import HTTPMessage
import json
import os
from pathlib import Path
import stat

import pytest

from netops_admin import plugin_host

from netops_admin import backup, cli

PROJECTED = (Path(__file__).parent / 'fixtures/interface-addressing/fg60f-global.conf').read_bytes()
# Extend the real transport projection with synthetic global sections for a positive replay.
HEADER, INTERFACES = PROJECTED.split(b'\n', 1)
EXPORT = (HEADER + b'\nconfig system global\n    set hostname "fixture-60f"\nend\n' + INTERFACES +
          b'config system admin\n    edit "fixture-admin"\n        set accprofile "super_admin"\n    next\nend\n'
          b'config firewall address\n    edit "all"\n    next\nend\n')
PINNED_CERTIFICATE = b'fixture certificate for the transport boundary'
# Modeled on the response envelope of FortiOS REST (serial, version and build beside the results), see
# https://community.fortinet.com/t5/FortiGate/Technical-Tip-API-error-404-after-upgrading-to-7-4-4/ta-p/344457;
# not yet captured from the lab FortiGate.
STATUS_REPLY = (b'{"http_method":"GET","results":{"model_name":"FortiGate","model_number":"60F","model":"FGT60F"},'
                b'"vdom":"root","path":"system","name":"status","status":"success","serial":"FGTEXAMPLE0000001",'
                b'"version":"v7.6.8","build":3744}')
PIN = hashlib.sha256(PINNED_CERTIFICATE).hexdigest()


class Reply:
    def __init__(self, status, body, headers=()):
        self.status = status
        self.body = body
        self.headers = dict(headers)
        self.headers.setdefault('Content-Length', str(len(body)))
        self.msg = HTTPMessage()
        for name, value in self.headers.items():
            self.msg[name] = value

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, maximum):
        return self.body[:maximum]

    def getheader(self, name):
        return self.headers.get(name)

    def getheaders(self):
        return list(self.headers.items())


@pytest.fixture
def wire(monkeypatch):
    replies = {
        ('POST', backup.AUTH): Reply(200, b'{"status_message":"LOGIN_SUCCESS"}'),
        ('POST', backup.EXPORT): Reply(200, EXPORT),
        ('GET', backup.STATUS): Reply(200, STATUS_REPLY),
        ('DELETE', backup.AUTH): Reply(200, b'{}'),
    }
    events = []

    class Transport:
        def __init__(self, host, port, **options):
            assert (host, port) == ('192.0.2.10', 443)
            self.sock = self

        def connect(self):
            pass

        def getpeercert(self, binary_form):
            assert binary_form
            return PINNED_CERTIFICATE

        def request(self, method, path, *, body, headers):
            self.endpoint = method, path
            events.append(self.endpoint)
            if path in (backup.EXPORT, backup.STATUS):
                assert headers['Cookie'] == 'session_key_443_fixture=fixture-session'
                assert headers['X-CSRFTOKEN'] == 'fixture-csrf'

        def getresponse(self):
            reply = replies[self.endpoint]
            if self.endpoint != ('POST', backup.AUTH):
                return reply
            original = reply.getheaders
            # HTTP supports multiple Set-Cookie fields with the same name.
            reply = Reply(reply.status, reply.body)
            reply.getheaders = lambda: [*original(), ('Set-Cookie', 'session_key_443_fixture=fixture-session; Secure'),
                                       ('Set-Cookie', 'ccsrf_token_443_fixture=fixture-csrf; Secure')]
            return reply

        def close(self):
            pass

    monkeypatch.setenv('NETOPS_BACKUP_PASSWORD', 'fixture-only-password')
    monkeypatch.setenv('NETOPS_BACKUP_KEY', 'c3' * 32)
    monkeypatch.setattr(plugin_host.native("admin.backup"), 'HTTPSConnection', Transport)
    return replies, events


@pytest.fixture
def operator(tmp_path, capsys):
    directory = tmp_path / 'private'
    directory.mkdir(mode=0o700)
    args = ['backup', '--host', '192.0.2.10', '--login', 'fixture-operator',
            '--tls-sha256', PIN, '--directory', str(directory), '--keep', '1']

    def execute(arguments):
        rc = cli.main(arguments)
        result = capsys.readouterr()
        assert 'fixture-only-password' not in result.out + result.err
        assert '#config-version=' not in result.out + result.err
        return rc, json.loads(result.out)
    return directory, args, execute


def test_preview_confirm_retention_and_round_trip(wire, operator):
    replies, events = wire
    directory, args, cli = operator
    rc, plan = cli(args)
    assert rc == 0 and plan['result'] == 'ready'
    assert not events and not list(directory.iterdir())
    cmd = [*args, '--confirm', plan['plan_sha256']]
    rc, first = cli(cmd)
    assert rc == 0 and first['firmware_support']['status'] == 'tested'
    rc, second = cli(cmd)
    assert rc == 0 and second['result'] == 'confirmed' and second['retention_ok']
    encrypted, = directory.iterdir()
    assert encrypted.name == second['artifact'] and encrypted.name != first['artifact']
    assert stat.S_IMODE(encrypted.stat().st_mode) == 0o600
    assert hashlib.sha256(encrypted.read_bytes()).hexdigest() == second['sha256']
    assert encrypted.stat().st_size == second['bytes']
    assert b'config system interface' not in encrypted.read_bytes()
    assert events == [('POST', backup.AUTH), ('POST', backup.EXPORT), ('GET', backup.STATUS),
                      ('DELETE', backup.AUTH)] * 2

    restored = directory / 'restore.conf'
    rc, readback = cli(['backup-unseal', '--input', str(encrypted), '--output', str(restored)])
    assert rc == 0 and readback['sha256'] == hashlib.sha256(EXPORT).hexdigest()
    assert restored.read_bytes() == EXPORT and stat.S_IMODE(restored.stat().st_mode) == 0o600
    damaged = bytearray(encrypted.read_bytes())
    damaged[-1] ^= 1
    encrypted.write_bytes(damaged)
    restored.unlink()
    rc, rejected = cli(['backup-unseal', '--input', str(encrypted), '--output', str(restored)])
    assert rc == 3 and rejected['reason_codes'] == ['backup_invalid'] and not restored.exists()


@pytest.mark.parametrize('projection', [PROJECTED, EXPORT.split(b'config firewall address')[0]],
                         ids=['interface-only', 'missing-late-section'])
def test_balanced_partial_export_does_not_replace_prior_backup(wire, operator, projection):
    replies, events = wire
    directory, args, cli = operator
    _, plan = cli(args)
    cmd = [*args, '--confirm', plan['plan_sha256']]
    rc, first = cli(cmd)
    assert rc == 0 and first['result'] == 'confirmed'
    previous = (directory / first['artifact']).read_bytes()
    replies[('POST', backup.EXPORT)] = Reply(200, projection)
    rc, result = cli(cmd)
    assert rc == 3 and result['reason_codes'] == ['backup_incomplete']
    remaining, = directory.iterdir()
    assert remaining.name == first['artifact'] and remaining.read_bytes() == previous
    assert events[-1] == ('DELETE', backup.AUTH)


def _policy_exports(layout):
    fixture = (Path(__file__).parent / 'fixtures/fortios_8_0_0.conf').read_bytes()
    policy = b'config firewall policy\n' + fixture.split(b'config firewall policy\n', 1)[1]
    full, truncated = EXPORT + policy, EXPORT
    if layout != 'top-level':
        header, _, body = EXPORT.partition(b'\n')
        global_config, address = body.split(b'config firewall address\n', 1)
        vdom = header + b'\nconfig global\n' + global_config + b'end\nconfig vdom\n    edit root\n'
        address = b'config firewall address\n' + address
        if layout == 'multi-vdom':
            # Derived: root retains its policy, while the later VDOM can lose the entire policy section.
            vdom += address + policy + b'    next\n    edit "VD1"\n'
        full = vdom + address + policy + b'    next\nend\n'
        truncated = vdom + address + b'    next\nend\n'
    return full, truncated


@pytest.mark.parametrize('layout', ['top-level', 'vdom', 'multi-vdom'])
def test_export_missing_previously_confirmed_policy_preserves_backup(wire, operator, layout):
    replies, events = wire
    directory, args, cli = operator
    full, truncated = _policy_exports(layout)
    _, plan = cli(args)
    cmd = [*args, '--confirm', plan['plan_sha256']]
    replies[('POST', backup.EXPORT)] = Reply(200, full)
    rc, first = cli(cmd)
    assert rc == 0 and first['result'] == 'confirmed'
    previous = (directory / first['artifact']).read_bytes()

    # Reply derives Content-Length from the shortened body, whose last block is closed.
    replies[('POST', backup.EXPORT)] = Reply(200, truncated)
    rc, result = cli(cmd)
    assert rc == 3 and result['result'] == 'rejected'
    assert result['reason_codes'] == ['backup_incomplete']
    assert any('firewall policy' in reason for reason in result['reasons'])
    if layout == 'multi-vdom':
        assert any('VD1' in reason for reason in result['reasons'])
    remaining, = directory.iterdir()
    assert remaining.name == first['artifact'] and remaining.read_bytes() == previous
    assert events == [('POST', backup.AUTH), ('POST', backup.EXPORT), ('GET', backup.STATUS),
                      ('DELETE', backup.AUTH)] * 2


@pytest.mark.parametrize('unreadable', ['rotated-key', 'damaged-tag'])
def test_backup_compares_with_newest_readable_archive(wire, operator, monkeypatch, unreadable):
    replies, _ = wire
    directory, args, cli = operator
    full, truncated = _policy_exports('multi-vdom')
    _, plan = cli(args)
    cmd = [*args, '--confirm', plan['plan_sha256']]
    replies[('POST', backup.EXPORT)] = Reply(200, full)

    rc, first = cli(cmd)
    assert rc == 0 and first['result'] == 'confirmed'
    readable = directory / first['artifact']
    os.utime(readable, (1, 1))  # Make the archive ordering independent of timestamp resolution.
    if unreadable == 'rotated-key':
        with monkeypatch.context() as rotated:
            rotated.setenv('NETOPS_BACKUP_KEY', 'd4' * 32)
            rc, second = cli(cmd)
    else:
        # Keep the first archive until the second one's authentication tag is damaged.
        keep_two = [*args[:-1], '2']
        _, plan = cli(keep_two)
        rc, second = cli([*keep_two, '--confirm', plan['plan_sha256']])
    assert rc == 0 and second['result'] == 'confirmed'
    newer = directory / second['artifact']
    if unreadable == 'damaged-tag':
        damaged = bytearray(newer.read_bytes())
        damaged[-1] ^= 1
        newer.write_bytes(damaged)
    originals = {readable: readable.read_bytes(), newer: newer.read_bytes()}

    replies[('POST', backup.EXPORT)] = Reply(200, truncated)
    rc, result = cli(cmd)
    assert rc == 3 and result['result'] == 'rejected'
    assert result['reason_codes'] == ['backup_incomplete']
    assert any('VD1 / firewall policy' in reason for reason in result['reasons'])
    assert {path: path.read_bytes() for path in directory.iterdir()} == originals

    replies[('POST', backup.EXPORT)] = Reply(200, full)
    rc, result = cli(cmd)
    assert rc == 0 and result['result'] == 'confirmed' and result['retention_ok']
    assert not any('comparison skipped' in warning for warning in result.get('warnings', []))
    assert set(directory.iterdir()) == {newer, directory / result['artifact']}
    assert newer.read_bytes() == originals[newer]


def test_rotated_key_preserves_old_archive_and_uses_retention_for_new_key(wire, operator, monkeypatch):
    replies, _ = wire
    directory, args, cli = operator
    _, plan = cli(args)
    cmd = [*args, '--confirm', plan['plan_sha256']]
    rc, first = cli(cmd)
    assert rc == 0 and first['result'] == 'confirmed'
    old = directory / first['artifact']
    previous = old.read_bytes()
    monkeypatch.setenv('NETOPS_BACKUP_KEY', 'd4' * 32)

    replies[('POST', backup.EXPORT)] = Reply(200, PROJECTED)
    rc, incomplete = cli(cmd)
    assert rc == 3 and incomplete['reason_codes'] == ['backup_incomplete']
    assert list(directory.iterdir()) == [old] and old.read_bytes() == previous

    replies[('POST', backup.EXPORT)] = Reply(200, EXPORT)
    rc, rotated = cli(cmd)
    assert rc == 0 and rotated['result'] == 'confirmed' and rotated['retention_ok']
    assert any('comparison skipped' in warning for warning in rotated['warnings'])
    assert {path.name for path in directory.iterdir()} == {old.name, rotated['artifact']}

    rc, latest = cli(cmd)
    assert rc == 0 and latest['result'] == 'confirmed' and latest['retention_ok']
    assert {path.name for path in directory.iterdir()} == {old.name, latest['artifact']}
    assert old.read_bytes() == previous


@pytest.fixture(params=['gitdir', 'gitfile', 'symlink-in', 'symlink-out'])
def git_destination(tmp_path, request):
    repository = tmp_path / 'repo'
    repository.mkdir()
    marker = repository / '.git'
    if request.param == 'gitfile':
        marker.write_text('gitdir: ../metadata/worktrees/checkout\n')
    else:
        marker.mkdir()
    destination = repository / 'nested' / 'private'
    if request.param == 'symlink-out':
        outside = tmp_path / 'outside'
        outside.mkdir()
        destination.parent.symlink_to(outside, target_is_directory=True)
    destination.mkdir(mode=0o700, parents=True)
    if request.param == 'symlink-in':
        shortcut = tmp_path / 'shortcut'
        shortcut.symlink_to(repository, target_is_directory=True)
        return shortcut / destination.relative_to(repository)
    return destination


def test_backup_rejects_destination_in_git_before_transfer(wire, operator, git_destination):
    _, events = wire
    _, args, cli = operator
    _, safe_plan = cli(args)
    args[args.index('--directory') + 1] = str(git_destination)
    for command in (args, [*args, '--confirm', safe_plan['plan_sha256']]):
        rc, result = cli(command)
        assert rc == 3 and result['reason_codes'] == ['backup_destination_unsafe']
    assert not events and not list(git_destination.iterdir())


def test_unseal_rejects_destination_in_git(wire, operator, git_destination):
    directory, args, cli = operator
    _, plan = cli(args)
    rc, result = cli([*args, '--confirm', plan['plan_sha256']])
    assert rc == 0
    encrypted = directory / result['artifact']
    rc, result = cli(['backup-unseal', '--input', str(encrypted),
                      '--output', str(git_destination / 'restore.conf')])
    assert rc == 3 and result['reason_codes'] == ['backup_destination_unsafe']
    assert not list(git_destination.iterdir())


@pytest.mark.parametrize('failure', ['permission', 'incomplete', 'length', 'masked'])
def test_refused_or_partial_download_leaves_no_artifact(wire, operator, failure):
    replies, events = wire
    directory, args, cli = operator
    _, plan = cli(args)
    body = EXPORT.removesuffix(b'end\n')
    replies[('POST', backup.EXPORT)] = {
        'permission': Reply(403, b'{}'),
        'incomplete': Reply(200, body),
        'length': Reply(200, body, [('Content-Length', str(len(EXPORT)))]),
        # Fortinet's documented marker for an obfuscated export; inject it into the real projection.
        'masked': Reply(200, EXPORT.replace(b'\n', b'\n#password_mask=1\n', 1)),
    }[failure]
    rc, result = cli([*args, '--confirm', plan['plan_sha256']])
    expected = 'backup_refused' if failure == 'permission' else 'backup_incomplete'
    assert rc == 3 and result['reason_codes'] == [expected]
    assert events[-1] == ('DELETE', backup.AUTH) and not list(directory.iterdir())


def test_tls_pin_and_confirmation_are_checked_before_credentials(wire, operator):
    _, events = wire
    directory, args, cli = operator
    _, plan = cli(args)
    wrong = [*args, '--tls-sha256', 'a' * 64]
    rc, result = cli([*wrong, '--confirm', plan['plan_sha256']])
    assert rc == 3 and result['reason_codes'] == ['plan_changed']
    _, new_plan = cli(wrong)
    rc, result = cli([*wrong, '--confirm', new_plan['plan_sha256']])
    assert rc == 3 and result['reason_codes'] == ['backup_identity_mismatch']
    assert not events and not list(directory.iterdir())


def test_the_export_binds_the_serial_number_of_the_same_firmware(wire, operator):
    replies, _ = wire
    directory, args, cli = operator
    _, plan = cli(args)
    rc, bound = cli([*args, '--confirm', plan['plan_sha256']])
    assert rc == 0 and bound['serial_bound'] is True and 'warnings' not in bound
    data, binding = backup.read_archive(directory / bound['artifact'], bytes.fromhex('c3' * 32))
    assert data == EXPORT
    assert binding == {'serial': 'FGTEXAMPLE0000001', 'model': 'FGT60F', 'version': '7.6.8', 'build': 3744}
    sealed = (directory / bound['artifact']).read_bytes()
    assert sealed.startswith(backup.MAGIC_V2) and b'config system' not in sealed
    # the binding is authenticated: another serial in the clear header fails the AES-GCM tag
    forged = directory / 'forged.netops-backup'
    forged.write_bytes(sealed.replace(b'FGTEXAMPLE0000001', b'FGTEXAMPLE0000002'))
    forged.chmod(0o600)
    with pytest.raises(backup.Rejected) as caught:
        backup.read_archive(forged, bytes.fromhex('c3' * 32))
    assert caught.value.reason_codes == ['backup_invalid']
    forged.unlink()
    restored = directory / 'restore.conf'
    rc, readback = cli(['backup-unseal', '--input', str(directory / bound['artifact']), '--output', str(restored)])
    assert rc == 0 and restored.read_bytes() == EXPORT


UNPROVEN = [Reply(404, b'{}'), Reply(200, STATUS_REPLY.replace(b'3744', b'3752')), Reply(200, b'not json'),
            Reply(200, STATUS_REPLY.replace(b'"serial":"FGTEXAMPLE0000001",', b''))]
UNPROVEN_IDS = ['refused', 'other-build', 'unparsed', 'no-serial']


@pytest.mark.parametrize('status', UNPROVEN, ids=UNPROVEN_IDS)
def test_an_unproven_serial_writes_no_archive(wire, operator, status):
    """1.0.21 never writes a new archive without an authenticated serial number (format 1 stays
    the format of NetOps 1.0.20 only)."""
    replies, events = wire
    directory, args, cli = operator
    replies[('GET', backup.STATUS)] = status
    _, plan = cli(args)
    rc, result = cli([*args, '--confirm', plan['plan_sha256']])
    assert rc == 3 and result['reason_codes'] == ['backup_serial_unproven']
    assert list(directory.iterdir()) == []


@pytest.fixture
def inventory(monkeypatch, tmp_path):
    """An Admin inventory with the FortiGate of the export; its SSH answers are the measured 7.6.9 status with the
    firmware of the export (7.6.8 build3744)."""
    from types import SimpleNamespace

    from netops_admin import config as config_module, execute
    from netops_admin.config import Config, DEFAULT_LIMITS, Device

    measured = json.loads((Path(__file__).parent / 'fixtures/fortios_restore/fg60f-7.6.9.json').read_text())
    status = measured['get system status'].replace('v7.6.9,build3752', 'v7.6.8,build3744')
    reads = []

    class FortiGate:
        credential = SimpleNamespace(login='user01')
        answer = status

        def query_status(self, command):
            reads.append(command)
            return (0, self.answer) if command == 'get system status' else (1, '')

    device = FortiGate()
    target = Device(name='lab60f', platform='fortios', address='192.0.2.10', port=22, protected={},
                    host_key_fingerprint='SHA256:' + 'A' * 43, vault='/dev/null', credential='writer',
                    check_credential='checker', firmware=None, safeguard_seconds=180, confirm_margin_seconds=45)
    # another FortiGate of the same model and firmware (the same SSH answers) at another inventory address
    other = Device(name='lab60f-b', platform='fortios', address='192.0.2.11', port=22, protected={},
                   host_key_fingerprint='SHA256:' + 'B' * 43, vault='/dev/null', credential='writer',
                   check_credential='checker', firmware=None, safeguard_seconds=180, confirm_margin_seconds=45)
    config = Config(str(tmp_path / 'state'), str(tmp_path / 'audit' / 'events'), None, None, dict(DEFAULT_LIMITS),
                    {'lab60f': target, 'lab60f-b': other})
    runtime = execute.Runtime(config, lambda _: device)
    monkeypatch.setattr(config_module, 'load_config', lambda _path: config)
    monkeypatch.setattr(cli, 'build_runtime', lambda _config, **_options: runtime)
    return device, reads


def test_without_rest_serial_the_ssh_identity_of_the_named_fortigate_binds_the_archive(wire, operator, inventory):
    replies, _ = wire
    device, reads = inventory
    directory, args, cli = operator
    replies[('GET', backup.STATUS)] = Reply(404, b'{}')
    named = [*args, '--config', 'c.json', '--device', 'lab60f']
    _, plan = cli(named)
    assert plan['plan']['device'] == 'lab60f' and reads == []
    rc, bound = cli([*named, '--confirm', plan['plan_sha256']])
    assert rc == 0 and bound['serial_bound'] is True and bound['serial_source'] == 'ssh'
    assert 'SSS00SSS0001SSSS' not in json.dumps(bound)
    data, binding = backup.read_archive(directory / bound['artifact'], bytes.fromhex('c3' * 32))
    assert data == EXPORT and binding == {'serial': 'SSS00SSS0001SSSS', 'model': 'FGT60F', 'version': '7.6.8',
                                          'build': 3744}
    assert (directory / bound['artifact']).read_bytes().startswith(backup.MAGIC_V2)


def test_the_ssh_identity_of_another_fortigate_than_the_export_host_writes_no_archive(wire, operator, inventory):
    """Only the FortiGate whose inventory address is --host lends its SSH serial number: another FortiGate of the
    same model and firmware is never read and no archive is written."""
    replies, _ = wire
    _, reads = inventory
    directory, args, cli = operator
    replies[('GET', backup.STATUS)] = Reply(404, b'{}')
    named = [*args, '--config', 'c.json', '--device', 'lab60f-b']
    _, plan = cli(named)
    rc, result = cli([*named, '--confirm', plan['plan_sha256']])
    assert rc == 3 and result['reason_codes'] == ['backup_serial_unproven']
    assert reads == [] and list(directory.iterdir()) == []


def test_the_export_host_and_the_inventory_address_compare_as_the_same_target():
    assert backup.same_target('192.0.2.10', '192.0.2.10')
    assert backup.same_target('2001:db8::1', '[2001:DB8:0:0::1]')
    assert backup.same_target('FG60F.lab.example', 'fg60f.lab.example.')
    assert not backup.same_target('192.0.2.10', '192.0.2.11')
    assert not backup.same_target('192.0.2.10', 'fg60f.lab.example')
    assert not backup.same_target('192.0.2.10', None) and not backup.same_target('', '')


@pytest.mark.parametrize('change', ['build', 'model', 'serial'])
def test_an_ssh_identity_of_another_firmware_or_model_writes_no_archive(wire, operator, inventory, change):
    replies, _ = wire
    device, _ = inventory
    directory, args, cli = operator
    replies[('GET', backup.STATUS)] = Reply(404, b'{}')
    device.answer = {'build': device.answer.replace('build3744', 'build3752'),
                     'model': device.answer.replace('FortiGate-60F', 'FortiGate-61F'),
                     'serial': device.answer.replace('Serial-Number: SSS00SSS0001SSSS', 'Serial-Number: ?')}[change]
    named = [*args, '--config', 'c.json', '--device', 'lab60f']
    _, plan = cli(named)
    rc, result = cli([*named, '--confirm', plan['plan_sha256']])
    assert rc == 3 and result['reason_codes'] == (['fortios_maint_unreadable'] if change == 'serial'
                                                  else ['backup_serial_unproven'])
    assert list(directory.iterdir()) == []


def test_the_device_needs_its_configuration_and_a_fortios_inventory_entry(wire, operator, inventory):
    _, events = wire
    directory, args, cli = operator
    for extra in (['--device', 'lab60f'], ['--config', 'c.json'], ['--config', 'c.json', '--device', 'other']):
        rc, result = cli([*args, *extra])
        assert rc == 3 and result['reason_codes'] == ['backup_request_invalid'], extra
    assert events == [] and list(directory.iterdir()) == []


# --- the login session around a restore (live, FortiGate-60F 7.6.9 build3752) -------------------------

def test_a_login_session_is_logged_out_unless_the_caller_keeps_it(wire):
    _, events = wire
    with backup._authorization('192.0.2.10', 443, PIN, 'fixture-operator') as credentials:
        assert credentials == {'Cookie': 'session_key_443_fixture=fixture-session', 'X-CSRFTOKEN': 'fixture-csrf'}
    assert events == [('POST', backup.AUTH), ('DELETE', backup.AUTH)]
    events.clear()
    with backup._authorization('192.0.2.10', 443, PIN, 'fixture-operator') as credentials:
        credentials.keep()
    assert events == [('POST', backup.AUTH)]
    events.clear()
    # a failure inside the block still logs out when the session was not kept
    with pytest.raises(RuntimeError):
        with backup._authorization('192.0.2.10', 443, PIN, 'fixture-operator'):
            raise RuntimeError('export failed')
    assert events == [('POST', backup.AUTH), ('DELETE', backup.AUTH)]


@pytest.mark.parametrize('status, body, outcome, answer', [
    (200, b'{"http_method":"POST","status":"success","http_status":200}', 'accepted',
     {'http_status': 200, 'status': 'success'}),
    (500, b'{"status":"error","http_status":500,"error":-1,"message":"Restore failed",'
          b'"results":{"line":"set password ENC fixture"},"cli_error":"config system admin"}',
     'refused-500', {'http_status': 500, 'status': 'error', 'error': -1}),
    (403, b'Forbidden', 'refused-403', {'http_status': 403}),
    (200, b'{"status":"success","message":"' + b'x' * 201 + b'","error":{"nested":1}}', 'accepted',
     {'http_status': 200, 'status': 'success'}),
    (200, b'{"status":"error"}', 'refused-200', {'http_status': 200, 'status': 'error'}),
    # free text is never kept: an unknown status, a text or boolean error and any message
    (500, b'{"status":"failed: set password fixture","error":"set psksecret fixture","message":"short"}',
     'refused-500', {'http_status': 500}),
    (500, b'{"status":"Success","error":true,"message":"x"}', 'refused-500', {'http_status': 500}),
    (500, b'{"status":"error","error":-651,"message":"Restore failed"}', 'refused-500',
     {'http_status': 500, 'status': 'error', 'error': -651}),
], ids=['success', 'error-fields-only', 'not-json', 'long-or-nested-left-out', 'status-error', 'free-text-left-out',
        'unknown-status-and-boolean-error-left-out', 'numeric-error-kept'])
def test_the_restore_answer_keeps_only_fields_without_configuration(wire, status, body, outcome, answer):
    replies, events = wire
    replies[('POST', backup.RESTORE)] = Reply(status, body)
    sent = []
    result = backup.upload_restore('192.0.2.10', 443, PIN, {'Authorization': 'Bearer fixture'}, b'data',
                                   lambda: sent.append(True))
    assert result == (outcome, answer) and sent == [True] and events == [('POST', backup.RESTORE)]
    assert 'ENC' not in json.dumps(result) and 'config system' not in json.dumps(result)
