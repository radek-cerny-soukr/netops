"""Stored configuration snapshots (netops_core.config_baseline).

Expected values come from the Helper configuration module in 1.0.23 with the same inputs.
The tests use real private directories and files. Plain callables provide redaction and budget services.
"""
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import config_baseline as K

STRICT = 'strict-allowlist-1:0123456789ab'
SHA_A = 'a' * 64


class Text:
    total = 53
    sha256 = '2fe5f69228ada5c0d92ecade710c6bc03a468b2d14e59bd0e72433b2e0da0393'

    def page(self, offset, size):
        assert (offset, size) == (0, self.total)
        return ['config system global\n    set hostname "lab"\nend\n']


def snapshot():
    return SimpleNamespace(text=Text(), section='all', firmware=('FortiGate-60F', '7.6.8', '3744'),
                           profile='fortios-full-3:abc', include_defaults=False, redacted_count=2,
                           redaction_version=2, metadata=(('config_scope', 'single-vdom-device'), ('v', ('a', 'b'))))


def metadata(value):
    return {key: list(item) if type(item) is tuple else item for key, item in value.metadata}


def encode(**options):
    staged = []
    data = K.encode_saved_snapshot(snapshot(), 't' * 64, 'cfg_' + '1' * 32, '2026-12-01T00:00:01Z',
                                   budget=staged.append, snapshot_metadata=metadata, file_limit=1 << 20, **options)
    assert staged == [8 * 53 + 65536]
    return data


BASE = ('{"version":%d,"target":"' + 't' * 64 + '","snapshot_id":"cfg_' + '1' * 32 + '","approved_at":"2026-12-01T00:00:01Z",'
        '"section":"all","firmware":["FortiGate-60F","7.6.8","3744"],"profile":"fortios-full-3:abc",'
        '"include_defaults":false,"metadata":{"config_scope":"single-vdom-device","v":["a","b"]},"redacted_count":2,'
        '"content_sha256":"2fe5f69228ada5c0d92ecade710c6bc03a468b2d14e59bd0e72433b2e0da0393",'
        '"text":"config system global\\n    set hostname \\"lab\\"\\nend\\n","redaction_version":2')


def test_encoded_records_keep_the_1_0_23_bytes():
    assert encode() == (BASE % 1 + '}').encode()
    assert encode(origin='read') == (BASE % 2 + ',"origin":"read"}').encode()
    assert encode(origin='backup', started='2026-12-01T00:00:00Z') == (
        BASE % 2 + ',"origin":"backup","started_at":"2026-12-01T00:00:00Z"}').encode()


@pytest.mark.parametrize('options', [dict(origin='backup', started='bad'), dict(origin='read', started='2026-12-01T00:00:00Z'),
                                     dict(origin='backup', started='2026-12-02T00:00:00Z')])
def test_capture_start_is_validated(options):
    with pytest.raises(ValueError, match='^invalid capture start time$'):
        encode(**options)


def test_oversized_record_is_refused():
    with pytest.raises(K.ConfigurationBaselineError, match='^configuration baseline exceeds storage limit$'):
        K.encode_saved_snapshot(snapshot(), 't' * 64, 'cfg_' + '1' * 32, '2026-12-01T00:00:01Z', budget=lambda n: None,
                                snapshot_metadata=metadata, file_limit=100)


def test_error_classes():
    assert issubclass(K.ConfigurationBaselineError, ValueError)
    assert issubclass(K.HistoryRedactionChanged, K.ConfigurationBaselineError)


def auth(**fields):
    base = dict(alias='fg', host='192.0.2.1', port=22, login='ops', host_key_fingerprint='SHA256:x',
                credential_kind='password', redaction_secrets=(), configuration_limits=SimpleNamespace(all_bytes=1000))
    return SimpleNamespace(**{**base, **fields})


@pytest.mark.parametrize('platform,options,expected', [
    ('fortios', ('system interface', False), '8aab0aecb01d49af879432e82087e2064d6e50ead26689ebf3a5445216c15bf1'),
    ('fortiadc', ('all', True), 'd82a81bf60d8af2ef72c0cb009de356657ce2521530c19242d82f1e5f7e4b2ab'),
    ('cisco_ios', (), '7e0724624555861ed5a3819cec0d995b91075da0705e3f60283bc47faf297940')])
def test_baseline_target_is_the_public_identity_hash(platform, options, expected):
    # The pinned hashes come from the role with this very identity; a password does not enter the hash.
    pinned = auth(password='secret-never-hashed')
    assert K.baseline_target(pinned, platform, *options) == K.baseline_target(auth(password='other'), platform, *options)
    assert K.baseline_target(pinned, platform, *options) == expected


def test_saved_snapshot_limit():
    assert K.saved_snapshot_limit(auth(), 1 << 20) == 2 * 1000 + 65536
    assert K.saved_snapshot_limit(auth(), 100) == 100


@pytest.mark.parametrize('approval,digest,error', [
    (dict(approved_view=dict(disclosure='standard', strict_layer=None), baseline_sha256=SHA_A), SHA_A, False),
    (dict(approved_view=dict(disclosure='standard', strict_layer=None), baseline_sha256=SHA_A), 'b' * 64, True),
    (dict(approved_view=dict(disclosure='strict', strict_layer=STRICT), baseline_sha256='c' * 64), SHA_A, False),
    (dict(approved_view=dict(disclosure='strict', strict_layer='strict-allowlist-1:xyz'), baseline_sha256='c' * 64), SHA_A, True),
    (dict(approved_view=dict(disclosure='other', strict_layer=None), baseline_sha256=SHA_A), SHA_A, True),
    (dict(approved_view=dict(disclosure='standard'), baseline_sha256=SHA_A), SHA_A, True),
    (dict(approved_view=[], baseline_sha256=SHA_A), SHA_A, True),
    (dict(approved_view=dict(disclosure='standard', strict_layer=None), baseline_sha256='A' * 64), 'A' * 64, True),
    (dict(approved_view=dict(disclosure='standard', strict_layer=None), baseline_sha256=5), SHA_A, True)])
def test_baseline_approval(approval, digest, error):
    if error:
        with pytest.raises(ValueError) as refused:
            K.check_baseline_approval(approval, digest)
        assert str(refused.value) == ''
    else:
        assert K.check_baseline_approval(approval, digest) is None


@pytest.mark.parametrize('mode,layer,expected', [
    ('standard', None, None),
    ('strict', STRICT, {'disclosure_at_capture': 'strict', 'strict_layer_at_capture': STRICT}),
    ('strict', 'bad', 'err'), ('weird', STRICT, 'err')])
def test_capture_disclosure(mode, layer, expected):
    if expected == 'err':
        with pytest.raises(ValueError, match='^invalid capture disclosure$'):
            K.capture_disclosure(mode, layer)
    else:
        assert K.capture_disclosure(mode, layer) == expected


def test_baseline_safe_requires_unchanged_redaction():
    snap = SimpleNamespace(text='text', profile='p')
    seen = []

    def unchanged(text, secrets, profile):
        seen.append((text, secrets, profile))
        return text

    K.baseline_safe(snap, auth(redaction_secrets=('s',)), unchanged)
    assert seen == [('text', ('s',), 'p')]
    with pytest.raises(K.HistoryRedactionChanged, match='^configuration baseline redaction changed; fresh capture required$'):
        K.baseline_safe(snap, auth(), lambda text, secrets, profile: text + 'x')


def test_directories(tmp_path, monkeypatch):
    for mode in (0o755, 0o770):
        loose = tmp_path / f'd{mode:o}'
        loose.mkdir()
        loose.chmod(mode)
        with pytest.raises(K.ConfigurationBaselineError, match='^configuration storage is not private$'):
            K.private_directory(loose, create=False)
    tight = tmp_path / 'd700'
    tight.mkdir(mode=0o700)
    assert K.private_directory(tight, create=False) == tight
    base = tmp_path / 'bl'
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(base))
    assert K.baseline_directory() == base and (base.stat().st_mode & 0o777) == 0o700
    monkeypatch.delenv('NETOPS_CONFIG_BASELINE_DIR')
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    monkeypatch.setenv('NETOPS_HELPER_AUDIT_PATH', str(state / 'audit.jsonl'))
    assert K.baseline_directory() == state / 'config-baselines'
    (state / 'config-baselines').chmod(0o755)
    with pytest.raises(K.ConfigurationBaselineError):
        K.baseline_directory()
    assert K.baseline_directory({'NETOPS_CONFIG_BASELINE_DIR': str(tight)}) == tight


def test_disclosure_files(tmp_path, monkeypatch):
    directory = tmp_path / 'd'
    directory.mkdir(mode=0o700)
    # The file names are relative to the descriptor; the sandbox guard resolves them against the working directory.
    monkeypatch.chdir(directory)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    stem = 'cfg_' + '1' * 32
    strict_json = lambda raw: json.loads(raw)
    try:
        assert K.read_capture_disclosure(None, stem, fd, strict_json) == 'standard'
        record = {'disclosure_at_capture': 'strict', 'strict_layer_at_capture': STRICT}
        K.write_disclosure(stem, record, fd)
        assert (directory / (stem + '.disclosure')).read_bytes() == (
            b'{"disclosure_at_capture":"strict","strict_layer_at_capture":"' + STRICT.encode() + b'"}')
        assert K.read_capture_disclosure(None, stem, fd, strict_json) == 'strict'
        K.write_disclosure(stem, record, fd, replace=True)
        assert K.read_disclosure(None, stem, K.DISCLOSURE_KEYS, fd, strict_json) == record
        with pytest.raises(ValueError):
            K.read_disclosure(None, stem, K.BASELINE_APPROVAL_KEYS, fd, strict_json)
        for bad in (b'[1]', b'{"disclosure_at_capture":"x","strict_layer_at_capture":"y"}',
                    b'{"disclosure_at_capture":"strict","strict_layer_at_capture":"bad"}'):
            path = directory / (stem + '.disclosure')
            path.unlink()
            path.write_bytes(bad)
            path.chmod(0o600)
            with pytest.raises(ValueError):
                K.read_capture_disclosure(None, stem, fd, strict_json)
    finally:
        os.close(fd)
    assert K.disclosure_path(Path('/x/y.json'), stem, None) == Path('/x') / (stem + '.disclosure')
    assert K.disclosure_path(Path('/x/y.json'), stem, 3) == stem + '.disclosure'


def test_publish_baseline_replaces_and_drops_older_approvals(tmp_path):
    directory = tmp_path / 'b'
    directory.mkdir(mode=0o700)
    target = 'a' * 64
    approval = dict(origin='read', approved_view=dict(disclosure='standard', strict_layer=None), baseline_sha256='d' * 64)
    stems = []
    for number in range(3):
        data = b'{"v":%d}' % number
        K.publish_baseline(directory, target, data, approval, 1 << 20)
        stems.append(K.baseline_disclosure_stem(target, data))
        assert sorted(path.name for path in directory.iterdir()) == sorted([target + '.json', stems[-1] + '.disclosure'])
        assert (directory / (target + '.json')).read_bytes() == data
    assert stems[0] == target + '-' + hashlib.sha256(b'{"v":0}').hexdigest()
    # The same record bytes approved again: the file is kept, the disclosure replaced.
    before = (directory / (target + '.json')).stat().st_ino
    K.publish_baseline(directory, target, b'{"v":2}', approval, 1 << 20)
    assert (directory / (target + '.json')).stat().st_ino == before
    assert json.loads((directory / (stems[-1] + '.disclosure')).read_text()) == approval
    with K.locked_baseline_directory(directory, shared=True) as fd:
        assert isinstance(fd, int)


def test_constants_keep_the_1_0_23_values():
    assert K.UTC_FORMAT == '%Y-%m-%dT%H:%M:%SZ' and K.DISCLOSURE_SUFFIX == '.disclosure'
    assert K.DISCLOSURE_MODES == ('strict', 'standard') and K.DISCLOSURE_BYTES == 4096
    assert K.DISCLOSURE_KEYS == {'disclosure_at_capture', 'strict_layer_at_capture'}
    assert K.BASELINE_APPROVAL_KEYS == {'approved_view', 'baseline_sha256'}
    assert (K.HISTORY_COUNT, K.BACKUP_DAYS, K.BACKUP_COUNT, K.HISTORY_BYTES) == (16, 30, 33, 128 * 1024 * 1024)
    assert K.HISTORY_NAME.fullmatch('cfg_' + 'a' * 32 + '-' + 'b' * 64 + '.json')
    assert K.DISCLOSURE_NAME.fullmatch('cfg_' + 'a' * 32 + '.disclosure')
    assert K.STRICT_LAYER.fullmatch(STRICT) and not K.STRICT_LAYER.fullmatch('strict-allowlist-1:ABCDEF012345')
    assert K.EARLIER_REDACTION_VERSION.endswith('take a fresh capture or backup')
    assert K.utc_now().endswith('Z') and K.UTC_PATTERN.fullmatch(K.utc_now())
