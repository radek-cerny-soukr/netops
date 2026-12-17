"""FortiOS and FortiADC configuration history of the Fortinet plugin (plugins/ft/read/config_history.py).

Expected values come from the Helper configuration module in 1.0.23 with the same inputs.
The backup retention scenario was compared with the Helper over real captures.
Plain objects provide the services. The tests use real files, directories and archives.
"""
from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import threading
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from netops_core import config_baseline as K
from netops_core.plugins.ft.read import config_history as P

IDENTITY = 'cfg_' + '1' * 32
KEY = bytes(range(32))
NONCE = bytes(range(12))
ARCHIVE = bytes.fromhex(
    '4e45544f50532d464f5254494144432d484953544f52590001000102030405060708090a0b3c20a07eb796ab74e363adbacc95f9f0624a8ff9f996f6cf80be61b2b0')


class Text:
    sha256 = 'f' * 64
    total = 5
    chunks = [b'hello']

    def page(self, offset, size):
        return ['hello']

    memory_bytes = 10


def make_snapshot(**fields):
    base = dict(scope=('scope', 'fortios'), text=Text(), section='all', firmware=('FortiGate-60F', '7.6.8', '3744'),
                profile='fortios-full-3:abc', include_defaults=False, redacted_count=0, redaction_version=2,
                metadata=(('config_scope', 'single-vdom-device'),), origin='read', created=0.0, historical=False,
                captured_at='2026-12-01T00:00:00Z')
    return SimpleNamespace(**{**base, **fields})


def auth(**fields):
    base = dict(alias='fg', host='192.0.2.1', port=22, login='ops', host_key_fingerprint='SHA256:x',
                credential_kind='password', redaction_secrets=(), read_inventory={'config_access': ('read', 'compare')},
                configuration_limits=SimpleNamespace(all_bytes=1000, identity=lambda: ('limits',)))
    return SimpleNamespace(**{**base, **fields})


class StoreError(Exception):
    def __init__(self, reason, text):
        super().__init__(text)
        self.reason = reason


class MiniStore:
    StoreError = StoreError

    def __init__(self, root):
        self.root = root

    def configuration_root(self):
        return self.root

    @contextmanager
    def open_directory(self, directory, *, root=None, create=False):
        if create:
            directory.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            yield fd
        finally:
            os.close(fd)


def services(tmp_path, **replace):
    snapshots = OrderedDict()
    calls = []
    base = dict(
        lock=threading.RLock(), snapshots=snapshots, aesgcm=AESGCM, invalid_tag=InvalidTag, ttl=86400, key=b'k' * 32, baseline_file_bytes=1 << 20,
        store=MiniStore(tmp_path / 'history'), require=lambda auth, platform, right: calls.append(('require', platform, right)),
        scoped_snapshot=lambda auth, identity, section, platform: snapshots[identity],
        prune=lambda: calls.append('prune'), budget=lambda n: calls.append(('budget', n)),
        scope=lambda auth, platform: ('scope', platform),
        comparable_identity=lambda snapshot, platform: (snapshot.section, snapshot.firmware, snapshot.profile,
                                                        snapshot.include_defaults, snapshot.metadata),
        snapshot_metadata=lambda snapshot: {key: value for key, value in snapshot.metadata},
        response_content=lambda text, secrets, profile: text, strict_json=json.loads,
        fortinet_full_content_metadata=frozenset({'configuration_complete'}),
        decode_saved_snapshot=lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError('decode')),
        fortiadc_full_capture_complete=lambda text: True,
        fortios_policy_for=lambda firmware, backup=False: SimpleNamespace(identifier='fortios-full-3:abc'),
        fortiadc_policy_for=lambda firmware: SimpleNamespace(identifier='fortiadc-full-3:abc'),
        profile_redaction_version=lambda platform, profile: 2, project_released=lambda text, platform, released: (text, 0, ()),
        secret_class_redaction_version=2, capture_disclosure=lambda auth: None, backup_start_time=lambda: None,
        shared_capacity=None, retention_blocked=type('Blocked', (K.ConfigurationBaselineError,), {}),
        retention_info=None, retention_comparison=None, remove_orphan_disclosures=None,
        active_read_budget=lambda: None, backup_info=None)
    svc = P.Services(**{**base, **replace})
    return svc, snapshots, calls


# --- archive -------------------------------------------------------------------------------------------------

def test_archive_vector_of_1_0_23(tmp_path):
    svc, _, _ = services(tmp_path)
    assert ARCHIVE == P.ADC_ARCHIVE_MAGIC + NONCE + AESGCM(KEY).encrypt(NONCE, b'{"version":1}', P.ADC_ARCHIVE_MAGIC)
    assert P.decrypt_archive(svc, ARCHIVE, KEY) == b'{"version":1}'
    for bad in (ARCHIVE[:-1] + b'\x00', ARCHIVE[:10], b'x' * len(ARCHIVE), ARCHIVE[:len(P.ADC_ARCHIVE_MAGIC)],
                ARCHIVE.replace(P.ADC_ARCHIVE_MAGIC, b'X' * len(P.ADC_ARCHIVE_MAGIC), 1)):
        with pytest.raises(ValueError) as refused:
            P.decrypt_archive(svc, bad, KEY)
        assert str(refused.value) == ''
    with pytest.raises(ValueError):
        P.decrypt_archive(svc, ARCHIVE, bytes(32))
    sealed = P.seal_archive(svc, b'{"version":1}', KEY)
    assert len(sealed) == len(ARCHIVE) and sealed != P.seal_archive(svc, b'{"version":1}', KEY)
    assert sealed.startswith(P.ADC_ARCHIVE_MAGIC) and P.decrypt_archive(svc, sealed, KEY) == b'{"version":1}'


def test_archive_constants():
    assert P.ADC_ARCHIVE_OVERHEAD == len(P.ADC_ARCHIVE_MAGIC) + 28 and P.ADC_KEY_FILE == 'NETOPS_FORTIADC_BACKUP_KEY_FILE'
    assert P.ADC_HISTORY_NAME.fullmatch(IDENTITY + '-' + 'a' * 64 + '.aesgcm')
    assert not P.ADC_HISTORY_NAME.fullmatch(IDENTITY + '-' + 'a' * 64 + '.json')


def test_archive_key_file(tmp_path, monkeypatch):
    keyfile = tmp_path / 'key'
    keyfile.write_bytes(KEY)
    keyfile.chmod(0o600)
    monkeypatch.setenv(P.ADC_KEY_FILE, str(keyfile))
    assert P.fortiadc_archive_key() == KEY
    keyfile.chmod(0o640)
    with pytest.raises(ValueError, match='^Private file permissions are required$'):
        P.fortiadc_archive_key()
    keyfile.chmod(0o600)
    keyfile.write_bytes(KEY + b'x')
    keyfile.chmod(0o600)
    with pytest.raises(ValueError):
        P.fortiadc_archive_key()
    keyfile.write_bytes(KEY[:-1])
    keyfile.chmod(0o600)
    with pytest.raises(K.ConfigurationBaselineError, match='^invalid FortiADC archive key size$'):
        P.fortiadc_archive_key()


def test_fortiadc_history_needs_key_file_and_both_rights(monkeypatch):
    monkeypatch.delenv(P.ADC_KEY_FILE, raising=False)
    assert P.fortiadc_history_enabled(auth()) is False
    monkeypatch.setenv(P.ADC_KEY_FILE, '/key')
    assert P.fortiadc_history_enabled(auth()) is True
    assert P.fortiadc_history_enabled(auth(read_inventory={'config_access': ('read',)})) is False
    assert P.fortiadc_history_enabled(auth(read_inventory={})) is False


# --- decoder branches -----------------------------------------------------------------------------------------

def test_policy_checks(tmp_path):
    svc, _, _ = services(tmp_path)
    record = dict(profile='fortios-full-3:abc', firmware=['a', 'b', 'c'], section='all', include_defaults=False)
    assert P.check_policy(svc, 'fortios', record, 2, 'read', None) is None
    assert P.check_policy(svc, 'cisco_ios', {**record, 'profile': 'whatever'}, 1, 'read', None) is None
    with pytest.raises(K.HistoryRedactionChanged, match='^configuration snapshot uses a different redaction policy$'):
        P.check_policy(svc, 'fortios', {**record, 'profile': 'other'}, 2, 'read', None)
    with pytest.raises(ValueError) as refused:
        P.check_policy(svc, 'fortios', record, 1, 'read', None)
    assert type(refused.value) is ValueError and str(refused.value) == ''
    adc = {**record, 'profile': 'fortiadc-full-3:abc'}
    with pytest.raises(ValueError):
        P.check_policy(svc, 'fortiadc', adc, 2, 'backup', KEY)            # an archive needs section all and defaults
    assert P.check_policy(svc, 'fortiadc', {**adc, 'include_defaults': True}, 2, 'backup', KEY) is None
    assert P.check_policy(svc, 'fortiadc', adc, 2, 'read', None) is None
    with pytest.raises(K.HistoryRedactionChanged):
        P.check_policy(svc, 'fortiadc', {**adc, 'profile': 'other'}, 2, 'read', None)
    seen = []
    svc2, _, _ = services(tmp_path, fortios_policy_for=lambda firmware, backup=False: (
        seen.append((firmware, backup)) or SimpleNamespace(identifier='fortios-full-3:abc')))
    P.check_policy(svc2, 'fortios', record, 2, 'backup', None)
    assert seen == [(('a', 'b', 'c'), True)]


def test_read_projection(tmp_path):
    svc, _, _ = services(tmp_path, project_released=lambda text, platform, released: (text + platform, 1, (released,)))
    assert P.read_projection(svc, 'fortios', 2)('x') == ('xfortios', 1, (False,))
    assert P.read_projection(svc, 'fortiadc', 2)('y') == ('yfortiadc', 1, (False,))
    assert P.read_projection(svc, 'fortios', 1) is None and P.read_projection(svc, 'cisco_ios', 2) is None


# --- baselines -------------------------------------------------------------------------------------------------

def test_approve_baseline_publishes_record_and_disclosure(tmp_path, monkeypatch):
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(tmp_path / 'bl'))
    svc, snapshots, calls = services(tmp_path)
    snapshots[IDENTITY] = make_snapshot()
    result = P.approve_baseline(svc, auth(), IDENTITY, 'all', 'f' * 64)
    assert set(result) == {'baseline_approved', 'baseline_snapshot', 'baseline_approved_at', 'hidden_lines_compared',
                           'approved_view', 'baseline_sha256'}
    assert result['baseline_approved'] is True and result['baseline_snapshot'] == IDENTITY
    assert result['hidden_lines_compared'] is False and result['baseline_sha256'] == 'f' * 64
    assert result['approved_view'] == dict(disclosure='standard', strict_layer=None)
    assert calls[:2] == [('require', 'fortios', 'read'), ('require', 'fortios', 'compare')]
    target = K.baseline_target(auth(), 'fortios', 'all', False)
    record = json.loads((tmp_path / 'bl' / (target + '.json')).read_text())
    assert record['version'] == 1 and record['target'] == target and record['content_sha256'] == 'f' * 64
    sidecar, = (tmp_path / 'bl').glob('*.disclosure')
    assert json.loads(sidecar.read_text()) == dict(origin='read', approved_view=result['approved_view'],
                                                   baseline_sha256='f' * 64)


@pytest.mark.parametrize('digest,message', [('e' * 64, 'configuration baseline content fingerprint mismatch'),
                                            (5, 'configuration baseline content fingerprint mismatch')])
def test_approve_baseline_refuses_other_content(tmp_path, monkeypatch, digest, message):
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(tmp_path / 'bl'))
    svc, snapshots, _ = services(tmp_path)
    snapshots[IDENTITY] = make_snapshot()
    with pytest.raises(K.ConfigurationBaselineError, match='^' + message + '$'):
        P.approve_baseline(svc, auth(), IDENTITY, 'all', digest)
    assert not (tmp_path / 'bl').exists()


def test_approve_baseline_refuses_projection_and_stale_strict_view(tmp_path, monkeypatch):
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(tmp_path / 'bl'))
    svc, snapshots, _ = services(tmp_path)
    snapshots[IDENTITY] = make_snapshot(metadata=(('section_matches', 1),))
    with pytest.raises(K.ConfigurationBaselineError, match='^configuration projections cannot be approved as baselines$'):
        P.approve_baseline(svc, auth(), IDENTITY, 'all', 'f' * 64)
    snapshots[IDENTITY] = make_snapshot()
    stale = SimpleNamespace(scope=('other', 'fortios'), source_sha256='f' * 64, layer='strict-allowlist-1:0123456789ab', text=Text())
    with pytest.raises(K.ConfigurationBaselineError, match='^configuration content changed; restart at offset 0$'):
        P.approve_baseline(svc, auth(), IDENTITY, 'all', 'f' * 64, strict_view=stale)
    good = SimpleNamespace(scope=('scope', 'fortios'), source_sha256='f' * 64, layer='strict-allowlist-1:0123456789ab',
                           text=SimpleNamespace(sha256='9' * 64))
    result = P.approve_baseline(svc, auth(), IDENTITY, 'all', '9' * 64, strict_view=good)
    assert result['approved_view'] == dict(disclosure='strict', strict_layer='strict-allowlist-1:0123456789ab')


def test_approve_baseline_refuses_changed_redaction_and_failed_write(tmp_path, monkeypatch):
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(tmp_path / 'bl'))
    svc, snapshots, _ = services(tmp_path, response_content=lambda text, secrets, profile: 'changed')
    snapshots[IDENTITY] = make_snapshot()
    with pytest.raises(K.HistoryRedactionChanged):
        P.approve_baseline(svc, auth(), IDENTITY, 'all', 'f' * 64)
    svc, snapshots, _ = services(tmp_path)
    snapshots[IDENTITY] = make_snapshot()
    monkeypatch.setattr(K, 'publish_baseline', lambda *a: (_ for _ in ()).throw(OSError('full')))
    with pytest.raises(K.ConfigurationBaselineError, match='^configuration baseline could not be saved$'):
        P.approve_baseline(svc, auth(), IDENTITY, 'all', 'f' * 64)


def test_load_baseline(tmp_path, monkeypatch):
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(tmp_path / 'bl'))
    other = 'cfg_' + '2' * 32
    loaded = make_snapshot(memory_bytes=7)
    decoded = []

    def decode(path, target, auth, platform, **kwargs):
        decoded.append((path, target, platform, sorted(kwargs)))
        return {'snapshot_id': IDENTITY, 'approved_at': '2026-12-01T00:00:00Z'}, loaded

    svc, snapshots, calls = services(tmp_path, decode_saved_snapshot=decode)
    snapshots[other] = make_snapshot()
    assert P.load_baseline(svc, auth(), other) == (IDENTITY, '2026-12-01T00:00:00Z')
    target = K.baseline_target(auth(), 'fortios', 'all', False)
    assert decoded == [(Path(target + '.json'), target, 'fortios', ['dir_fd'])]
    assert snapshots[IDENTITY] is loaded and 'prune' in calls and ('budget', 7) in calls
    # a second load finds the identical cached snapshot and stores nothing again
    assert P.load_baseline(svc, auth(), other) == (IDENTITY, '2026-12-01T00:00:00Z')
    snapshots[IDENTITY] = make_snapshot(text=SimpleNamespace(sha256='1' * 64))
    with pytest.raises(K.ConfigurationBaselineError, match='^configuration baseline snapshot collision$'):
        P.load_baseline(svc, auth(), other)


def test_load_baseline_refusals(tmp_path, monkeypatch):
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(tmp_path / 'bl'))
    other = 'cfg_' + '2' * 32

    def failing(error):
        def decode(*args, **kwargs):
            raise error
        return decode

    for bad in (5, 'x', 'cfg_' + '0' * 32):
        svc, snapshots, _ = services(tmp_path)
        with pytest.raises(ValueError, match='^configuration snapshot not found or expired$'):
            P.load_baseline(svc, auth(), bad)
    for error, message in ((FileNotFoundError(), 'configuration baseline not found; approve a completed snapshot first'),
                           (ValueError(), 'configuration baseline is invalid or unavailable; output withheld'),
                           (OSError(), 'configuration baseline is invalid or unavailable; output withheld'),
                           (KeyError('x'), 'configuration baseline is invalid or unavailable; output withheld')):
        svc, snapshots, _ = services(tmp_path, decode_saved_snapshot=failing(error))
        snapshots[other] = make_snapshot()
        with pytest.raises(K.ConfigurationBaselineError, match='^' + message + '$'):
            P.load_baseline(svc, auth(), other)
    # a baseline of another section or defaults flag is not the one asked for
    svc, snapshots, _ = services(tmp_path, decode_saved_snapshot=lambda *a, **k: (
        {'snapshot_id': IDENTITY, 'approved_at': 'x'}, make_snapshot(section='system interface')))
    snapshots[other] = make_snapshot()
    with pytest.raises(K.ConfigurationBaselineError, match='invalid or unavailable'):
        P.load_baseline(svc, auth(), other)


def test_load_baseline_keeps_sixteen_snapshots(tmp_path, monkeypatch):
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(tmp_path / 'bl'))
    other = 'cfg_' + '2' * 32
    svc, snapshots, _ = services(tmp_path, decode_saved_snapshot=lambda *a, **k: (
        {'snapshot_id': IDENTITY, 'approved_at': 'x'}, make_snapshot(memory_bytes=1)))
    snapshots[other] = make_snapshot()
    for number in range(20):
        snapshots['cfg_%032x' % (10 + number)] = make_snapshot()
    P.load_baseline(svc, auth(), other)
    assert len(snapshots) == 16 and other in snapshots and IDENTITY in snapshots


# --- history directory, shape, listing --------------------------------------------------------------------------

def test_history_directory_and_worktree_guard(tmp_path):
    svc, _, _ = services(tmp_path)
    target = K.baseline_target(auth(), 'fortios', ('limits',))
    assert P.history_directory(svc, auth(), 'fortios') == tmp_path / 'history' / target
    nothing, _, _ = services(tmp_path, store=MiniStore(None))
    assert P.history_directory(nothing, auth(), 'fortios') is None
    (tmp_path / '.git').mkdir()
    assert P.history_directory(svc, auth(), 'fortios') == tmp_path / 'history' / target
    with pytest.raises(K.ConfigurationBaselineError, match='^FortiADC archive directory must be outside a Git worktree$'):
        P.history_directory(svc, auth(), 'fortiadc')


def test_history_shape(tmp_path):
    svc, _, _ = services(tmp_path)
    snap = make_snapshot()
    identity = ('all', ('FortiGate-60F', '7.6.8', '3744'), 'fortios-full-3:abc', False, (('config_scope', 'single-vdom-device'),))

    def digest(value):
        return hashlib.sha256(json.dumps(value, separators=(',', ':')).encode()).hexdigest()

    assert P.history_shape(svc, snap) == digest(identity)
    assert P.history_shape(svc, snap, profile='x') == digest((*identity[:2], 'x', *identity[3:]))
    adc = make_snapshot(scope=('scope', 'fortiadc'), metadata=(('configuration_complete', True), ('a', 1)))
    plain = ('all', ('FortiGate-60F', '7.6.8', '3744'), 'fortios-full-3:abc', False)
    assert P.history_shape(svc, adc) == digest(plain)
    assert P.history_shape(svc, adc, legacy_fortiadc=True) == digest((*plain[:3], (('a', 1),)))


def history_tree(tmp_path, svc, names):
    directory = P.history_directory(svc, auth(), 'fortios')
    directory.mkdir(parents=True, mode=0o700)
    for number, name in enumerate(names):
        path = directory / name
        path.write_text('x')
        os.utime(path, ns=(10 ** 18 + number, 10 ** 18 + number))
    return directory


def test_saved_snapshot_names_lists_newest_first(tmp_path):
    svc, _, calls = services(tmp_path)
    target = K.baseline_target(auth(), 'fortios', ('limits',))
    assert P.saved_snapshot_names(svc, auth(), 'fortios') == (target, [])
    first, second = ('cfg_' + 'a' * 32 + '-' + 'c' * 64 + '.json'), ('cfg_' + 'b' * 32 + '-' + 'd' * 64 + '.json')
    history_tree(tmp_path, svc, [first, second, 'cfg_' + 'e' * 32 + '-' + 'f' * 64 + '.aesgcm', 'note'])
    assert P.saved_snapshot_names(svc, auth(), 'fortios') == (target, [('cfg_' + 'b' * 32, second), ('cfg_' + 'a' * 32, first)])
    assert P.saved_snapshot_names(svc, auth(), 'fortiadc') == (None, [])
    nothing, _, _ = services(tmp_path, store=MiniStore(None))
    assert P.saved_snapshot_names(nothing, auth(), 'fortios') == (None, [])
    assert ('require', 'fortios', 'read') in calls


def test_saved_snapshot_text(tmp_path):
    name = 'cfg_' + 'a' * 32 + '-' + 'c' * 64 + '.json'

    def decode(path, target, auth, platform, **kwargs):
        assert kwargs['history'] is True and path.name.startswith('cfg_' + 'a' * 32 + '-')
        return {'snapshot_id': 'cfg_' + 'a' * 32}, make_snapshot(section='system interface', text=SimpleNamespace(chunks=[b'one\n', b'tw\xc3\xb3\n']))

    svc, _, _ = services(tmp_path, decode_saved_snapshot=decode)
    directory = history_tree(tmp_path, svc, [name])
    with pytest.raises(ValueError):                                  # the name carries another shape than the content
        P.saved_snapshot_text(svc, auth(), 'fortios', name)
    svc, _, _ = services(tmp_path, decode_saved_snapshot=decode)
    shape = P.history_shape(svc, make_snapshot(section='system interface'))
    good = 'cfg_' + 'a' * 32 + '-' + shape + '.json'
    (directory / good).write_text('x')
    assert P.saved_snapshot_text(svc, auth(), 'fortios', good) == ('system interface', 'one\ntwó\n')
    for bad in ('x', '../' + good, 'cfg_' + 'a' * 32 + '-' + shape + '.aesgcm'):
        with pytest.raises(ValueError, match='^configuration history is unavailable$'):
            P.saved_snapshot_text(svc, auth(), 'fortios', bad)
    with pytest.raises(ValueError, match='^configuration history is unavailable$'):
        P.saved_snapshot_text(svc, auth(), 'fortiadc', good)


# --- retention entry points that refuse before any I/O ----------------------------------------------------------

def test_retain_history_refusals(tmp_path, monkeypatch):
    svc, snapshots, _ = services(tmp_path)
    monkeypatch.delenv(P.ADC_KEY_FILE, raising=False)
    assert P.retain_history(svc, auth(read_inventory={'config_access': ('read',)}), IDENTITY, 'all') == {'history_retained': False}
    assert P.retain_history(svc, auth(), IDENTITY, 'all', platform='fortiadc') == {}
    assert P.retain_history(svc, auth(), IDENTITY, 'all', platform='fortiadc', origin='backup') == {
        'history_retained': False, 'error_code': 'fortiadc_backup_key_missing'}
    monkeypatch.setenv(P.ADC_KEY_FILE, str(tmp_path / 'absent'))
    snapshots[IDENTITY] = make_snapshot(scope=('scope', 'fortiadc'))
    assert P.retain_history(svc, auth(), IDENTITY, 'all', platform='fortiadc') == {'history_retained': False}
    assert P.retain_history(svc, auth(), IDENTITY, 'all', platform='fortiadc', origin='backup') == {
        'history_retained': False, 'error_code': 'fortiadc_backup_key_missing'}
    nothing, snapshots, _ = services(tmp_path, store=MiniStore(None))
    snapshots[IDENTITY] = make_snapshot()
    assert P.retain_history(nothing, auth(), IDENTITY, 'all') == {'history_retained': False}


def test_retain_backup_failures_are_reported_as_error_codes(tmp_path):
    changed, snapshots, _ = services(tmp_path, response_content=lambda text, secrets, profile: 'changed')
    snapshots[IDENTITY] = make_snapshot()
    assert P.retain_history(changed, auth(), IDENTITY, 'all') == {'history_retained': False}
    assert P.retain_history(changed, auth(), IDENTITY, 'all', origin='backup') == {
        'history_retained': False, 'error_code': 'redaction_changed'}
    # a backup whose read start was not recorded cannot be retained; the cause stays unreported
    svc, snapshots, _ = services(tmp_path)
    snapshots[IDENTITY] = make_snapshot()
    assert P.retain_history(svc, auth(), IDENTITY, 'all', origin='backup') == {'history_retained': False}


def test_retain_history_blocked_and_store_errors(tmp_path):
    blocked = type('Blocked', (K.ConfigurationBaselineError,), {'__init__': lambda self, count: setattr(self, 'unavailable_count', count)})

    @contextmanager
    def capacity():
        raise blocked(3)
        yield

    svc, snapshots, _ = services(tmp_path, retention_blocked=blocked, shared_capacity=capacity)
    snapshots[IDENTITY] = make_snapshot()
    assert P.retain_history(svc, auth(), IDENTITY, 'all') == {
        'history_retained': False, 'history_reason': 'history_retention_blocked', 'history_unavailable_count': 3}
    svc, snapshots, _ = services(tmp_path, retention_blocked=blocked, shared_capacity=capacity,
                                 backup_start_time=lambda: '2026-12-01T00:00:00Z')
    snapshots[IDENTITY] = make_snapshot()
    assert P.retain_history(svc, auth(), IDENTITY, 'all', origin='backup') == {
        'history_retained': False, 'history_reason': 'history_retention_blocked', 'history_unavailable_count': 3,
        'error_code': 'history_capacity'}

    @contextmanager
    def full():
        raise StoreError('history_capacity', 'x')
        yield

    svc, snapshots, _ = services(tmp_path, shared_capacity=full)
    snapshots[IDENTITY] = make_snapshot()
    assert P.retain_history(svc, auth(), IDENTITY, 'all') == {'history_retained': False, 'history_reason': 'history_capacity'}


def test_recent_backups_without_history(tmp_path):
    nothing, _, _ = services(tmp_path, store=MiniStore(None))
    assert P.recent_backups(nothing, auth(), 'fortios') == ([], 'history_unavailable', [])
    svc, _, _ = services(tmp_path)
    assert P.recent_backups(svc, auth(), 'fortios') == ([], None, [])


def test_recent_backups_reports_unreadable_archives(tmp_path):
    svc, _, _ = services(tmp_path, decode_saved_snapshot=lambda *a, **k: (_ for _ in ()).throw(ValueError()))
    directory = history_tree(tmp_path, svc, ['cfg_' + 'a' * 32 + '-' + 'c' * 64 + '.json', 'cfg_broken.json'])
    entries, reason, unreadable = P.recent_backups(svc, auth(), 'fortios')
    assert entries == [] and reason is None
    assert unreadable == [{'snapshot_id': 'cfg_' + 'a' * 32, 'reason': 'store_unreadable'},
                          {'snapshot_id': None, 'reason': 'store_unreadable'}]
    changed, _, _ = services(tmp_path, decode_saved_snapshot=lambda *a, **k: (_ for _ in ()).throw(K.HistoryRedactionChanged('x')))
    assert P.recent_backups(changed, auth(), 'fortios')[2][0] == {'snapshot_id': 'cfg_' + 'a' * 32, 'reason': 'redaction_changed'}


# --- comparison snapshot -----------------------------------------------------------------------------------------

def test_comparison_snapshot(tmp_path, monkeypatch):
    monkeypatch.delenv(P.ADC_KEY_FILE, raising=False)
    svc, snapshots, _ = services(tmp_path)
    fresh = make_snapshot(created=__import__('time').monotonic())
    snapshots[IDENTITY] = fresh
    assert P.comparison_snapshot(svc, auth(), IDENTITY, 'fortios') is fresh
    stale = make_snapshot(created=__import__('time').monotonic() - 86401)
    snapshots[IDENTITY] = stale
    assert P.comparison_snapshot(svc, auth(), IDENTITY, 'fortios') is None
    assert P.comparison_snapshot(svc, auth(), IDENTITY, 'fortios', disk_only=True) is None
    snapshots[IDENTITY] = fresh
    assert P.comparison_snapshot(svc, auth(read_inventory={'config_access': ('compare',)}), IDENTITY, 'fortios', disk_only=True) is None
    assert P.comparison_snapshot(svc, auth(), IDENTITY, 'fortiadc', disk_only=True) is None


def test_comparison_snapshot_from_disk(tmp_path):
    shape_holder = {}

    def decode(path, target, auth, platform, **kwargs):
        shape_holder['called'] = path.name
        return {'snapshot_id': IDENTITY}, make_snapshot(origin='backup')

    svc, _, _ = services(tmp_path, decode_saved_snapshot=decode)
    shape = P.history_shape(svc, make_snapshot())
    directory = history_tree(tmp_path, svc, [IDENTITY + '-' + shape + '.json'])
    loaded = P.comparison_snapshot(svc, auth(), IDENTITY, 'fortios', disk_only=True)
    assert loaded.origin == 'backup' and shape_holder['called'] == IDENTITY + '-' + shape + '.json'
    assert P.comparison_snapshot(svc, auth(), 'cfg_' + '0' * 32, 'fortios', disk_only=True) is None
    changed, _, _ = services(tmp_path, decode_saved_snapshot=lambda *a, **k: (_ for _ in ()).throw(K.HistoryRedactionChanged('x')))
    with pytest.raises(K.HistoryRedactionChanged):
        P.comparison_snapshot(changed, auth(), IDENTITY, 'fortios', disk_only=True)
    # two files of one identity are ambiguous: the history is unavailable, never guessed
    (directory / (IDENTITY + '-' + 'e' * 64 + '.json')).write_text('x')
    with pytest.raises(ValueError, match='^configuration history is invalid or unavailable; output withheld$'):
        P.comparison_snapshot(svc, auth(), IDENTITY, 'fortios', disk_only=True)


# --- successful publication of a backup (retention arithmetic, disclosure order, identical_to) -----------------

NOW = 1797328800   # 2026-12-15T10:00:00Z
CAPTURED = '2026-12-15T10:00:00Z'
SHAPE = 'e' * 64
BACKUP_FILES = {   # letter: (captured, origin, comparable, complete content, size)
    'a': ('2026-12-14T09:00:00Z', 'backup', True, (5, '0' * 64), 100),    # newest, same text length but other hash
    'b': ('2026-12-14T08:00:00Z', 'backup', True, (5, 'f' * 64), 100),    # the same complete text as the new backup
    'c': ('2026-12-13T10:00:00Z', 'backup', False, None, 100),            # other comparison identity
    'd': ('2026-12-13T05:00:00Z', 'backup', True, (5, 'f' * 64), 100),    # second backup of its day
    'e': ('2026-10-01T10:00:00Z', 'backup', True, (5, 'f' * 64), 100),    # older than the 30 days
    'f': ('2026-12-12T00:00:00Z', 'read', True, None, 100),
    '1': ('2026-12-11T00:00:00Z', 'read', True, None, 100)}


class FakeFile:
    def __init__(self, path, size, blocks, identity=None):
        self.path, self.size, self.blocks, self.identity = path, size, blocks, identity


class FakeStore(MiniStore):
    deleted = None
    events = None   # the shared event list of the scenario: the pruning is one of its phases

    @staticmethod
    def _File(path, size, blocks, identity=None):
        return FakeFile(path, size, blocks, identity)

    @staticmethod
    def _identity(info):
        return (info.st_ino, info.st_size)

    def _delete(self, items, *roots):
        count = 0
        if self.events is not None:
            self.events.append('prune')
        for item in items:
            self.deleted.append(item.path.name)
            item.path.unlink()
            count += 1
        return count


def id_of(letter):
    return 'cfg_' + letter * 32


class Summaries(dict):
    """The verified summaries by file name; the name of the new record (its shape is computed) gets ``new``."""
    new = None

    def __missing__(self, name):
        assert name.startswith(id_of('0') + '-')
        return self.new


def publish_scenario(tmp_path, monkeypatch, publish):
    """Build the directory of the scenario and publish a backup with ``publish(events, fd, directory, snapshot)``."""
    directory = tmp_path / 'target'
    directory.mkdir(mode=0o700)
    summaries = Summaries()
    for letter, (captured, origin, comparable, complete, size) in BACKUP_FILES.items():
        name = f'{id_of(letter)}-{SHAPE}.json'
        (directory / name).write_bytes(b'x' * size)
        summaries[name] = SimpleNamespace(captured=captured, origin=origin, complete_content=complete,
                                          comparison=b'same' if comparable else b'other')
    (directory / ('cfg_' + '9' * 32 + '-unreadable.json')).write_bytes(b'x' * 7)
    summaries.new = SimpleNamespace(captured=CAPTURED, origin='backup', complete_content=(5, 'f' * 64),
                                     comparison=b'same')
    monkeypatch.setattr('time.time', lambda: NOW)
    snapshot = make_snapshot(metadata=(('configuration_complete', True),))
    events = []
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        result = publish(events, fd, directory, snapshot, summaries)
    finally:
        os.close(fd)
    return result, events, sorted(path.name for path in directory.iterdir())


def test_publish_history_of_a_backup(tmp_path, monkeypatch):
    store = FakeStore(tmp_path)
    store.deleted = []

    def publish(events, fd, directory, snapshot, summaries):
        store.events = events
        monkeypatch.setattr(P.history, 'write_private', lambda name, data, **kw: (events.append('record'), os.close(os.open(name, os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=kw['dir_fd']))))
        monkeypatch.setattr(K, 'write_disclosure', lambda stem, record, dir_fd: events.append(('disclosure', stem, record)))
        svc, _, _ = services(tmp_path, store=store, retention_comparison=lambda snapshot, platform: b'same',
                             retention_info=lambda auth, platform, directory, fd, path, match, key, context, data=None:
                             summaries[path.name], remove_orphan_disclosures=lambda fd, pattern: events.append('orphans'))
        return P.publish_history(svc, auth(), 'fortios', directory, fd, id_of('0'), snapshot, CAPTURED, b'new-data',
                                 None, None, 'backup', {'mode': 'strict'})

    result, order, left = publish_scenario(tmp_path, monkeypatch, publish)
    assert result == {
        'history_retained': True,
        'recent_snapshots': [{'snapshot_id': id_of('0'), 'captured_at': CAPTURED},
                             {'snapshot_id': id_of('a'), 'captured_at': '2026-12-14T09:00:00Z'},
                             {'snapshot_id': id_of('b'), 'captured_at': '2026-12-14T08:00:00Z'},
                             {'snapshot_id': id_of('f'), 'captured_at': '2026-12-12T00:00:00Z'},
                             {'snapshot_id': id_of('1'), 'captured_at': '2026-12-11T00:00:00Z'}],
        'history_unavailable_count': 1, 'snapshot_id': id_of('0'), 'captured_at': CAPTURED, 'bytes': 8,
        'retention': {'daily_days': 30, 'minimum_backups': 3, 'max_backups': 33, 'max_reads': 16,
                      'max_bytes': 134217728, 'pruned': 2, 'ok': True},
        'configuration_complete': True, 'identical_to': id_of('b')}
    # the disclosure names its mode before the record exists; the pruning and the orphan sweep follow, in this order
    assert order == [('disclosure', id_of('0'), {'mode': 'strict'}), 'record', 'prune', 'orphans']
    # one backup per day and none older than 30 days go; the latest backups and the newest read stay
    assert sorted(store.deleted) == sorted([f'{id_of("d")}-{SHAPE}.json', f'{id_of("e")}-{SHAPE}.json'])
    assert left == sorted([f'{id_of(x)}-{SHAPE}.json' for x in 'abcf1'] + [id_of('0') + '-e10bfbde139e02240e2039a734925dd77dab365e2d675654c307b1632844523e.json',
                                                                          'cfg_' + '9' * 32 + '-unreadable.json'])


def test_unreadable_history_and_failed_pruning_preserve_new_backup(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    store = FakeStore(tmp_path)

    def unavailable(*args):
        raise OSError("storage unavailable")

    monkeypatch.setattr(store, "_delete", unavailable)

    def publish(events, fd, directory, snapshot, summaries):
        def retention_info(*args, data=None):
            if data is None:
                raise ValueError("unreadable previous record")
            return summaries.new

        svc, _, _ = services(tmp_path, store=store, retention_comparison=lambda snapshot, platform: b'same',
                             retention_info=retention_info, remove_orphan_disclosures=lambda fd, pattern: None)
        return P.publish_history(svc, auth(), 'fortios', directory, fd, id_of('0'), snapshot, CAPTURED,
                                 b'new-data', None, None, 'backup')

    result, _, names = publish_scenario(tmp_path, monkeypatch, publish)
    assert result['history_retained'] and not result['history_retention_ok']
    assert result['history_unavailable_count'] == len(BACKUP_FILES) + 1
    assert result['recent_snapshots'] == [{'snapshot_id': id_of('0'), 'captured_at': CAPTURED}]
    assert any(name.startswith(id_of('0') + '-') for name in names)
