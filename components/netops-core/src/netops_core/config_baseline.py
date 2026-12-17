"""Stored configuration snapshots: baseline storage, disclosure records and the shared formats.

Pure functions over explicit arguments. The role keeps the process state (locks, caches, context variables) and
passes the services of its own modules as parameters (``budget``, ``snapshot_metadata``, ``response_content``,
``strict_json``). Failures are the errors of this module; the role translates them at its boundary.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

from netops_core.files import read_private, write_private


class ConfigurationBaselineError(ValueError):
    """Fixed safe refusal of durable baseline storage or approval."""


class HistoryRedactionChanged(ConfigurationBaselineError):
    pass


# The text for a saved record whose redaction version is older than the current one; a separate name from
# REDACTION_VERSION_CHANGED, which is the text of RedactionVersionChanged.
EARLIER_REDACTION_VERSION = ('configuration snapshot of an earlier redaction version '
                             '(config_snapshot_redaction_changed); take a fresh capture or backup')

UTC_FORMAT = '%Y-%m-%dT%H:%M:%SZ'
UTC_PATTERN = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
DISCLOSURE_MODES = ('strict', 'standard')
STRICT_LAYER = re.compile(r'strict-allowlist-1:[0-9a-f]{12}')
# Disclosure files hold metadata outside the records, which keep the 1.0.19 format. A record without one uses standard.
DISCLOSURE_SUFFIX = '.disclosure'
DISCLOSURE_NAME = re.compile(r'(cfg_[0-9a-f]{32})' + re.escape(DISCLOSURE_SUFFIX))
DISCLOSURE_KEYS = frozenset(('disclosure_at_capture', 'strict_layer_at_capture'))
BASELINE_APPROVAL_KEYS = frozenset(('approved_view', 'baseline_sha256'))
DISCLOSURE_BYTES = 4096

HISTORY_STEM = r'(cfg_[0-9a-f]{32})-([0-9a-f]{64})'
HISTORY_NAME = re.compile(HISTORY_STEM + r'\.json')
HISTORY_COUNT = 16
# Backups have their own record limit: one per UTC day for 30 days plus the latest three.
# Ordinary reads and unreadable archives keep HISTORY_COUNT; bytes and the shared budget are common.
BACKUP_DAYS = 30
BACKUP_COUNT = BACKUP_DAYS + 3
HISTORY_BYTES = 128 * 1024 * 1024


def baseline_directory(environ=None):
    environ = os.environ if environ is None else environ
    # The bootstrap sets the audit path inside the persistent, private Helper state volume.
    directory = Path(environ.get('NETOPS_CONFIG_BASELINE_DIR',
        str(Path(environ.get('NETOPS_HELPER_AUDIT_PATH', '/var/lib/netops-helper/audit.jsonl')).parent /
            'config-baselines')))
    return private_directory(directory)


def private_directory(directory, *, create=True):
    if create:
        directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ConfigurationBaselineError('configuration storage is not private')
    return directory


def baseline_target(auth, platform, *capture_options):
    # Public identity only: password rotations retain the same approved baseline. Never persist credentials,
    # session keys, hidden-line HMACs or the process-local snapshot scope.
    material = (auth.alias, auth.host, auth.port, auth.login, auth.host_key_fingerprint,
                auth.credential_kind, platform, *capture_options)
    return hashlib.sha256(json.dumps(material, separators=(',', ':')).encode()).hexdigest()


def baseline_safe(snapshot, auth, response_content):
    """``response_content`` is the role's redaction check (returns its input text when nothing changes)."""
    if response_content(snapshot.text, auth.redaction_secrets, profile=snapshot.profile) is not snapshot.text:
        raise HistoryRedactionChanged('configuration baseline redaction changed; fresh capture required')


def utc_now():
    return time.strftime(UTC_FORMAT, time.gmtime())


def encode_saved_snapshot(snapshot, target, identity, approved, *, budget, snapshot_metadata, file_limit,
                          origin=None, started=None):
    # JSON encoding is bounded before constructing the serialized copy.
    budget(8 * snapshot.text.total + 65536)
    record = dict(version=1, target=target, snapshot_id=identity, approved_at=approved,
                  section=snapshot.section, firmware=list(snapshot.firmware), profile=snapshot.profile,
                  include_defaults=snapshot.include_defaults, metadata=snapshot_metadata(snapshot),
                  redacted_count=snapshot.redacted_count, content_sha256=snapshot.text.sha256,
                  text=snapshot.text.page(0, snapshot.text.total)[0], redaction_version=snapshot.redaction_version)
    if origin is not None:
        record.update(version=2, origin=origin)
    if started is not None:
        # Only backups carry the start of the device read; it bounds the Admin correlation window.
        if origin != 'backup' or UTC_PATTERN.fullmatch(started) is None or started > approved:
            raise ValueError('invalid capture start time')
        record['started_at'] = started
    data = json.dumps(record, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    if len(data) > file_limit:
        raise ConfigurationBaselineError('configuration baseline exceeds storage limit')
    return data


def saved_snapshot_limit(auth, file_limit):
    return min(file_limit, 2 * auth.configuration_limits.all_bytes + 65536)


@contextmanager
def locked_baseline_directory(directory, *, shared=False):
    """``directory`` is the checked private directory (``baseline_directory()``)."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def baseline_disclosure_stem(target, raw):
    return f'{target}-{hashlib.sha256(raw).hexdigest()}'


def publish_baseline(directory, target, data, approval, file_limit):
    stem = baseline_disclosure_stem(target, data)
    disclosure_name = stem + DISCLOSURE_SUFFIX
    name = target + '.json'
    with locked_baseline_directory(directory) as fd:
        names = os.listdir(fd)
        unchanged = False
        if disclosure_name in names:
            # A second approval in the same second can have the same record bytes. In that case the
            # disclosure file itself is the publication point.
            try:
                unchanged = read_private(name, file_limit, owner=os.getuid(), dir_fd=fd) == data
            except FileNotFoundError:
                pass
        write_disclosure(stem, approval, fd, replace=True)
        if not unchanged:
            write_private(name, data, owner=os.getuid(), replace=True, dir_fd=fd)
        # A previous approval remains intact until its replacement has been published.
        for old in names:
            if old != disclosure_name and old.startswith(target + '-') and old.endswith(DISCLOSURE_SUFFIX):
                try:
                    os.unlink(old, dir_fd=fd)
                except OSError:
                    pass


def check_baseline_approval(approval, content_sha256):
    view = approval['approved_view']
    digest = approval['baseline_sha256']
    if (type(view) is not dict or set(view) != {'disclosure', 'strict_layer'} or
            type(digest) is not str or re.fullmatch('[0-9a-f]{64}', digest) is None):
        raise ValueError()
    mode, layer = view['disclosure'], view['strict_layer']
    if mode == 'standard' and layer is None and digest == content_sha256:
        return
    if mode == 'strict' and type(layer) is str and STRICT_LAYER.fullmatch(layer) is not None:
        return
    raise ValueError()


def capture_disclosure(mode, layer):
    """The metadata of a backup captured in strict mode; None in standard mode.

    ``mode`` and ``layer`` are the role's disclosure mode of the alias and the strict layer in force.
    """
    if mode == 'standard':
        return None
    if mode not in DISCLOSURE_MODES or STRICT_LAYER.fullmatch(layer) is None:
        raise ValueError('invalid capture disclosure')
    return {'disclosure_at_capture': mode, 'strict_layer_at_capture': layer}


def disclosure_path(path, stem, dir_fd):
    name = stem + DISCLOSURE_SUFFIX
    return name if dir_fd is not None else Path(path).parent / name


def write_disclosure(stem, record, dir_fd, *, replace=False):
    data = json.dumps(record, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    owner = os.getuid() if replace else None
    write_private(stem + DISCLOSURE_SUFFIX, data, owner=owner, replace=replace, dir_fd=dir_fd)


def read_disclosure(path, stem, keys, dir_fd, strict_json):
    """``strict_json`` is the role's duplicate-key rejecting JSON reader."""
    try:
        raw = read_private(disclosure_path(path, stem, dir_fd), DISCLOSURE_BYTES,
                           owner=os.getuid(), dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    record = strict_json(raw)
    if type(record) is not dict or record.keys() != keys:
        raise ValueError()
    return record


def read_capture_disclosure(path, identity, dir_fd, strict_json):
    record = read_disclosure(path, identity, DISCLOSURE_KEYS, dir_fd, strict_json)
    if record is None:
        return 'standard'
    if (record['disclosure_at_capture'] not in DISCLOSURE_MODES or
            type(record['strict_layer_at_capture']) is not str or
            STRICT_LAYER.fullmatch(record['strict_layer_at_capture']) is None):
        raise ValueError()
    return record['disclosure_at_capture']
