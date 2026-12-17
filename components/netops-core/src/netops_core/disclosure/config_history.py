"""Retention, approval and comparison of redacted snapshots under the role's storage limits."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import fcntl
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
import time
from typing import Any

from netops_core import config_baseline as baseline
from netops_core.config_baseline import (ConfigurationBaselineError, HistoryRedactionChanged, HISTORY_BYTES,
                                         HISTORY_COUNT, HISTORY_NAME, BACKUP_COUNT, BACKUP_DAYS)
from netops_core.files import read_private, write_private


@dataclass(frozen=True, slots=True, kw_only=True)
class Services:
    """Role bindings. Members are the role objects of the same names in H/configuration and H/history."""

    lock: Any = field(repr=False)                     # _LOCK
    snapshots: Any = field(repr=False)                # _SNAPSHOTS
    ttl: float                                        # _TTL
    key: bytes = field(repr=False)                    # _KEY
    baseline_file_bytes: int                          # BASELINE_FILE_BYTES
    store: Any                                        # history.store
    require: Callable
    scoped_snapshot: Callable
    prune: Callable
    budget: Callable
    scope: Callable
    comparable_identity: Callable
    snapshot_metadata: Callable
    response_content: Callable
    strict_json: Callable
    decode_saved_snapshot: Callable                   # the role dispatcher (_decode_saved_snapshot)
    capture_disclosure: Callable                      # auth -> baseline.capture_disclosure(mode, layer)
    backup_start_time: Callable                       # _BACKUP_STARTED.get
    shared_capacity: Callable                         # _shared_capacity
    retention_blocked: type                           # _RetentionBlocked
    retention_info: Callable                          # _retention_info
    retention_comparison: Callable                    # _retention_comparison
    remove_orphan_disclosures: Callable               # _remove_orphan_disclosures
    active_read_budget: Callable                      # engine._active_read_budget
    backup_info: type                                 # BackupInfo

    def encrypted(self, platform):
        return False

    def shape_identity(self, identity, snapshot, legacy):
        return identity


def _saved_limit(svc, auth):
    return baseline.saved_snapshot_limit(auth, svc.baseline_file_bytes)


def approve_baseline(svc, auth, identity, section, expected_sha256, *, platform, strict_view=None):
    """Explicit approval of an existing completed, unfiltered capture; no device writes.

    Latest approval replaces only this target/section/defaults baseline. The redacted text survives
    cache eviction, TTL and process restart. Hidden records deliberately never go to disk.
    """
    svc.require(auth, platform, 'read')
    svc.require(auth, platform, 'compare')
    with svc.lock:
        snapshot = svc.scoped_snapshot(auth, identity, section, platform)
        if 'section_matches' in dict(snapshot.metadata):
            raise ConfigurationBaselineError('configuration projections cannot be approved as baselines')
        if strict_view is None:
            approved_view = dict(disclosure='standard', strict_layer=None)
            digest = snapshot.text.sha256
        else:
            if strict_view.scope != snapshot.scope or strict_view.source_sha256 != snapshot.text.sha256:
                raise ConfigurationBaselineError('configuration content changed; restart at offset 0')
            approved_view = dict(disclosure='strict', strict_layer=strict_view.layer)
            digest = strict_view.text.sha256
        if type(expected_sha256) is not str or not hmac.compare_digest(digest, expected_sha256):
            raise ConfigurationBaselineError('configuration baseline content fingerprint mismatch')
        baseline.baseline_safe(snapshot, auth, svc.response_content)
        target = baseline.baseline_target(auth, platform, section, snapshot.include_defaults)
        approved = baseline.utc_now()
        approval = dict(approved_view=approved_view, baseline_sha256=digest)
        data = baseline.encode_saved_snapshot(snapshot, target, identity, approved, budget=svc.budget,
                                              snapshot_metadata=svc.snapshot_metadata,
                                              file_limit=svc.baseline_file_bytes)
        try:
            baseline.publish_baseline(baseline.baseline_directory(), target, data,
                                      dict(origin=snapshot.origin, **approval), svc.baseline_file_bytes)
        except (OSError, RuntimeError) as exc:
            raise ConfigurationBaselineError('configuration baseline could not be saved') from None
        return dict(baseline_approved=True, baseline_snapshot=identity, baseline_approved_at=approved,
                    hidden_lines_compared=False, **approval)


def read_saved_bytes(svc, path, auth, staged, key, dir_fd):
    # Bound allocation by this target's current limits, including JSON escaping.
    maximum = _saved_limit(svc, auth)
    maximum += svc.archive_overhead if key is not None else 0
    name = path if dir_fd is None else path.name
    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    svc.budget(staged + 8 * min(info.st_size, maximum))
    return read_private(name, maximum, owner=os.getuid(), dir_fd=dir_fd)


def load_baseline(svc, auth, other, *, platform):
    """Load the latest approval into the bounded cache, bound to today's authenticated target.

    The original capture ID is returned; no cached diff can bypass a newly loaded approval.
    """
    svc.require(auth, platform, 'read')
    svc.require(auth, platform, 'compare')
    with svc.lock:
        if type(other) is not str or re.fullmatch('cfg_[0-9a-f]{32}', other) is None:
            raise ValueError('configuration snapshot not found or expired')
        current = svc.snapshots.get(other)
        if current is None:
            raise ValueError('configuration snapshot not found or expired')
        current = svc.scoped_snapshot(auth, other, current.section, platform)
        target = baseline.baseline_target(auth, platform, current.section, current.include_defaults)
        try:
            with baseline.locked_baseline_directory(baseline.baseline_directory(), shared=True) as fd:
                path = Path(target + '.json')
                record, loaded = svc.decode_saved_snapshot(path, target, auth, platform, dir_fd=fd)
            if (loaded.section, loaded.include_defaults) != (current.section, current.include_defaults):
                raise ValueError()
        except FileNotFoundError:
            raise ConfigurationBaselineError('configuration baseline not found; approve a completed snapshot first') from None
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, UnicodeError):
            raise ConfigurationBaselineError('configuration baseline is invalid or unavailable; output withheld') from None
        identity = record['snapshot_id']
        existing = svc.snapshots.get(identity)
        if existing is not None and (existing.scope != loaded.scope or existing.text != loaded.text):
            raise ConfigurationBaselineError('configuration baseline snapshot collision')
        if existing is None:
            svc.prune()
            while len(svc.snapshots) >= 16:
                key = next(key for key in svc.snapshots if key != other)
                del svc.snapshots[key]
            svc.budget(loaded.memory_bytes)
            svc.snapshots[identity] = loaded
        return identity, record['approved_at']


def history_directory(svc, auth, platform):
    directory = svc.store.configuration_root()
    if directory is None:
        return None
    # A persisted capture follows the same configuration-limit scope as a cached capture.
    target = baseline.baseline_target(auth, platform, auth.configuration_limits.identity())
    if svc.encrypted(platform):
        svc.check_directory(directory)
    return directory / target


def history_shape(svc, snapshot, *, legacy=False, profile=None):
    platform = snapshot.scope[1]
    identity = svc.comparable_identity(snapshot, platform)
    if profile is not None:
        identity = (*identity[:2], profile, *identity[3:])
    identity = svc.shape_identity(identity, snapshot, legacy)
    material = json.dumps(identity, separators=(',', ':'))
    return hashlib.sha256(material.encode()).hexdigest()


def retain_history(svc, auth, identity, section, *, platform, origin='read'):
    """Retain completed redacted text and return IDs for comparisons of the same capture scope."""
    store = svc.store
    failure = {'history_retained': False}
    if 'compare' not in auth.read_inventory.get('config_access', ()):
        return failure
    if svc.encrypted(platform) and not svc.archive_enabled(auth):
        return {**failure, 'error_code': svc.missing_key} if origin == 'backup' else {}
    snapshot = svc.scoped_snapshot(auth, identity, section, platform)
    try:
        key = svc.archive_key() if svc.encrypted(platform) else None
    except (OSError, ValueError, RuntimeError, KeyError):
        return {**failure, 'error_code': svc.missing_key} if origin == 'backup' else failure
    try:
        directory = history_directory(svc, auth, platform)
        if directory is None:
            return failure
        if key is not None:
            if not svc.complete(snapshot.text):
                return {**failure, 'error_code': 'incomplete_output'} if origin == 'backup' else failure
        baseline.baseline_safe(snapshot, auth, svc.response_content)
        captured = baseline.utc_now()
        started = svc.backup_start_time() if origin == 'backup' else None
        if origin == 'backup' and started is None:
            raise ValueError('backup capture start time missing')
        if started is not None and started > captured:
            # A wall clock stepped back during the read: keep the backup, leave the window unbounded
            # so that the Admin correlation reports time_ambiguous instead of a narrowed window.
            started = None
        data = baseline.encode_saved_snapshot(snapshot, directory.name, identity, captured, budget=svc.budget,
                                              snapshot_metadata=svc.snapshot_metadata,
                                              file_limit=svc.baseline_file_bytes, origin=origin, started=started)
        disclosure = svc.capture_disclosure(auth) if origin == 'backup' else None
        if len(data) > _saved_limit(svc, auth):
            raise store.StoreError('history_capacity', 'configuration history record limit exceeded')
        if key is not None:
            data = svc.seal(data, key)
        if len(data) > HISTORY_BYTES:
            raise store.StoreError('history_capacity', 'configuration history target limit exceeded')

        # Lock order: the shared budget lock, then the private target directory.
        with (svc.shared_capacity() as root,
              store.pin_root(directory.parent, create=True),
              store.open_directory(directory, root=directory.parent, create=True) as fd):
            fcntl.flock(fd, fcntl.LOCK_EX)
            return publish_history(svc, auth, platform, directory, fd, identity, snapshot, captured, data, key,
                                   root, origin, disclosure)
    except svc.retention_blocked as blocked:
        return {**failure, 'history_reason': 'history_retention_blocked',
                'history_unavailable_count': blocked.unavailable_count,
                **({'error_code': 'history_capacity'} if origin == 'backup' else {})}
    except HistoryRedactionChanged:
        return {**failure, 'error_code': 'redaction_changed'} if origin == 'backup' else failure
    except store.StoreError as exc:
        return {**failure, 'error_code' if origin == 'backup' else 'history_reason': exc.reason}
    except (OSError, ValueError, RuntimeError, KeyError):
        return failure


def publish_history(svc, auth, platform, directory, fd, identity, snapshot, captured, data, key, root, origin,
                    disclosure=None):
    store = svc.store
    shape = history_shape(svc, snapshot)
    svc.require(auth, platform, 'read')
    # A rotated archive key or a newly protected value requires fresh verification.
    context = (directory.name, svc.scope(auth, platform),
               hmac.digest(svc.key, json.dumps(auth.redaction_secrets).encode(), 'sha256'),
               hmac.digest(svc.key, key, 'sha256') if key is not None else None)
    comparison = svc.retention_comparison(snapshot, platform)
    pattern, suffix = svc.archive_pattern if key is not None else (HISTORY_NAME, '.json')
    entries, unavailable_count, unavailable_bytes = [], 0, 0
    with os.scandir(fd) as files:
        for item in files:
            match = pattern.fullmatch(item.name)
            if match is None:
                if item.name.startswith('cfg_') and item.name.endswith(suffix):
                    unavailable_count += 1
                    unavailable_bytes += item.stat(follow_symlinks=False).st_size
                continue
            info = item.stat(follow_symlinks=False)
            previous = directory / item.name
            try:
                summary = svc.retention_info(auth, platform, directory, fd, previous, match, key, context)
            except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                unavailable_count += 1
                unavailable_bytes += info.st_size
                continue
            comparable = summary.comparison == comparison
            file = store._File(previous, info.st_size, info.st_blocks * 512, identity=store._identity(info))
            entries.append((summary.captured, info.st_mtime_ns, file, match[1], comparable, summary.origin,
                            comparable and summary.complete_content == (snapshot.text.total, snapshot.text.sha256)))
    entries.sort(key=lambda entry: (entry[0], entry[1], entry[3]), reverse=True)
    backups = [item for item in entries if item[5] == 'backup']
    reads = [item for item in entries if item[5] == 'read']
    protected = {item[2].path for item in backups[:3 - (origin == 'backup')]}
    if origin == 'backup' and reads:
        protected.add(reads[0][2].path)
    if not backups and origin == 'read':
        # Preserve the previous minimum for a target with only ordinary reads.
        protected.update(item[2].path for item in reads[:min(3, HISTORY_COUNT) - 1])
    horizon = time.strftime('%Y-%m-%d', time.gmtime(time.time() - (BACKUP_DAYS - 1) * 86400))
    days = {captured[:10]} if origin == 'backup' else set()
    expired = []
    for approved, _, file, _, _, _, _ in backups:
        day = approved[:10]
        if file.path not in protected and (day in days or day < horizon):
            expired.append(file)
        days.add(day)
    excluded = protected | {file.path for file in expired}
    candidates = [(item[5], item[2]) for item in (*reversed(reads), *reversed(backups)) if item[2].path not in excluded]
    retained_bytes = unavailable_bytes + len(data) + sum(entry[2].size for entry in entries)
    retained_bytes -= sum(file.size for file in expired)
    # Unreadable archives have no verified origin; they count with the ordinary reads.
    counts = {'read': len(reads) + unavailable_count + (origin == 'read'),
              'backup': len(backups) + (origin == 'backup') - len(expired)}
    limits = {'read': HISTORY_COUNT, 'backup': BACKUP_COUNT}

    def within(kind):
        return counts[kind] <= limits[kind]

    for kind, item in candidates:
        if retained_bytes <= HISTORY_BYTES and within('read') and within('backup'):
            break
        if retained_bytes <= HISTORY_BYTES and within(kind):
            continue
        expired.append(item)
        counts[kind] -= 1
        retained_bytes -= item.size
    if retained_bytes > HISTORY_BYTES or not within('read') or not within('backup'):
        raise svc.retention_blocked(unavailable_count)
    if root is not None:
        plan = store.plan_write(root, len(data), None, config_expired=expired,
                                config_candidates=[file for _, file in candidates if file not in expired])
        pruned = (*plan.expired, *plan.pruned)
    else:
        pruned = expired

    record_name = f'{identity}-{shape}{suffix}'
    svc.retention_info(auth, platform, directory, fd, directory / record_name, pattern.fullmatch(record_name),
                       key, context, data=data)
    if (budget := svc.active_read_budget()) is not None:
        budget.remaining()
    if disclosure is not None:
        # Before the record: a published backup of the strict mode always names its mode.
        baseline.write_disclosure(identity, disclosure, fd)
    write_private(record_name, data, dir_fd=fd)
    try:
        retention_ok = store._delete(pruned, directory.parent, root) == len(pruned)
    except OSError:
        retention_ok = False
    svc.remove_orphan_disclosures(fd, pattern)
    recent = [{'snapshot_id': identity, 'captured_at': captured}]
    removed = {file.path for file in pruned}
    recent.extend({'snapshot_id': previous, 'captured_at': approved}
                  for approved, _, file, previous, comparable, _, _ in entries
                  if comparable and file.path not in removed)
    result = {'history_retained': True, 'recent_snapshots': recent}
    if not retention_ok:
        result['history_retention_ok'] = False
    if unavailable_count:
        result['history_unavailable_count'] = unavailable_count
    if origin == 'backup':
        result.update(snapshot_id=identity, captured_at=captured, bytes=len(data),
                      retention={'daily_days': BACKUP_DAYS, 'minimum_backups': 3, 'max_backups': BACKUP_COUNT,
                                 'max_reads': HISTORY_COUNT, 'max_bytes': HISTORY_BYTES,
                                 'pruned': len(pruned), 'ok': retention_ok})
        result['configuration_complete'] = dict(snapshot.metadata).get('configuration_complete') is True
        if result['configuration_complete']:
            previous = next((entry[3] for entry in backups if entry[6] and entry[2].path not in removed), None)
            if previous is not None:
                result['identical_to'] = previous
    return result


def verify_history_file(svc, auth, platform, directory, path, match, *, staged=0, key=None, dir_fd=None, raw=None):
    svc.require(auth, platform, 'read')
    record, loaded = svc.decode_saved_snapshot(path, directory.name, auth, platform,
                                               staged=staged, key=key, dir_fd=dir_fd, history=True, raw=raw)
    if record['snapshot_id'] != match[1]:
        raise ValueError()
    if (match[2] != history_shape(svc, loaded)
            and (key is None or match[2] != history_shape(svc, loaded, legacy=True))):
        raise ValueError()
    if key is not None and not svc.complete(loaded.text):
        raise ValueError()
    return loaded


def read_history_snapshot(svc, auth, platform, directory, identity, *, staged=0, key=None):
    pattern, suffix = svc.archive_pattern if key is not None else (HISTORY_NAME, '.json')
    try:
        with svc.store.open_directory(directory, root=directory.parent) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH)
            names = [name for name in os.listdir(fd) if name.startswith(identity + '-') and name.endswith(suffix)]
            if not names:
                return None
            name, *duplicates = names
            if duplicates or not (match := pattern.fullmatch(name)):
                raise ValueError()
            loaded = verify_history_file(svc, auth, platform, directory, directory / name, match,
                                         staged=staged, key=key, dir_fd=fd)
    except FileNotFoundError:
        return None
    return loaded


def saved_snapshot_names(svc, auth, platform):
    """The configuration history of the target from disk, newest file first: (target id, [(snapshot id, name)]).

    Only the directory is listed (no file is read, no device is contacted). Without config read access, a history
    location or a saved snapshot the list is empty; encrypted archives are not listed.
    """
    svc.require(auth, platform, 'read')
    directory = history_directory(svc, auth, platform) if not svc.encrypted(platform) else None
    if directory is None:
        return None, []
    entries = []
    try:
        with svc.store.open_directory(directory, root=directory.parent) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH)
            for name in os.listdir(fd):
                match = HISTORY_NAME.fullmatch(name)
                if match is not None:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    entries.append((info.st_mtime_ns, match[1], name))
    except FileNotFoundError:
        return directory.name, []
    entries.sort(reverse=True)
    return directory.name, [(identity, name) for _, identity, name in entries]


def saved_snapshot_text(svc, auth, platform, name):
    """(section, text) of one verified saved configuration snapshot of the target (``saved_snapshot_names``)."""
    match = HISTORY_NAME.fullmatch(name)
    directory = history_directory(svc, auth, platform) if match is not None and not svc.encrypted(platform) else None
    if directory is None:
        raise ValueError('configuration history is unavailable')
    with svc.store.open_directory(directory, root=directory.parent) as fd:
        fcntl.flock(fd, fcntl.LOCK_SH)
        loaded = verify_history_file(svc, auth, platform, directory, directory / name, match, dir_fd=fd)
    return loaded.section, b''.join(loaded.text.chunks).decode('utf-8', 'replace')


def recent_backups(svc, auth, platform):
    """Read and authorize backup headers without holding multiple snapshots in memory.

    A file that fails verification is never used. It is reported in the third value with the
    reason, so that one unreadable archive does not block drift over the remaining backups.
    """
    svc.require(auth, platform, 'read')
    directory = history_directory(svc, auth, platform)
    if directory is None:
        return [], 'history_unavailable', []
    key = svc.archive_key() if svc.encrypted(platform) else None
    pattern, suffix = svc.archive_pattern if key is not None else (HISTORY_NAME, '.json')
    entries, unreadable = [], []
    try:
        with svc.store.open_directory(directory, root=directory.parent) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH)
            for name in os.listdir(fd):
                if not name.startswith('cfg_') or not name.endswith(suffix):
                    continue
                match = pattern.fullmatch(name)
                try:
                    if match is None:
                        raise ValueError()
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    loaded = verify_history_file(svc, auth, platform, directory, directory / name, match,
                                                 key=key, dir_fd=fd)
                    if loaded.origin == 'backup':
                        item = svc.backup_info(match[1], loaded.captured_at,
                                               svc.comparable_identity(loaded, platform), loaded.redaction_version)
                        entries.append((item.captured_at, info.st_mtime_ns, item.snapshot_id, item))
                    del loaded
                except HistoryRedactionChanged:
                    unreadable.append((match[1] if match else None, 'redaction_changed'))
                except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                    unreadable.append((match[1] if match else None, 'store_unreadable'))
    except FileNotFoundError:
        pass
    entries.sort(reverse=True)
    unreadable.sort(key=lambda item: (item[0] is None, item[0] or '', item[1]))
    return ([item for _, _, _, item in entries], None,
            [{'snapshot_id': identity, 'reason': reason} for identity, reason in unreadable])


def comparison_snapshot(svc, auth, identity, platform, *, staged=0, disk_only=False):
    if not disk_only:
        with svc.lock:
            current = svc.snapshots.get(identity)
            if current is not None and time.monotonic() - current.created <= svc.ttl:
                svc.snapshots.move_to_end(identity)
                return current
    if 'read' not in auth.read_inventory.get('config_access', ()):
        return None
    if svc.encrypted(platform) and not svc.key_configured():
        return None
    try:
        directory = history_directory(svc, auth, platform)
        if directory is not None:
            key = svc.archive_key() if svc.encrypted(platform) else None
            return read_history_snapshot(svc, auth, platform, directory, identity, staged=staged, key=key)
    except HistoryRedactionChanged:
        raise
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise ValueError('configuration history is invalid or unavailable; output withheld') from None
