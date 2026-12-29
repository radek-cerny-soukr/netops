"""Common archive storage and the Admin entry points for the FortiOS backup adapter."""
import fcntl
import os
import re
import stat
import time
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from netops.files import read_private, sync_directory, write_private
from netops_admin import plugin_host
from netops_admin.errors import Rejected

_ft = plugin_host.exports("backup")
MAGIC, MAX_BYTES = _ft.MAGIC, _ft.MAX_BYTES
NONCE_BYTES = _ft.NONCE_BYTES
_key, _metrics = _ft._key, _ft._metrics
_backup_destination, _private_directory = _ft._backup_destination, _ft._private_directory
MAGIC_V2 = _ft.MAGIC_V2
AUTH, EXPORT, STATUS, RESTORE = _ft.AUTH, _ft.EXPORT, _ft.STATUS, _ft.RESTORE
same_target, header_identity = _ft.same_target, _ft.header_identity
_authorization, export_global, upload_restore = _ft._authorization, _ft.export_global, _ft.upload_restore


def _admin():
    return plugin_host.operation_host("backup", "fortios")


def _reject(code, text):
    return Rejected([text], reason_codes=[code])


def seal_new(directory, name, data, key, binding):
    return _ft.seal_new(directory, name, data, key, binding, admin=_admin())


def _seal(data, key, magic, binding=None):
    if magic == MAGIC or binding is not None:
        return _ft._seal(data, key, magic, binding, admin=_admin())
    nonce = os.urandom(NONCE_BYTES)
    return magic + nonce + AESGCM(key).encrypt(nonce, data, magic)


def _open(sealed, key, magic):
    if magic == MAGIC:
        return _ft._open(sealed, key, magic, admin=_admin())
    end = len(magic)
    if not sealed.startswith(magic) or len(sealed) < end + NONCE_BYTES + 16:
        raise ValueError()
    nonce = sealed[end:end + NONCE_BYTES]
    return AESGCM(key).decrypt(nonce, sealed[end + NONCE_BYTES:], magic), None


def read_archive(source, key, *, magic=MAGIC, maximum=MAX_BYTES):
    if magic == MAGIC:
        return _ft.read_archive(source, key, admin=_admin(), maximum=maximum)
    try:
        limit = maximum + len(_ft.MAGIC_V2) + 2 + _ft.BINDING_MAX + NONCE_BYTES + 16
        return _open(read_private(source, limit, owner=os.getuid()), key, magic)
    except (OSError, RuntimeError, ValueError, InvalidTag):
        raise _reject("backup_invalid", "Could not authenticate the encrypted configuration backup") from None


def _read_backup(source, key, *, magic=MAGIC, maximum=MAX_BYTES):
    return read_archive(source, key, magic=magic, maximum=maximum)[0]


def _save(directory, prefix, data, keep, key, *, magic=MAGIC, verify_readback=False, read_previous=None, binding=None):
    if magic == MAGIC:
        return _ft._save(directory, prefix, data, keep, key, admin=_admin(), binding=binding,
                         verify_readback=verify_readback, read_previous=read_previous)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    name = f"{prefix}-{stamp}-{uuid4().hex}.netops-backup"
    pattern = re.compile(re.escape(prefix) + r"-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{32}\.netops-backup")
    retention_ok = True
    comparison_skipped = False
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            previous = []
            for path in directory.iterdir():
                if pattern.fullmatch(path.name):
                    info = path.lstat()
                    if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1:
                        previous.append((info.st_mtime_ns, path))
            previous.sort(reverse=True)
            if read_previous is not None:
                # Formats that carry device identity: authenticate every candidate and keep
                # archives that cannot be verified for this device; they are never pruned.
                retained_candidates = []
                for _, path in previous:
                    try:
                        with plugin_host.converting():
                            read_previous(path)
                    except Rejected:
                        continue
                    retained_candidates.append(path)
            elif verify_readback:
                retained_candidates = []
                for _, path in previous:
                    try:
                        _read_backup(path, key, magic=magic)
                    except Rejected:
                        # Preserve an archive whose key or contents cannot be verified.
                        retention_ok = False
                        continue
                    retained_candidates.append(path)
            else:
                # No device identity in the archive: an unverifiable newest archive stops publication.
                if previous:
                    # A changed key must not silently prune backups encrypted with the previous key.
                    _read_backup(previous[0][1], key, magic=magic)
                retained_candidates = [path for _, path in previous]
            sealed = _seal(data, key, magic, binding)
            published = directory / name
            write_private(published, sealed)
            if verify_readback:
                try:
                    matches = _read_backup(published, key, magic=magic) == data
                except Rejected:
                    matches = False
                if not matches:
                    published.unlink()
                    sync_directory(directory)
                    raise _reject("backup_storage_failed", "Encrypted backup readback did not match")
            try:
                for path in retained_candidates[keep - 1:]:
                    path.unlink()
                sync_directory(directory)
            except OSError:
                retention_ok = False
        finally:
            os.close(fd)
    except (OSError, RuntimeError):
        raise _reject("backup_storage_failed", "Could not publish the encrypted configuration backup") from None
    return name, retention_ok, comparison_skipped, sealed


def run(host, port, login, pin, directory, keep, confirmation, *, device=None, device_address=None,
        ssh_identity=None):
    request = dict(host=host, port=port, login=login, pin=pin, directory=directory, keep=keep,
                   confirmation=confirmation, device=device, device_address=device_address)
    return plugin_host.plugin_call("backup", "fortios", request, target=device or host, ssh_identity=ssh_identity)


def unseal(source, output):
    return plugin_host.plugin_call("backup-unseal", "fortios", dict(source=source, output=output))
