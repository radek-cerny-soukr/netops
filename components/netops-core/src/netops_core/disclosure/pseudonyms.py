"""Stable pseudonyms of names that must not leave NetOps in plain text.

A pseudonym is ``<domain>#<8 hex>``: the first 32 bits of ``HMAC-SHA256(K, domain || 0x00 || value)``.
``K`` is derived with HKDF-SHA256 (RFC 5869) from the pseudonym root of the installation under its own
label, so no secret of another purpose is used as a key directly::

    K = HKDF-SHA256(ikm=root, salt=b"netops", info=b"netops-pseudonym-v1", length=32)

The root is a dedicated random 32-byte file in the private state of the role that pseudonymizes
(``ROOT_FILE``, mode 0600). NetOps ``init`` creates it; an instance upgraded from a release without
it creates it on first use. It lives in the state volume, so the documented backup and restore keep it
and a restored or upgraded instance gives the same pseudonyms. Nothing else in the state qualifies:
the bearer token and the instance CA rotate on operator request, the role vaults are replaced by
``configure`` and there is no vault master key.

When the root cannot be read or created, a random key held only by this process is used instead: the
pseudonyms stay stable until the process restarts and nothing fails; the process writes one fixed line
(``FALLBACK_NOTICE``, without any value) to its standard error. ``K`` is kept only in memory and never
appears in a representation, log or response.

A creator that stops between linking the root into place and removing its temporary name leaves a
``.netops-*`` name with the same inode; the next load removes it, so the root is not refused forever.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import stat
import sys
import threading
from pathlib import Path

PSEUDONYM_CLASSES = ("failed-login-user",)
DOMAINS = ("user",)
ROOT_FILE = "pseudonym.key"
ROOT_BYTES = 32
HKDF_SALT = b"netops"
HKDF_INFO = b"netops-pseudonym-v1"
DIGEST_HEX = 8
PSEUDONYM = re.compile(r"(?:%s)#[0-9a-f]{%d}" % ("|".join(DOMAINS), DIGEST_HEX))
HIDDEN = "<hidden pseudonym key>"

TEMPORARY_PREFIX = ".netops-"
FALLBACK_NOTICE = ("netops: the pseudonym root is not usable; pseudonyms use a key of this process and change "
                   "after a restart\n")

ROOT_FILE_SOURCE = "file"
PROCESS_SOURCE = "process"


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 extract and expand (RFC 5869)."""
    if not 0 < length <= 255 * hashlib.sha256().digest_size:
        raise ValueError("HKDF length out of range")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


class PseudonymKey:
    """The derived key ``K``; its value is never part of a representation."""

    __slots__ = ("_key", "source")

    def __init__(self, root: bytes, source: str) -> None:
        self._key = hkdf_sha256(root, HKDF_SALT, HKDF_INFO)
        self.source = source

    def pseudonym(self, domain: str, value: str) -> str:
        if domain not in DOMAINS:
            raise ValueError("unknown pseudonym domain")
        message = domain.encode("ascii") + b"\x00" + value.encode("utf-8", "surrogatepass")
        digest = hmac.new(self._key, message, hashlib.sha256).hexdigest()
        return domain + "#" + digest[:DIGEST_HEX]

    def user(self, name: str) -> str:
        return self.pseudonym("user", name)

    def __repr__(self) -> str:
        return HIDDEN

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("the pseudonym key is not serializable")


def is_pseudonym(text: str) -> bool:
    return isinstance(text, str) and PSEUDONYM.fullmatch(text) is not None


class _LinkedRoot(ValueError):
    """The root has a second name: a temporary name of an interrupted creation."""


def _read_root(path: Path) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                or info.st_uid != os.geteuid() or info.st_size != ROOT_BYTES):
            raise ValueError("unsafe pseudonym root")
        if info.st_nlink != 1:
            raise _LinkedRoot("unsafe pseudonym root")
        data = os.read(descriptor, ROOT_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(data) != ROOT_BYTES:
        raise ValueError("unsafe pseudonym root")
    return data


def _remove_orphaned_names(path: Path) -> None:
    """Remove temporary names of ``create_root`` that still link the root (same device and inode)."""
    root = os.lstat(path)
    for entry in os.scandir(path.parent):
        if not entry.name.startswith(TEMPORARY_PREFIX):
            continue
        try:
            info = entry.stat(follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode) and (info.st_dev, info.st_ino) == (root.st_dev, root.st_ino):
            try:
                os.unlink(entry.path)
            except FileNotFoundError:
                pass


def create_root(path) -> None:
    """Create the root file with fresh random bytes; an existing root is kept as it is.

    The file is written completely under a temporary name and linked into place, so a concurrent
    reader sees either no root or the complete one, and a concurrent creator keeps the first.
    """
    path = Path(path)
    temporary = path.with_name(TEMPORARY_PREFIX + secrets.token_hex(16))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            os.fchmod(descriptor, 0o600)
            view = memoryview(secrets.token_bytes(ROOT_BYTES))
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError("No progress writing the pseudonym root")
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            pass
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _load_root(path: Path, create: bool) -> bytes:
    try:
        return _read_root(path)
    except FileNotFoundError:
        if not create:
            raise
        create_root(path)
    except _LinkedRoot:
        _remove_orphaned_names(path)
    return _read_root(path)


def load_key(path, *, create: bool = True) -> PseudonymKey:
    """The key of the root at ``path``; a process-local random key when the root is not usable."""
    path = Path(path)
    try:
        return PseudonymKey(_load_root(path, create), ROOT_FILE_SOURCE)
    except (OSError, ValueError):
        sys.stderr.write(FALLBACK_NOTICE)
        return PseudonymKey(secrets.token_bytes(ROOT_BYTES), PROCESS_SOURCE)


_KEYS: dict = {}
_LOCK = threading.Lock()


def key_for(path) -> PseudonymKey:
    """The key of the root at ``path``, loaded once per process (a fallback key also stays for the process)."""
    name = os.path.abspath(os.fspath(path))
    with _LOCK:
        key = _KEYS.get(name)
        if key is None:
            key = _KEYS[name] = load_key(name)
        return key


def user_pseudonym(name: str, root_path) -> str:
    return key_for(root_path).user(name)
