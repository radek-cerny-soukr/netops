"""Authenticated encryption of private NetOps state files at rest (the header is shared with netops_core.vault).

A sealed file is MAGIC, a 12-byte nonce and the AES-256-GCM ciphertext of the original bytes. The associated
data binds the ciphertext to its purpose (for example ``vault``), so a file of one purpose does not open as
another. The key of a role process is a 32-byte file prepared by the privileged start before it drops its
privileges; it never lies in the state volume.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

from netops_core import state_seal
from netops_core.state_seal import KEY_BYTES, MAGIC, SealError, is_sealed

KEY_FILE_ENV = "NETOPS_STATE_KEY_FILE"
UNAVAILABLE = ("the state key of this process is unavailable; start NetOps through its compose.yaml with the "
               "key directory of this instance mounted")


def seal(data: bytes, key: bytes, purpose: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return state_seal.seal(data, key, purpose, aesgcm=AESGCM)


def unseal(raw: bytes, key: bytes, purpose: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return state_seal.unseal(raw, key, purpose, aesgcm=AESGCM, invalid_tag=InvalidTag)


def role_key_path() -> Path:
    configured = os.environ.get(KEY_FILE_ENV)
    if configured:
        return Path(configured)
    runtime = Path(os.environ.get("NETOPS_RUNTIME_DIR", "/run/netops"))
    return runtime / "state-keys" / str(os.geteuid())


def role_key() -> bytes:
    """The 32-byte state key of this process: a private regular file owned by the effective user."""
    path = role_key_path()
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        raise SealError(UNAVAILABLE) from None
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_size != KEY_BYTES):
            raise SealError(UNAVAILABLE)
        key = os.read(descriptor, KEY_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(key) != KEY_BYTES:
        raise SealError(UNAVAILABLE)
    return key
