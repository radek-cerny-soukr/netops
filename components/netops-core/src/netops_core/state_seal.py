"""Authenticated state file format. The host supplies AESGCM, InvalidTag and the derived key."""
import os

from .vault import SEALED_MAGIC as MAGIC

NONCE_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32
MISMATCH = "cannot authenticate the encrypted state file; the state key does not match this state or the file is damaged"


class SealError(ValueError):
    pass


def is_sealed(raw: bytes) -> bool:
    return raw.startswith(MAGIC)


def _associated(purpose: str) -> bytes:
    return MAGIC + purpose.encode("ascii")


def seal(data: bytes, key: bytes, purpose: str, *, aesgcm) -> bytes:
    if len(key) != KEY_BYTES:
        raise SealError("invalid state key size")
    nonce = os.urandom(NONCE_BYTES)
    return MAGIC + nonce + aesgcm(key).encrypt(nonce, bytes(data), _associated(purpose))


def unseal(raw: bytes, key: bytes, purpose: str, *, aesgcm, invalid_tag) -> bytes:
    if not is_sealed(raw) or len(raw) < len(MAGIC) + NONCE_BYTES + TAG_BYTES:
        raise SealError(MISMATCH)
    if len(key) != KEY_BYTES:
        raise SealError("invalid state key size")
    nonce = raw[len(MAGIC):len(MAGIC) + NONCE_BYTES]
    try:
        return aesgcm(key).decrypt(nonce, raw[len(MAGIC) + NONCE_BYTES:], _associated(purpose))
    except invalid_tag:
        raise SealError(MISMATCH) from None
