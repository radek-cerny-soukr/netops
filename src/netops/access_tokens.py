"""The optional read token of the HTTPS gateway: its private file, lifecycle and collision checks.

The read token authenticates MCP callers that may list and call only the registered Helper read tools and the
Auditor read tools that the owner token sees. The owner token and the Auditor delegate tokens keep their access.
"""
import hmac
import os
import secrets

from . import auditor_delegation
from .files import UIDS, read_private, sync_directory, write_private
from .state import OperatorAccessError

OWNER_FILE = "token"
READ_FILE = "token-read"
READ_SCOPE = "read"
READ_SCOPE_DENIED = "read-scope-denied"
MISSING = "No read token is configured; create one with netops token rotate --scope read"
COLLISION = "The new token matches another NetOps token; nothing was changed, run the command again"


def owner_token(state):
    return read_private(state / "gateway" / OWNER_FILE, 256, UIDS["gateway"]).decode().strip()


def read_token(state):
    """The configured read token, or None when none is configured or the file holds no valid token."""
    try:
        value = read_private(state / "gateway" / READ_FILE, 256, UIDS["gateway"]).decode().strip()
    except FileNotFoundError:
        return None
    return value if auditor_delegation.TOKEN.fullmatch(value) else None


def _same(first, second):
    return second is not None and hmac.compare_digest(first.encode("ascii"), second.encode("ascii"))


def collides(state, value):
    """True when value equals the owner token or an Auditor delegate token."""
    if _same(value, owner_token(state)):
        return True
    key = auditor_delegation.digest(value.encode("ascii"))
    return any(hmac.compare_digest(key, expected) for expected, _ in auditor_delegation.grants(state))


def show_read(state):
    value = read_token(state)
    if value is None:
        raise OperatorAccessError(MISSING)
    return value + "\n"


def rotate_read(state):
    path = state / "gateway" / READ_FILE
    value = secrets.token_urlsafe(48)
    if collides(state, value):
        raise OperatorAccessError(COLLISION)
    write_private(path, (value + "\n").encode(), UIDS["gateway"], replace=True)


def revoke_read(state):
    """Remove the read token; True when a token was configured."""
    path = state / "gateway" / READ_FILE
    try:
        os.unlink(path)
    except FileNotFoundError:
        return False
    sync_directory(path.parent)
    return True
