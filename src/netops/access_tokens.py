"""The owner token and the optional read token of the HTTPS gateway: their private records, lifecycle and checks.

The read token authenticates MCP callers that may list and call only the registered Helper read tools and the
Auditor read tools that the owner token sees. The owner token and the Auditor delegate tokens keep their access.

A token file holds a record, never the token: a random salt, SHA-256 of salt and token for the gateway check and
the token encrypted with the state key outside the volume, which the privileged operator command decrypts for
``token show``. The gateway checks a presented token against the hash only. Its process still holds the runtime
state key (the start gives every role process the same derived key; the gateway needs it for the CA key), so the
encryption protects the state volume and its backups, not the files of one role against another role process: as
in 1.0.21, the role state directories (owner, mode 0700) keep the gateway away from the role vaults.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets

from . import state_seal

from . import auditor_delegation
from .files import UIDS, read_private, sync_directory, write_private
from .state import OperatorAccessError

OWNER_FILE = "token"
READ_FILE = "token-read"
READ_SCOPE = "read"
READ_SCOPE_DENIED = "read-scope-denied"
FORMAT = "netops-token/2"
RECORD_MAX = 1024
SALT_BYTES = 16
MISSING = "No read token is configured; create one with netops token rotate --scope read"
COLLISION = "The new token matches another NetOps token; nothing was changed, run the command again"


def _purpose(name):
    return "owner-token" if name == OWNER_FILE else "read-token"


def legacy(raw):
    """True for the plain token file of NetOps 1.0.21 and earlier."""
    return not raw.startswith(b"{")


def _hash(salt, value):
    return hashlib.sha256(salt + value.encode("ascii")).hexdigest()


def record(value, key, name=OWNER_FILE):
    """The private record of a token: salted SHA-256 for checks and the encrypted value for display."""
    salt = secrets.token_bytes(SALT_BYTES)
    sealed = state_seal.seal(value.encode("ascii"), key, _purpose(name))
    document = {"format": FORMAT, "salt": salt.hex(), "sha256": _hash(salt, value),
                "sealed": base64.b64encode(sealed).decode("ascii")}
    return (json.dumps(document, separators=(",", ":")) + "\n").encode("ascii")


def parse(raw):
    """The checked record of a token file; ValueError for a plain or damaged file."""
    document = json.loads(raw)
    if (not isinstance(document, dict) or set(document) != {"format", "salt", "sha256", "sealed"}
            or document["format"] != FORMAT or not all(isinstance(document[item], str) for item in document)
            or len(document["salt"]) != 2 * SALT_BYTES or len(document["sha256"]) != 64):
        raise ValueError("Invalid token record")
    bytes.fromhex(document["salt"] + document["sha256"])
    return document


def matches(document, value):
    """Constant-time check of a presented token against a token record (parse)."""
    if document is None or not isinstance(value, str) or not value.isascii():
        return False
    return hmac.compare_digest(_hash(bytes.fromhex(document["salt"]), value), document["sha256"])


def load(state, name):
    """The record of a token file, or None when the file is missing."""
    try:
        raw = read_private(state / "gateway" / name, RECORD_MAX, UIDS["gateway"])
    except FileNotFoundError:
        return None
    if legacy(raw):
        raise ValueError("Token file is not a NetOps 1.0.22 record; start NetOps to convert it")
    return parse(raw)


def owner_record(state):
    document = load(state, OWNER_FILE)
    if document is None:
        raise FileNotFoundError(OWNER_FILE)
    return document


def read_record(state):
    """The read token record, or None when none is configured."""
    return load(state, READ_FILE)


def reveal(state, name):
    """The token value for the operator display (privileged; uses the token key of the state key)."""
    from .state_key import TOKEN_PURPOSE, key

    raw = read_private(state / "gateway" / name, RECORD_MAX, UIDS["gateway"])
    if legacy(raw):
        # State of the previous release before its converting first start.
        return raw.decode("ascii").strip()
    document = parse(raw)
    value = state_seal.unseal(base64.b64decode(document["sealed"], validate=True), key(TOKEN_PURPOSE),
                              _purpose(name)).decode("ascii")
    if not matches(document, value):
        raise ValueError("Token record does not match its encrypted value")
    return value


def write(state, name, value, *, replace=True):
    from .state_key import TOKEN_PURPOSE, key

    write_private(state / "gateway" / name, record(value, key(TOKEN_PURPOSE), name), UIDS["gateway"], replace=replace)


def collides(state, value):
    """True when value equals the owner token, the read token or an Auditor delegate token."""
    if matches(owner_record(state), value):
        return True
    try:
        if matches(read_record(state), value):
            return True
    except ValueError:
        pass
    key = auditor_delegation.digest(value.encode("ascii"))
    return any(hmac.compare_digest(key, expected) for expected, _ in auditor_delegation.grants(state))


def show_owner(state):
    return reveal(state, OWNER_FILE) + "\n"


def show_read(state):
    try:
        return reveal(state, READ_FILE) + "\n"
    except FileNotFoundError:
        raise OperatorAccessError(MISSING) from None


def rotate_owner(state):
    write(state, OWNER_FILE, secrets.token_urlsafe(48))


def rotate_read(state):
    value = secrets.token_urlsafe(48)
    if collides(state, value):
        raise OperatorAccessError(COLLISION)
    write(state, READ_FILE, value)


def revoke_read(state):
    """Remove the read token; True when a token was configured."""
    path = state / "gateway" / READ_FILE
    try:
        os.unlink(path)
    except FileNotFoundError:
        return False
    sync_directory(path.parent)
    return True
