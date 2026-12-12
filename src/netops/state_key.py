"""The state key outside the state volume and the encryption of private state files at rest.

The operator keeps one 32-byte key (base64 text) in ``state.key`` of the key directory, a host directory that
compose.yaml mounts outside the state volume. HKDF-SHA256 derives the state key from it. The privileged start
gives each role process, the gateway included, the derived key as a private file of the role in the runtime tmpfs,
immediately before it drops its privileges. All roles share this one derived key: it protects the state volume and
its backups, while the roles stay separated by the ownership of their state directories (mode 0700), as in 1.0.21.
The volume holds the key identifier, never the key.
"""
import base64
import binascii
import json
import os
from pathlib import Path
import secrets
import stat

from netops_core import vault

from . import state_seal

from .files import RUNTIME, STATE, UIDS, read_private, write_private
from .state import OperatorAccessError

KEY_DIRECTORY = Path(os.environ.get("NETOPS_STATE_KEY_DIR", "/etc/netops-key"))
KEY_NAME = "state.key"
RECORD = "state-key.json"
RECORD_FORMAT = "netops-state-key/1"
RUNTIME_KEYS = "state-keys"
STATE_PURPOSE = "state"
TOKEN_PURPOSE = "token"
CA_KEY_PURPOSE = "ca-key"
VAULT_PURPOSE = "vault"
VAULT_ROLES = ("helper", "admin", "auditor")
DELEGATED_PROFILES = "delegated"

NOT_MOUNTED = ("The state key directory {directory} is not mounted; start NetOps with the compose.yaml of this "
               "release, which mounts the key directory netops-key beside compose.yaml outside the state volume")
# The state is not encrypted yet: a restored state of the previous release before its first start of this release.
MISSING = ("The state key {path} does not exist yet; start NetOps once with docker compose up -d --wait, which creates "
           "it in the key directory netops-key beside compose.yaml and encrypts the state of the previous release, "
           "then run the command again")
MISSING_ENCRYPTED = ("The state key {path} is missing, but this state is encrypted; copy the state.key file that was "
                     "backed up with this instance into the key directory (netops-key beside compose.yaml) and start "
                     "again or run the command again. NetOps never creates a new key for encrypted state")
INVALID = ("The state key {path} is not a private file (mode 0600) with 32 random bytes in base64; restore the "
           "state.key backed up with this instance")
MISMATCH = ("The state key {path} does not match this state; restore the state.key backed up with this instance. "
            "NetOps refuses to use or replace it")
CREATED = ("netops: created the state key {path} outside the state volume; back up the key directory separately "
           "from state backups, a restore needs both\n")


class StateKeyError(OperatorAccessError):
    pass


def key_path():
    return KEY_DIRECTORY / KEY_NAME


def _decode(raw):
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except (binascii.Error, ValueError):
        key = b""
    if len(key) != state_seal.KEY_BYTES:
        raise StateKeyError(INVALID.format(path=key_path()))
    return key


def _missing(state):
    """The error for a missing key: the key directory is not mounted, the state is encrypted, or not yet."""
    if not KEY_DIRECTORY.is_dir():
        return StateKeyError(NOT_MOUNTED.format(directory=KEY_DIRECTORY))
    try:
        encrypted = encrypted_state(STATE if state is None else state)
    except (OSError, ValueError):
        return StateKeyError(f"The state key {key_path()} is missing and NetOps cannot determine whether "
                             "the state is encrypted. Check the state files and their permissions before retrying")
    return StateKeyError((MISSING_ENCRYPTED if encrypted else MISSING).format(path=key_path()))


def master(*, missing=None, state=None):
    """The 32-byte key of the key directory (read by the privileged process)."""
    path = key_path()
    try:
        raw = read_private(path, 256)
    except FileNotFoundError:
        if missing is not None:
            return missing
        raise _missing(state) from None
    except PermissionError:
        raise StateKeyError(state_seal.UNAVAILABLE) from None
    except (OSError, ValueError):
        raise StateKeyError(INVALID.format(path=path)) from None
    return _decode(raw)


def derive(key, purpose):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(algorithm=hashes.SHA256(), length=state_seal.KEY_BYTES, salt=None,
                info=b"netops-state-key/1 " + purpose.encode("ascii")).derive(key)


def identifier(key):
    return derive(key, "identifier").hex()


def key(purpose=None):
    """The state key: derived from the key directory as root, else the runtime key of this role process.

    purpose only names the use; all private files share one derived key and are bound to their use by the
    associated data of the encryption."""
    if os.geteuid() != 0:
        return state_seal.role_key()
    return derive(master(), STATE_PURPOSE)


def _create():
    directory = KEY_DIRECTORY
    try:
        info = directory.stat()
    except OSError:
        info = None
    if info is None or not stat.S_ISDIR(info.st_mode):
        raise StateKeyError(NOT_MOUNTED.format(directory=directory))
    value = secrets.token_bytes(state_seal.KEY_BYTES)
    try:
        write_private(key_path(), base64.b64encode(value) + b"\n")
    except FileExistsError:
        return master()
    import sys
    sys.stderr.write(CREATED.format(path=key_path()))
    return value


def _record(state):
    try:
        raw = read_private(state / "gateway" / RECORD, 4096, UIDS["gateway"])
    except FileNotFoundError:
        return None
    document = json.loads(raw)
    if (not isinstance(document, dict) or document.get("format") != RECORD_FORMAT
            or not isinstance(document.get("identifier"), str)):
        raise StateKeyError("Invalid state key record gateway/" + RECORD + "; inspect the state before retrying")
    return document["identifier"]


def _vault_files(state):
    for role in VAULT_ROLES:
        yield role, state / role / "vault.json"
    profiles = state / "auditor" / DELEGATED_PROFILES
    if profiles.is_dir() and not profiles.is_symlink():
        for profile in sorted(profiles.iterdir()):
            if profile.is_dir() and not profile.is_symlink() and not profile.name.startswith("."):
                yield "auditor", profile / "vault.json"


def _ca_keys(state):
    directory = state / "gateway"
    yield directory / "ca.key"
    for retired in sorted(directory.glob("retired-ca-*")):
        if retired.is_dir() and not retired.is_symlink():
            yield retired / "ca.key"


def _token_files(state):
    from .access_tokens import OWNER_FILE, READ_FILE

    return (state / "gateway" / OWNER_FILE, state / "gateway" / READ_FILE)


def _current(path):
    """The bytes of a private file or None; the owner is checked when a conversion replaces it."""
    try:
        return read_private(path)
    except FileNotFoundError:
        return None


def encrypted_state(state):
    """True when the state already holds encrypted files or the key record."""
    if (state / "gateway" / RECORD).exists():
        return True
    candidates = [path for _, path in _vault_files(state)] + list(_ca_keys(state)) + list(_token_files(state))
    for path in candidates:
        raw = _current(path)
        if raw is not None and (state_seal.is_sealed(raw) or raw.startswith(b"{\"format\"")):
            return True
    return False


def ensure(state=None):
    """The key of the state, checked against its identifier; created only for state without encrypted files."""
    state = STATE if state is None else state
    recorded = _record(state)
    value = master(missing=False)
    if value is False:
        if recorded is not None or encrypted_state(state):
            raise StateKeyError(MISSING_ENCRYPTED.format(path=key_path()))
        value = _create()
    current = identifier(value)
    if recorded is None:
        write_private(state / "gateway" / RECORD,
                      json.dumps({"format": RECORD_FORMAT, "identifier": current}).encode(), UIDS["gateway"])
    elif recorded != current:
        raise StateKeyError(MISMATCH.format(path=key_path()))
    return value


def migrate(state=None, value=None):
    """Encrypt the plain private files of a previous release in place; return the relative names it changed."""
    from . import access_tokens

    state = STATE if state is None else state
    value = ensure(state) if value is None else value
    changed = []
    derived = derive(value, STATE_PURPOSE)
    for role, path in _vault_files(state):
        raw = _current(path)
        if raw is not None and not state_seal.is_sealed(raw):
            write_private(path, state_seal.seal(raw, derived, VAULT_PURPOSE), UIDS[role], replace=True)
            changed.append(path.relative_to(state).as_posix())
    for path in _ca_keys(state):
        raw = _current(path)
        if raw is not None and not state_seal.is_sealed(raw):
            write_private(path, state_seal.seal(raw, derived, CA_KEY_PURPOSE), UIDS["gateway"], replace=True)
            changed.append(path.relative_to(state).as_posix())
    token_key = derived
    for path in _token_files(state):
        raw = _current(path)
        if raw is not None and access_tokens.legacy(raw):
            plain = raw.decode("ascii").strip()
            write_private(path, access_tokens.record(plain, token_key, path.name), UIDS["gateway"], replace=True)
            changed.append(path.relative_to(state).as_posix())
    return changed


def seal_file(path, data, role, purpose, *, replace=False, value=None):
    """Write data encrypted for a role (privileged writer, for example init)."""
    derived = derive(master() if value is None else value, STATE_PURPOSE)
    write_private(path, state_seal.seal(data, derived, purpose), UIDS[role], replace=replace)


def require(state=None):
    """The key of initialized state; never created here, checked against the identifier in the state."""
    state = STATE if state is None else state
    value = master(state=state)
    recorded = _record(state)
    if recorded is not None and recorded != identifier(value):
        raise StateKeyError(MISMATCH.format(path=key_path()))
    return value


def provide(uid):
    """Give the role process of uid the state key as its private file in the runtime tmpfs.

    A legacy state may still lack its key. Once the key is recorded, never let a command fall back to a
    runtime key left by a previous process when the host key is missing."""
    if uid not in UIDS.values() or os.geteuid() != 0:
        return
    try:
        value = require()
    except StateKeyError:
        if os.path.lexists(key_path()) or os.path.lexists(STATE / "gateway" / RECORD):
            raise
        return
    directory = RUNTIME / RUNTIME_KEYS
    try:
        directory.mkdir(mode=0o711)
        os.chmod(directory, 0o711)
    except FileExistsError:
        pass
    except FileNotFoundError:
        return
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o711:
        raise StateKeyError("Unsafe runtime state key directory")
    write_private(directory / str(uid), derive(value, STATE_PURPOSE), uid, replace=True)


def _open_sealed(raw, purpose):
    return state_seal.unseal(raw, key(), purpose)


# Encrypted vault files open with the state key of this process (netops_core may import only the standard library).
vault.use_sealed_opener(_open_sealed)
