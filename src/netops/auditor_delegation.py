"""Operator-pinned Auditor profiles and their HTTPS caller grants."""
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .files import STATE, UIDS, read_private, sync_directory, write_private

CONFIG_NAME = "auditor-delegation.json"
PROFILE_DIR = "delegated"
COLLECT_TOOL = "audit_collect"
RESULTS_DENIED = "delegated-results-denied"
COLLECTION_DENIED = "delegated-collection-denied"
NAME = re.compile(r"[a-z][a-z0-9_-]{0,63}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}")
DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Grant:
    caller: str
    profile: str
    collect: bool

    def __post_init__(self):
        if not (isinstance(self.caller, str) and NAME.fullmatch(self.caller)
                and isinstance(self.profile, str) and NAME.fullmatch(self.profile)
                and type(self.collect) is bool):
            raise ValueError("Invalid Auditor delegation grant")

def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def grants(state=None):
    try:
        raw = read_private((STATE if state is None else state) / CONFIG_NAME, owner=UIDS["gateway"],
                           reader_group=UIDS["auditor"])
    except FileNotFoundError:
        return ()
    document = json.loads(raw)
    if not isinstance(document, dict) or any(not DIGEST.fullmatch(key) for key in document):
        raise ValueError("Invalid Auditor delegation configuration")
    return tuple((key, Grant(**entry)) for key, entry in document.items())


def lookup(key):
    match = None
    for expected, grant in grants():
        if hmac.compare_digest(key, expected):
            match = grant
    return match


def publish(directory, raw, *, replace=True):
    # Keep interrupted staging files inside the private gateway directory.
    write_private(directory / CONFIG_NAME, raw, UIDS["gateway"], replace=replace,
                  reader_group=UIDS["auditor"], staging_directory=directory / "gateway")


def migrate(directory):
    legacy = directory / "gateway" / CONFIG_NAME
    try:
        raw = read_private(legacy, owner=UIDS["gateway"])
        if os.path.lexists(directory / CONFIG_NAME):
            read_private(directory / CONFIG_NAME, owner=UIDS["gateway"], reader_group=UIDS["auditor"])
        else:
            publish(directory, raw, replace=False)
        legacy.unlink()
        sync_directory(legacy.parent)
    except (OSError, ValueError):
        # A missing or unreadable legacy grant file leaves delegation disabled.
        return


def profile_paths(directory: Path):
    return directory / "inventory.json", directory / "vault.json", directory / "store.sqlite"
