"""Pure parts of the configuration snapshot store: the stored record, its digest and redaction tag, the memory probe.

Faithful transfer of the units of the Helper `configuration` module that hold no state of the role. The role keeps the
snapshot store, the locks, the shared memory budget and the key of the redaction tag; it passes the key and the
response chain in as arguments and converts ``ConfigurationCaptureBusy`` and ``RedactionVersionChanged`` into its own
errors of the same text. Besides the standard library only ``formats.Content`` is imported.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from .formats import Content

REDACTION_VERSION_CHANGED = ('configuration snapshots were produced with different redaction versions; rebase: take '
                             'a fresh capture or backup and compare it with another fresh one, or approve a new '
                             'baseline')


class RedactionVersionChanged(ValueError):
    """Two records of different redaction versions; never compared (redaction-versions.md, rule 1)."""

    def __init__(self):
        super().__init__(REDACTION_VERSION_CHANGED)


class ConfigurationCaptureBusy(ValueError):
    pass


def available_memory():
    values = []
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemAvailable:'):
                values.append(int(line.split()[1])*1024)
        base = Path('/sys/fs/cgroup')
        limit = (base/'memory.max').read_text().strip()
        if limit != 'max':
            values.append(max(0, int(limit)-int((base/'memory.current').read_text())))
    except (OSError, ValueError):
        pass
    return min(values) if values else 0


def content_digest(text):
    return text.sha256 if isinstance(text, Content) else hashlib.sha256(text.encode()).hexdigest()


def redaction_tag(key, response_secrets):
    return hmac.digest(key, json.dumps(tuple(response_secrets)).encode(), 'sha256')


def snapshot_redaction_current(snapshot, response_secrets, *, key, response_content):
    """A cached capture already passed ``response_content`` with these exact inputs.

    Recheck in full when the inputs change or the capture has no in-memory tag. ``key`` is the role's tag key and
    ``response_content(content, secrets, profile=...)`` the role's response chain."""
    return (snapshot.redaction_tag == redaction_tag(key, response_secrets) or
            response_content(snapshot.text, response_secrets, profile=snapshot.profile) is snapshot.text)


@dataclass(frozen=True)
class Snapshot:
    scope: tuple
    text: str
    hidden: tuple
    created: float
    redacted_count: int
    section: str
    firmware: tuple
    profile: str
    include_defaults: bool = False
    metadata: tuple = ()
    filtered: tuple | None = None
    historical: bool = False
    redaction_tag: bytes | None = None
    origin: str = 'read'
    captured_at: str | None = None
    started_at: str | None = None
    # docs/security/redaction-versions.md: a record without the field is version 1.
    redaction_version: int = 1
    # Disclosure at capture for retained records. Only backups can supply it in a disclosure file.
    disclosure_at_capture: str | None = None

    @property
    def memory_bytes(self):
        return (self.text.memory_bytes + self.hidden.memory_bytes + sys.getsizeof(self) + 1024 +
                sum(sys.getsizeof(value) + (sum(sys.getsizeof(item) for item in value) if type(value) is tuple else 0)
                    for key, value in self.metadata) +
                (self.filtered[1].memory_bytes if self.filtered is not None else 0))
