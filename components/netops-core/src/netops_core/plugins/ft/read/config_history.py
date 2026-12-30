"""Fortinet snapshot policies and encrypted FortiADC archives over the shared history store."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import os
import re
from typing import Any

from netops_core import config_baseline as baseline
from netops_core.config_baseline import ConfigurationBaselineError, HistoryRedactionChanged
from netops_core.files import read_private
from netops_core.disclosure import config_history as history
from netops_core.disclosure.config_history import (  # noqa: F401 (registered history operations)
    comparison_snapshot, history_directory, publish_history, read_history_snapshot, read_saved_bytes,
    recent_backups, saved_snapshot_names, saved_snapshot_text, verify_history_file,
)

ADC_HISTORY_NAME = re.compile(baseline.HISTORY_STEM + r'\.aesgcm')
ADC_ARCHIVE_MAGIC = b'NETOPS-FORTIADC-HISTORY\x00\x01'
ADC_ARCHIVE_OVERHEAD = len(ADC_ARCHIVE_MAGIC) + 12 + 16
ADC_KEY_FILE = 'NETOPS_FORTIADC_BACKUP_KEY_FILE'


def seal_archive(svc, data, key):
    """The FortiADC archive record: magic, a random 12-byte nonce, ciphertext and tag (the magic is authenticated)."""
    nonce = os.urandom(12)
    return ADC_ARCHIVE_MAGIC + nonce + svc.aesgcm(key).encrypt(nonce, data, ADC_ARCHIVE_MAGIC)


def decrypt_archive(svc, raw, key):
    """The FortiADC archive branch of the saved-snapshot decoder: the plain record bytes of an AES-GCM archive."""
    start = len(ADC_ARCHIVE_MAGIC)
    if len(raw) < ADC_ARCHIVE_OVERHEAD or not raw.startswith(ADC_ARCHIVE_MAGIC):
        raise ValueError()
    try:
        return svc.aesgcm(key).decrypt(raw[start:start + 12], raw[start + 12:], ADC_ARCHIVE_MAGIC)
    except svc.invalid_tag:
        raise ValueError() from None


def check_policy(svc, platform, record, redaction_version, origin, key):
    """The FortiOS and FortiADC redaction-policy checks of a decoded record (after its profile is known)."""
    profile = record['profile']
    if (platform in ('fortios', 'fortiadc') and
            svc.profile_redaction_version(platform, profile) != redaction_version):
        # The profile names the scheme that wrote the text; a record whose version field says otherwise is not read.
        raise ValueError()
    if platform == 'fortios':
        policy = svc.fortios_policy_for(tuple(record['firmware']), backup=origin == 'backup')
        if profile != policy.identifier:
            raise HistoryRedactionChanged('configuration snapshot uses a different redaction policy')
    elif platform == 'fortiadc':
        if profile != svc.fortiadc_policy_for(tuple(record['firmware'])).identifier:
            raise HistoryRedactionChanged('configuration snapshot uses a different redaction policy')
        if key is not None and (record['section'] != 'all' or not record['include_defaults']):
            raise ValueError()


def read_projection(svc, platform, redaction_version):
    """The credential-attribute read projection of FortiOS and FortiADC records of redaction version 2, or None."""
    if platform in ('fortios', 'fortiadc') and redaction_version == svc.secret_class_redaction_version:
        # Read projection of class credential-attribute (1.0.19) for every record of redaction version 2: the same
        # identifier, the text the current capture gives (docs/security/redaction-versions.md).
        return lambda text: svc.project_released(text, platform, released=False)
    return None


def backup_refusal(platform, auth, history_enabled):
    """Check archive availability before the role enters the capture slot."""
    if platform == 'fortiadc' and not history_enabled(auth):
        return Services.missing_key
    return None


def fortiadc_history_enabled(auth):
    rights = auth.read_inventory.get('config_access', ())
    return bool(os.environ.get(ADC_KEY_FILE)) and 'read' in rights and 'compare' in rights


def fortiadc_archive_key():
    key = read_private(os.environ[ADC_KEY_FILE], 32, owner=os.getuid())
    if len(key) != 32:
        raise ConfigurationBaselineError('invalid FortiADC archive key size')
    return key


@dataclass(frozen=True, slots=True, kw_only=True)
class Services(history.Services):
    aesgcm: Callable = field(repr=False)              # cryptography AESGCM (the archive cipher)
    invalid_tag: type                                 # cryptography.exceptions.InvalidTag
    fortinet_full_content_metadata: Any
    fortiadc_full_capture_complete: Callable          # config_fortiadc.full_capture_complete
    fortios_policy_for: Callable                      # config_fortios.policy_for
    fortiadc_policy_for: Callable                     # config_fortiadc.policy_for
    profile_redaction_version: Callable
    project_released: Callable
    secret_class_redaction_version: int

    archive_pattern = ADC_HISTORY_NAME, '.aesgcm'
    archive_overhead = ADC_ARCHIVE_OVERHEAD
    missing_key = 'fortiadc_backup_key_missing'
    archive_enabled = staticmethod(fortiadc_history_enabled)
    archive_key = staticmethod(fortiadc_archive_key)
    seal = seal_archive

    def encrypted(self, platform):
        return platform == 'fortiadc'

    def key_configured(self):
        return bool(os.environ.get(ADC_KEY_FILE))

    def complete(self, text):
        return self.fortiadc_full_capture_complete(text)

    def check_directory(self, directory):
        for path in (directory.absolute(), directory.resolve()):
            if any((parent / '.git').exists() for parent in (path, *path.parents)):
                raise ConfigurationBaselineError('FortiADC archive directory must be outside a Git worktree')

    def shape_identity(self, identity, snapshot, legacy):
        # Preserve filename hashes of both generations of FortiADC archives.
        if self.encrypted(snapshot.scope[1]):
            identity = identity[:-1]
        if legacy:
            metadata = tuple((key, value) for key, value in snapshot.metadata
                             if key not in self.fortinet_full_content_metadata)
            identity = (*identity[:-1], metadata)
        return identity


def history_shape(svc, snapshot, *, legacy_fortiadc=False, profile=None):
    return history.history_shape(svc, snapshot, legacy=legacy_fortiadc, profile=profile)


def approve_baseline(svc, auth, identity, section, expected_sha256, *, platform='fortios', strict_view=None):
    return history.approve_baseline(svc, auth, identity, section, expected_sha256,
                                    platform=platform, strict_view=strict_view)


def load_baseline(svc, auth, other, *, platform='fortios'):
    return history.load_baseline(svc, auth, other, platform=platform)


def retain_history(svc, auth, identity, section, *, platform='fortios', origin='read'):
    return history.retain_history(svc, auth, identity, section, platform=platform, origin=origin)
