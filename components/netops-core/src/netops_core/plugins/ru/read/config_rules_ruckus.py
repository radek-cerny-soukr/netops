"""Ruckus Unleashed rules of the stored configuration snapshots, of config_read and of config_diff.

The role keeps the snapshots, the locks, the budget and the order of the steps; it asks for a rule by its name at a
fixed point. What a rule needs of the role arrives as a parameter; `services` are those of `ssh_ruckus`."""

from __future__ import annotations

from netops_core import config_compare

from ..disclosure.sanitize_ruckus import ruckus_config_allowlist
from . import ruckus_profile

PLATFORMS = frozenset({'ruckus_unleashed'})
VERSION_MODULES = {'ruckus_unleashed': ('ruckus_profile',)}
LINE_DIFF_PLATFORMS = PLATFORMS
DIFF_PLATFORMS = MARKER_DIFF_PLATFORMS = ('ruckus_unleashed',)
# Read and compare are allowed only for a target enrolled as exactly this platform.
ENROLLED_PLATFORM = True


def response_text(profile, text, secrets, host):
    """The text of a current Unleashed profile through the allowlist, None for another profile."""
    if profile == ruckus_profile.RUCKUS_PROFILE:
        return ruckus_config_allowlist(text, secrets, host=host())
    return None


def snapshot_profile(profile):
    if profile not in (ruckus_profile.RUCKUS_PROFILE, ruckus_profile.LEGACY_PROFILE):
        raise ValueError('invalid configuration profile')


def version_module(name):
    return ruckus_profile if name == 'ruckus_profile' else None


def profile_redaction_version(platform, profile):
    """Version 1 for the allowlisted profile, None for a profile of the current module."""
    return 1 if profile == ruckus_profile.LEGACY_PROFILE else None


def check_store(profile, hidden, include_defaults, metadata):
    """The common metadata and, for an identity from an earlier call, the time when it was read."""
    common = {key: value for key, value in (metadata or {}).items() if key != ruckus_profile.IDENTITY_READ_AT}
    checked = config_compare.check_store(hidden, include_defaults, common or None)
    read_at = (metadata or {}).get(ruckus_profile.IDENTITY_READ_AT)
    return checked if read_at is None else (*checked, (ruckus_profile.IDENTITY_READ_AT, read_at))


def comparable_identity(snapshot, platform, identity_keys, minimal_profile):
    """The whole identity without the time when it was read."""
    metadata = tuple(item for item in snapshot.metadata if item[0] != ruckus_profile.IDENTITY_READ_AT)
    return snapshot.section, snapshot.firmware, snapshot.profile, snapshot.include_defaults, metadata


def check_record_version(expected, redaction_version):
    if expected != redaction_version:
        # The profile names the scheme that wrote the text; a record whose version field says otherwise is not read.
        raise ValueError()


def refuse_baseline_approval():
    raise ValueError('Unleashed snapshots support in-memory comparison')


def config_read(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view, *,
                persist, services):
    if section != 'all' or include_all is not True or redaction != 'full' or include_defaults:
        raise ValueError('Unleashed requires section all, include_all true, redaction full and include_defaults false')
    from .ssh_ruckus import _ruckus_config_read
    return _ruckus_config_read(auth, snapshot_id, offset, limit, view, persist=persist, services=services.ruckus())


def refuse_baseline_comparison(base_snapshot):
    if base_snapshot == 'baseline':
        raise ValueError('Unleashed does not support approved baselines. '
                         'Supply two compatible snapshot IDs, including IDs of retained backups.')


def diff_firmware_fields(auth, metadata, services):
    from .ssh_ruckus import _ruckus_firmware_fields
    base = metadata['base_capture']
    return _ruckus_firmware_fields(auth, base['firmware']['model'], base['firmware']['version'],
                                   base.get(ruckus_profile.IDENTITY_READ_AT), services=services.ruckus())
