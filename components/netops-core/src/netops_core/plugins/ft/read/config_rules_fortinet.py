"""FortiOS and FortiADC rules of the stored configuration snapshots.

The role keeps the snapshots, the locks, the budget and the order of the steps; it asks for a rule by its name at a
fixed point. What a rule needs of the role arrives as a parameter."""

from __future__ import annotations

from ..disclosure import config_profile, config_store
from . import config_compare

PLATFORMS = frozenset({'fortios', 'fortiadc'})
# The records are read and written by the plugin's own operations and archive services (config_history).
PLUGIN_RECORDS = True
# A full profile numbers its credential markers; the line diff leaves the numbers out of the comparison.
NUMBERED_CREDENTIALS = True
# The platforms whose backup holds the default values as well.
DEFAULTS_IN_BACKUP = frozenset({'fortiadc'})


def profile_redaction_version(platform, profile):
    return config_profile.profile_redaction_version(platform, profile)


def check_store(profile, hidden, include_defaults, metadata):
    return config_store.check_store(profile, hidden, include_defaults, metadata,
                                    capture_metadata=config_compare.capture_metadata)


def comparable_identity(snapshot, platform, identity_keys, minimal_profile):
    return config_compare.comparable_identity(snapshot, platform, identity_keys, minimal_profile)


def refuse_incomparable(platform, left_identity, right_identity):
    """The refusal of two FortiADC snapshots whose accounts see different parts of the configuration."""
    if platform == 'fortiadc' and left_identity[-1] != right_identity[-1]:
        raise ValueError(config_store.FORTIADC_VISIBILITY_MISMATCH)


def check_record_policy(history, *, platform, record, redaction_version, origin, key):
    """`history(operation, **request)` is the role's call of a history operation."""
    history('check_policy', platform=platform, record=record, redaction_version=redaction_version,
            origin=origin, key=key)


def read_projection(history, *, platform, profile, redaction_version):
    return history('read_projection', platform=platform, redaction_version=redaction_version)
