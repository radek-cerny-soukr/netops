"""FortiOS and FortiADC configuration comparison: credential-marker line tables, line diff, comparability
identity and capture metadata checks.

Pure functions.  The role keeps the snapshot store, its lock, the diff cache and the memory budget and passes
the budget check in as ``budget``.
"""

from __future__ import annotations

import re

from netops_core import config_compare
from netops_core.plugins.ft.disclosure.config_profile import PROFILE
from netops_core.plugins.ft.read.config_read import FORTIADC_VISIBILITY_MISMATCH

# FortiOS full profile (verification): the number of a credential marker is its order in the snapshot, not
# configuration; the comparison key leaves it out.
CREDENTIAL_NUMBER = re.compile(rb'<REDACTED:credential#[1-9][0-9]*>')
CREDENTIAL_KEY = b'<REDACTED:credential>'
FULL_CONTENT_METADATA = frozenset(('credential_redactions',))
FORTIADC_NON_ACCOUNT_LIMITATIONS = frozenset(('requested-section-only', 'schema-fields-unverified',
                                              'formats-not-verified'))
VISIBILITY_LIMITATIONS = config_compare.VISIBILITY_LIMITATIONS
capture_metadata = config_compare.capture_metadata


def drift_incomparable(error, incomparable):
    return str(error) in (incomparable, FORTIADC_VISIBILITY_MISMATCH)


def minimal_profile(profile):
    """Only the minimal profile stores serialized markers in place of hidden records."""
    return profile == PROFILE


def normalize_credentials(profile, numbered):
    return numbered and not minimal_profile(profile)


def _credential_key(line):
    return CREDENTIAL_NUMBER.sub(CREDENTIAL_KEY, line) if b'<REDACTED:credential#' in line else line


def line_ids(content, ids, lines, charged, originals=None, *, budget):
    return config_compare.line_ids(content, ids, lines, charged, originals, budget=budget, key_for=_credential_key)


def line_diff(left, right, out, changed, normalize_credentials=False, *, budget):
    config_compare.line_diff(left, right, out, changed, budget=budget,
                             key_for=_credential_key if normalize_credentials else None)


def comparable_identity(snapshot, platform, identity_keys, minimal_profile):
    """The comparability identity of a FortiOS or FortiADC snapshot; None for any other platform (the role
    handles those).  ``identity_keys`` are the metadata keys that take part for a FortiADC pair,
    ``minimal_profile`` the FortiOS minimal profile name.

    FortiADC compares the identity keys and the account visibility; FortiOS compares the whole metadata
    except that a full-profile pair ignores credential_redactions, which changes with every added or removed
    secret line (verification).
    """
    if platform not in ('fortios', 'fortiadc'):
        return None
    metadata = snapshot.metadata
    if platform == 'fortiadc':
        metadata = tuple((key, value) for key, value in metadata if key in identity_keys)
    elif snapshot.profile != minimal_profile:
        metadata = tuple((key, value) for key, value in metadata if key not in FULL_CONTENT_METADATA)
    identity = snapshot.section, snapshot.firmware, snapshot.profile, snapshot.include_defaults, metadata
    if platform == 'fortiadc':
        limitations = dict(snapshot.metadata).get('visibility_limitations', ())
        visibility = tuple(sorted(set(limitations) - FORTIADC_NON_ACCOUNT_LIMITATIONS))
        return (*identity, visibility)
    return identity
