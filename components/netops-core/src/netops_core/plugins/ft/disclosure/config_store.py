"""FortiOS and FortiADC rules of storing a configuration snapshot: the checks of the capture options and the platforms
of the line diff.

Faithful transfer of the checks of ``store`` and of the Fortinet constants of the Helper `configuration` module
(1.0.23). The role keeps the snapshot store itself: the lock, the eviction of old and surplus snapshots, the identity,
the memory budget and the key of the redaction tag; it calls ``check_store`` between its dispatchers
(``_snapshot_profile``, ``profile_redaction_version``) and ``scope``. The metadata normalizer is passed in
(``capture_metadata``) until it moves to the plugin with the comparison.
"""

from __future__ import annotations

from netops_core import api, config_compare
from netops_core.plugins.ft.disclosure.config_profile import PROFILE
from ..read.config_read import DIFF_PLATFORMS, FORTIADC_VISIBILITY_MISMATCH

# The alias "fortinet" is a read key, never a stored platform.
LINE_DIFF_PLATFORMS = frozenset(DIFF_PLATFORMS.values())


def check_store(profile, hidden, include_defaults, metadata, *, capture_metadata):
    """The option checks of ``store`` after the profile and its redaction version; returns the checked metadata.

    The minimal profile takes neither defaults nor metadata, and a full profile never caches secret-derived records."""
    return config_compare.check_store(hidden, include_defaults, metadata, minimal=profile == PROFILE,
                                      normalize=capture_metadata, error=api.Unparsed)
