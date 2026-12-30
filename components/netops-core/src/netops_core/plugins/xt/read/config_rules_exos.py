"""Extreme rules of the stored configuration snapshots, of config_read and of config_diff.

The role keeps the snapshots, the locks, the budget and the order of the steps; it asks for a rule by its name at a
fixed point. What a rule needs of the role arrives as a parameter."""

from __future__ import annotations

import re

from .. import module as _layer

PLATFORMS = frozenset({'exos'})
VERSION_MODULES = {'exos': ('config_exos_adapter', 'config_exos')}
# The version of the Fabric Engine adapter is tracked even though it has no snapshot reader.
ADDITIONAL_VERSION_MODULES = {'fabric_engine': ('config_fabric_engine_adapter',)}
LINE_DIFF_PLATFORMS = IDENTITY_METADATA_PLATFORMS = PLATFORMS
DIFF_PLATFORMS = MARKER_DIFF_PLATFORMS = ('exos',)

# The EXOS and Fabric Engine modules of the role's table of redaction versions are layers of this plugin.
_XT_VERSION_LAYERS = {
    'config_exos': 'disclosure.config_exos',
    'config_exos_adapter': 'disclosure.config_exos_adapter',
    'config_fabric_engine_adapter': 'disclosure.config_fabric_engine_adapter',
}


def snapshot_profile(profile):
    # Only the EXOS read profile (config_exos_adapter.PROFILE family); config_diff compares two of them.
    if type(profile) is not str or re.fullmatch(r'exos-full-1:[0-9a-f]{64}', profile) is None:
        raise ValueError('invalid configuration profile')


def version_module(name):
    return _layer(_XT_VERSION_LAYERS[name]) if name in _XT_VERSION_LAYERS else None


def missing_version_layer(name, missing):
    """Whether the module that an import did not find is the layer of `name` itself, not a dependency of it."""
    return name in _XT_VERSION_LAYERS and str(missing).endswith("." + _XT_VERSION_LAYERS[name])


def require(auth, permission):
    # EXOS: read, and compare (config_diff of two stored snapshots, verification) only together with read.
    if permission not in ('read', 'compare'):
        raise ValueError('config_platform_not_supported')
    if auth.ssh_platform != 'exos':
        raise ValueError('configuration platform is outside target policy')
    rights = auth.read_inventory.get('config_access', ())
    if 'read' not in rights or permission not in rights:
        raise ValueError('config access is not enabled for this target')
    auth.require_tcp_port(auth.port)


def check_scope(auth):
    if auth.ssh_platform != 'exos':
        raise ValueError('configuration platform is outside target policy')


def check_backup_record(record):
    config_exos_adapter = _layer('disclosure.config_exos_adapter')
    if record['profile'] != config_exos_adapter.PROFILE or not config_exos_adapter.firmware_record(tuple(record['firmware'])):
        raise ValueError()


def config_read(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view, *,
                persist, services):
    return services.exos_config_read(auth, section, include_all, snapshot_id, offset, limit, redaction,
                                     include_defaults, view, persist=persist)


def live_diff(auth, base_snapshot, other_snapshot, offset, secret_offset, services):
    """The reply of a live comparison, None for two stored snapshots."""
    if _layer('disclosure.config_exos_adapter').live_comparison(base_snapshot, other_snapshot):
        return services.exos_live_diff(auth, base_snapshot, offset, secret_offset)
    return None
