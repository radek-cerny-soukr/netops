"""Juniper Junos rules of the stored configuration snapshots.

configuration.py keeps the order of the steps and asks for a rule by its name at a fixed point; the properties mean
the same as in family_cisco_config_rules.py."""

from __future__ import annotations

PLATFORMS = frozenset({'juniper_junos', 'juniper_junos_els'})
ENROLLED_PLATFORM = True
CLI_CONFIG_READ = True


def snapshot_profile(profile):
    # Only the exact Junos read profile (config_junos_adapter.PROFILE, junos config); no family pattern.
    from . import config_junos_adapter
    if type(profile) is not str or profile != config_junos_adapter.PROFILE:
        raise ValueError('invalid configuration profile')


def version_module(name):
    if name == 'config_junos_adapter':
        import netops_helper.config_junos_adapter as config_junos_adapter
        return config_junos_adapter
    return None


def read_projection(history, *, platform, profile, redaction_version):
    from . import config_junos_adapter
    if profile == config_junos_adapter.PROFILE:
        return config_junos_adapter.project_credential_attributes
    return None
