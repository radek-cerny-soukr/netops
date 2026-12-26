"""Arista EOS rules of the stored configuration snapshots.

configuration.py keeps the order of the steps and asks for a rule by its name at a fixed point; the properties mean
the same as in family_cisco_config_rules.py."""

from __future__ import annotations

PLATFORMS = frozenset({'arista_eos'})
ENROLLED_PLATFORM = True
ADAPTER_PROFILES = True
COMPARISON_VIEW = True
CLI_CONFIG_READ = True
STARTUP_COMPARISON = {'arista_eos': 'EOS'}


def version_module(name):
    if name == 'config_arista_eos_adapter':
        import netops_helper.config_arista_eos_adapter as config_arista_eos_adapter
        return config_arista_eos_adapter
    return None
