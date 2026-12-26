"""Cisco IOS, IOS XE and NX-OS rules of the stored configuration snapshots.

configuration.py keeps the order of the steps and asks for a rule by its name at a fixed point."""

from __future__ import annotations

PLATFORMS = frozenset({'cisco_ios', 'cisco_xe', 'cisco_nxos'})
# Read and compare are allowed only for a target enrolled as exactly that platform.
ENROLLED_PLATFORM = True
# The adapter names its current profile and the profiles of the earlier redaction version.
ADAPTER_PROFILES = True
# A capture may hold a normalized comparison text, which is compared only with another one.
COMPARISON_VIEW = True
# config_read is the shared read of the command line families.
CLI_CONFIG_READ = True
# The platforms that compare startup with running, by their name in a refusal.
STARTUP_COMPARISON = {'cisco_nxos': 'NX-OS', 'cisco_ios': 'IOS', 'cisco_xe': 'IOS XE'}


def version_module(name):
    if name == 'config_cisco_ios_adapter':
        import netops_helper.config_cisco_ios_adapter as config_cisco_ios_adapter
        return config_cisco_ios_adapter
    if name == 'config_cisco_nxos_adapter':
        import netops_helper.config_cisco_nxos_adapter as config_cisco_nxos_adapter
        return config_cisco_nxos_adapter
    if name == 'config_cisco_xe_adapter':
        import netops_helper.config_cisco_xe_adapter as config_cisco_xe_adapter
        return config_cisco_xe_adapter
    return None


def firmware_record_valid(platform, firmware):
    """Whether an IOS or IOS XE record names a valid firmware; None leaves the platform to the common check."""
    if platform in ('cisco_ios', 'cisco_xe'):
        # startup stores image family (and XE train) in addition to the public firmware fields.
        # Validate with the same authority as cached config_read; optional fields may be None.
        from . import config_cisco_ios_adapter, config_cisco_xe_adapter
        adapter = config_cisco_ios_adapter if platform == 'cisco_ios' else config_cisco_xe_adapter
        return bool(adapter.firmware_record(tuple(firmware)))
    return None
