"""Cisco: the step of config_diff that only NX-OS has.

The names of the engine are read through `_engine` at each use. Only engine_config.py imports this module."""

from __future__ import annotations

from . import engine as _engine


def stored_firmware_fields(stored, metadata):
    """The firmware fields of a comparison of stored NX-OS snapshots; empty for another platform."""
    if stored != 'cisco_nxos':
        return {}
    adapter = _engine._ios_family_adapter(stored)
    firmware = metadata['other_capture']['firmware']
    record = tuple(firmware[key] for key in ('model', 'version', 'build') if key in firmware)
    return _engine._config_firmware_fields(adapter, record)
