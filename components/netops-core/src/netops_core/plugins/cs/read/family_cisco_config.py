"""Cisco: the step of config_diff that only NX-OS has.

The role passes its services as `_engine` at each call."""

from __future__ import annotations

from . import family_cisco_engine


def stored_firmware_fields(stored, metadata, *, _engine):
    """The firmware fields of a comparison of stored NX-OS snapshots; empty for another platform."""
    if stored != 'cisco_nxos':
        return {}
    adapter = family_cisco_engine._ios_family_adapter(stored, _engine=_engine)
    firmware = metadata['other_capture']['firmware']
    record = tuple(firmware[key] for key in ('model', 'version', 'build') if key in firmware)
    return _engine._config_firmware_fields(adapter, record)
