"""Junos: the live comparison of config_diff.

The names of the engine are read through `_engine` at each use. Only engine_config.py imports this module."""

from __future__ import annotations

from . import engine as _engine


def live_diff(auth, stored, base_snapshot, other_snapshot, offset, limit, secret_offset):
    """The reply of a live comparison, None for two stored snapshots or another platform."""
    if stored in ('juniper_junos', 'juniper_junos_els'):
        from . import config_junos_adapter as adapter
        if adapter.live_comparison(base_snapshot, other_snapshot):
            return _engine._junos_live_diff(auth, stored, base_snapshot, other_snapshot, offset, limit, secret_offset)
    return None
