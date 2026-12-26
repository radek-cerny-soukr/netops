"""Fortinet: the steps of config_read and config_diff that only FortiOS and FortiADC have.

The names of the engine are read through `_engine` at each use. Only engine_config.py imports this module."""

from __future__ import annotations

from . import engine as _engine
from . import plugin_host


def check_profile(platform, redaction):
    if platform in ('fortios', 'fortinet', 'fortiadc'):
        _engine._fortinet_configuration('check_profile', platform=platform, redaction=redaction)


def diff_platforms():
    """The requested names of the plugin's table -> the snapshot platform; empty without the plugin."""
    if "fortios" in plugin_host.registry().systems:
        return plugin_host.capability("config_read.DIFF_PLATFORMS", "fortinet")
    return {}


def incomparable(configuration, stored, error, marked):
    """Whether the refusal of a comparison says that the two snapshots cannot be compared."""
    return ((stored == 'fortios' and str(error) == configuration.INCOMPARABLE) or
            (not marked and stored in ('fortios', 'fortiadc') and
             _engine._fortinet_configuration('visibility_mismatch', stored=stored, error=error)))
