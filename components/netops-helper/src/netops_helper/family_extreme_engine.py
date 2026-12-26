"""Extreme names of the Helper engine: Fabric Engine reads and the Switch Engine (EXOS) configuration read.

The code is in the Extreme plugin and gets the engine as a parameter. Only engine.py imports this module."""

from __future__ import annotations

from contextvars import ContextVar

from . import engine as _engine
from . import plugin_host

# Called in each function: importing the module loads no plugin.
_PAGE = lambda: plugin_host.xt_layer("read.page_exos")

_PLANNED_EXOS_EXEC = ContextVar("helper_planned_exos_exec", default=None)


def _exos_warning_model(auth, read):
    return _PAGE()._exos_warning_model(_engine, auth, read)


def _exos_log_evidence(auth, command, parse):
    return _PAGE()._exos_log_evidence(_engine, auth, command, parse)


def _fabric_engine_capture(auth, query, command, parameters):
    return plugin_host.xt_layer("read.page_fabric_engine")._fabric_engine_capture(
        _engine, auth, query, command, parameters)


def _fabric_engine_ssh_read(auth, query, parameters, offset, max_bytes, content_sha256):
    return plugin_host.xt_layer("read.page_fabric_engine")._fabric_engine_ssh_read(
        _engine, auth, query, parameters, offset, max_bytes, content_sha256)


def _fabric_engine_table(auth, table, query, command, parameters):
    return plugin_host.xt_layer("read.page_fabric_engine")._fabric_engine_table(
        _engine, auth, table, query, command, parameters)


def _exos_config_read(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults,
                      view, *, persist=False):
    from . import configuration
    return plugin_host.xt_layer("read.config_read_exos")._exos_config_read(
        _engine, configuration, auth, section, include_all, snapshot_id, offset, limit, redaction,
        include_defaults, view, persist=persist)


def _exos_identity(auth, *, include_switch=False):
    return plugin_host.xt_layer("read.config_read_exos")._exos_identity(
        _engine, auth, include_switch=include_switch)


def _exos_dirty(auth, hostname):
    return plugin_host.xt_layer("read.config_read_exos")._exos_dirty(
        _engine, auth, hostname)


def _exos_live_diff(auth, base, offset, secret_offset):
    return plugin_host.xt_layer("read.config_read_exos")._exos_live_diff(
        _engine, auth, base, offset, secret_offset)


def _exos_capture(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults,
                  view, *, persist=False):
    from . import configuration
    return plugin_host.xt_layer("read.config_read_exos")._exos_capture(
        _engine, configuration, auth, section, include_all, snapshot_id, offset, limit, redaction,
        include_defaults, view, persist=persist)
