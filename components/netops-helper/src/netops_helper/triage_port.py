"""Read-only port triage with query-level evidence and explicit gaps."""
from __future__ import annotations

from netops_core.api import Family
from netops_core.registry import layer

from .normalization import normalize_port


def run(interface, domain, read_table, read_raw):
    """The Switch Engine triage of the Extreme plugin."""
    from .triage_health import _exos
    return _exos("read.triage_port_exos").run(interface, domain, read_table, read_raw)


def _raw_text(item):
    return (item.get('untrusted_device_output') or '').replace('\r\n', '\n').strip()


def _port_errors(text):
    from . import port_errors
    return layer(Family.JUNIPER, "read.hport").port_errors_junos(
        text, record=port_errors.record, normalize_port=normalize_port, _metadata=port_errors._metadata)
