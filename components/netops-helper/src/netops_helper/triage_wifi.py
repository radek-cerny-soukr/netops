"""wifi_triage: one Wi-Fi client followed through the controller reads a read-only FortiOS account can make.

Qualified only for the FortiGate-80F 8.0.2 build0251 measurement behind wifi_parse. The verdict is
`fault_found` for a fault-level finding; RF is reported separately as incomplete, a concern or
no_rf_fault_found. The switch port behind the AP remains unverified; there is no healthy verdict.
"""

from __future__ import annotations

import re
import time

from netops_core import registry
from netops_core.api import Family

_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


def _fortios():
    """The wireless rules of the Fortinet plugin, loaded on first use."""
    from . import plugin_host
    return plugin_host.family_layer("fortinet", "read.wifi_events")


def __getattr__(name):
    if name in {"LOCATE_NOT_CORRELATED", "valid_ip", "_source", "overview"}:
        return getattr(_fortios(), name)
    if name in {"c9800_read", "c9800_identity", "run_c9800", "c9800_ha"}:
        layer = registry.layer(Family.CISCO, "read.hwifi")
        if name in {"c9800_identity", "run_c9800"}:
            from . import plugin_host
            layer.bind_normalization(plugin_host.host().normalization)
        return getattr(layer, "triage_wifi__" + name)
    raise AttributeError(name)


def valid_mac(value: object) -> bool:
    return isinstance(value, str) and _MAC.fullmatch(value) is not None


def validate_history(history_limit=100, history_offset=0):
    from .switch_pages import validate
    try:
        validate(history_limit, history_offset, _fortios().MAX_RESULT_BYTES)
    except ValueError as error:
        raise ValueError(str(error).replace("limit", "history_limit").replace("offset", "history_offset")) from None


def run(read, clock, mac, ip, alias, live=None, *, pause=time.sleep, **options):
    from . import plugin_host, wifi_parse, wifi_relevance
    from .wifi_policy import thresholds
    return _fortios().run(read, clock, mac, ip, alias, live, plugin_host=plugin_host, wifi_parse=wifi_parse,
                          wifi_relevance=wifi_relevance, checked_thresholds=thresholds, valid_mac=valid_mac, pause=pause,
                          **options)


def full_page(result, history_limit=100, history_offset=0):
    return _fortios().full_page(result, history_limit, history_offset, validate_history=validate_history)
