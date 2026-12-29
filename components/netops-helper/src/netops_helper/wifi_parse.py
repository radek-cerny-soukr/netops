"""Normalised records for the FortiOS wireless-controller reads measured on FortiGate-80F 8.0.2 build0251.

Every parser returns {"records": [...], "unparsed": [line numbers]}: a line the parser does not
recognise is reported, never guessed. Device text is untrusted data; values are only matched and
converted, never evaluated.
"""

from __future__ import annotations

import re  # noqa: F401  (read by _int of the Core; test_core_shared_names)
from datetime import datetime  # noqa: F401  (read by _local_time of the Core; test_core_shared_names)
from functools import cache
from types import SimpleNamespace

from netops_core import registry
from netops_core.api import Family
from netops_core.api import UndatedEvent as UndatedEvent
from netops_core.read.wifi import (  # noqa: F401  (the same code of the Core, under the names this module has always had)
    MAX_UNPARSED_REPORTED, _MAC, _MAC_RE, _int, _lines, _local_time, _none_if, _result, _split, _yes_no,
    classify_logdesc,
)


_NO_HOST = SimpleNamespace(host=None)


@cache
def _wifi_rule(name):
    """Resolve the FortiOS grammar on first use, outside module and host initialization."""
    from . import plugin_host
    return plugin_host.capability("wifi." + name, "fortios", services=_NO_HOST)


def _fortios():
    """The wireless parsers of the Fortinet plugin, loaded on first use."""
    from . import plugin_host
    return plugin_host.family_layer("fortinet", "read.wifi_parsers")


def __getattr__(name):
    if name in {"_WTP_HEADER", "_WTP_WITHOUT_ENDPOINT", "_AP_KEYS", "_LLDP_KEYS", "_RADIO_INTS", "_RADIO_KEYS",
                "_RADIO_UNAVAILABLE_WITHOUT_ENDPOINT", "_VAP_KEYS", "_SCAN_ROW", "_PEAK", "_STATISTICS_KEYS",
                "_RF_ROW", "_RF_CONTROLLER", "_RF_CONTROLLER_ROW", "_KV", "_EVENT_LINE", "_NA"}:
        return _wifi_rule(name[1:])
    if name == "PARSERS":
        # The parsers of the plugin; two of them take services of this module (parse_wtp_status, parse_events).
        return {query: globals().get(rule.__name__, rule) for query, rule in _fortios().PARSERS.items()}
    if name in {
        "_XE_MAC", "_XE_SEPARATOR", "_XE_AP_EXTENDED_HEADER", "_XE_AP_EXTENDED_ROW", "_XE_AP_JOIN_HEADER",
        "_XE_AP_JOIN_SPLIT", "_XE_AP_JOIN_MAC", "_XE_TABLES", "_C9800_PSK_COUNTER", "_c9800_policy_profile_row",
        "_c9800_exclusion_row", "_c9800_rows", "_c9800_client_detail", "_c9800_load", "_c9800_counters",
        "_c9800_redundancy", "_c9800_tag_detail", "c9800_preserve_numeric_counters", "summarize_c9800", "c9800_ap",
    }:
        return getattr(registry.layer(Family.CISCO, "read.hwifi"), "wifi_parse__" + name)
    raise AttributeError(name)


def parse_wtp_status(text):
    return _fortios().parse_wtp_status(text, _split=_split)


def event_record(fields, index):
    from .wifi_common import phy_band
    return _fortios().event_record(fields, index, phy_band=phy_band)


def parse_events(text):
    from . import plugin_host
    return _fortios().parse_events(text, plugin_host=plugin_host, event_record=event_record)


def summarize(query, text):
    return _fortios().summarize(query, text, parsers=__getattr__("PARSERS"))
