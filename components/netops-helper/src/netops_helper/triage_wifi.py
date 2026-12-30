"""wifi_triage: one Wi-Fi client followed through the controller reads a read-only FortiOS account can make.

Qualification follows the measured identities in the Fortinet plugin (read.triage_wifi.IDENTITIES).
A fault-level finding yields `fault_found`. RF is reported separately as incomplete, a concern or
no_rf_fault_found. The optional managed port requires reciprocal LLDP and a matching statistics block.
There is no healthy verdict.
"""

from __future__ import annotations

from contextlib import ExitStack
from contextvars import ContextVar
from functools import wraps
import re
import time

from netops_core import registry
from netops_core.api import Family
from netops_core.read.proxy_contract import WIFI_TRIAGE_READ_SECONDS, WIFI_TRIAGE_SECONDS

_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
_current = ContextVar("wifi_triage_budget", default=None)


def timed_audit(audit):
    """Include audit preflight and session cleanup in elapsed time, preserving the audited signature."""
    def decorate(function):
        audited = audit(function)

        @wraps(function)
        def run_timed(*args, **kwargs):
            started = time.monotonic()
            budget = ReadBudget(started)
            with ExitStack() as stack:
                stack.callback(_current.reset, _current.set(budget))
                result = audited(*args, **kwargs)
            if budget.active and time.monotonic() - started >= WIFI_TRIAGE_SECONDS:
                result["complete"] = False
                result.setdefault("missing", []).append({"step": "wifi_triage", "reason": "timeout"})
            return result
        return run_timed
    return decorate


class ReadBudget:
    """One clock for the SSH lane, login, CLI commands, REST and snapshot waits."""

    def __init__(self, started):
        self.wifi_deadline = started + WIFI_TRIAGE_READ_SECONDS
        self.sessions = 0
        self.active = False

    def remaining(self):
        left = self.wifi_deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("Wi-Fi triage deadline elapsed")
        return left


def read_budget():
    budget = _current.get() or ReadBudget(time.monotonic())
    budget.active = True
    return budget


def _options(options):
    budget = _current.get()
    if budget is not None and budget.active:
        return {**options, "deadline": budget.wifi_deadline, "monotonic": time.monotonic}
    if "monotonic" in options and "deadline" not in options:
        return {**options, "deadline": options["monotonic"]() + WIFI_TRIAGE_READ_SECONDS}
    return options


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
                          **_options(options))


def full_page(result, history_limit=100, history_offset=0):
    return _fortios().full_page(result, history_limit, history_offset, validate_history=validate_history)
