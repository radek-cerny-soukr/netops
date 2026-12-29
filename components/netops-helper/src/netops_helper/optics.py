"""Transceiver DOM and temperature summaries over the redacted capture."""
from __future__ import annotations

import math
import re
from typing import Any

from netops_core.api import Family
from netops_core.registry import layer

from . import deferred, plugin_host

# The platform whose DOM and temperature parsers are a layer of its plugin.
_PLUGIN_PLATFORM = "exos"
_THRESHOLDS = ("low_warn", "high_warn", "low_alarm", "high_alarm")
_NUMBER = r"-?[0-9]+(?:\.[0-9]+)?"


def _exos():
    return plugin_host.family_layer(_PLUGIN_PLATFORM, "read.optics_exos")


@deferred.once
def _cs():
    from . import port_errors  # noqa: F401  (binds the shared parsers of the role to the layer)
    return layer(Family.CISCO, "read.hport")


def _number(token: str) -> float | None:
    if not re.fullmatch(_NUMBER, token):
        return None
    value = float(token)
    return value if math.isfinite(value) else None


def _blank_metric(unit: str) -> dict[str, Any]:
    return {"value": None, "unit": unit, "status": None,
            "thresholds": dict.fromkeys(_THRESHOLDS), "availability": "missing"}


def _empty(state: str, interface: str) -> dict[str, Any]:
    return {"state": state, "interface": interface, "readings": {}, "missing_fields": []}


def transceiver(text: str, interface: str) -> dict[str, Any]:
    return _exos().transceiver(text, interface, _THRESHOLDS=_THRESHOLDS, _blank_metric=_blank_metric, _empty=_empty,
                               _number=_number)


def environment(text: str) -> dict[str, Any]:
    return _exos().environment(text, _number=_number)


def payload(platform: str, query: str, text: str, parameters: dict[str, str] | None) -> dict[str, Any]:
    if result := layer(Family.JUNIPER, "read.hport").payload(
            platform, query, text, parameters, _empty=_empty, _NUMBER=_NUMBER, _number=_number):
        return result
    if result := _cs().optics__payload(platform, query, text, parameters):
        return result
    if platform != _PLUGIN_PLATFORM:
        return {}
    if query == "interface_transceiver":
        return {"optics": transceiver(text, str((parameters or {}).get("interface", "")))}
    if query == "temperature":
        return {"environment": environment(text)}
    return {}


def _moved(name):
    """The loader of a name whose code is in the plugin, for the modules that read it here."""
    return lambda: getattr(_cs(), "optics__" + name)


__getattr__ = deferred.attributes(
    __name__, **{name: _moved(name) for name in ("ios_transceiver", "nxos_transceiver", "nxos_dom_not_applicable")})
