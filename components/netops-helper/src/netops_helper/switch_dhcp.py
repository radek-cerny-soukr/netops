from __future__ import annotations

import ipaddress
from typing import Any

from netops_core.api import Family
from netops_core.registry import layer

from . import deferred, plugin_host


def _fortinet():
    """The Fortinet layer, loaded on first use: importing the module loads no plugin."""
    return plugin_host.family_layer("fortinet", "read.dhcp_fortinet")


@deferred.once
def _cs():
    from . import port_errors  # noqa: F401  (binds the shared parsers of the role to the layer)
    return layer(Family.CISCO, "read.hport")


_IPV4 = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"


def exos_leases(text, command):
    return plugin_host.xt_layer("read.dhcp_exos").exos_leases(text, command)


def summarize(text: str, start: int, end: int) -> dict[str, Any]:
    return _fortinet().summarize(text, start, end, _ipv4=_ipv4)


def _ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def fortios_leases(text: str, start: int, end: int) -> dict[str, Any]:
    return _fortinet().fortios_leases(text, start, end, plugin_host=plugin_host, _lease=_lease)


def _lease(interface, row, leading_width) -> dict[str, Any] | None:
    return _fortinet()._lease(interface, row, leading_width, _ipv4=_ipv4)


def _moved(name):
    """The loader of a name whose code is in the plugin, for the modules that read it here."""
    return lambda: getattr(_cs(), "switch_dhcp__" + name)


__getattr__ = deferred.attributes(
    __name__, **{name: _moved(name) for name in ("nxos_bindings", "ios_snooping_bindings", "nxos_snooping", "nxos_relay",
                                                 "nxos_dhcp_counters", "nxos_dai")})
