"""Immutable model and typed inventory slots shared by query catalogues."""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping

# The model classes and the generic slots are the Core's (`netops_core.read.query`): one set of classes for the
# catalogues of the role and of the plugins, so that `isinstance` in the Core read policy holds for both.
from netops_core.read.query import (  # noqa: F401
    ADDRESS, DEVICE_TYPES, INTERFACE, IPV4_ADDRESS, IPV4_LOOKUP, IPV6_ADDRESS, LITERAL, NO_SLOTS, SERVICE, SWITCH,
    VISIBILITY_CLASSES, Query, SequenceQuery, Slot, slot_contract,
)

SERVICE: Mapping[str, Slot] = MappingProxyType({
    "service": Slot("services", "service"),
})
ADDRESS: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "address"),
})
IPV4_LOOKUP: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "ipv4_lookup"),
})
SWITCH: Mapping[str, Slot] = MappingProxyType({
    "switch": Slot("switches", "switch"),
})


def __getattr__(name):
    from netops_core import registry
    from netops_core.api import Family

    if name not in (
        "CISCO_IOS_INTERFACE", "CISCO_IOS_PHYSICAL_INTERFACE", "CISCO_IOS_SWITCHPORT",
        "CISCO_NXOS_ERRORS_INTERFACE", "CISCO_NXOS_INTERFACE", "CISCO_NXOS_NON_SUBINTERFACE", "CISCO_XE_INTERFACE",
        "CISCO_XE_PHYSICAL_INTERFACE", "CISCO_XE_SWITCHPORT",
    ):
        raise AttributeError(name)
    return getattr(registry.layer(Family.CISCO, "read.query_catalog.model"), name)
