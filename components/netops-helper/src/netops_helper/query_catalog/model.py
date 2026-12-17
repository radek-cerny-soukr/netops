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

FORTIOS_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "fortios_interface"),
})
FORTIOS_PHYSICAL_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "fortios_physical_interface"),
})
FORTIADC_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "fortiadc_interface"),
})
CISCO_IOS_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "cisco_ios_interface"),
})
CISCO_IOS_PHYSICAL_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "cisco_ios_physical_interface"),
})
CISCO_IOS_SWITCHPORT: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "cisco_ios_switchport"),
})
CISCO_XE_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "cisco_xe_interface"),
})
CISCO_XE_PHYSICAL_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "cisco_xe_physical_interface"),
})
CISCO_XE_SWITCHPORT: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "cisco_xe_switchport"),
})
CISCO_NXOS_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "cisco_nxos_interface"),
})
CISCO_NXOS_ERRORS_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "cisco_nxos_errors_interface"),
})
CISCO_NXOS_NON_SUBINTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "cisco_nxos_non_subinterface"),
})
SERVICE: Mapping[str, Slot] = MappingProxyType({
    "service": Slot("services", "service"),
})
ADDRESS: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "address"),
})
IPV4_ADDRESS: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "ipv4_address"),
})
IPV6_ADDRESS: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "ipv6_address"),
})
IPV4_LOOKUP: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "ipv4_lookup"),
})
SWITCH: Mapping[str, Slot] = MappingProxyType({
    "switch": Slot("switches", "switch"),
})
FORTIOS_WTP: Mapping[str, Slot] = MappingProxyType({
    "wtp_id": Slot("wtp_ids", "fortios_wtp_id"),
})
