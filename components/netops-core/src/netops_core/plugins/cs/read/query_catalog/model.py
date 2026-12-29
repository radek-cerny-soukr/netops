"""Cisco interface slots and the shared address slots for catalogue construction."""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping

from netops_core.read import query
from netops_core.read.query import Slot

# A standalone catalogue uses the Core slots. The role can supply its own
# address objects before loading the catalogue, without importing the role here.
address_slots = (query.IPV4_ADDRESS, query.IPV6_ADDRESS)


def bind_addresses(*, IPV4_ADDRESS, IPV6_ADDRESS):
    global address_slots
    address_slots = (IPV4_ADDRESS, IPV6_ADDRESS)


CISCO_IOS_INTERFACE: Mapping[str, Slot] = MappingProxyType(
    {"interface": Slot("interfaces", "cisco_ios_interface")})
CISCO_IOS_PHYSICAL_INTERFACE: Mapping[str, Slot] = MappingProxyType(
    {"interface": Slot("interfaces", "cisco_ios_physical_interface")})
CISCO_IOS_SWITCHPORT: Mapping[str, Slot] = MappingProxyType(
    {"interface": Slot("interfaces", "cisco_ios_switchport")})
CISCO_XE_INTERFACE: Mapping[str, Slot] = MappingProxyType(
    {"interface": Slot("interfaces", "cisco_xe_interface")})
CISCO_XE_PHYSICAL_INTERFACE: Mapping[str, Slot] = MappingProxyType(
    {"interface": Slot("interfaces", "cisco_xe_physical_interface")})
CISCO_XE_SWITCHPORT: Mapping[str, Slot] = MappingProxyType(
    {"interface": Slot("interfaces", "cisco_xe_switchport")})
CISCO_NXOS_INTERFACE: Mapping[str, Slot] = MappingProxyType(
    {"interface": Slot("interfaces", "cisco_nxos_interface")})
CISCO_NXOS_ERRORS_INTERFACE: Mapping[str, Slot] = MappingProxyType(
    {"interface": Slot("interfaces", "cisco_nxos_errors_interface")})
CISCO_NXOS_NON_SUBINTERFACE: Mapping[str, Slot] = MappingProxyType(
    {"interface": Slot("interfaces", "cisco_nxos_non_subinterface")})
