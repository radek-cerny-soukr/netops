"""Cisco interface names of the typed slots: the reserved words and the canonical names of IOS, IOS XE and NX-OS.

The read policy and the proxy share these objects."""

from __future__ import annotations

import re

from netops_core.read.proxy_contract import canonical_decimal as _canonical_decimal

_CISCO_IOS_RESERVED = frozenset({
    "all", "brief", "module", "vlan", "accounting", "capabilities",
    "counters", "debounce", "description", "etherchannel", "flowcontrol",
    "link", "private-vlan", "pruning", "stats", "status", "switchport",
    "transceiver", "trunk",
})
_CISCO_NXOS_RESERVED = frozenset({
    "all", "module", "non-zero", "aggregate-counters", "bbcredit", "brief",
    "cable-diagnostics-tdr", "capabilities", "chassis-info", "controller",
    "counters", "dampening", "debounce", "description", "detail-counters",
    "fcoe", "fec", "flowcontrol", "hardware-mappings", "mac-address",
    "priority-flow-control", "private-vlan", "pruning", "queuing-drop",
    "quick", "snmp-ifindex", "status", "storm-control", "switchport",
    "transceiver", "trunk", "untagged-cos", "vlan",
})


def _canonical_cisco_ethernet(value: str) -> str | None:
    match = re.fullmatch(r"(Ethernet|Et)([0-9]+)/([0-9]+)", value)
    if not match:
        return None
    slot = _canonical_decimal(match[2], 0, 15)
    port = _canonical_decimal(match[3], 0, 15)
    if slot is None or port is None:
        return None
    return f"Ethernet{slot}/{port}"


def _canonical_cisco_ios_interface(value: str, physical_only: bool, *, allow_vlan: bool = True,
                                   port_channel_max: int = 48) -> str | None:
    if value.casefold() in _CISCO_IOS_RESERVED:
        return None
    ethernet = _canonical_cisco_ethernet(value)
    if ethernet is not None:
        return ethernet
    match = re.fullmatch(
        r"(FastEthernet|Fa|GigabitEthernet|Gi|TenGigabitEthernet|Te)([0-9]+)/([0-9]+)(?:/([0-9]+))?",
        value,
    )
    if match:
        prefix = {"Fa": "FastEthernet", "Gi": "GigabitEthernet", "Te": "TenGigabitEthernet"}.get(match[1], match[1])
        # IOS names use slot/port or stack-or-slot/module/port.
        first = _canonical_decimal(match[2], 0, 8)
        if match[4] is None:
            port = _canonical_decimal(match[3], 0, 99)
            if first is not None and port is not None:
                return f"{prefix}{first}/{port}"
            return None
        module = _canonical_decimal(match[3], 0, 8)
        port = _canonical_decimal(match[4], 0, 99)
        if first is not None and module is not None and port is not None:
            return f"{prefix}{first}/{module}/{port}"
        return None
    if physical_only:
        return None
    match = re.fullmatch(r"(Port-channel|Po)([0-9]+)", value)
    if match:
        number = _canonical_decimal(match[2], 1, port_channel_max)
        return None if number is None else f"Port-channel{number}"
    if not allow_vlan:
        return None
    match = re.fullmatch(r"(Vlan|Vl)([0-9]+)", value)
    if match:
        number = _canonical_decimal(match[2], 1, 4094)
        return None if number is None else f"vlan {number}"
    return None


def _canonical_cisco_xe_physical(value: str) -> str | None:
    ethernet = _canonical_cisco_ethernet(value)
    if ethernet is not None:
        return ethernet
    match = re.fullmatch(
        r"(GigabitEthernet|Gi|TwoGigabitEthernet|Tw|"
        r"FiveGigabitEthernet|Fi|TenGigabitEthernet|Te|"
        r"TwentyFiveGigE|Twe|FortyGigabitEthernet|Fo|"
        r"HundredGigE|Hu)([0-9]+)/([0-9]+)(?:/([0-9]+))?",
        value,
    )
    if not match:
        return None
    prefix, member_text, slot_text, port_text = match.groups()
    canonical_prefix = {
        "Gi": "GigabitEthernet",
        "Tw": "TwoGigabitEthernet",
        "Fi": "FiveGigabitEthernet",
        "Te": "TenGigabitEthernet",
        "Twe": "TwentyFiveGigE",
        "Fo": "FortyGigabitEthernet",
        "Hu": "HundredGigE",
    }.get(prefix, prefix)
    member = _canonical_decimal(member_text, 0, 8)
    slot = _canonical_decimal(slot_text, 0, 1)
    if port_text is None:
        if (
            canonical_prefix == "GigabitEthernet"
            and member == 0
            and slot == 0
        ):
            return "GigabitEthernet0/0"
        return None
    port = _canonical_decimal(port_text, 1, 48)
    if (
        member is None
        or not 1 <= member <= 8
        or slot is None
        or port is None
    ):
        return None
    allowed = False
    if canonical_prefix == "GigabitEthernet":
        allowed = slot in {0, 1}
    elif canonical_prefix == "TwoGigabitEthernet":
        allowed = slot == 0 and port <= 36
    elif canonical_prefix == "FiveGigabitEthernet":
        allowed = slot == 0
    elif canonical_prefix == "TenGigabitEthernet":
        allowed = slot in {0, 1} and (port <= 24 or port >= 37)
    elif canonical_prefix in {"TwentyFiveGigE", "FortyGigabitEthernet"}:
        allowed = slot == 1 and port <= 2
    elif canonical_prefix == "HundredGigE":
        allowed = slot in {0, 1}
    if not allowed:
        return None
    return f"{canonical_prefix}{member}/{slot}/{port}"


def _canonical_cisco_xe_interface(
    value: str,
    physical_only: bool,
    *,
    switchport_only: bool = False,
) -> str | None:
    if value.casefold() in _CISCO_IOS_RESERVED:
        return None
    physical = _canonical_cisco_xe_physical(value)
    if physical is not None or physical_only:
        return physical
    match = re.fullmatch(r"(Port-channel|Po)([0-9]+)", value)
    if match:
        number = _canonical_decimal(match[2], 1, 128)
        return None if number is None else f"Port-channel{number}"
    if switchport_only:
        return None
    match = re.fullmatch(r"(Vlan|Vl)([0-9]+)", value)
    if match:
        number = _canonical_decimal(match[2], 1, 4094)
        return None if number is None else f"vlan {number}"
    match = re.fullmatch(r"(Loopback|Tunnel)([0-9]+)", value)
    if match:
        number = _canonical_decimal(match[2], 0, 2_147_483_647)
        return None if number is None else f"{match[1]}{number}"
    return None


def _canonical_cisco_nxos_interface(
    value: str,
    errors_only: bool,
    *,
    allow_ethernet_subinterface: bool = False,
) -> str | None:
    if value.casefold() in _CISCO_NXOS_RESERVED:
        return None
    match = re.fullmatch(
        r"Ethernet([0-9]{1,3})/([0-9]{1,3})"
        r"(?:/([0-9]{1,3}))?(?:\.([0-9]{1,4}))?",
        value,
    )
    if match:
        components = [
            _canonical_decimal(match[1], 1, 999),
            _canonical_decimal(match[2], 1, 999),
        ]
        if match[3] is not None:
            components.append(_canonical_decimal(match[3], 1, 999))
        subinterface = (
            None
            if match[4] is None
            else _canonical_decimal(match[4], 1, 4094)
        )
        if any(component is None for component in components):
            return None
        if match[4] is not None and subinterface is None:
            return None
        if errors_only and subinterface is not None and not allow_ethernet_subinterface:
            return None
        rendered = "Ethernet" + "/".join(
            str(component) for component in components
        )
        return (
            rendered
            if subinterface is None
            else f"{rendered}.{subinterface}"
        )
    match = re.fullmatch(r"Loopback([0-9]+)", value)
    if match:
        number = _canonical_decimal(match[1], 0, 1023)
        return None if number is None else f"Loopback{number}"
    if errors_only:
        return None
    if value == "mgmt0":
        return value
    match = re.fullmatch(
        r"Port-channel([0-9]+)(?:\.([0-9]+))?",
        value,
    )
    if match:
        number = _canonical_decimal(match[1], 1, 4096)
        subinterface = (
            None
            if match[2] is None
            else _canonical_decimal(match[2], 1, 4094)
        )
        if number is None or (
            match[2] is not None and subinterface is None
        ):
            return None
        rendered = f"Port-channel{number}"
        return (
            rendered
            if subinterface is None
            else f"{rendered}.{subinterface}"
        )
    match = re.fullmatch(r"Vlan([0-9]+)", value)
    if match:
        number = _canonical_decimal(match[1], 1, 4094)
        return None if number is None else f"Vlan{number}"
    match = re.fullmatch(r"Tunnel([0-9]+)", value)
    if match:
        number = _canonical_decimal(match[1], 0, 9999)
        return None if number is None else f"Tunnel{number}"
    return None


_CISCO_CANONICALIZERS = {
    "cisco_ios_interface": lambda value: _canonical_cisco_ios_interface(
        value, False,
    ),
    "cisco_ios_physical_interface": lambda value: _canonical_cisco_ios_interface(
        value, True,
    ),
    "cisco_ios_switchport": lambda value: _canonical_cisco_ios_interface(
        value, False, allow_vlan=False, port_channel_max=64,
    ),
    "cisco_xe_interface": lambda value: _canonical_cisco_xe_interface(
        value, False,
    ),
    "cisco_xe_switchport": lambda value: _canonical_cisco_xe_interface(value, False, switchport_only=True),
    "cisco_xe_physical_interface": lambda value: _canonical_cisco_xe_interface(
        value, True,
    ),
    "cisco_nxos_interface": lambda value: _canonical_cisco_nxos_interface(
        value, False,
    ),
    "cisco_nxos_errors_interface": lambda value: _canonical_cisco_nxos_interface(
        value, True, allow_ethernet_subinterface=True,
    ),
    "cisco_nxos_non_subinterface": lambda value: _canonical_cisco_nxos_interface(
        value, True,
    ),
    "cisco_nxos_ethernet": lambda value: _canonical_cisco_nxos_interface(value, True)
    if value.startswith("Ethernet") else None,
    "cisco_nxos_port_channel": lambda value: _canonical_cisco_nxos_interface(value, False)
    if re.fullmatch(r"Port-channel[0-9]{1,4}", value) else None,
}
