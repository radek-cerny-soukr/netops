"""Cisco IOS, IOS XE and NX-OS in the read policy: slot values, reviewed probes and the rendering of their queries.

The shared order of the checks is in the read policy of the role, which passes its host as `host`; `platform` is the
catalogue name."""

from __future__ import annotations

import ipaddress
import re

from netops_core.read.proxy_contract import canonical_decimal as _canonical_decimal

# The highest accepted count of a log window slot.
LOG_WINDOW_LIMITS = {"nxos_log_count": 1000}


def validate_slot(value: str, kind: str, *, lookup_only: bool = False, host) -> str | None:
    """The value of an identifier slot, a `ValueError` when it is not valid, None for another kind."""
    if kind in {"vlan_id", "vpc_id", "mac_literal", "ip_literal", "vrf", "vr", "routing_instance", "route_map"}:
        if not value or len(value) > 128 or not value.isascii() or re.search(r"[\s|;\"'`$&<>\\]", value):
            raise ValueError(f"invalid typed {kind} value")
        if kind in ("vlan_id", "vpc_id"):
            if _canonical_decimal(value, 1, 4094 if kind == "vlan_id" else 4096) is not None:
                return value
        elif kind == "mac_literal":
            return host.normalization.normalize_mac(value)
        elif kind == "ip_literal":
            if "%" not in value and ("/" not in value or lookup_only and re.search(r"/[0-9]{1,3}$", value)):
                try:
                    return str(ipaddress.ip_network(value, strict=False) if "/" in value else ipaddress.ip_address(value))
                except ValueError:
                    pass
        elif re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", value):
            return value
        raise ValueError(f"invalid typed {kind} value")
    return None


def refuse_reserved(value: str, kind: str) -> None:
    if kind == "nxos_acl_name" and value and any(
        keyword.startswith(value.casefold()) for keyword in
        ("all", "brief", "capture", "expanded", "private", "stats-detail", "summary")
    ):
        raise ValueError("reserved NX-OS ACL selector")


def reviewed_command(platform: str, inspected: str) -> bool:
    # The NX-OS exception lists the bootflash directory and capacity only.
    if (platform == "cisco_nxos" and inspected == "dir bootflash:"
            or platform in {"cisco_ios", "cisco_xe"} and inspected == "show file systems"):
        return True
    if platform in {"cisco_ios", "cisco_xe"} and inspected in {
        'ping {address} repeat 5 timeout 1',
        'ping {address} source {source} repeat 5 timeout 1',
        'ping vrf {vrf} {address} repeat 5 timeout 1',
        'ping vrf {vrf} {address} source {source} repeat 5 timeout 1',
        'ping ipv6 {address} repeat 5 timeout 1',
        'ping ipv6 {address} source {source} repeat 5 timeout 1',
        'traceroute {address} numeric timeout 1 probe 1 ttl 1 5',
        'traceroute {address} source {source} numeric timeout 1 probe 1 ttl 1 5',
        'traceroute vrf {vrf} {address} numeric timeout 1 probe 1 ttl 1 5',
        'traceroute vrf {vrf} {address} source {source} numeric timeout 1 probe 1 ttl 1 5',
    }:
        return True
    if platform == "cisco_xe" and inspected in {
        "ping vrf {vrf} ipv6 {address} repeat 5 timeout 1",
        "ping vrf {vrf} ipv6 {address} source {source} repeat 5 timeout 1",
        "traceroute ipv6 {address} numeric timeout 1 probe 1 ttl 1 5",
        "traceroute ipv6 {address} source {source} numeric timeout 1 probe 1 ttl 1 5",
        "traceroute vrf {vrf} ipv6 {address} numeric timeout 1 probe 1 ttl 1 5",
        "traceroute vrf {vrf} ipv6 {address} source {source} numeric timeout 1 probe 1 ttl 1 5",
    }:
        return True
    # nxos probes: exact NX-OS probes; no arbitrary CLI suffix or packet count.
    return platform == "cisco_nxos" and inspected in {
        "ping {address} vrf {vrf} count 5",
        "ping {address} vrf {vrf} source {source} count 5",
        "traceroute {address} vrf {vrf}",
        "traceroute {address} source {source} vrf {vrf}",
        "ping6 {address} vrf {vrf} count 5",
        "ping6 {address} vrf {vrf} source {source} count 5",
        "traceroute6 {address} vrf {vrf}",
        "traceroute6 {address} source {source} vrf {vrf}",
    }


def reviewed_show(platform: str, inspected: str) -> bool:
    # Only session metadata: no configuration text, selectors, suffixes or abbreviations.
    if platform == "cisco_nxos" and inspected == "show configuration session summary":
        return True
    return False


def prompt_allowed(platform: str, name: str, query) -> bool:
    """Whether a reviewed query of the platform may read at the prompt (`pty`)."""
    from .query_catalog.cisco import IOS_XE_PROBE_QUERIES

    return platform == "cisco_ios" or platform == "cisco_xe" and query == IOS_XE_PROBE_QUERIES.get(name)


def required_log_filters(platform: str, name: str, query) -> bool:
    """The IOS and IOS XE log history: its filter slots are required."""
    from .query_catalog.cisco import XE_LOG_COMMAND, XE_LOG_HISTORY

    return (platform in {"cisco_ios", "cisco_xe"} and name == XE_LOG_HISTORY
            and query.command == XE_LOG_COMMAND)


def reviewed_log_filters(platform: str, name: str, query) -> bool:
    from .query_catalog.cisco import NXOS_LOG_HISTORY, NXOS_OPERATIONAL_QUERIES

    return (platform == "cisco_nxos" and name == NXOS_LOG_HISTORY
            and query == NXOS_OPERATIONAL_QUERIES[NXOS_LOG_HISTORY])


def render(platform: str, query_name: str, rendered: dict[str, str]) -> None:
    from .query_catalog.cisco import NXOS_LOG_HISTORY, XE_LOG_HISTORY, nxos_log_window, xe_log_window

    if platform in {"cisco_ios", "cisco_xe"} and query_name in {"mac_table_address", "c9800_client_detail"}:
        # Catalyst IOS and IOS XE use the H.H.H form for MAC lookups.
        compact = rendered["mac"].replace(":", "")
        rendered["mac"] = ".".join(compact[start:start + 4] for start in (0, 4, 8))
    if platform == "cisco_nxos" and query_name == NXOS_LOG_HISTORY:
        nxos_log_window(rendered)
    if platform in {"cisco_ios", "cisco_xe"} and query_name == XE_LOG_HISTORY:
        xe_log_window(rendered)
