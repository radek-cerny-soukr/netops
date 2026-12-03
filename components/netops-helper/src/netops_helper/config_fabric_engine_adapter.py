"""Publish a typed, redacted projection of the G1 configuration snapshot."""

from __future__ import annotations

import ipaddress
import json
import re

from netops_core.fabric_engine_config import parse_config
from netops_core.port_protection import FABRIC_ENGINE_PORT

# Publish only literal command families, independently of what the Core grammar recognizes.
_PUBLIC_VERBS = frozenset({
    "application", "auto-sense", "boot config", "c-vid", "c-vlan", "cfm", "cli", "default-vlan-id",
    "description", "duplex", "eapol", "encapsulation", "exit-vrf", "fa", "flex-uni", "forwarding", "hostname",
    "i-sid", "i-sid name", "interface gigabitethernet", "interface loopback", "interface mgmtethernet",
    "interface mlt", "interface vlan", "ip address", "ip arp", "ip bgp", "ip default-gateway", "ip dhcp-relay",
    "ip dhcp-server", "ip dns", "ip igmp", "ip interface", "ip ospf", "ip ospf apply", "ip pim", "ip rip",
    "ip route", "ip routing", "ip source-address", "ip vrf", "ip vpn", "ipv6 address", "ipv6 nd", "ipv6 ospf",
    "ipv6 route", "ipv6 routing", "ipvpn", "isis", "lacp", "lldp", "logging", "logical-intf isis",
    "mac-address-table", "maximum-paths", "mgmt clip", "mgmt oob", "mgmt vlan", "mlt", "mtu", "name",
    "neighbor", "network", "ntp", "ovsdb", "redistribute", "route-map", "route-policy", "router-id", "router bfd",
    "router bgp", "router isis", "router isis remote", "router ospf", "router ospfv3", "router rip", "router ripng",
    "router vrf", "router vrrp", "shutdown", "snmp-server", "spanning-tree", "spbm", "speed", "ssh", "syslog",
    "system", "tagging", "telnet", "untagged-frames", "username", "virtual-ist", "vlan", "vlan create",
    "vlan delete", "vlan disable", "vlan enable", "vlan i-sid", "vlan members", "vlan mlt", "vlan name",
    "vlan ports", "vlan private-vlan", "vlan spanning-tree", "vlan type", "vnid", "vrf", "vtep", "web-server",
})


def _safe_argument(argument):
    # Operands are copied only for the explicit command forms below.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:/.,-]{0,80}", argument):
        raise ValueError("configuration operand is outside the projection")
    return argument


def _safe_path(entry):
    path = []
    for context in entry.path:
        kind, key = context.kind, context.key
        if kind == "gigabitethernet" and re.fullmatch(FABRIC_ENGINE_PORT, key):
            pass
        elif kind in {"vlan", "mlt", "loopback", "i-sid", "vnid"} and re.fullmatch(r"[0-9]{1,8}", key):
            pass
        elif kind == "management" and re.fullmatch(r"(?:i-sid )?[0-9]{1,8}", key):
            pass
        elif (kind, key) in {("management-interface", "mgmt"), ("management", "oob"), ("management", "vlan"),
                             ("management", "clip"), ("router", "isis"), ("router", "isis-remote"),
                             ("router", "bgp"), ("router", "ospf"), ("router", "ospfv3")}:
            pass
        elif kind in {"vrf", "route-map", "logical-isis", "port-selector", "application", "ovsdb"}:
            # Arbitrary context names and selectors may contain private values.
            key = "[redacted]"
        else:
            raise ValueError("configuration context is outside the projection")
        path.append({"kind": kind, "key": key})
    return path


def _arguments(verb, arguments):
    if not arguments and verb in {"shutdown", "no shutdown", "ip routing", "no ip routing",
                                   "ipv6 routing", "no ipv6 routing"}:
        return []
    if verb == "vlan create" and re.fullmatch(
            r'[0-9]{1,4}(?: name "[^"]*")? type (?:port-mstprstp [0-9]{1,4}|spbm-bvlan|port)',
            " ".join(arguments), re.I):
        return ["[redacted]" if part.startswith('"') else _safe_argument(part) for part in arguments]
    if verb == "vlan members" and len(arguments) == 3 and re.fullmatch(
            r"(?:add|remove) [0-9]{1,4} (?:[0-9/,\-]{3,80})", " ".join(arguments), re.I):
        return list(arguments)
    if verb in {"default-vlan-id", "mtu", "speed"} and len(arguments) == 1 and arguments[0].isdigit():
        return [_safe_argument(arguments[0])]
    if verb == "duplex" and arguments in {("full",), ("half",), ("auto",)}:
        return list(arguments)
    if verb in {"ip address", "ipv6 address"} and 1 <= len(arguments) <= 2:
        try:
            if len(arguments) == 1:
                return [str(ipaddress.ip_interface(arguments[0]))]
            return [str(ipaddress.IPv4Address(argument)) for argument in arguments]
        except ValueError:
            pass
    return ["[redacted]"] if arguments else []


def project(output, query, *, transport_complete):
    """Return JSON Lines and coverage for the published projection."""
    snapshot = parse_config(output, origin="running",
                            scope="module" if query == "snapshot_vlan" else "full",
                            transport_complete=transport_complete)
    records = []
    redacted = 0
    unknown = len(snapshot.unparsed)
    for entry in snapshot.entries:
        if entry.kind == "unparsed":
            continue
        verb = entry.verb
        if verb is None:
            unknown += 1
            continue
        prefix, _, family = verb.partition(" ")
        command = family if prefix in {"no", "default"} else verb
        management_switch = command in {"enable", "mac-offset"} and entry.path and entry.path[-1].kind == "management"
        if command not in _PUBLIC_VERBS and not management_switch:
            unknown += 1
            continue
        try:
            path = _safe_path(entry)
            arguments = _arguments(verb, entry.arguments)
        except ValueError:
            unknown += 1
            continue
        redacted += int("[redacted]" in arguments or any(part["key"] == "[redacted]" for part in path))
        records.append({"line": entry.line, "kind": entry.kind, "path": path, "command": verb,
                        "arguments": arguments})
    coverage = {"complete": snapshot.complete and not unknown, "scope": snapshot.scope,
                "origin": snapshot.origin, "parsed_records": len(records), "redacted_records": redacted,
                "unparsed_lines": unknown, "framing_issues": list(snapshot.issues)}
    return "".join(json.dumps(record, sort_keys=True) + "\n" for record in records), coverage
