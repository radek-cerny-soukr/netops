"""Targeted IOS IPv4 RIB reads for edge verification and SSH path protection."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re

from netops_admin import ios
from netops_admin.cisco_routing import INTERFACE, IP, read_operational, refuse


@dataclass(frozen=True)
class Route:
    network: ipaddress.IPv4Network
    protocol: str
    paths: tuple[tuple[ipaddress.IPv4Address | None, str | None], ...]


def _unreadable():
    return refuse("IOS did not return recognizable IPv4 route descriptors", "cisco_routing_read_unreadable")


def lookup(read, target, vrf=None):
    command = "show ip route" + (" vrf " + vrf if vrf else "") + " " + target
    text = read_operational(read, command, missing=r"% Network not in table")
    if text is None:
        return None
    header, separator, body = text.partition("Routing Descriptor Blocks:")
    entries = re.findall(rf"^\s*Routing entry for ({IP}/\d+)(?:, [^\r\n]+)?[ \t]*$", header, re.M)
    protocols = re.findall(r'^\s*Known via "([^"]+)",', header, re.M)
    tables = re.findall(r"^\s*Routing Table: (\S+)[ \t]*$", header, re.M)
    expected_tables = ([vrf],) if vrf else ([], ["default"])
    if not separator or len(entries) != 1 or len(protocols) != 1 or tables not in expected_tables:
        raise _unreadable()
    paths = []
    selected = 0
    metrics = 0
    try:
        network = ipaddress.IPv4Network(entries[0])
        for raw in body.splitlines():
            line = raw.strip()
            if not line:
                continue
            if re.fullmatch(r"Route metric is \d+, traffic share count is \d+", line):
                metrics += 1
                if metrics != len(paths):
                    raise ValueError
                continue
            if paths and metrics == len(paths) and re.fullmatch(r"(?:AS Hops|Route tag) \d+", line):
                continue
            found = re.fullmatch(
                rf"(\* )?({IP}|directly connected)(?:, from {IP})?"
                rf"(?:, [0-9][0-9a-z:]*(?: ago)?)?(?:, via ({INTERFACE}))?", line)
            if not found or metrics != len(paths):
                raise ValueError
            best, hop, interface = found.groups()
            selected += bool(best)
            paths.append((None if hop == "directly connected" else ipaddress.IPv4Address(hop),
                          ios.clear_interface(interface) if interface else None))
    except ValueError:
        raise _unreadable() from None
    if selected != 1 or metrics != len(paths):
        raise _unreadable()
    return Route(network, protocols[0], tuple(paths))


def resolve(read, peer, vrf):
    """Follow every RIB next hop until a directly connected interface is proved."""
    cache = {}

    def follow(address, visited):
        if address in visited or len(visited) >= 16:
            raise refuse("the SSH next-hop chain does not resolve", "port_management_interface")
        if address not in cache:
            if len(cache) >= 64:
                raise refuse("the SSH next-hop chain exceeds the read limit", "port_management_interface")
            cache[address] = lookup(read, str(address), vrf)
        route = cache[address]
        if route is None or address not in route.network:
            raise refuse("the SSH next hop has no recognizable route", "port_management_interface")
        ports = set()
        for hop, interface in route.paths:
            if hop is None:
                if route.protocol != "connected" or not interface:
                    raise refuse("the SSH next hop does not resolve to a connected route", "port_management_interface")
                ports.add(interface)
            else:
                resolved = follow(hop, visited | {address})
                if interface and resolved != {interface}:
                    raise refuse("the SSH next-hop interfaces disagree", "port_management_interface")
                ports.update(resolved)
        return ports

    address = ipaddress.IPv4Address(peer)
    interfaces = follow(address, set())
    return cache.keys() - {address}, interfaces
