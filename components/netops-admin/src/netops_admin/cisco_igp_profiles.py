"""OSPFv2 and IPv4 EIGRP process and interface profiles."""
from __future__ import annotations

import ipaddress
import re

from netops_admin.cisco_routing import IP, NUMBER, Scope, flag, interface_networks, ipv4, paths, refuse, row

TABLES = ("ospf-process", "ospf-interface", "eigrp-process", "eigrp-interface")


def scope(platform, snapshot, table, key):
    protocol, kind = table.split("-")
    process, _, interface = key.partition(":")
    nxos = platform == "nxos"
    router = ("router " + protocol + " " + process,)
    port = ("interface " + interface,)
    if protocol == "ospf":
        reads = (("show ip ospf neighbors" if nxos else "show ip ospf neighbor",
                  r"Neighbor ID|OSPF Process ID|Total number of neighbors|\A\s*\Z"),)
        if kind == "process":
            return Scope((row(router, "router-id", "router-id", IP, remove="no router-id"),),
                         reads, root=router, drop="no " + router[0], feature="ospf" if nxos else "")
        stem = "ip router ospf" if nxos else "ip ospf"
        binding = row(port, f"{stem} {process} area", "area", IP if nxos else r"(?:[0-9.]+)")
        passive = (flag(port, "ip ospf passive-interface", "passive", remove="default ip ospf passive-interface")
                   if nxos else flag(router, "passive-interface " + interface, "passive"))
        cost = row(port, "ip ospf cost", "cost", NUMBER, remove="no ip ospf cost")
        return Scope((binding, cost, passive), reads, interfaces=(interface,), feature="ospf" if nxos else "",
                     extra_claims=((port, re.escape("no ip ospf passive-interface")),) if nxos else ())
    evidence = r"EIGRP.*Neighbors|Address\s+Interface|\A\s*\Z"
    if nxos:
        evidence += r"|\A\s*Note:[ \t]+process currently not running\s*\Z"
    reads = (("show ip eigrp neighbors", evidence),)
    if kind == "process":
        router_id = "router-id" if nxos else "eigrp router-id"
        rows = (row(router, router_id, "router-id", IP, remove="no " + router_id),)
        if nxos:
            rows = (row(router, "autonomous-system", "autonomous-system", NUMBER, remove="no autonomous-system"),
                    *rows)
        return Scope(rows, reads, root=router, drop="no " + router[0], feature="eigrp" if nxos else "")
    if nxos:
        binding = flag(port, "ip router eigrp " + process, "enabled")
        passive = flag(port, "ip passive-interface eigrp " + process, "passive")
    else:
        addresses = list(interface_networks(snapshot, interface))
        if not addresses:
            raise refuse("the EIGRP interface needs a configured IPv4 address")
        binding = flag(router, f"network {addresses[0].ip} 0.0.0.0", "enabled")
        passive = flag(router, "passive-interface " + interface, "passive")
    return Scope((binding, passive), reads, interfaces=(interface,), feature="eigrp" if nxos else "")


def affected(platform, snapshot, table, key, before, after):
    if table.endswith("-interface"):
        return set()
    protocol = table.split("-")[0]
    if platform != "nxos":
        # IOS process changes can affect redistribution or process selection beyond a named interface.
        return set()
    return {path[0].removeprefix("interface ") for path in paths(snapshot)
            if path[0].startswith("interface ") and len(path) == 2
            and re.match(rf"ip router {protocol} {re.escape(key)}(?: |$)", path[1])}


def validate(platform, snapshot, table, key, before, after):
    protocol, kind = table.split("-")
    process, _, interface = key.partition(":")
    router = ("router " + protocol + " " + process,)
    nxos = platform == "nxos"
    if not nxos and (not process.isdecimal() or not 1 <= int(process) <= 65535):
        raise refuse("the IOS process ID must be in 1..65535")
    if nxos and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,19}", process):
        raise refuse("the NX-OS routing tag must be 1..20 characters")
    config = list(paths(snapshot))
    if kind == "process":
        if before is not None and affected(platform, snapshot, table, key, before, after):
            raise refuse("detach the interfaces before changing the process")
        if protocol == "ospf" and not nxos and before is not None and any(
                path[0].startswith("interface ") and len(path) == 2
                and re.match(rf"ip ospf {re.escape(process)}(?: |$)", path[1]) for path in config):
            raise refuse("detach the OSPF interfaces before changing the process")
        if after is not None:
            if nxos and protocol == "eigrp" and "autonomous-system" not in after and (
                    not process.isdecimal() or not 1 <= int(process) <= 65535):
                raise refuse("configure autonomous-system for a nonnumeric EIGRP process tag")
            address = ipv4(after["router-id"])
            if address.is_unspecified or address.is_multicast:
                raise refuse("use a nonzero unicast router ID")
        return
    addresses = list(interface_networks(snapshot, interface))
    if router not in config or not addresses:
        raise refuse("configure the process and an interface IPv4 address before attaching it")
    if any(path[:-1] == router and path[-1].startswith(("passive-interface default", "address-family ", "vrf "))
           for path in config):
        raise refuse("the process has an unsupported passive default, address family or VRF")
    port = ("interface " + interface,)
    if protocol == "ospf":
        if any(path[:-1] == port and re.match(
                r"ip (?:router ospf|ospf) \S+ area ", path[-1])
                and not path[-1].startswith(f"ip {'router ' if nxos else ''}ospf {process} area ")
               for path in config):
            raise refuse("the interface is attached to a different OSPF process")
        if not nxos:
            for path in config:
                if len(path) != 2 or not path[0].startswith("router ospf ") or not path[1].startswith("network "):
                    continue
                selector = re.fullmatch(rf"network ({IP}) ({IP}) area [0-9.]+", path[1])
                if selector is None:
                    raise refuse("an existing OSPF network selector is ambiguous")
                mask = 0xffffffff ^ int(ipv4(selector[2]))
                selected = int(ipv4(selector[1])) & mask
                if any(int(address.ip) & mask == selected for address in addresses):
                    raise refuse("an existing OSPF network selector already covers the interface")
        if after is not None:
            area = after["area"]
            if nxos or "." in area:
                ipv4(area)
            elif not area.isdecimal() or str(int(area)) != area or int(area) > 4294967295:
                raise refuse("the OSPF area must be a canonical decimal or dotted area ID")
    if protocol == "eigrp" and not nxos:
        if len(addresses) != 1:
            raise refuse("classic EIGRP requires exactly one IPv4 address on the interface")
        address = addresses[0].ip
        own = f"network {address} 0.0.0.0"
        for path in config:
            if len(path) != 2 or not path[0].startswith("router eigrp ") or not path[1].startswith("network "):
                continue
            if path == (*router, own):
                continue
            words = path[1].split()
            if len(words) != 3:
                raise refuse("an existing EIGRP network selector is ambiguous")
            mask = 0xffffffff ^ int(ipv4(words[2]))
            if int(address) & mask == int(ipv4(words[1])) & mask:
                raise refuse("an existing EIGRP network selector already covers the interface")
        if sum(address == item.ip for name in snapshot.interfaces for item in interface_networks(snapshot, name)) != 1:
            raise refuse("the EIGRP network statement would select more than one interface")
