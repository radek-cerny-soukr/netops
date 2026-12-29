"""IPv4 unicast BGP advertisements, direct eBGP peers and inbound soft refresh."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from netops_core.domain import Role
from netops_core.host import current_host

from .cisco_route_policy import route_map_clauses
from .cisco_routing import (
    IP, NAME, NUMBER, Row, Scope, connected_interface, flag, ipv4, paths, prefix, refuse, row,
)

TABLES = ("bgp-neighbor", "bgp-network")
REFRESH = "bgp-neighbor-refresh"


def ios_network_conflicts(router, family, net):
    address = net.network_address
    unmasked = re.escape(f"network {address}") + r"(?! mask(?:\s|$))"
    first_octet = address.packed[0]
    # A maskless statement on a classful boundary identifies that classful prefix.
    # Without a classful boundary, preserve any ambiguous statement at this address.
    if first_octet < 224:
        length = 8 if first_octet < 128 else 16 if first_octet < 192 else 24
        natural = ipaddress.IPv4Network((address, length), strict=False)
        if address == natural.network_address and net != natural:
            unmasked = None
    contexts = (family,) if family == router else (family, router)
    conflicts = [(context, unmasked) for context in contexts] if unmasked is not None else []
    if family != router:
        conflicts.append((router, re.escape(f"network {address} mask {net.netmask}")))
    return tuple(conflicts)


def contexts(platform, snapshot, local):
    router = ("router bgp " + local,)
    heads = {path for path in paths(snapshot) if path[:-1] == router}
    family = ("address-family ipv4 unicast",) if platform == "nxos" else next(
        ((name,) for name in ("address-family ipv4", "address-family ipv4 unicast")
         if (*router, name) in heads), ())
    return router, (*router, *family)


def scope(platform, snapshot, table, key):
    local, target = key.split(":", 1)
    router, family = contexts(platform, snapshot, local)
    nxos = platform == "nxos"
    reads = (("show bgp ipv4 unicast summary" if nxos else "show ip bgp summary",
              r"BGP router identifier|BGP summary information|Neighbor\s+V\s+AS"),)
    feature = "bgp" if nxos else ""
    if table == "bgp-network":
        net = prefix(target)
        command = f"network {net}" if nxos else f"network {net.network_address} mask {net.netmask}"
        advertised = flag(family, command, "advertise")
        extra = () if nxos else ios_network_conflicts(router, family, net)
        return Scope((advertised,), reads, extra_claims=extra, feature=feature)
    peer = "neighbor " + target
    root = (*router, peer) if nxos else ()
    policy_context = (*root, "address-family ipv4 unicast") if nxos else family
    stem = "" if nxos else peer + " "
    remote = row(root or router, stem + "remote-as", "remote-as", NUMBER,
                 remove="no " + (peer if not nxos else "remote-as"))
    policies = tuple(Row(policy_context, re.escape(stem + "route-map") + rf"(?= \S+ {side}(?: |$))",
                         re.escape(stem + "route-map ") + f"({NAME}) {side}",
                         stem + "route-map {route-map-" + side + "} " + side,
                         ("route-map-" + side,), replaces=True) for side in ("in", "out"))
    if nxos:
        activation = flag(root, "address-family ipv4 unicast", "activate")
        inline = (router, re.escape(peer) + r"(?= )")
        return Scope((remote, activation, *policies), reads, root=root, drop="no " + peer,
                     feature=feature, extra_claims=(inline,))
    if family != router:
        activation = (flag(family, peer + " activate", "activate"),)
    else:
        activation = ()
    unknown = re.escape(peer) + r"(?! remote-as(?: |$)| route-map \S+ (?:in|out)(?: |$)| activate(?: |$))"
    conflicts = [(router, unknown), (family, unknown)]
    if family != router:
        conflicts.extend(((router, re.escape(peer + " route-map")), (router, re.escape(peer + " activate"))))
    for path in paths(snapshot):
        if (len(path) == 2 and path[0] == router[0] and path[1].startswith("address-family ")
                and path != family):
            conflicts.append((path, re.escape(peer)))
    return Scope((remote, *activation, *policies), reads,
                 extra_claims=tuple(conflicts))


def affected(platform, snapshot, table, key, before, after):
    if table == "bgp-network":
        return set()
    _, address = key.split(":", 1)
    return {connected_interface(snapshot, ipv4(address))}


def validate(platform, snapshot, table, key, before, after):
    local, target = key.split(":", 1)
    router, family = contexts(platform, snapshot, local)
    config = list(paths(snapshot))
    if not 1 <= int(local) <= 4294967294 or router not in config:
        raise refuse("configure the local BGP AS before managing its IPv4 unicast objects")
    if len(family) > 1 and family not in config:
        raise refuse("configure the default IPv4 unicast address family first")
    if family == router and (*router, "no bgp default ipv4-unicast") in config:
        raise refuse("IPv4 unicast is disabled and no explicit address family exists")
    if table == "bgp-network":
        network = prefix(target)
        if network.prefixlen == 0:
            raise refuse("the default route cannot be advertised by this profile")
        return
    peer = ipv4(target)
    if peer.is_multicast or peer.is_loopback or peer.is_unspecified:
        raise refuse("use a directly connected unicast BGP peer")
    if after is None:
        return
    if not 1 <= int(after["remote-as"]) <= 4294967294 or after["remote-as"] == local:
        raise refuse("use a different valid remote AS for eBGP")
    if before and before["remote-as"] != after["remote-as"]:
        raise refuse("changing the AS of an existing peer requires a separate approved delete and create")
    if ("activate" in after) != (family != router):
        raise refuse("set activate=enabled for an explicit IPv4 unicast address family")
    maps = [after[field] for field in ("route-map-in", "route-map-out") if field in after]
    for name in maps:
        clauses = route_map_clauses(snapshot, name)
        if not clauses:
            raise refuse("create each route-map before using it on a BGP peer")
        for clause in clauses:
            for line in clause.children:
                if line.strip().startswith("match ip address prefix-list "):
                    lists = line.split()[4:]
                    if not all(any(path[0].startswith(f"ip prefix-list {item} seq ") for path in config)
                               for item in lists):
                        raise refuse("create each route-map prefix-list before attaching the BGP policy")


@dataclass(frozen=True)
class RefreshTarget:
    key: str
    write: str
    read: str


def refresh_target(platform, key, changes):
    peer = str(ipv4(key))
    if key != peer or changes != {"mode": "soft-in"}:
        raise refuse("use one canonical IPv4 peer and mode soft-in")
    if platform == "nxos":
        return RefreshTarget(peer, f"clear bgp ipv4 unicast {peer} soft in",
                             f"show bgp ipv4 unicast neighbors {peer}")
    return RefreshTarget(peer, f"clear ip bgp {peer} soft in", f"show ip bgp neighbors {peer}")


def refresh_before(platform, snapshot, target, impact, protected):
    if impact != target.key:
        raise refuse("soft refresh requires endpoint_impact naming the peer", "endpoint_impact_required")
    if target.key in set(protected.get(REFRESH, ())) | set(protected.get("bgp-neighbor", ())):
        raise refuse("the BGP peer is protected", "port_protected")
    config = list(paths(snapshot))
    peer = "neighbor " + target.key
    candidates = []
    for path in config:
        if len(path) != 1 or not re.fullmatch(r"router bgp " + NUMBER, path[0]):
            continue
        local = path[0].split()[-1]
        router, family = contexts(platform, snapshot, local)
        if platform == "nxos":
            if (*router, peer, "address-family ipv4 unicast") in config:
                candidates.append(local)
        elif (*family, peer + " activate") in config or (family == router
                and (*router, "no bgp default ipv4-unicast") not in config
                and any(p[:-1] == router and p[-1].startswith(peer + " remote-as ") for p in config)):
            candidates.append(local)
    if len(candidates) != 1 or f"{candidates[0]}:{target.key}" in protected.get("bgp-neighbor", ()):
        raise refuse("the peer must be configured and unprotected in exactly one default IPv4 unicast scope")
    return connected_interface(snapshot, ipv4(target.key))


def refresh_read(access, target):
    from .cisco_routing import READ_ERROR
    try:
        status, text = access.check_query_status(target.read)
    except current_host(Role.ADMIN).access.AccessError as exc:
        code = ("cisco_routing_read_timeout" if re.search(r"timeout|timed out|within", str(exc), re.I)
                else "clear_readback_unreadable")
        raise refuse("the selected BGP peer could not be read", code) from None
    if status != 0 or READ_ERROR.search(text):
        raise refuse("the selected BGP peer could not be read", "clear_readback_unreadable")
    peers = re.findall(r"^\s*BGP neighbor is ([0-9.]+),\s+remote AS (\d+)", text, re.M | re.I)
    states = re.findall(r"^\s*BGP state\s*=\s*(\w+)", text, re.M | re.I)
    sessions = re.findall(r"^\s*Connections established\s+(\d+)[,;]\s*dropped\s+(\d+)", text, re.M | re.I)
    sent = re.findall(r"^\s*Route Refresh:\s*(\d+)\s+\d+\s*$", text, re.M | re.I)
    sent += re.findall(r"^\s*Route refresh request:\s*received \d+,\s*sent (\d+)\s*$", text, re.M | re.I)
    if (len(peers) != 1 or peers[0][0] != target.key or len(states) != 1
            or len(sessions) != 1 or len(sent) != 1):
        raise refuse("the peer output lacks a unique session and refresh counter", "clear_readback_unreadable")
    return {"peer": target.key, "remote-as": peers[0][1], "state": states[0].casefold(),
            "established": int(sessions[0][0]), "dropped": int(sessions[0][1]), "refresh-sent": int(sent[0]),
            "refresh-capable": bool(re.search(r"^\s*Route refresh(?: capability \(new\))?:\s*advertised (?:and )?received\b", text, re.M | re.I)),
            "queues-empty": all(re.search(pattern, text, re.M | re.I) for pattern in (
                r"^\s*(?:InQ depth is 0\s*$|Received \d+ messages, \d+ notifications, 0(?:\(0\))? bytes in queue)",
                r"^\s*(?:OutQ depth is 0\s*$|Sent \d+ messages, \d+ notifications, 0(?:\(0\))? bytes in queue)"))}


def config_digest(platform, text):
    from . import ios
    from ..adapter import nxos_clear

    return nxos_clear.config_digest(text) if platform == "nxos" else ios.clear_snapshot_digest(text)
