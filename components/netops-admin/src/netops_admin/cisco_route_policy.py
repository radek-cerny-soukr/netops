"""IPv4 prefix-list entries, route-map clauses and interface PBR bindings."""
from __future__ import annotations

import re

from netops_admin.cisco_routing import IP, NAME, Row, Scope, connected_interface, interface_networks, ipv4, paths, prefix, refuse, row

TABLES = ("ip-prefix-list", "route-map", "policy-route-interface")
POLICY = r"permit|deny"
PREFIX = IP + r"/[0-9]{1,2}"


def scope(platform, snapshot, table, key):
    if table == "ip-prefix-list":
        name, seq = key.split(":")
        stem = f"ip prefix-list {name} seq {seq}"
        remove = "no " + stem if platform == "nxos" else "no {line}"
        exact = Row((), re.escape(stem), re.escape(stem) + rf" ({POLICY}) ({PREFIX})",
                    stem + " {action} {prefix}", ("action", "prefix"), remove)
        implicit = ((), re.escape("ip prefix-list " + name) + r"(?= (?:permit|deny)(?: |$))")
        return Scope((exact,), (("show ip prefix-list", r"prefix-list|Prefix lists|\A\s*\Z"),),
                     extra_claims=(implicit,))
    if table == "route-map":
        name, action, seq = key.split(":")
        root = (f"route-map {name} {action} {seq}",)
        rows = (row(root, "match ip address prefix-list", "prefix-list", NAME),
                row(root, "match ip address", "access-list", NAME),
                row(root, "set ip next-hop", "next-hop", IP),
                row(root, "set local-preference", "local-preference", r"[0-9]+"))
        # Prefix-list clauses are a distinct form of match ip address.
        rows = (rows[0], Row(root, re.escape("match ip address") + r"(?! prefix-list(?: |$))",
                             rows[1].pattern, rows[1].template, rows[1].fields), *rows[2:])
        conflict = ((), re.escape(f"route-map {name} {'deny' if action == 'permit' else 'permit'} {seq}"))
        return Scope(rows, (("show route-map", r"route-map|\A\s*\Z"),), root=root,
                     drop="no " + root[0], extra_claims=(conflict,))
    return Scope((row(("interface " + key,), "ip policy route-map", "route-map", NAME),),
                 (("show ip policy", r"Interface\s+Route map|Policy routing|\A\s*\Z"),),
                 interfaces=(key,), feature="pbr" if platform == "nxos" else "")


def route_map_clauses(snapshot, name):
    return [block for block in snapshot.blocks
            if re.fullmatch(rf"route-map {re.escape(name)} (?:permit|deny) [0-9]+", block.header)]


def ipv4_acl_exists(config, name):
    return any(len(path) == 1 and path[0] in (
        f"ip access-list {name}", f"ip access-list standard {name}", f"ip access-list extended {name}",
    ) for path in config)


def affected(platform, snapshot, table, key, before, after):
    if table == "policy-route-interface":
        maps = {state["route-map"] for state in (before, after) if state}
        return {connected_interface(snapshot, ipv4(path[-1].split()[-1]))
                for path in paths(snapshot) if path[0].startswith("route-map ") and path[0].split()[1] in maps
                and len(path) == 2 and re.fullmatch(r"set ip next-hop " + IP, path[-1])}
    return set()


def validate(platform, snapshot, table, key, before, after):
    config = list(paths(snapshot))
    if table == "ip-prefix-list":
        name, sequence = key.split(":")
        if int(sequence) > 4294967294:
            raise refuse("the prefix-list sequence is out of range")
        if after is not None:
            prefix(after["prefix"])
        if any(re.search(rf"(?:^| )prefix-list(?: +\S+)* +{re.escape(name)}(?: |$)", path[-1])
               and not path[-1].startswith("ip prefix-list ") for path in config):
            raise refuse("detach the prefix-list from its consumers before editing it")
    if table == "route-map":
        name, _, seq = key.split(":")
        if int(seq) > 65535:
            raise refuse("the route-map sequence is out of range")
        if any(re.search(rf"(?:^| )route-map +{re.escape(name)}(?: |$)", path[-1])
               and not (len(path) == 1 and path[0].startswith("route-map ")) for path in config):
            raise refuse("detach the route-map from its consumers before editing it")
        if after and (name := after.get("prefix-list")) and not any(
                path[0].startswith(f"ip prefix-list {name} seq ") for path in config):
            raise refuse("create the prefix-list before its route-map")
        if after and (name := after.get("access-list")) and not ipv4_acl_exists(config, name):
            raise refuse("create the named IPv4 ACL before its route-map")
        if after and "next-hop" in after:
            connected_interface(snapshot, ipv4(after["next-hop"]))
    if table == "policy-route-interface" and after is not None:
        if not list(interface_networks(snapshot, key)):
            raise refuse("PBR requires an existing routed IPv4 interface")
        name = after["route-map"]
        clauses = route_map_clauses(snapshot, name)
        if not clauses:
            raise refuse("create the route-map before attaching it")
        for block in clauses:
            lines = [line.strip() for line in block.children]
            if not all(re.fullmatch(r"match ip address " + NAME + r"|set ip next-hop " + IP, line) for line in lines):
                raise refuse("PBR supports one IPv4 ACL and one IPv4 next hop per clause")
            permit = " permit " in block.header
            if (sum(line.startswith("match ") for line in lines) != 1
                    or sum(line.startswith("set ") for line in lines) != int(permit)):
                raise refuse("PBR needs a matching ACL and a next hop on permit clauses")
            acl = next(line.split()[-1] for line in lines if line.startswith("match "))
            if not ipv4_acl_exists(config, acl):
                raise refuse("create each named IPv4 ACL before attaching the PBR route-map")
