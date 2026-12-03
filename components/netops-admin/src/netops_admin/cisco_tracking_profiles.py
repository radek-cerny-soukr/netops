"""IPv4 first-hop redundancy and object tracking profiles."""
from __future__ import annotations

import re

from netops_admin.cisco_routing import (
    INTERFACE, IP, NUMBER, Row, Scope, connected_interface, flag, interface_networks, ipv4, paths, prefix, refuse, row,
)

TABLES = ("hsrp", "vrrp", "interface-track", "ip-sla", "ip-sla-track", "tracked-static-route")
TRACKS = ("interface-track", "ip-sla-track")


def ios_vrrp(platform, table):
    return platform in ("ios", "iosxe") and table == "vrrp"


def vrrp_effective_state(state):
    # IOS/XE running-config omits the enabled default (see routing fixture provenance).
    return {"preempt": "enabled", **state} if state is not None else None


class IosVrrpPreempt(Row):
    def __init__(self, context, stem):
        command = stem + "preempt"
        pattern = r"(no )?" + re.escape(command)
        super().__init__(context, pattern, pattern, command, ("preempt",),
                         "default " + command, replaces=True)

    def read(self, line):
        value = super().read(line)["preempt"]
        return {"preempt": "disabled" if value else "enabled"}

    def line(self, state):
        return {"enabled": self.template, "disabled": "no " + self.template}.get(state.get("preempt"))

    def shown_line(self, command):
        return None if command == self.template else command


def scope(platform, snapshot, table, key):
    nxos = platform == "nxos"
    if table in ("hsrp", "vrrp"):
        interface, group = key.split(":")
        port = ("interface " + interface,)
        command = f"{'standby' if table == 'hsrp' and not nxos else table} {group}"
        root = (*port, command) if nxos else ()
        context = root or port
        stem = "" if nxos else command + " "
        address = stem + ("address" if nxos and table == "vrrp" else "ip")
        tracked = stem + "track"
        track = Row(context, re.escape(tracked), re.escape(tracked) + rf" ({NUMBER}) decrement ({NUMBER})",
                    tracked + " {track} decrement {decrement}", ("track", "decrement"),
                    "no " + tracked + " {track}")
        preempt = (IosVrrpPreempt(context, stem) if ios_vrrp(platform, table)
                   else flag(context, stem + "preempt", "preempt"))
        rows = (row(context, address, "virtual-ip", IP),
                row(context, stem + "priority", "priority", NUMBER, remove="no " + stem + "priority"),
                preempt, track)
        if nxos and table == "vrrp":
            rows += (flag(context, "no shutdown", "activate", remove="shutdown"),)
        excluded = re.escape(command) + r"(?! (?:ip|priority|preempt|track)(?: |$))"
        query = {"hsrp": ("show hsrp detail", "show standby"), "vrrp": ("show vrrp detail", "show vrrp")}[table]
        reads = ((query[0 if nxos else 1], r"\b(?:HSRP|VRRP|Group|Virtual IP)\b|\A\s*\Z"),)
        claimed = re.escape(command) + r"(?= )" if nxos else excluded
        return Scope(rows, reads, root=root, drop="no " + command,
                     extra_claims=((port, claimed),), interfaces=(interface,), feature=table if nxos else "")
    if table in TRACKS:
        stem = "track " + key
        binding = (row((), stem + " interface", "interface", INTERFACE, suffix=" line-protocol", remove="no " + stem)
                   if table == "interface-track"
                   else row((), stem + " ip sla", "sla", NUMBER, suffix=" reachability", remove="no " + stem))
        other = r"(?! interface(?: |$))" if table == "interface-track" else r"(?! ip sla(?: |$))"
        return Scope((binding,), (("show track", r"^\s*Track\s+\d+|\A\s*\Z"),),
                     extra_claims=(((), re.escape(stem) + other),))
    if table == "ip-sla":
        root = ("ip sla " + key,)
        schedule = f"ip sla schedule {key}"
        return Scope((row(root, "icmp-echo", "destination", IP),
                      row(root, "frequency", "frequency", NUMBER),
                      flag((), schedule + " life forever start-time now", "schedule", remove="no " + schedule)),
                     (("show ip sla statistics", r"IP SLA|Entry Number|^IPSLAs Latest Operation Statistics[ \t]*\r?$"),),
                     root=root, drop="no " + root[0])
    subnet, peer = key.split(":")
    net = prefix(subnet)
    stem = f"ip route {net.network_address} {net.netmask} {peer}"
    route = Row((), re.escape(stem), re.escape(stem) + rf" ({NUMBER}) track ({NUMBER})",
                stem + " {distance} track {track}", ("distance", "track"))
    return Scope((route,), (("show ip static route", r"Static local RIB|Codes:"),))


def affected(platform, snapshot, table, key, before, after):
    states = [state for state in (before, after) if state]
    if table == "interface-track":
        return {state["interface"] for state in states}
    if table == "ip-sla":
        return {connected_interface(snapshot, ipv4(state["destination"])) for state in states}
    if table in ("hsrp", "vrrp", "tracked-static-route", "ip-sla-track"):
        config = list(paths(snapshot))
        result = ({connected_interface(snapshot, ipv4(key.split(":")[1]))}
                  if table == "tracked-static-route" else set())
        for state in states:
            if "track" in state:
                result.add(_track_interface(snapshot, config, state["track"]))
            if table == "ip-sla-track":
                result.add(_sla_interface(snapshot, config, state["sla"]))
        return result
    return set()


def _track_interface(snapshot, config, identity):
    rows = [path[0] for path in config if len(path) == 1 and path[0].startswith(f"track {identity} ")]
    if len(rows) == 1:
        if found := re.fullmatch(rf"track {identity} interface ({INTERFACE}) line-protocol", rows[0]):
            return found[1]
        if found := re.fullmatch(rf"track {identity} ip sla ({NUMBER}) reachability", rows[0]):
            return _sla_interface(snapshot, config, found[1])
    raise refuse("the route or gateway requires one supported tracking object")


def _sla_interface(snapshot, config, identity):
    addresses = [path[1].split()[1] for path in config if len(path) == 2 and path[0] == f"ip sla {identity}"
                 and re.fullmatch(r"icmp-echo " + IP, path[1])]
    if len(addresses) != 1:
        raise refuse("the tracking object requires one supported IP SLA destination")
    return connected_interface(snapshot, ipv4(addresses[0]))


def validate(platform, snapshot, table, key, before, after):
    config = list(paths(snapshot))
    if table in ("hsrp", "vrrp"):
        interface, group = key.split(":")
        if not 1 <= int(group) <= 255:
            raise refuse("the group is outside the IPv4 HSRP v1 / VRRPv2 range")
        if after is not None:
            address = ipv4(after["virtual-ip"])
            if not any(item.network.prefixlen < 31 and address in item.network
                       and address not in (item.network.network_address, item.network.broadcast_address, item.ip)
                       for item in interface_networks(snapshot, interface)):
                raise refuse("use a distinct unicast virtual address within the interface subnet")
            if table == "vrrp" and platform == "nxos" and after.get("activate") != "enabled":
                raise refuse("set activate=enabled for an NX-OS VRRP group")
            if "track" in after and not _exists(config, "track", after["track"]):
                raise refuse("configure the tracking object before attaching it")
        return
    if table in (*TRACKS, "ip-sla"):
        if int(key) > (500 if platform == "nxos" else 1000):
            raise refuse("the tracking or probe identifier is outside this profile's range")
    if table in TRACKS and before is not None:
        if any(len(path) > 1 and path[0].startswith(f"track {key} ") for path in config):
            raise refuse("the tracking object contains unmanaged subcommands")
        if any(re.search(rf"(?:^| )track {key}(?: |$)", path[-1])
               and not (len(path) == 1 and path[0].startswith(f"track {key} ")) for path in config):
            raise refuse("detach the tracking object from its consumers first")
    if table == "ip-sla" and before is not None and any(
            re.match(rf"track \d+ ip sla {key}(?: |$)", path[0]) for path in config):
        raise refuse("detach the tracking object before removing its IP SLA probe")
    if table == "ip-sla-track" and after and not _exists(config, "ip sla", after["sla"]):
        raise refuse("create the IP SLA probe before its tracking object")
    if table == "tracked-static-route":
        if prefix(key.split(":")[0]).prefixlen == 0:
            raise refuse("the tracked route cannot be the default route in this profile")
        if after and not _exists(config, "track", after["track"]):
            raise refuse("create the tracking object before using it on a route")


def _exists(config, stem, identity):
    return any(len(path) == 1 and re.match(rf"{stem} {identity}(?: |$)", path[0]) for path in config)
