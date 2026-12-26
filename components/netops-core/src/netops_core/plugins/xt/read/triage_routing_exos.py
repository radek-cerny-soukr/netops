"""Switch Engine (EXOS) routing triage, and the evaluation that it shares with Fabric Engine.

The switch has no lookup of one address, so the best route is the longest matching prefix among the routes that the
switch itself marks as used. A table that was not read completely gives no route and no missing route.

Finding names are those of the other systems: `no_active_route`, `discarding_route`, `ospf_adjacency_incomplete` and
`bgp_peer_down` of Junos, `F-NEXTHOP-ARP-INCOMPLETE` and the hypothesis `H-NEXTHOP-NO-ARP` of FortiOS. Only
`interface_down` is new. The role's normalization, its table parsers and the tested builds arrive as parameters."""

import ipaddress
import re

from netops_core.read.triage_health import _utc, missing_read

from .tables_exos import EXOS_HEADINGS, EXOS_ORIGIN
from .triage_health_exos import exos_firmware

# The part of the evaluation and its catalogue query. Without `vr` the switch answers for VR-Default.
READS = {"routes": "route_table", "interfaces": "ipconfig", "arp": "arp_table", "ospf_neighbors": "ospf_neighbors",
         "bgp_summary": "bgp_summary"}
TABLE = "VR-Default"
_ROUTE = re.compile(r"([#*@]?)(\w{1,3})\s+(Default Route|\d+\.\d+\.\d+\.\d+/\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+\S+")
_ROUTE_TOTAL = re.compile(r"(?m)^Total number of routes\s*=\s*(\d+)\s*$")
_ARP_TOTAL = re.compile(r"(?m)^Dynamic Entries\s*:\s*(\d+)\s+Static Entries\s*:\s*(\d+)\s*$")
# The last line of the flag legend closes `show ipconfig`, which prints no count.
_IPCONFIG_END = re.compile(r"\(U\) Interface Up, \(v\) VRRP Enabled\.\s*\Z")
# 2WAY is the final state between two routers that are neither DR nor BDR. Fabric Engine writes ExchangeStart.
_OSPF_INCOMPLETE = frozenset({"down", "attempt", "init", "exstart", "exchangestart", "exchange", "loading"})
_INTERFACE = ("interface", "ip", "prefix_length", "admin_status", "oper_status")
_SHOWN = ("prefix", "next_hop", "interface", "protocol", "metric", "preference", "next_hop_vrf")


def _ipv4(value):
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        return None


def _network(interface):
    return ipaddress.IPv4Network(f"{interface['ip']}/{interface['prefix_length']}", strict=False)


def _egress(route, interfaces):
    """The interface of the route and whether the next hop is in a connected subnet, so that ARP can say something of it.

    The interface that the route names comes first, because a next hop can also be reached through another route. Only
    when the list does not have it, the subnet of the next hop decides (the local address for a connected route)."""
    if route["next_hop"] is None:
        near = [item for item in interfaces if item["ip"] == route["local"]]
    else:
        hop = _ipv4(route["next_hop"])
        near = [] if hop is None or route.get("next_hop_vrf") else [
            item for item in interfaces if hop in _network(item)]
    named = [item for item in interfaces if item["route_name"] == route["interface"]]
    found = [item for item in named if item in near] or named or near
    return max(found, key=lambda item: item["prefix_length"], default=None), bool(near)


def _select(routes, address):
    """The used routes of the longest prefix that covers the address, and the covering routes that are not used."""
    covering = [route for route in routes if address in ipaddress.IPv4Network(route["prefix"])]
    used = [route for route in covering if route["active"]]
    longest = max((ipaddress.IPv4Network(route["prefix"]).prefixlen for route in used), default=None)
    return ([route for route in used if ipaddress.IPv4Network(route["prefix"]).prefixlen == longest],
            [route for route in covering if not route["active"]])


def _shown(route):
    return {name: route[name] for name in _SHOWN if name in route}


def _shown_interface(interface):
    return {name: interface[name] for name in _INTERFACE}


def _is_down(interface):
    return "down" in (interface["admin_status"], interface["oper_status"])


class _Evaluation:
    def __init__(self, address, parsed, reads, sources):
        self.address, self.parsed, self.reads, self.sources = address, parsed, reads, sources
        self.findings, self.hypotheses, self.unavailable, self.egress, self.gateways = [], [], [], [], []
        self.unresolved = False  # a route in use whose outgoing interface is not known, so the path was not checked

    def basis(self, *parts):
        return [self.sources[self.reads[part]] for part in parts]

    def finding(self, rule, fact, *parts):
        item = {"rule": rule, "fact": fact, "sources": self.basis(*parts)}
        if item not in self.findings:
            self.findings.append(item)

    def unknown(self, name):
        if name not in self.unavailable:
            self.unavailable.append(name)

    def next_hop(self, route, interface, connected):
        """The ARP state of a next hop in a `connected` subnet; an absent entry is no proof of a fault."""
        hop, arp = route["next_hop"], self.parsed.get("arp")
        state = "unknown"
        if connected and arp is not None:
            state = {None: "absent", True: "complete", False: "incomplete"}[arp.get(hop)]
        gateway = {"next_hop": hop, "interface": interface and interface["interface"], "arp": state}
        if gateway in self.gateways:
            return
        self.gateways.append(gateway)
        if state == "incomplete":
            self.finding("F-NEXTHOP-ARP-INCOMPLETE", {"next_hop": hop}, "routes", "arp")
        elif state == "absent":
            self.hypotheses.append({
                "id": "H-NEXTHOP-NO-ARP", "basis": self.basis("routes", "arp"),
                "text": f"gateway {hop} is not in the ARP table: it may not have answered ARP, or the entry aged out"})

    def neighbor(self, route):
        """The OSPF or BGP neighbor with the address of the next hop; a route can also have a next hop that is none."""
        part, name = {"ospf": ("ospf_neighbors", "address"), "bgp": ("bgp_summary", "neighbor")}.get(
            route["protocol"], (None, None))
        if self.parsed.get(part) is None:
            return
        found = [row for row in self.parsed[part] if row[name] == route["next_hop"]]
        if not found:
            self.unknown("route_source_neighbor")
        for row in found:
            if part == "ospf_neighbors" and row["state"].casefold() in _OSPF_INCOMPLETE:
                self.finding("ospf_adjacency_incomplete", row, "routes", part)
            elif part == "bgp_summary" and row["state"].casefold() != "established":
                self.finding("bgp_peer_down", row, "routes", part)

    def route(self, route):
        if route["discard"]:
            self.finding("discarding_route", _shown(route), "routes")
            return
        interfaces = self.parsed.get("interfaces")
        interface, connected = (None, False) if interfaces is None else _egress(route, interfaces)
        if interface is not None:
            shown = _shown_interface(interface)
            if shown not in self.egress:
                self.egress.append(shown)
            if _is_down(interface):
                self.finding("interface_down", shown, "routes", "interfaces")
        elif interfaces is not None:
            if route["protocol"] == "isis" and _ipv4(route["next_hop"]) is None and not route.get("next_hop_vrf"):
                # Fabric Connect: the next hop is a system name and a B-VLAN has no IP interface, so no table shows it.
                self.unknown("egress_interface")
            else:
                self.unresolved = True
        if route["next_hop"] is not None:
            if interfaces is not None and not connected:
                self.unknown("next_hop_arp")
            self.next_hop(route, interface, connected)
            self.neighbor(route)

    def lost_subnet(self, best):
        """An enabled interface without link whose subnet holds the address: its connected route is not in use."""
        longest = max((ipaddress.IPv4Network(route["prefix"]).prefixlen for route in best), default=-1)
        for item in self.parsed.get("interfaces") or ():
            if (item["admin_status"] == "up" and item["oper_status"] == "down" and item["prefix_length"] > longest
                    and self.address in _network(item)):
                self.finding("interface_down", _shown_interface(item), "routes", "interfaces")

    def chain(self):
        best = unused = None
        if (routes := self.parsed.get("routes")) is not None:
            best, unused = _select(routes, self.address)
            if not best:
                self.finding("no_active_route", {"address": str(self.address)}, "routes")
            for route in best:
                self.route(route)
            self.lost_subnet(best)
        return {"routes": None if best is None else [_shown(route) for route in best],
                "inactive_routes": None if unused is None else [_shown(route) for route in unused],
                "interfaces": self.egress, "gateways": self.gateways,
                "ospf_neighbors": self.parsed.get("ospf_neighbors"), "bgp_summary": self.parsed.get("bgp_summary")}


def evaluate(address, read, clock, reads, parse, *, normalization):
    """Read the queries of `reads` and judge the path to the address; `parse(part, answer)` answers None for a table
    that is not complete. `route_name` of an interface is its name in the route table. Returns the fields of the result
    that both systems share."""
    parsed, sources, missing, refused = {}, {}, [], []
    for part, query in reads.items():
        moment = clock()
        answer = read(query)
        if not answer.get("ok"):
            (refused if part in ("ospf_neighbors", "bgp_summary") and answer.get("reason") == "unsupported"
             else missing).append(missing_read(query, answer))
            continue
        records = parse(part, answer)
        if records is None:
            missing.append({"step": query, "reason": "unparsed"})
            continue
        parsed[part] = records
        record = normalization.source_record(query, answer["text"], "ok")
        sources[query] = {"query": query, "content_sha256": record["content_sha256"], "captured_at": _utc(moment)}
    found = _Evaluation(ipaddress.IPv4Address(address), parsed, reads, sources)
    chain = found.chain()
    if found.unresolved:
        missing.append({"step": "egress_interface", "reason": "not_resolved"})
    # A switch without the protocol refuses its command. That matters only for a route that comes from the protocol,
    # so without the route table it stays open.
    protocols = {route["protocol"] for route in chain["routes"] or ()}
    for item in refused:
        if chain["routes"] is None or {"ospf_neighbors": "ospf", "bgp_summary": "bgp"}[item["step"]] in protocols:
            missing.append(item)
        else:
            found.unknown(item["step"])
    return {"checked": ["version", *(reads[part] for part in parsed)], "missing": missing, "sources": sources,
            "chain": chain, "findings": found.findings, "hypotheses": found.hypotheses,
            "unavailable": found.unavailable,
            "verdict": "incomplete" if missing else "fault_found" if found.findings else "no_fault_in_checked_data"}


def unidentified(platform, table, address, item):
    """The result when the identity of the switch was not read; nothing else was evaluated."""
    return {"ok": False, "platform": platform, "address": address, "table": table, "identity": None, "checked": [],
            "missing": [item], "sources": {}, "chain": None, "findings": [], "hypotheses": [], "unavailable": [],
            "verdict": "incomplete"}


def _routes(text, tables):
    def row(value):
        found = _ROUTE.fullmatch(value)
        if not found:
            return None
        mark, origin, prefix, gateway, metric, flags, interface = found.groups()
        protocol = EXOS_ORIGIN.get(origin, origin)
        connected = protocol == "connected"
        # The gateway of a direct route is the address of the switch itself. `@` marks a multicast route only.
        return {"prefix": "0.0.0.0/0" if prefix == "Default Route" else str(
                    ipaddress.IPv4Network(prefix, strict=False)),
                "next_hop": None if connected else gateway, "local": gateway if connected else None,
                "interface": interface, "protocol": protocol, "metric": int(metric), "active": mark in ("#", "*"),
                "discard": origin == "b" or "B" in flags}

    rows, unknown = tables.lines(text, row, EXOS_HEADINGS["route"])
    totals = _ROUTE_TOTAL.findall(text)
    return None if unknown or len(totals) != 1 or int(totals[0]) != len(rows) else rows


def _parse(part, text, tables, rc=0):
    if part == "routes":
        return _routes(text, tables)
    if part == "ospf_neighbors" and rc == 250 and not text.strip():
        return []  # the recorded answer of a switch without a neighbor; no other blank reply is an empty table
    table = {"interfaces": "ip_interface", "arp": "neighbor_l3", "ospf_neighbors": "ospf_neighbor",
             "bgp_summary": "bgp_peer"}[part]
    result = tables.parse("exos", table, READS[part], text, status="ok")
    records = result["records"]
    if result["coverage"]["unparsed_lines"]:
        return None
    if part == "interfaces":
        return [{**_shown_interface(row), "route_name": row["interface"]}
                for row in records] if _IPCONFIG_END.search(text) else None
    if part == "arp":
        resolved = sum(row["mac"] is not None for row in records)
        totals = _ARP_TOTAL.findall(text)
        if len(totals) != 1 or sum(map(int, totals[0])) != resolved:
            return None
        return {row["ip"]: row["mac"] is not None for row in records if row["vrf"] == TABLE}
    return records


def run(address, read, clock, *, normalization, tables, builds):
    version = read("version")
    if not version.get("ok"):
        return unidentified("exos", TABLE, address, missing_read("version", version))
    try:
        identity = normalization.parse_identity("exos", version["text"])
    except normalization.IdentityError:
        return unidentified("exos", TABLE, address, {"step": "version", "reason": "unparsed"})
    result = evaluate(address, read, clock, READS, lambda part, answer: _parse(part, answer["text"], tables, answer["rc"]),
                      normalization=normalization)
    return {"ok": True, "platform": "exos", "address": address, "table": TABLE, "identity": identity,
            **exos_firmware(identity, version["text"], "triage_routing", builds), **result}
