"""FortiOS routing rules behind the Helper triage and reads: route lookup, policy routes, ARP table, the routing
information base and the BGP neighbor detail.

The runner is in `triage_routing`, the identity in `_vpn_health`. The role keeps its public names as calls of this module
and turns `api.Unparsed` into its own."""

import ipaddress
import re

from netops_core.api import Unparsed
from netops_core.read.triage_health import _lines

from ._vpn_health import identity  # noqa: F401  (the role finds all the routing rules in one module)

STEPS = ("system_status", "route_lookup", "policy_routes_ipv4", "sdwan_health", "arp_table")
PLANNED_READS = len(STEPS)
NOT_SIMULATED = (
    "policy route and SD-WAN rule match on source, ports, protocol and ingress interface",
    "SD-WAN member selection inside a matching rule",
    "firewall policy, NAT and session state",
    "recursive next-hop resolution",
)
_INTERFACE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"


def vdom_mode(text):
    found = re.search(r"^Virtual domain configuration: *(\S+) *$", text, re.MULTILINE)
    return found.group(1) if found else None


_VRF = r"(?:\d+|default\(\d+\))"


def _route_entry(body):
    if len(body) < 2:
        raise Unparsed()
    prefix = re.fullmatch(r"Routing entry for (" + _IPV4 + r"/\d{1,2})", body[0])
    known = re.fullmatch(r'Known via "([^"]+)", distance (\d+), metric (\d+)(, best)?(?:, .*)?', body[1])
    if not prefix or not known:
        raise Unparsed()
    route = {"prefix": str(ipaddress.IPv4Network(prefix.group(1))), "protocol": known.group(1),
             "distance": int(known.group(2)), "metric": int(known.group(3)), "best": bool(known.group(4)),
             "next_hops": []}
    for line in body[2:]:
        if re.fullmatch(r"Last update \S+ ago", line):
            continue
        hop = re.fullmatch(r"(\* )?(?:vrf " + _VRF + r" )?(?:is )?directly connected, ([^\s,]+)(?:, .*)?", line)
        if hop:
            route["next_hops"].append({"fib": bool(hop.group(1)), "gateway": None, "interface": hop.group(2),
                                       "recursive": []})
            continue
        hop = (re.fullmatch(r"(\* )?vrf " + _VRF + r" (" + _IPV4 + r")(.*)", line)
               or re.fullmatch(r"(\* )(" + _IPV4 + r")(.*)", line))
        if hop:
            rest = hop.group(3)
            via = re.search(r"(?:^|,) ?via ([^\s,]+)", rest)
            route["next_hops"].append({"fib": bool(hop.group(1)), "gateway": hop.group(2),
                                       "interface": via.group(1) if via else None,
                                       "recursive": re.findall(r"\(recursive via (\S+)", rest)})
            continue
        more = re.fullmatch(r"\(recursive via (\S+)[^()]*\)(?:, .*)?", line)
        if more and route["next_hops"]:
            route["next_hops"][-1]["recursive"].append(more.group(1))
            continue
        raise Unparsed()
    if not route["next_hops"]:
        raise Unparsed()
    for item in route["next_hops"]:
        if item["gateway"] is not None:
            ipaddress.IPv4Address(item["gateway"])
    return route


def route_lookup(text):
    lines = [line for line in _lines(text) if line.strip()]
    body = [line.strip() for line in lines if not re.fullmatch(r"Routing table for VRF=" + _VRF, line.strip())]
    if body == ["% Network not in table"]:
        return None
    if len(body) < 3 or not body[0].startswith("Routing entry for "):
        raise Unparsed()
    blocks = []
    for line in body:
        if line.startswith("Routing entry for "):
            blocks.append([])
        blocks[-1].append(line)
    routes = [_route_entry(block) for block in blocks]
    if len(routes) == 1:
        return routes[0]
    # FortiOS 8.0.2 lists every route of the matching prefix (e.g. a non-best BGP route beside the connected one)
    best = [route for route in routes if route["best"]]
    if len(best) != 1:
        raise Unparsed()
    return best[0]


def _covers(value, address):
    try:
        if "/" in value:
            base, mask = value.split("/", 1)
            mask_int = int(ipaddress.IPv4Address(mask))
            return int(address) & mask_int == int(ipaddress.IPv4Address(base)) & mask_int
        if "-" in value:
            low, high = value.split("-", 1)
            return ipaddress.IPv4Address(low) <= address <= ipaddress.IPv4Address(high)
        return ipaddress.IPv4Address(value) == address
    except ValueError:
        raise Unparsed() from None


def _policy_route_tuple_criterion(line, header):
    if header:
        # dscp_tag is an egress rewrite. tos_mask controls matching on packet TOS/DSCP.
        if any(int(mask, 16) != 0 for mask in re.findall(r"\btos_mask=(0x[0-9a-f]+)\b", line, re.I)):
            return True
        return bool(re.search(r"\b(?:app(?:[-_]\w+)?|(?:src[-_])?mac|users?|user[-_]groups?|groups?|"
                              r"identity|isdb(?:[-_]app)?|dscp[-_]match)=(?!0(?:x0+)?\b)\S+", line, re.I))
    source = re.fullmatch(r"source(?: wildcard)?\(\d+\):(.*)", line)
    if source:
        return any(not re.fullmatch(rf"{_IPV4}(?:[-/]{_IPV4})?", value) for value in source[1].split())
    return not re.match(r"(?:path\(\d+\):|destination(?: wildcard)?\(\d+\):|hit_count=)", line)


def policy_routes(text, address, *, include_tuple_criteria=False):
    target = ipaddress.IPv4Address(address)
    entries = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        if re.fullmatch(r"list route policy info\(vf=[^()\s]+\):", stripped):
            if entries:
                raise Unparsed()
            continue
        head = re.match(r"id=(\d+)\b", stripped)
        if head:
            service = re.search(r"\bvwl_service=\d+\(([^()]*)\)", stripped)
            gateway = re.search(r"\bgwy=(" + _IPV4 + r")\b", stripped)
            entries.append({"id": int(head.group(1)), "service": service.group(1) if service else None,
                            "oif": [name or number for number, name in
                                    re.findall(r"\boif=(\d+)(?:\(([^()]*)\))?", stripped)],
                            "gateway": gateway.group(1) if gateway else None,
                            "destination": None, "evaluable": True, "tuple_criterion": False})
        elif not entries:
            raise Unparsed()
        entry = entries[-1]
        if include_tuple_criteria and _policy_route_tuple_criterion(stripped, bool(head)):
            entry["tuple_criterion"] = True
        if not head and re.match(r"path\(\d+\):", stripped):
            entry["oif"] += [name or number for number, name in
                             re.findall(r"\boif=(\d+)(?:\(([^()]*)\))?", stripped)]
            gateway = re.search(r"\bgwy=(" + _IPV4 + r")\b", stripped)
            if gateway and entry["gateway"] is None:
                entry["gateway"] = gateway.group(1)
        if any(value != "0" for value in re.findall(r"negate(?:=(\S+))?", stripped)):
            entry["evaluable"] = False
        if stripped.startswith("internet service"):
            entry["evaluable"] = False
        dest = re.fullmatch(r"destination(?: wildcard)?\((\d+)\):(.*)", stripped)
        if stripped.startswith("destination") and not dest:
            raise Unparsed()
        if dest:
            values = dest.group(2).split()
            if len(values) != int(dest.group(1)) or entry["destination"] is not None:
                raise Unparsed()
            entry["destination"] = any(_covers(value, target) for value in values)
    total = len(entries)
    covering = []
    unevaluated = []
    tuple_unevaluated = []
    for entry in entries:
        if not entry["evaluable"] or entry["destination"] is None:
            unevaluated.append(entry["id"])
            tuple_unevaluated.append(entry["id"])
        elif entry["destination"]:
            covering.append({key: entry[key] for key in ("id", "service", "oif", "gateway")})
            if entry["tuple_criterion"]:
                tuple_unevaluated.append(entry["id"])
    result = {"entries": total, "covering": covering, "unevaluated": unevaluated}
    if include_tuple_criteria:
        result["tuple_unevaluated"] = tuple_unevaluated
    return result


_MAC = r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}"


def arp_table(text):
    rows = []
    header = 0
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        if re.fullmatch(r"Address\s+Age\(min\)\s+Hardware Addr\s+Interface", stripped):
            header += 1
            continue
        row = re.fullmatch(r"(" + _IPV4 + r")\s+(\S+)\s+(" + _MAC + r")\s+(\S+)", stripped)
        if not row or not header:
            raise Unparsed()
        ipaddress.IPv4Address(row.group(1))
        rows.append({"address": row.group(1), "interface": row.group(4),
                     "complete": row.group(3).replace(":", "").strip("0") != ""})
    if header != 1:
        raise Unparsed()
    return rows


def run(read, clock, address, alias, *, plugin_host):
    """The FortiOS routing triage of the plugin over this module's parsers (`RoutingServices` of the host)."""
    return plugin_host.triage_call("triage_routing", dict(read=read, clock=clock, address=address, alias=alias))


# --- the routing information base and the BGP neighbor detail
ROUTE_DATABASE_QUERIES = frozenset({"routing_table_database", "ipv6_routing_table_database"})
BGP_NEIGHBOR_QUERIES = frozenset({"bgp_neighbor_detail", "ipv6_bgp_neighbor_detail"})
_RIB_CODES = {"K": "kernel", "C": "connected", "S": "static", "R": "rip", "O": "ospf", "B": "bgp", "i": "isis",
              "V": "bgp", "E": "bgp", "L": "leaked", "D": "leaked"}
_RIB_LEGEND_ITEM = re.compile(r"(?:[A-Za-z][A-Za-z0-9]*|\*|>) - [A-Za-z][A-Za-z0-9 /-]*")
_RIB_HEAD = re.compile(r"(?P<code>[KCSROBiVELD])(?: (?P<sub>IA|N1|N2|E1|E2|L1|L2|ia))?\s+(?P<flags>[*>p]{1,3})?\s*"
                       r"(?P<prefix>[0-9A-Fa-f:.]+/\d{1,3})\s+(?P<rest>.+)")
_RIB_NEXT = re.compile(r"(?P<flags>[*>p]{1,3})?\s*(?P<rest>(?:\[|is directly|via ).+)")
_RIB_REST = (
    # Measured on 60F 7.6.8 and 80F 8.0.2 (IPv4 and IPv6 database output).
    re.compile(r"is directly connected, (?P<interface>[^,\s]+)(?:, \S+)?"),
    re.compile(r"(?:\[(?P<distance>\d+)/(?P<metric>\d+)\] )?via (?P<gateway>[0-9A-Fa-f:.]+), (?P<interface>[^,\s]+)"
               r"(?:, \S+)?(?:, \[\d+/\d+\])?"),
    re.compile(r"\[(?P<distance>\d+)/(?P<metric>\d+)\] via (?P<interface>[^,\s]+) tunnel (?P<gateway>[0-9.]+)"
               r"(?:, \S+)?(?:, \[\d+/\d+\])?"),
    re.compile(r"\[(?P<distance>\d+)/(?P<metric>\d+)\] via (?P<gateway>[0-9.]+) +\(recursive via (?P<interface>[^,\s()]+)"
               r"(?: tunnel [0-9.]+)?\)(?:, \S+)?(?:, \[\d+/\d+\])?"),
    re.compile(r"\[(?P<distance>\d+)/(?P<metric>\d+)\] via (?P<gateway>[0-9A-Fa-f:.]+)"
               r" +\(recursive via (?P<resolved>[0-9A-Fa-f:.]+), (?P<interface>[^,\s()]+)\)"
               r"(?:, [^,\s]+)?(?:, \[\d+/\d+\])?"),
)
_RIB_INACTIVE = re.compile(r" inactive(?=,|$)")


def _rib_entry(prefix, protocol, flags, rest):
    path, markers = _RIB_INACTIVE.subn("", rest)
    for pattern in _RIB_REST:
        found = pattern.fullmatch(path)
        if found:
            parts = found.groupdict()
            gateway = parts.get("gateway")
            if gateway is not None:
                gateway = str(ipaddress.ip_address(gateway))
                if gateway == "::":
                    gateway = None
            if parts.get("resolved"):
                ipaddress.ip_address(parts["resolved"])
            distance = parts.get("distance")
            return {"prefix": prefix, "protocol": protocol, "selected": ">" in flags and not markers, "fib": "*" in flags,
                    "stale": "p" in flags, "distance": int(distance) if distance is not None else None,
                    "metric": int(parts["metric"]) if parts.get("metric") is not None else None,
                    "gateway": gateway, "interface": parts["interface"], "via": rest}
    raise ValueError("unrecognized route entry")


def route_database(text, start, end):
    """Parse `get router info[6] routing-table database` (60F 7.6.8 and 80F 8.0.2 measured).

    Every next hop has `selected` (a `>` without an explicit `inactive` marker), `fib` (`*`) and `stale` (`p`).
    `inactive` lists unselected entries alongside the selected paths of that prefix. An unselected entry may
    still be in the FIB. Only entries whose line starts inside [start, end) of the UTF-8
    output are returned (the ssh_read page); counts and `inactive` cover the whole output. A line of another shape
    makes the state incomplete.
    """
    entries, page, unreadable, position, current, vrf = [], [], 0, 0, None, "default"
    for raw in text.splitlines(keepends=True):
        line_start, position = position, position + len(raw.encode("utf-8"))
        line = raw.rstrip("\r\n")
        value = line.strip()
        heading = re.fullmatch(r"Routing table for VRF=(\S+)", value)
        if heading:
            name = heading.group(1).split("(")[0]
            vrf = "default" if name in ("0", "default") else name
            current = None
            continue
        legend = value.removeprefix("Codes: ")
        items = [item.strip() for item in legend.split(",") if item.strip()]  # an IPv6 legend line ends with ","
        if not value or value in ("IPv6 Routing Table", "Timers: Uptime") or items and all(
                _RIB_LEGEND_ITEM.fullmatch(item) for item in items):
            continue
        head = _RIB_HEAD.fullmatch(value)
        follow = _RIB_NEXT.fullmatch(value) if head is None and line[:1].isspace() and current else None
        try:
            if head:
                # The printed prefix in canonical form; host bits are kept as printed, never merged into another route.
                prefix = str(ipaddress.ip_interface(head.group("prefix")))
                protocol = _RIB_CODES[head.group("code")]
                entry = _rib_entry(prefix, protocol, head.group("flags") or "", head.group("rest"))
                current = (prefix, protocol)
            elif follow:
                entry = _rib_entry(current[0], current[1], follow.group("flags") or "", follow.group("rest"))
            else:
                raise ValueError("unrecognized line")
        except ValueError:
            unreadable += 1
            current = None
            continue
        entry["vrf"] = vrf
        entries.append(entry)
        if start <= line_start < end:
            page.append(entry)
    inactive = []
    for entry in entries:
        if not entry["selected"]:
            winners = [{key: other[key] for key in ("protocol", "distance", "gateway", "interface")}
                       for other in entries if other["selected"] and other["prefix"] == entry["prefix"]
                       and other["vrf"] == entry["vrf"]]
            inactive.append({**{key: entry[key] for key in ("prefix", "protocol", "distance", "gateway", "interface",
                                                            "fib", "vrf")}, "selected_instead": winners})
    state = "incomplete" if unreadable else "ok" if entries else "empty"
    return {"state": state, "total_entries": len(entries), "selected": sum(e["selected"] for e in entries),
            "fib": sum(e["fib"] for e in entries), "not_selected": len(inactive), "unreadable_lines": unreadable,
            "inactive": inactive, "entries": page,
            "note": "selected_instead lists selected paths for the same prefix and VRF. The FIB flag is independent "
                    "of RIB selection, and the database does not identify the reason for every unselected path."}


_BGP_HEAD = re.compile(r"BGP neighbor is (?P<neighbor>[0-9A-Fa-f:.]+), remote AS (?P<remote_as>\d+(?:\.\d+)?), "
                       r"local AS (?P<local_as>\d+(?:\.\d+)?), (?P<link>internal|external) link")
_BGP_FIELDS = (
    (re.compile(r"BGP version \d+, remote router ID (?P<remote_router_id>[0-9.]+)"), None),
    (re.compile(r"BGP state = (?P<state>[A-Za-z]+)(?:, up for (?P<up_for>\S+))?"), None),
    (re.compile(r"Last read \S+, hold time is (?P<hold_time>\d+), keepalive interval is (?P<keepalive>\d+) seconds"), int),
    (re.compile(r"Configured hold time is (?P<configured_hold_time>\d+), keepalive interval is "
                r"(?P<configured_keepalive>\d+) seconds"), int),
    (re.compile(r"Received (?P<messages_received>\d+) messages, (?P<notifications_received>\d+) notifications, \d+ in queue"), int),
    (re.compile(r"Sent (?P<messages_sent>\d+) messages, (?P<notifications_sent>\d+) notifications, \d+ in queue"), int),
    (re.compile(r"Connections established (?P<connections_established>\d+); dropped (?P<connections_dropped>\d+)"), int),
    (re.compile(r"Last Reset: (?P<last_reset>\S+)(?:, due to (?P<last_reset_reason>.+))?"), None),
    (re.compile(r"Notification Error Message: \((?P<last_notification>.*)\)"), None),
    (re.compile(r"Local host: (?P<local_address>[0-9A-Fa-f:.]+), Local port: \d+"), None),
    (re.compile(r"Nexthop interface: (?P<nexthop_interface>\S+)"), None),
)
# Measured lines whose values are not projected.
_BGP_KNOWN = re.compile(
    r"VRF \S+ neighbor table:|Neighbor capabilities:|Route refresh request: received \d+, sent \d+|"
    r"NLRI treated as withdraw: \d+|Minimum time between advertisement runs is \d+ seconds|Default weight \d+|"
    r"BGP table version \d+, neighbor version \d+|Index \d+, Offset \d+, Mask 0x[0-9a-fA-F]+|"
    r"Inbound soft reconfiguration allowed|Foreign host: \S+, Foreign port: \d+|Egress interface: \d+|"
    r"Nexthop: \S+|Nexthop global: \S+|Nexthop local: \S+|BGP connection: .+")
_BGP_CAPABILITY = re.compile(r"(?P<name>Route refresh|Address family [A-Za-z0-9 ]+?): (?P<value>.+)")
_BGP_FAMILY = re.compile(r"For address family: (?P<family>.+)")
# The Helper redacts the word after "Community" (SNMP community guard), so it is not matched literally.
_BGP_ACCEPTED = re.compile(r"Community \S+ sent to this neighbor .*?(?P<accepted>\d+) accepted prefixes, "
                           r"(?P<rib>\d+) prefixes in rib")
_BGP_ANNOUNCED = re.compile(r"(?P<announced>\d+) announced prefixes")
_BGP_DETAIL_FIELDS = ("state", "remote_router_id", "hold_time", "keepalive", "configured_hold_time",
                      "configured_keepalive", "connections_established", "connections_dropped")


def _bgp_detail_complete(neighbor):
    if any(neighbor[field] is None for field in _BGP_DETAIL_FIELDS):
        return False
    if neighbor["connections_dropped"] and not neighbor["last_reset_reason"]:
        return False
    return neighbor["state"] != "Established" or (
        neighbor["up_for"] is not None and bool(neighbor["capabilities"]) and bool(neighbor["address_families"])
        and all(all(value is not None for value in family.values()) for family in neighbor["address_families"].values())
    )


def bgp_neighbors(text, start, end):
    """Parse `get router info[6] bgp neighbors [<peer>]` (80F 8.0.2 measured with three iBGP peers; 60F 7.6.8 without
    BGP answers nothing; an unknown peer answers `% No neighbor exist`).

    Each `BGP neighbor is ...` block gives state, uptime, timers, message and notification counters, the last reset
    and its reason, capabilities and per address family accepted/announced prefixes. Only neighbors whose block
    starts inside [start, end) of the UTF-8 output are returned (the ssh_read page); counts cover the whole output.
    Unknown lines and neighbor blocks missing required detail make the state incomplete.
    """
    neighbors, page, unreadable, position, current, family = [], [], 0, 0, None, None
    lines = [raw for raw in text.splitlines(keepends=True)]
    if [raw.strip() for raw in lines if raw.strip()] == ["% No neighbor exist"]:
        return {"state": "no_such_neighbor", "total_neighbors": 0, "unreadable_lines": 0, "neighbors": []}
    for raw in lines:
        line_start, position = position, position + len(raw.encode("utf-8"))
        value = raw.strip()
        if not value:
            continue
        head = _BGP_HEAD.fullmatch(value)
        if head:
            current = dict.fromkeys((
                "neighbor", "remote_as", "local_as", "link", "remote_router_id", "state", "up_for", "hold_time",
                "keepalive", "configured_hold_time", "configured_keepalive", "messages_received", "messages_sent",
                "notifications_received", "notifications_sent", "connections_established", "connections_dropped",
                "last_reset", "last_reset_reason", "last_notification", "local_address", "nexthop_interface"))
            current.update(head.groupdict(), capabilities={}, address_families={})
            current["neighbor"] = str(ipaddress.ip_address(current["neighbor"]))
            neighbors.append(current)
            family = None
            if start <= line_start < end:
                page.append(current)
            continue
        if current is None:
            if not _BGP_KNOWN.fullmatch(value):
                unreadable += 1
            continue
        for pattern, convert in _BGP_FIELDS:
            found = pattern.fullmatch(value)
            if found:
                current.update({key: convert(item) if convert and item is not None else item
                                for key, item in found.groupdict().items()})
                if "connections_established" in found.groupdict():
                    family = None  # the connection lines follow the address family sections
                break
        else:
            capability = _BGP_CAPABILITY.fullmatch(value) if family is None else None
            selected = _BGP_FAMILY.fullmatch(value)
            accepted = _BGP_ACCEPTED.fullmatch(value) if family is not None else None
            announced = _BGP_ANNOUNCED.fullmatch(value) if family is not None else None
            if capability:
                current["capabilities"][capability.group("name")] = capability.group("value")
            elif selected:
                family = current["address_families"].setdefault(
                    selected.group("family"), {"accepted_prefixes": None, "prefixes_in_rib": None,
                                               "announced_prefixes": None})
            elif accepted:
                family.update(accepted_prefixes=int(accepted.group("accepted")), prefixes_in_rib=int(accepted.group("rib")))
            elif announced:
                family["announced_prefixes"] = int(announced.group("announced"))
            elif not _BGP_KNOWN.fullmatch(value):
                unreadable += 1
    state = "incomplete" if unreadable or not all(map(_bgp_detail_complete, neighbors)) else "ok" if neighbors else "empty"
    return {"state": state, "total_neighbors": len(neighbors),
            "established": sum(1 for neighbor in neighbors if neighbor["state"] == "Established"),
            "unreadable_lines": unreadable, "neighbors": page}
