"""Build a graph from directional observations and independently proved endpoint ports."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from functools import cache
import ipaddress
import re

from .. import plugin_host
from ..history.lag_members import decode_member, lacp_only
from ..history.store import parse_utc
from ..normalization import normalize_port

PROTOCOLS = ("lldp", "cdp", "edp")
SKEW_SECONDS = 15 * 60
MAX_OBSERVATIONS = 2048
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
_MAC = re.compile(r"(?i)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}")


def _extreme():
    return plugin_host.family_layer("exos", "read.topology_exos")


def _name(value):
    return value if isinstance(value, str) and _ID.fullmatch(value) else None


def _ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _port(node, value, *, remote=False, protocol=None, ifname=False):
    if _name(value) is None or _MAC.fullmatch(value) or _ip(value) is not None:
        return None
    extreme = _extreme()
    if value.isascii() and value.isdecimal() and node.platform not in extreme.PLATFORMS:
        return None  # LLDP ifIndex is not a port name.
    if extreme._EXOS_PORT.fullmatch(value) and remote and protocol != "edp" and ":" not in value and not ifname:
        # Without a verified ifName subtype, a bare number could be an ifIndex.
        return None
    if "_" in value:
        return value  # Exact enrolled interface name; no vendor alias conversion.
    try:
        return normalize_port(value)["name"]
    except ValueError:
        return None


def _port_index(node, rows, field):
    grouped = defaultdict(list)
    for row in rows:
        if (port := _port(node, row.get(field))) is not None:
            grouped[port].append(row)
    return {port: group[0] for port, group in grouped.items() if len(group) == 1}


def _near(first, second):
    return abs(parse_utc(first.observed_at) - parse_utc(second.observed_at)) <= SKEW_SECONDS


@dataclass(frozen=True, order=True)
class Endpoint:
    node: str
    port: str

    def public(self):
        return {"node": self.node, "port": self.port}


@dataclass(frozen=True)
class Observation:
    node: str
    source: object
    local_end: Endpoint | None
    peer: str | None
    remote_end: Endpoint | None
    name: str | None
    address: str | None
    local_id: str | None
    remote_id: str | None
    reason: str | None


def _observations(nodes, check):
    identities = defaultdict(set)
    ports = {}
    for node in nodes.values():
        check()
        identities["name", node.id].add(node.id)
        if node.serial is not None:
            identities["name", node.serial].add(node.id)
        elif node.host:
            if (ip := _ip(node.host)) is not None:
                identities["ip", ip].add(node.id)
            else:
                identities["name", node.host].add(node.id)
        if (source := node.evidence.get("interface")) is not None:
            ports[node.id] = _port_index(node, source.rows, "name")

    for node in nodes.values():
        check()
        local_source = node.evidence.get("interface")
        local_ports = ports.get(node.id, {})
        for protocol in PROTOCOLS:
            source = node.evidence.get(protocol)
            if source is None:
                continue
            for row in source.rows:
                local_id = _name(row.get("local_port"))
                remote_id = _name(row.get("neighbor_port"))
                name = _name(row.get("neighbor"))
                ip = _ip(row.get("management_ip"))
                candidates = identities.get(("name", name), set()) | identities.get(("ip", ip), set())
                peer = next(iter(candidates)) if len(candidates) == 1 else None
                local = remote = None
                local_name = _port(node, local_id)
                if local_name in local_ports and local_source.scope == source.scope and _near(local_source, source):
                    local = Endpoint(node.id, local_name)
                if peer is not None:
                    peer_node = nodes[peer]
                    peer_ports = ports.get(peer, {})
                    ifname = protocol == "lldp" and row.get("neighbor_port_subtype") == "ifName"
                    remote_name = _port(peer_node, remote_id, remote=True, protocol=protocol, ifname=ifname)
                    remote_name = _extreme().edp_remote_port(protocol, peer_node.platform, remote_name, peer_ports)
                    if remote_name in peer_ports:
                        remote = Endpoint(peer, remote_name)
                reason = ("ambiguous" if len(candidates) > 1 else
                          "unknown_neighbor" if peer is None else
                          "port_unverified" if local is None or remote is None else
                          "self_observation" if local == remote else None)
                yield Observation(node.id, source, local, peer, remote, name, ip, local_id, remote_id, reason)


def _speed(value, platform):
    if (speed := _extreme().port_speed(value, platform)) is not None:
        return speed
    match = re.fullmatch(r"([0-9]{1,7}(?:\.[0-9]{1,3})?)\s*([MGT])(?:bps)?", value, re.I) if isinstance(value, str) else None
    if match:
        return float(match[1]) * {"M": 1, "G": 1000, "T": 1000000}[match[2].upper()]
    return None


def _vlans(value):
    if not isinstance(value, list) or any(type(item) is not int or not 1 <= item <= 4094 for item in value):
        return None
    return sorted(set(value))


def _native(row):
    value = row.get("native_vlan")
    if value is None and row.get("mode") == "access":
        value = row.get("access_vlan")
    return value if type(value) is int and 1 <= value <= 4094 else None


def _allowed(row, *, managed):
    if row.get("mode") not in {"access", "trunk", "hybrid"}:
        return None
    tagged = _vlans(row.get("tagged_vlans"))
    # Only managed switches report additional untagged VLANs. Older snapshots lost that list.
    untagged = row.get("untagged_vlans")
    untagged = [] if untagged is None and not managed else _vlans(untagged)
    if tagged is None or untagged is None:
        return None
    native = _native(row)
    if native is None and (row.get("mode") == "access" or not untagged):
        return None
    return sorted(set(tagged + untagged + ([native] if native is not None else [])))


def _lag(node, rows, port):
    memberships = []
    for row in rows:
        members = row.get("members")
        if not isinstance(members, list):
            return None
        belongs = _port(node, row.get("name")) == port
        for value in members:
            member = decode_member(value)
            if member is None or (name := _port(node, member["port"])) is None:
                return None
            if name == port:
                belongs = True
        if belongs:
            memberships.append(row.get("protocol"))
    if not memberships:
        # A table of LACP alone does not show that the port is in no static aggregate.
        return None if lacp_only(node.platform) else "none"
    if len(memberships) != 1 or not isinstance(memberships[0], str):
        return None
    protocol = memberships[0].casefold()
    return protocol if protocol in {"lacp", "static", "pagp"} else None


CHECKS = {"vlan_native": "port_vlan", "vlan_allowed": "port_vlan", "speed": "interface",
          "mtu": "interface", "lacp": "lag", "duplex": "interface"}


def _check_value(node, endpoint, source, check, indexes):
    if check == "lacp":
        return _lag(node, source.rows, endpoint.port)
    row = indexes(endpoint.node, source.kind).get(endpoint.port, {})
    if check == "vlan_native":
        return _native(row)
    if check == "vlan_allowed":
        return _allowed(row, managed=node.serial is not None)
    if check == "speed":
        return _speed(row.get("speed"), node.platform)
    value = row.get(check)
    if (check == "mtu" and type(value) is int and value > 0
            or check == "duplex" and value in ("full", "half")):
        return value
    return None


def _compare(edge, nodes, observations, indexes):
    comparisons = []
    for check, kind in CHECKS.items():
        values, refs = [], []
        for endpoint, observation in zip(edge, observations, strict=True):
            node = nodes[endpoint.node]
            source = node.evidence.get(kind)
            if source is None or source.scope != observation.scope or not _near(source, observation):
                break
            value = _check_value(node, endpoint, source, check, indexes)
            if value is None:
                break
            values.append(value)
            refs.append(source.reference())
        if len(values) != 2 or abs(parse_utc(refs[0]["observed_at"]) - parse_utc(refs[1]["observed_at"])) > SKEW_SECONDS:
            comparisons.append({"check": check, "status": "not_compared", "reason": "source_limit"})
        else:
            comparisons.append({"check": check, "status": "match" if values[0] == values[1] else "mismatch",
                                "values": values, "sources": refs})
    return comparisons


def _source_refs(observations):
    refs = {}
    for obs in observations:
        refs[obs.node, obs.source.kind, obs.source.observed_at] = {"node": obs.node, **obs.source.reference()}
    return [refs[key] for key in sorted(refs)]


def _redundancy(node):
    """A multi-source redundancy fact needs the same normalized row in each admitted snapshot."""
    output = []
    for key, source in node.evidence.items():
        if key.startswith("redundancy:"):
            output.extend({"fact": row, "sources": [source.reference()]} for row in source.rows)
        if key.startswith("red_"):
            for row in source.rows:
                names = row.get("read_ids")
                if not isinstance(names, list) or not names or not all(isinstance(name, str) for name in names):
                    continue
                if key != "red_" + names[0]:
                    continue
                group = [node.evidence.get("red_" + name) for name in names]
                if any(item is None or item.scope != source.scope or row not in item.rows for item in group):
                    continue
                times = [parse_utc(item.observed_at) for item in group]
                if max(times) - min(times) <= SKEW_SECONDS:
                    output.append({"fact": row, "sources": [item.reference() for item in group]})
    return output


def _public_node(node):
    return {"id": node.id, "target": node.target, "platform": node.platform, "managed_switch": node.serial,
            "reads": node.reads, "missing": node.missing, "redundancy": _redundancy(node)}


def graph(all_nodes, *, check=lambda: None):
    """Exact reciprocal port pairs are the only confirmation. Preserve one-sided and conflicting evidence."""
    by_id = defaultdict(list)
    for node in all_nodes:
        by_id[node.id].append(node)
    collisions = [node_id for node_id, items in by_id.items() if len(items) > 1]
    nodes = {node_id: items[0] for node_id, items in by_id.items() if len(items) == 1}
    missing = [{"reason": "ambiguous", "node": node_id} for node_id in collisions]

    @cache
    def indexes(node_id, kind):
        node = nodes[node_id]
        return _port_index(node, node.evidence[kind].rows, "port" if kind == "port_vlan" else "name")

    directed = defaultdict(list)
    uncertain = defaultdict(list)
    peers_from = defaultdict(set)
    unresolved_from = defaultdict(list)
    for number, obs in enumerate(_observations(nodes, check), 1):
        check()
        if number > MAX_OBSERVATIONS:
            return [], [], [], [{"reason": "output_limit"}]
        if obs.reason is None:
            directed[obs.local_end, obs.remote_end].append(obs)
            peers_from[obs.local_end].add(obs.remote_end)
        else:
            key = (obs.node, obs.local_end, obs.local_id if obs.local_end is None else None,
                   obs.peer, obs.remote_end, obs.remote_id if obs.remote_end is None else None,
                   obs.name if obs.peer is None else None, obs.address if obs.peer is None else None, obs.reason)
            uncertain[key].append(obs)
            if obs.local_end is not None:
                unresolved_from[obs.local_end].append(obs)

    edges = []
    unknown = []
    for observations in uncertain.values():
        check()
        first = observations[0]
        if first.peer is None:
            unknown.append({"node": first.node, "local_port": first.local_id, "advertised_name": first.name,
                            "management_ip": first.address, "advertised_port": first.remote_id,
                            "reason": first.reason})
        edges.append({"from": first.local_end.public() if first.local_end else {"node": first.node, "port": None},
                      "to": first.remote_end.public() if first.remote_end else {"node": first.peer, "port": None},
                      "advertised_local_port": first.local_id if first.local_end is None else None,
                      "advertised_remote_port": first.remote_id if first.remote_end is None else None,
                      "status": "one_sided", "reason": first.reason,
                      "protocols": sorted({obs.source.kind for obs in observations}),
                      "sources": _source_refs(observations), "comparisons": []})

    visited = set()
    for (left, right), forward in sorted(directed.items()):
        check()
        if (left, right) in visited:
            continue
        reverse = directed.get((right, left), [])
        visited.add((right, left))
        latest_left = max((obs.source for obs in forward), key=lambda source: source.observed_at)
        latest_right = max((obs.source for obs in reverse), key=lambda source: source.observed_at, default=None)
        ends = ((left, right, latest_left), (right, left, latest_right or latest_left))
        contradicts = any(_near(obs.source, observed)
                          for endpoint, expected, observed in ends
                          for peer in peers_from[endpoint] - {expected} for obs in directed[endpoint, peer])
        unresolved = any(_near(obs.source, observed)
                         for endpoint, _, observed in ends for obs in unresolved_from[endpoint])
        if contradicts:
            state, reason = "conflict", "contradictory_peer"
        elif unresolved:
            state, reason = "one_sided", "peer_evidence_unresolved"
        elif latest_right is None:
            state, reason = "one_sided", "reciprocal_missing"
        elif not _near(latest_left, latest_right):
            state, reason = "one_sided", "time_skew"
        else:
            state, reason = "confirmed", None
        comparisons = _compare((left, right), nodes, (latest_left, latest_right), indexes) if state == "confirmed" else []
        edges.append({"from": left.public(), "to": right.public(), "status": state, "reason": reason,
                      "protocols": sorted({obs.source.kind for obs in forward + reverse}),
                      "sources": _source_refs(forward + reverse), "comparisons": comparisons,
                      "port_sources": [nodes[endpoint.node].evidence["interface"].reference()
                                       for endpoint in (left, right)]})
    return [_public_node(node) for node in nodes.values()], edges, unknown, missing
