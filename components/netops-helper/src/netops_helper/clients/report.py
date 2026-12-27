"""Client inventory and coverage derived from authorized history records."""

from bisect import bisect_left
from dataclasses import dataclass, field
import ipaddress
import re
import statistics
import time
from typing import Any

from netops_core.registry import lag_members

from .. import plugin_host
from ..history import changes, kinds, store
from ..history.lag_members import decode_member
from ..locate import physical
from ..normalization import normalize_mac, normalize_port
from . import oui

PRESENCE = frozenset({"mac", "wifi_clients"})
LINKS = frozenset({"lldp", "lag"})
ATTRIBUTES = frozenset({"arp4", "nd6", "dhcp", "dhcp_binding", "user_devices"})
SOURCE_KINDS = PRESENCE | LINKS | ATTRIBUTES
UNKNOWN = "unknown"
SINGLE_SAMPLE_INTERVAL = 900
# The NX-OS MAC table names the peer link of a vPC pair instead of its port-channel, the port of the LAG table.
VPC_PEER_LINK = "vPC Peer-Link"
HISTORICAL_SECONDS = 3600


def _fortinet():
    return plugin_host.family_layer("fortinet", "read.topology_fortinet")


def plan(scope, arguments):
    """Use the overview read plan for all sources this report may admit, without reserving device reads."""
    return kinds.plan(scope, {"kinds": sorted(SOURCE_KINDS)})


def window(arguments, now):
    from .. import registry

    as_of = kinds._instant("as_of", arguments["as_of"]) if arguments.get("as_of") else now
    if as_of > max(now, store.parse_utc(store.utc_text(now))):
        raise registry.PlanArgumentError("as_of", "as_of must be at or before the current time")
    since = arguments.get("new_since")
    if since is None:
        return as_of, None
    if not registry.valid_since(since):
        raise registry.PlanArgumentError("new_since", "new_since must be RFC 3339 UTC or a relative 1-9999 m/h/d")
    since_at = (as_of - int(since[:-1]) * kinds.UNITS[since[-1]] if since[-1] in kinds.UNITS
                else kinds._instant("new_since", since))
    if since_at >= as_of:
        raise registry.PlanArgumentError("new_since", "new_since must precede as_of")
    return as_of, since_at


def _port(value):
    try:
        return normalize_port(value)["name"]
    except ValueError:
        return value


def _aggregate(port):
    if port == VPC_PEER_LINK:
        return True
    try:
        return normalize_port(port)["aggregate"]
    except ValueError:
        return False


def _mac(value):
    try:
        return normalize_mac(value)
    except ValueError:
        return None


def _seconds(record):
    return store.parse_utc(record["captured_at"])


def _complete(record):
    return record["status"] in ("ok", "empty") and not record["truncated"]


@dataclass
class Source:
    label: dict[str, Any]
    reason: str | None = None
    latest: dict[str, Any] | None = None
    interval: float = SINGLE_SAMPLE_INTERVAL
    continuous: bool = False
    scope_gap: str | None = None
    evidence: list[Any] = field(default_factory=list)
    link_times: list[float] = field(default_factory=list)
    link_ports: list[dict[str | None, str]] = field(default_factory=list)

    @property
    def used(self):
        return self.reason is None and self.latest is not None

    def coverage(self):
        reason = self.reason or self.scope_gap
        state = "used" if reason is None and self.used else "stale" if reason == "stale" else "missing"
        return {**self.label, "state": state, **({"reason": reason} if reason else {}),
                **({key: self.latest[key] for key in ("captured_at", "snapshot_id")} if self.latest else {})}


def _port_key(row, kind):
    value = row.get("ap") if kind == "wifi_clients" else row.get("port")
    if not isinstance(value, str) or not value:
        return None
    return value if kind == "wifi_clients" else _port(value)


def _attachment_key(label, row):
    kind = label["kind"]
    return (label["target"], label.get("managed_switch"), kind, _port_key(row, kind),
            row.get("vlan_id"), row.get("ssid") if kind == "wifi_clients" else None)


def _ip(value):
    if isinstance(value, str) and "%" not in value:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        if not address.is_unspecified:
            return str(address)
    return None


@dataclass
class Client:
    first: float
    last: float | None = None
    attachments: dict[tuple, tuple[float, dict]] = field(default_factory=dict)
    ips: dict[tuple, tuple[float, dict]] = field(default_factory=dict)
    names: dict[tuple, tuple[float, dict]] = field(default_factory=dict)
    sources: set[tuple] = field(default_factory=set)

    def observe(self, label, row, captured, observed):
        kind = label["kind"]
        self.first = min(self.first, observed)
        if kind in PRESENCE and (self.last is None or observed > self.last):
            self.last = observed
        self.sources.add((label["target"], label.get("managed_switch"), kind))
        at = store.utc_text(observed)
        raw_port = row.get("ap" if kind == "wifi_clients" else "port")
        if kind in PRESENCE and _port_key(row, kind) is not None:
            location = {key: value for key, value in label.items() if key != "kind"}
            location["ap" if kind == "wifi_clients" else "port"] = raw_port
            location.update(vlan_id=row.get("vlan_id"), observed_at=at)
            if kind == "wifi_clients" and row.get("ssid") is not None:
                location["ssid"] = row["ssid"]
            _remember(self.attachments, _attachment_key(label, row), captured, location)
        identity = {"source": "dhcp" if kind == "dhcp_binding" else kind,
                    "target": label["target"], "observed_at": at}
        if kind in ("arp4", "nd6", "dhcp", "dhcp_binding") and (address := _ip(row.get("ip"))):
            vrf, interface = row.get("scope") or "default", row.get("interface")
            lease = {key: row[key] for key in ("expiry", "lease_seconds", "vlan_id") if row.get(key) is not None}
            _remember(self.ips, (identity["source"], label["target"], address, vrf, interface), observed,
                      {**identity, "ip": address, "vrf": vrf, "interface": interface, **lease})
        name = row.get("hostname")
        if isinstance(name, str) and name.strip() and name.casefold() != "unknown":
            _remember(self.names, (identity["source"], label["target"], name), observed,
                      {**identity, "name": name, "interface": row.get("interface")})


def _remember(mapping, key, moment, value):
    previous = mapping.get(key)
    if previous is None or moment >= previous[0]:
        mapping[key] = (moment, value)


def _members(row):
    members = row.get("members")
    if not isinstance(members, list):
        yield None, UNKNOWN
        return
    for value in members:
        member = decode_member(value)
        if member is not None:
            port, state = member["port"], member.get("state")
            role = "uplink" if isinstance(state, str) and state.strip() else UNKNOWN
        elif isinstance(value, str) and value not in {"None", "True", "False"}:
            # Inventory also accepts bare names. Projected nulls and booleans are ambiguous.
            port, role = value, "uplink"
        else:
            yield None, UNKNOWN
            continue
        if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}", port):
            yield physical(port), role
        else:
            yield None, UNKNOWN


class _LagPorts(dict):
    """Direct port roles and any member intervals in this snapshot, read by the selectors that the plugin declares."""

    def __init__(self, selectors):
        super().__init__()
        self.selectors = selectors
        self.ranges = []

    def add_members(self, row):
        for members in self.selectors.evidence(row):
            if not isinstance(members, list):
                self[None] = UNKNOWN
                continue
            for value in members:
                bounds = self.selectors.bounds(value)
                if bounds is None:
                    self[None] = UNKNOWN
                elif bounds[0] == bounds[1]:
                    self[bounds[0]] = "uplink"
                else:
                    self.ranges.append(value)

    def role(self, port):
        if self.ranges and self.selectors.covers(self.ranges, port):
            return "uplink"
        if port not in self and _aggregate(port):
            # The name alone proves a logical LAG port. The table can lack it: Junos reads LACP, not static aggregates.
            return "uplink"
        return self.get(port, self.get(None, "edge"))


def _links(kind, record):
    """Link evidence by physical port: Junos names a logical unit in the MAC table and its port in LLDP and LACP."""
    if kind == "lldp":
        return {physical(row["local_port"]): "uplink" for row in record["rows"] if row.get("local_port")}
    ports = _LagPorts(lag_members(record.get("platform")))
    for row in record["rows"]:
        if row.get("name"):
            ports[physical(row["name"])] = "uplink"
        if ports.selectors is not None:
            ports.add_members(row)
            continue
        for port, role in _members(row):
            if role == "uplink" or port not in ports:
                ports[port] = role
    return ports


def _observed(records, source, clients):
    for record in records:
        captured = _seconds(record)
        for row in record["rows"]:
            mac = _mac(row.get("mac"))
            if mac is None:
                continue
            age = row.get("seen_seconds_ago")
            observed = max(0, captured - age) if type(age) is int and age >= 0 else captured
            clients.setdefault(mac, Client(observed)).observe(source.label, row, captured, observed)


def _missing_reason(record):
    return next((item["reason"] for item in record["missing"] if item.get("reason")), "incomplete")


def _continuity(attempts, records, lost, source, start, end):
    if start is None or end - start > kinds.MAX_WINDOW_SECONDS or not source.used or lost is None:
        return False
    base = next((index for index in range(len(attempts) - 1, -1, -1) if attempts[index] <= start), None)
    if base is None or start - attempts[base] > 2 * source.interval:
        return False
    chain = records[base:]
    baseline = chain[0]
    if baseline is None or not _complete(baseline):
        return False
    if baseline["captured_at"] < (lost.discarded_through or ""):
        return False
    if any(attempts[base] < store.parse_utc(moment) <= end for moment in lost.times):
        return False
    for sample in chain:
        if (sample is None or not _complete(sample)
                or source.label["kind"] == "mac" and sample["status"] == "empty"
                or not changes.comparable(baseline, sample)):
            return False
    return all(later - earlier <= 2 * source.interval for earlier, later in zip(attempts[base:], attempts[base+1:]))


def _load(source, reader, as_of, since, cancelled, deadline, clients):
    """Reauthorize every record before using metadata or rows. The last attempt governs presence."""
    kind, serial = source.label["kind"], source.label.get("managed_switch")
    try:
        entries = store.entries(reader.auth, reader.platform, kind, serial)
        entries = changes.settled([entry for entry in entries if store.parse_utc(entry.captured_at) <= as_of])
        lost = store.unrecorded(reader.auth, reader.platform, kind, serial)
    except (store.StoreError, ValueError) as error:
        if isinstance(error, store.StoreError) and error.reason == "output_limit":
            raise
        source.reason = getattr(error, "reason", "store_unreadable")
        return
    if cancelled.is_set() or time.monotonic() >= deadline:
        source.reason = "timeout"
        return
    records = []
    complete = []
    failure = None
    times = []
    for entry in entries:
        if cancelled.is_set() or time.monotonic() >= deadline:
            failure = "timeout"
            break
        times.append(store.parse_utc(entry.captured_at))
        try:
            record = reader.read(entry)
        except store.StoreError as error:
            if error.reason == "output_limit":
                raise
            records.append(None)
            source.evidence.append(error.reason)
            failure = error.reason
            continue
        finally:
            reader.cache.pop(entry.snapshot_id, None)
        source.evidence.append([record["snapshot_id"], record["captured_at"], record["status"]])
        records.append(record)
        if _complete(record):
            complete.append(record)
            failure = None
        else:
            failure = _missing_reason(record)
    full_times = [_seconds(record) for record in complete[-8:]]
    differences = [after - before for before, after in zip(full_times, full_times[1:]) if after > before]
    source.interval = statistics.median(differences) if differences else SINGLE_SAMPLE_INTERVAL
    if complete:
        source.latest = complete[-1]
    lost_later = lost is None or any(
        (not source.latest or source.latest["captured_at"] < moment) and store.parse_utc(moment) <= as_of
        for moment in lost.times)
    if lost is not None:
        source.evidence.append([tuple(moment for moment in lost.times if store.parse_utc(moment) <= as_of),
                                lost.discarded_through])
    if failure:
        source.reason = failure
    elif lost_later or (source.latest is not None and lost.discarded_through
                        and source.latest["captured_at"] < lost.discarded_through):
        source.reason = "attempt_unrecorded"
    elif not source.latest:
        source.reason = "no_snapshot"
    elif kind == "mac" and source.latest["status"] == "empty":
        source.reason = "empty_source"
    elif as_of - _seconds(source.latest) > 2 * source.interval:
        source.reason = "stale"
    if kind in PRESENCE:
        source.continuous = _continuity(times, records, lost, source, since, as_of)
    if kind in LINKS:
        source.link_times = [_seconds(record) for record in complete]
        source.link_ports = [_links(kind, record) for record in complete]
    else:
        _observed(complete, source, clients)


def _label(target, kind, serial=None):
    return {"target": target, "kind": kind, **({"managed_switch": serial} if serial else {})}


def _units(auth, scope, wanted, stored):
    for name, serial, reason in kinds.units(scope, {"kinds": sorted(wanted)}):
        if name == "mac" and serial is None and scope.platform not in _fortinet().PLATFORMS:
            if reason == "unsupported_platform" and "switch" not in scope.device_types and (name, None) not in stored:
                continue
        if name == "wifi_clients" and reason == "unsupported_platform":
            continue
        if name in ATTRIBUTES and reason == "unsupported_platform":
            continue
        yield _label(auth.alias, name, serial), reason


def _collect(row, sources, clients, budget, as_of, since, cancelled, deadline, secrets):
    from .. import sources as planning
    from ..auth import TargetAuth

    target = row["target"]
    if row["reason"] and row["reason"] != "unsupported_platform":
        sources.append(Source(_label(target, None), row["reason"]))
        return []
    try:
        auth = TargetAuth.decode(target, row["context"])
    except (TypeError, ValueError):
        sources.append(Source(_label(target, None), row["reason"] or "auth_failed"))
        return []
    secrets.extend((row["context"], *auth.redaction_secrets))
    scope = planning.scope_for(auth)
    steps = {step["spec"]["id"]: step["spec"] for step in row["steps"] if step["reason"] is None}
    reader = changes._Reader(auth, row["platform"], budget, steps)
    try:
        stored = {(unit.kind, unit.managed_switch) for unit in store.units(auth, row["platform"])}
    except store.StoreError as error:
        stored = set()
        sources.append(Source(_label(target, None), error.reason))
    for label, reason in _units(auth, scope, SOURCE_KINDS, stored):
        step = kinds.step_id(label["kind"], label.get("managed_switch"))
        source = Source(label, reason)
        sources.append(source)
        if step in steps:
            source.scope_gap = _fortinet().scope_gap(scope.platform, label, call=plugin_host.plugin_call)
            _load(source, reader, as_of, since, cancelled, deadline, clients)
        elif reason is None:
            source.reason = "policy_scope"
    enrolled = set(scope.read_inventory.get("managed_switches", ()))
    for kind in sorted({kind for kind, serial in stored if serial is not None and serial not in enrolled} & (PRESENCE | LINKS)):
        sources.append(Source(_label(target, kind), "policy_scope"))
    return [store.target_id(auth, row["platform"]), sorted(store.digest(step) for step in steps.values())]


def _matching_ports(source, observed, tolerance):
    if source is None or not source.link_times or source.reason not in (None, "stale"):
        return None
    times = source.link_times
    right = bisect_left(times, observed)
    nearby = range(max(0, right - 1), min(len(times), right + 1))
    nearest = min(nearby, key=lambda index: (abs(times[index] - observed), -times[index]))
    return source.link_ports[nearest] if abs(times[nearest] - observed) <= tolerance else None


def _link_kind(mac_source, port, related, observed):
    if mac_source is None:
        return UNKNOWN
    target, serial = mac_source.label["target"], mac_source.label.get("managed_switch")
    tolerance = 2 * mac_source.interval
    neighbors = _matching_ports(related.get((target, serial, "lldp")), observed, tolerance)
    aggregate = _matching_ports(related.get((target, serial, "lag")), observed, tolerance)
    if neighbors is None or aggregate is None:
        return UNKNOWN
    port = physical(port)
    return "uplink" if port in neighbors else aggregate.role(port)


def _publication(mac, client, related, active, absence, continuity, vlan, since, as_of):
    absence = absence and any(kind in PRESENCE for _, _, kind in client.sources)
    attachments = []
    for key, (observed, fields) in sorted(client.attachments.items(), key=lambda item: changes._key_text(item[0])):
        target, serial, kind, port, attachment_vlan, _ssid = key
        if vlan is not None and attachment_vlan != vlan:
            continue
        source = related.get((target, serial, kind))
        # Classify the historical port only with link evidence contemporaneous with that observation.
        edge = "wifi" if kind == "wifi_clients" else _link_kind(source, port, related, observed)
        attached = True if key in active.get(mac, ()) else False if absence else UNKNOWN
        attachments.append({**fields, "kind": edge, "currently_attached": attached})
    if vlan is not None and not attachments:
        return None
    attached = mac in active
    names = [{**value, "historical": value["source"] == "user_devices" and as_of - observed > HISTORICAL_SECONDS}
             for observed, value in sorted(client.names.values(), key=lambda item: changes._key_text(item[1]))]
    new = (False if since is not None and client.first <= since
           else True if since is not None and continuity and attached else UNKNOWN)
    return {"mac": mac, **oui.vendor(mac), "attachments": attachments,
            "currently_attached": True if attached else False if absence else UNKNOWN,
            "first_seen_at": store.utc_text(client.first),
            "last_seen_at": store.utc_text(client.last) if client.last is not None else None,
            "ips": [value for _, value in sorted(client.ips.values(), key=lambda item: changes._key_text(item[1]))],
            "names": names, "new": new,
            "sources": [_label(target, kind, serial) for target, serial, kind in sorted(
                client.sources, key=changes._key_text)]}


def run(plan, arguments, cancelled, deadline):
    from fastmcp.exceptions import ToolError
    from .. import engine, registry

    args = {name: value for name, value in arguments.items() if value is not None}
    try:
        as_of, since = window(args, store.parse_utc(plan["started_at"]))
    except registry.PlanArgumentError as error:
        raise ToolError(error.hint) from None
    mac = _mac(args["mac"]) if "mac" in args else None
    if "mac" in args and mac is None:
        raise ToolError("mac must be a MAC address")
    offset = args.get("offset", 0)
    sources, clients, selected = [], {}, []
    secrets = list(plan["secrets"])
    budget = store.ReadBudget()
    try:
        for row in plan["rows"]:
            selected.append(_collect(row, sources, clients, budget, as_of, since, cancelled, deadline, secrets))
    except store.StoreError as error:
        if error.reason != "output_limit":
            raise
        return {"ok": False, "status": "partial", "reason": "output_limit"}
    selection = plan["selection"]
    present = [source for source in sources if source.label["kind"] in (PRESENCE | {None})]
    coverage = [source.coverage() for source in sources if source.label["kind"] in (PRESENCE | LINKS | {None})]
    covered = (bool(present) and not selection.get("remaining") and not selection.get("unverified")
               and all(source.used and source.scope_gap is None for source in present))
    absence = covered and changes._capacity()
    continuity = absence and all(source.continuous for source in present)
    related = {(source.label["target"], source.label.get("managed_switch"), source.label["kind"]): source
               for source in sources if source.latest is not None}
    active = {}
    for source in present:
        if source.used:
            for row in source.latest["rows"]:
                if address := _mac(row.get("mac")):
                    connections = active.setdefault(address, set())
                    if _port_key(row, source.label["kind"]) is not None:
                        connections.add(_attachment_key(source.label, row))
    result = []
    for address in sorted(clients if mac is None else clients.keys() & {mac}):
        row = _publication(address, clients[address], related, active, absence, continuity, args.get("vlan_id"), since, as_of)
        if row is not None:
            result.append(engine._overview_redact(row, secrets=secrets))
    as_of_text = store.utc_text(as_of)
    status = "complete" if covered else "partial"
    token = store.digest({"as_of": as_of_text, "new_since": since, "mac": mac, "vlan_id": args.get("vlan_id"),
                          "selection": selection, "targets": selected, "status": status, "coverage": coverage,
                          "filters": {name: args[name] for name in ("targets", "groups", "inventory_groups") if name in args},
                          "sources": [(source.label, source.reason, source.evidence) for source in sources],
                          "result": result})
    if offset and (args.get("as_of") is None or args.get("selection_sha256") != token):
        return {"ok": False, "status": "partial", "reason": "page_selection_changed"}
    page = changes._bounded(result, offset, args.get("limit", 100), args.get("max_bytes", 16_000))
    following = offset + len(page)
    response = {"ok": True, "status": status, "selection": selection, "coverage": coverage,
                "as_of": as_of_text, "selection_sha256": token, "offset": offset, "total": len(result),
                "next_offset": following if page and following < len(result) else None, "returned": len(page),
                "clients": page, "device_output_trust": "untrusted"}
    if (not page and offset < len(result)) or changes._size(response) > changes.MAX_RESULT_BYTES:
        return {"ok": False, "status": "partial", "reason": "output_limit"}
    return response
