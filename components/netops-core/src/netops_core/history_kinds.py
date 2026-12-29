"""Snapshot kinds of the history reads and the pure rules over their rows.

A unit of ``history_capture`` is (target, kind[, managed switch serial]) and is exactly one planned step. This module
holds what does not depend on a device family or on the role: the table of kinds, the validation of the ``kinds``
and time-window arguments, the step identifiers, the projection helpers that key, sort and compare normalized rows,
and the generic step builders shared by live topology and snapshot capture.

The role owns the store, the locks and the engine, so everything here is a pure function of its arguments. Two
role services are passed in by the caller instead of being imported: ``parse_utc`` and ``utc_text`` (the RFC 3339
text of the store records) for ``window``. An unknown kind or an impossible window raises
``netops_core.tools.PlanArgumentError``; the role translates it to its own argument error.
Fortinet rules (availability of a kind, projection, completeness, planned reads) are in
``netops_core.plugins.ft.read.history``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from .tools import PlanArgumentError, valid_since, valid_utc
from .utc import MICROS_PER_SECOND, MIN_UTC_US, from_microseconds, to_microseconds, valid_seconds


@dataclass(frozen=True)
class Kind:
    name: str
    table: str
    key: tuple[str, ...]
    values: tuple[str, ...]
    arguments: dict[str, str] = field(default_factory=dict)
    default: bool = True
    managed: bool = False          # also captured per enrolled FortiLink switch (FortiGate only)
    on_target: bool = True         # captured from the target itself
    multi: tuple[str, ...] = ()    # values compared as a set over every row with the same key (multipath, ports)
    trend: bool = False


# Values of the counters kind: the normalized names of port_errors (COUNTERS + TRAFFIC_FIELDS); bytes are octets.
COUNTER_FIELDS = ("rx_errors", "tx_errors", "crc", "discards_in", "discards_out")
BYTE_FIELDS = ("rx_octets", "tx_octets")
SPEED_FIELD = "link_speed_bps"

# Order of the plan (the order of the design table); a unit never starts after the target's cap.
KINDS: dict[str, Kind] = {kind.name: kind for kind in (
    Kind("interface", "interface", ("name",), ("admin_status", "oper_status", "speed", "duplex", "mtu"), managed=True),
    Kind("counters", "interface_errors", ("port",), (*COUNTER_FIELDS, *BYTE_FIELDS, SPEED_FIELD),
         managed=True, trend=True),
    Kind("mac", "mac_entry", ("mac", "vlan_id"), (), managed=True, multi=("port",)),
    Kind("arp4", "neighbor_l3", ("scope", "ip"), ("mac", "interface")),
    Kind("nd6", "neighbor_l3", ("scope", "ip"), ("mac", "interface"), arguments={"address_family": "ipv6"}),
    Kind("route4", "route", ("scope", "prefix"), (), default=False, multi=("next_hop", "interface")),
    Kind("route6", "route", ("scope", "prefix"), (), arguments={"address_family": "ipv6"}, default=False,
         multi=("next_hop", "interface")),
    Kind("bgp4", "bgp_peer", ("scope", "neighbor"), ("state",)),
    Kind("bgp6", "bgp_peer", ("scope", "neighbor"), ("state",), arguments={"address_family": "ipv6"}),
    Kind("ospf4", "ospf_neighbor", ("scope", "neighbor_id"), ("state",)),
    Kind("ospf6", "ospf_neighbor", ("scope", "neighbor_id"), ("state",), arguments={"address_family": "ipv6"}),
    Kind("lldp", "lldp_neighbor", ("local_port", "neighbor"), ("neighbor_port", "management_ip"), managed=True),
    Kind("lag", "lag", ("name",), ("protocol", "members"), default=False, managed=True),
    Kind("port_vlan", "port_vlan", ("port",), ("mode", "access_vlan", "native_vlan", "tagged_vlans", "untagged_vlans"),
         default=False, managed=True),
    Kind("dhcp_binding", "dhcp_binding", ("mac",), ("ip", "interface", "vlan_id", "lease_seconds")),
    Kind("dhcp", "dhcp_binding", ("mac", "ip"), ("interface", "vlan_id", "hostname", "expiry", "lease_seconds"),
         default=False),
    Kind("user_devices", "", ("mac",), ("hostname", "interface", "seen_seconds_ago"), default=False),
    Kind("wifi_clients", "", ("mac", "ap"), ("vlan_id", "ssid", "hostname"), default=False),
    # Overview facts: assembled from several reads by the overview adapters, which a single-call unit cannot store.
    Kind("poe", "", ("port",), ("state", "class", "power_w"), default=False, on_target=False),
    Kind("redundancy", "", ("kind", "member"), ("state", "role"), default=False, on_target=False),
)}
DEFAULT_KINDS = tuple(name for name, kind in KINDS.items() if kind.default)

# Keep the pair kinds for old snapshots. Each attribute belongs to a particular next hop, including under ECMP.
ROUTE_PATH_FIELDS = ("preference", "metric", "best", "selected")
ROUTE_PATH_KINDS = {
    name: replace(kind, multi=(*kind.multi, *ROUTE_PATH_FIELDS))
    for name, kind in KINDS.items() if kind.table == "route"
}

# `default` expands to the default kinds, so a timer can add the explicit ones: --kinds default,lag,port_vlan.
DEFAULT_ALIAS = "default"
# Overview facts are assembled by the overview adapters from several reads (PoE: power budget and per-port detail;
# redundancy: HA/VRRP/MLAG state). A history unit is exactly one planned table read, so these kinds are reported as
# source_limit (approved limitation of 1.0.14, docs/history.md "Overview facts"), never silently dropped.
OVERVIEW_FACTS = frozenset({"poe", "redundancy"})

UNITS = {"m": 60, "h": 3600, "d": 86400}
MAX_WINDOW_SECONDS = 90 * 86400

# Warnings of a normalized read that leave a value this kind stores unresolved (a join or a name that did not
# resolve). Warnings about fields a kind does not store (EXOS interface trunk membership) do not count.
INCOMPLETE_WARNINGS: dict[str, frozenset[str]] = {
    "port_vlan": frozenset({"vlan_name_not_resolved", "allowed_vlans_all_context_missing"}),
    "mac": frozenset({"vlan_tag_join_not_enabled"}),
}

# Fields of a row that name its scope, in order of priority; a family with another label of the scope (the VDOM of
# FortiOS) passes its own tuple to `row_value`.
SCOPE_FIELDS = ("vrf",)


def explicit(arguments: dict[str, Any]) -> frozenset[str]:
    """Kinds named literally in `kinds` (not through the `default` alias): each must appear in the result, with a
    reason when it is not measured."""
    return frozenset(name for name in arguments.get("kinds") or () if name in KINDS)


def requested(arguments: dict[str, Any], *, every: bool = False) -> list[str]:
    """The kinds of one call in plan order; refuses an unknown name for the whole call.

    `every` (store-backed calls without kinds) admits every kind, so a snapshot of an explicitly captured kind
    (route4, lag, port_vlan) stays readable.
    """
    names = arguments.get("kinds")
    if not names:
        return list(KINDS) if every else list(DEFAULT_KINDS)
    wanted = set()
    for name in names:
        if name == DEFAULT_ALIAS:
            wanted.update(DEFAULT_KINDS)
        elif name in KINDS:
            wanted.add(name)
        else:
            raise PlanArgumentError(
                "kinds", "Unknown snapshot kind %s; use %s or default" % (name, ", ".join(KINDS)))
    return [name for name in KINDS if name in wanted]


def step_id(kind: str, managed_switch: str | None = None) -> str:
    return kind if managed_switch is None else f"{kind}@{managed_switch}"


def parse_step_id(value: str) -> tuple[str, str | None]:
    kind, _, serial = value.partition("@")
    return kind, serial or None


def table_step(kind: str, table: str, serial: str | None = None) -> dict[str, Any]:
    """The switch_read step of live topology: a whole table, optionally of one managed switch."""
    arguments = {"table": table}
    if serial is not None:
        arguments["managed_switch"] = serial
    return {"id": step_id(kind, serial), "tool": "switch_read", "arguments": arguments}


def ssh_step(kind: str, profile: str, query: str) -> dict[str, Any]:
    return {"id": kind, "tool": "ssh_read", "arguments": {"platform": profile, "query": query, "parameters": {}}}


def _instant_us(field: str, value: str, parse_utc: Callable[[str], float]) -> int:
    """An RFC 3339 UTC time that names a real calendar instant; anything else refuses the call as an argument."""
    try:
        if not valid_seconds(value):  # 60 and 61 never reach the role's converter (#23 F1)
            raise ValueError("invalid UTC time")
        return to_microseconds(parse_utc(value))
    except (TypeError, ValueError, OverflowError):
        raise PlanArgumentError(field, "%s is not a valid RFC 3339 UTC time" % field) from None


def window(arguments: dict[str, Any], now: float, *, parse_utc: Callable[[str], float],
           utc_text: Callable[[float], str], latest: float | None = None) -> tuple[float, float]:
    """(since_at, as_of) of a history_changes call; an impossible window refuses the whole call as an argument.

    `now` is the planning time of the call (plan["started_at"] in the tool), so the planner and the report use the
    same absolute bounds. An until after now (or after `latest`, the current clock of a later check) is an error,
    without tolerance. `parse_utc` and `utc_text` are the role's RFC 3339 converters of the store records.
    """
    until = arguments.get("until")
    try:
        now_us = to_microseconds(now)
        current_us = now_us if latest is None else max(now_us, to_microseconds(latest))
    except (TypeError, ValueError, OverflowError):
        raise PlanArgumentError("until", "The current time is outside the UTC range") from None
    as_of_us = _instant_us("until", until, parse_utc) if until is not None else now_us
    if as_of_us > current_us:
        raise PlanArgumentError("until", "until is in the future; omit it or give a past RFC 3339 UTC time")
    since = arguments.get("since")
    if not isinstance(since, str) or not valid_since(since):
        raise PlanArgumentError("since", "since is an RFC 3339 UTC time or 1-9999 m/h/d")
    if valid_utc(since):
        since_us = _instant_us("since", since, parse_utc)
    else:
        since_us = as_of_us - int(since[:-1]) * UNITS[since[-1]] * MICROS_PER_SECOND
        if since_us < MIN_UTC_US:
            raise PlanArgumentError("since", "since is before the start of year 0001")
    if since_us >= as_of_us:
        raise PlanArgumentError("since", "since must be before until")
    if as_of_us - since_us > MAX_WINDOW_SECONDS * MICROS_PER_SECOND:
        raise PlanArgumentError("since", "The window is at most 90 days")
    return from_microseconds(since_us), from_microseconds(as_of_us)


# ---- keys and comparison of normalized rows --------------------------------------------------------------------

def row_value(row: dict[str, Any], name: str, scope_fields: tuple[str, ...] = SCOPE_FIELDS) -> Any:
    if name == "scope":
        for candidate in scope_fields:
            if row.get(candidate) is not None:
                return row[candidate]
        return "default"
    if name == "members":
        members = row.get("members")
        return sorted(map(str, members)) if isinstance(members, list) else members
    if name == "tagged_vlans":
        tagged = row.get("tagged_vlans")
        return sorted(tagged, key=str) if isinstance(tagged, list) else tagged
    if name == "untagged_vlans":
        untagged = row.get(name)
        if isinstance(untagged, list) and all(type(vlan) is int and 1 <= vlan <= 4094 for vlan in untagged):
            return sorted(untagged)
        return None
    value = row.get(name)
    return value if isinstance(value, (str, int, float, bool)) or value is None else str(value)


def sort_key(values: tuple[Any, ...]) -> tuple[Any, ...]:
    return tuple((value is None, type(value).__name__, str(value)) for value in values)


PortInterval = tuple[tuple[int, ...], tuple[int, ...]]


def _union(intervals: list[PortInterval]) -> list[PortInterval]:
    merged: list[PortInterval] = []
    for first, last in sorted(intervals):
        if merged:
            low, high = merged[-1]
            # Only siblings have a known successor. Slot sizes and breakout widths are unknown.
            if first <= high or (first[:-1] == high[:-1] and first[-1] == high[-1] + 1):
                merged[-1] = low, max(high, last)
                continue
        merged.append((first, last))
    return merged


@dataclass(frozen=True)
class LagMembers:
    """What a plugin declares about the compact member selectors of one OS (its LAG_MEMBERS, registry.lag_members)."""

    evidence: Callable[[Mapping[str, Any]], tuple[Any, ...]]        # the member lists of a row that prove a local port
    bounds: Callable[[Any], tuple[str, str] | None]                 # first and last port of a selector, None if invalid
    covers: Callable[[Iterable[str], Any], bool]                    # whether validated selectors name an observed port


def member_intervals(members: Any, bounds: Callable[[str], tuple[str, str] | None]) -> list[PortInterval] | None:
    """Canonical union for comparison only. A range of ports does not expand into their subports."""
    if not isinstance(members, list):
        return None
    ports, subports = [], []
    for member in members:
        pair = bounds(member)
        if pair is None:
            return None
        first, last = (tuple(map(int, port.split("/"))) for port in pair)
        if len(first) == len(last) == 2:
            ports.append((first, last))
        else:
            # A selector spanning breakouts also covers ordinary ports between its endpoints.
            low = first if len(first) == 2 else (first[0], first[1] + 1)
            if low <= last[:2]:
                ports.append((low, last[:2]))
            # A bare port precedes its first subport in the numeric ordering.
            subports.append((first if len(first) == 3 else (*first, 1), last if len(last) == 3 else (*last, 0)))
    return _union(ports) + _union(subports)


def keyed(kind: Kind, rows: Iterable[dict[str, Any]]) -> dict[tuple[Any, ...], dict[str, Any]]:
    """Rows of one snapshot by key. Set-valued kinds collect every member; a key repeated with different scalar
    values keeps every variant under ``variants`` (it is compared as a whole, never one variant picked)."""
    found: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in rows:
        # A key with a missing field is kept as it is (None), never dropped: it is compared like any other key.
        key = tuple(row.get(name) for name in kind.key)
        values = {name: row.get(name) for name in kind.values}
        current = found.setdefault(key, {"values": None, "members": set(), "variants": []})
        if kind.multi:
            current["members"].add(tuple(row.get(name) for name in kind.multi))
        if current["values"] is None:
            current["values"] = values
        elif current["values"] != values and values not in current["variants"]:
            current["variants"].append(values)
    return found


def comparable(kind: Kind, entry: dict[str, Any]) -> Any:
    """The value of one key that a change compares: scalar values, the member set, or all variants."""
    if kind.multi:
        return sorted(([*member] for member in entry["members"]), key=lambda item: sort_key(tuple(item)))
    if entry["variants"]:
        variants = [entry["values"], *entry["variants"]]
        return sorted(variants, key=lambda item: sort_key(tuple(item.values())))
    return entry["values"]


def public_key(kind: Kind, key: tuple[Any, ...]) -> dict[str, Any]:
    return dict(zip(kind.key, key))


def unmeasured_by_source(result: dict[str, Any],
                         unmeasured: Mapping[tuple[str, str], frozenset[str]]) -> frozenset[str]:
    """The compared fields that every source of this read never prints; all sources must agree.

    `unmeasured` maps (profile, query) to the compared values that the source never prints (verified on its real
    output format). They stay None in every snapshot of that source, and snapshots read through different sources
    are never compared, so such a value can neither appear nor disappear as a change. The families supply their
    own entries (Fortinet: ``netops_core.plugins.ft.read.history.SOURCE_UNMEASURED``).
    """
    profile = result.get("profile")
    queries = {item.get("query") for item in result.get("sources") or () if isinstance(item, dict)}
    if not isinstance(profile, str) or not queries:
        return frozenset()
    found = [unmeasured.get((profile, query), frozenset()) for query in queries]
    return frozenset.intersection(*found)


def compared(kind: Kind) -> tuple[str, ...]:
    """Every field of a row that a change compares: the key ("scope" is derived), the values and the members."""
    return tuple(name for name in (*kind.key, *kind.values, *kind.multi) if name != "scope")


def required(kind: Kind) -> tuple[str, ...]:
    """Fields that every row of a complete snapshot measures: the key ("scope" is derived, never missing)."""
    return tuple(name for name in kind.key if name != "scope")


def redacted_keys(kind: Kind, before: list[dict[str, Any]], after: list[dict[str, Any]]) -> bool:
    """True when redaction changed a key or required field (two records could fall together under one key)."""
    names = required(kind)
    return any(tuple(one.get(name) for name in names) != tuple(two.get(name) for name in names)
               for one, two in zip(before, after)) or len(before) != len(after)
