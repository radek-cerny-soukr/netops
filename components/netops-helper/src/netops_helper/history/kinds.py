"""Snapshot kinds of history_capture: which table one unit reads, its key and its compared values.

A unit is (target, kind[, managed switch serial]). Every unit is exactly one planned step (see ``step()``): a
``switch_read`` table read for most kinds, an ``ssh_read`` query for ``user_devices`` and for ``wifi_clients`` on
Ruckus Unleashed, and a ``wifi_clients`` read on a FortiGate. The reads the proxy authorizes and reserves are the
reads that run, and a unit is never assembled from several calls. For most table kinds, availability uses the
same request dispatcher as ``switch_read`` (``tables.request``). An unavailable whole-table binding generally
returns ``unsupported_platform``. A table that needs a per-port, per-address or per-aggregate selector can return
``source_limit``. The ``dhcp_binding`` compatibility kind is refused directly on FortiGate and ExtremeXOS. For
``dhcp``, availability checks the profile and enrolled lease scope before using the dispatcher. For
``user_devices`` and ``wifi_clients``, availability checks the profile directly. Some table kinds also require
profile-specific checks on the dispatcher result. Only the
default VRF/VR (FortiOS: the VDOM of the session) is read; other VRFs are outside the coverage.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Callable, Iterable

# registry and tables are imported when a call runs: the registry imports this package.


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


# Order of the plan (the order of the design table); a unit never starts after the target's cap.
KINDS: dict[str, Kind] = {kind.name: kind for kind in (
    Kind("interface", "interface", ("name",), ("admin_status", "oper_status", "speed", "duplex", "mtu"), managed=True),
    # Counter values are the normalized names of port_errors (COUNTERS + TRAFFIC_FIELDS); bytes are octets.
    Kind("counters", "interface_errors", ("port",),
         ("rx_errors", "tx_errors", "crc", "discards_in", "discards_out", "rx_octets", "tx_octets", "link_speed_bps"),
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
    Kind("port_vlan", "port_vlan", ("port",), ("mode", "access_vlan", "native_vlan", "tagged_vlans"),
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
# `default` expands to the default kinds, so a timer can add the explicit ones: --kinds default,lag,port_vlan.
DEFAULT_ALIAS = "default"
# Overview facts are assembled by the overview adapters from several reads (PoE: power budget and per-port detail;
# redundancy: HA/VRRP/MLAG state). A history unit is exactly one planned table read, so these kinds are reported as
# source_limit (approved limitation of 1.0.14, docs/history.md "Overview facts"), never silently dropped.
OVERVIEW_FACTS = frozenset({"poe", "redundancy"})


def explicit(arguments: dict[str, Any]) -> frozenset[str]:
    """Kinds named literally in `kinds` (not through the `default` alias): each must appear in the result, with a
    reason when it is not measured."""
    return frozenset(name for name in arguments.get("kinds") or () if name in KINDS)


def requested(arguments: dict[str, Any], *, every: bool = False) -> list[str]:
    """The kinds of one call in plan order; refuses an unknown name for the whole call.

    `every` (store-backed calls without kinds) admits every kind, so a snapshot of an explicitly captured kind
    (route4, lag, port_vlan) stays readable.
    """
    from .. import registry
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
            raise registry.PlanArgumentError(
                "kinds", "Unknown snapshot kind %s; use %s or default" % (name, ", ".join(KINDS)))
    return [name for name in KINDS if name in wanted]


def availability(kind: Kind, scope: Any, managed_switch: str | None = None) -> str | None:
    """None when one whole-table read serves the kind on this profile, else the reason code of the unit."""
    from .. import tables
    if kind.name in OVERVIEW_FACTS:
        return "source_limit"
    if managed_switch is not None and not kind.managed:
        return "unsupported_platform"
    profile = scope.platform
    if kind.name == "wifi_clients":
        return None if profile in ("fortinet", "ruckus_unleashed") else "unsupported_platform"
    if kind.name == "user_devices":
        return None if profile == "fortinet" else "unsupported_platform"
    if kind.name == "dhcp_binding" and profile in {"fortinet", "extreme_exos"}:
        return "unsupported_platform"  # Compatibility kind for existing Cisco snapshots.
    if kind.name == "dhcp":
        from ..clients.capture import LEASE_SCOPES
        if profile not in LEASE_SCOPES:
            return "unsupported_platform"
        if not scope.read_inventory.get(LEASE_SCOPES[profile][0]):
            return "policy_scope"
    try:
        query, _, _ = tables.request(profile, kind.table, device_types=tuple(scope.device_types),
                                     managed_switch=managed_switch, enabled_queries=tuple(scope.enabled_queries),
                                     **kind.arguments)
    except ValueError as error:
        # The table exists, but only as a lookup of one port, address or aggregate: not a whole-table unit.
        text = str(error)
        if " is required" in text or "requires ip" in text:
            return "source_limit"
        return "unsupported_platform"
    if kind.table == "mac_entry" and profile == "fortinet" and managed_switch is None:
        # The FortiGate-local MAC table has its own reader (fortigate_tables.read_mac): it reads the enrolled
        # software switches; without one (or without its query) the answer would be "not applicable", not a table.
        if not scope.read_inventory.get("switches"):
            return "unsupported_platform"
        return None if "bridge_mac_table" in scope.enabled_queries else "policy_scope"
    if kind.table == "interface_errors" and profile != "fortinet":
        from .. import port_errors
        return None if profile in port_errors.PROFILES else "unsupported_platform"
    if kind.table == "port_vlan" and profile != "fortinet":
        return None if query is not None or tables.BINDINGS.get(profile, {}).get("port_vlan") else "unsupported_platform"
    return None if query is not None else "unsupported_platform"


def step_id(kind: str, managed_switch: str | None = None) -> str:
    return kind if managed_switch is None else f"{kind}@{managed_switch}"


def parse_step_id(value: str) -> tuple[str, str | None]:
    kind, _, serial = value.partition("@")
    return kind, serial or None


def step(kind: Kind, managed_switch: str | None = None, *, profile: str | None = None) -> dict[str, Any]:
    if kind.name == "user_devices":
        return {"id": kind.name, "tool": "ssh_read", "arguments": {"platform": profile, "query": "user_devices"}}
    if kind.name == "wifi_clients":
        if profile == "ruckus_unleashed":
            return {"id": kind.name, "tool": "ssh_read", "arguments": {"platform": profile, "query": "clients"}}
        return {"id": kind.name, "tool": "wifi_clients", "arguments": {}}
    arguments: dict[str, Any] = {"table": kind.table, **kind.arguments}
    if managed_switch is not None:
        arguments["managed_switch"] = managed_switch
    return {"id": step_id(kind.name, managed_switch), "tool": "switch_read", "arguments": arguments}


def units(scope: Any, arguments: dict[str, Any], *, every: bool = False) -> list[tuple[str, str | None, str | None]]:
    """Every unit of one target in plan order: (kind, managed switch, reason or None when it is planned).

    FortiLink units follow the local unit of the same kind, serial by serial. managed_switches narrows the
    enrolled serials (it never adds one); a serial that is not enrolled is reported as policy_scope.
    """
    enrolled = tuple(scope.read_inventory.get("managed_switches", ())) if scope.platform == "fortinet" else ()
    chosen = arguments.get("managed_switches")
    # Omitted = the local unit and every enrolled serial; [] = the local units only; [serials] = exactly
    # those serials (no local unit), so a continuation repeats exactly its (target, kind, serial).
    serials = list(enrolled) if chosen is None else list(dict.fromkeys(chosen))
    local = chosen is None or not chosen
    found = []
    for name in requested(arguments, every=every):
        kind = KINDS[name]
        if local and (kind.on_target or not kind.managed):
            found.append((name, None, availability(kind, scope)))
        if kind.managed and scope.platform == "fortinet":
            for serial in serials:
                reason = "policy_scope" if serial not in enrolled else availability(kind, scope, serial)
                found.append((name, serial, reason))
    return found


def plan(scope: Any, arguments: dict[str, Any]) -> list[dict[str, Any]]:
    """PLANNERS['history_capture']: the switch_read step of every available unit of one target, in plan order.

    A store-backed call (history_changes, client_inventory: it has no managed_switches and reads every kind
    without kinds) lists the reads that the current policy would authorize; a stored snapshot outside them is
    withheld.
    """
    every = "since" in arguments or "new_since" in arguments or "mac" in arguments
    if "since" in arguments:
        window(arguments, time.time())
    return [step(KINDS[kind], serial, profile=scope.platform) for kind, serial, reason in units(scope, arguments, every=every)
            if reason is None]


UNITS = {"m": 60, "h": 3600, "d": 86400}
MAX_WINDOW_SECONDS = 90 * 86400


def _instant(field: str, value: str) -> float:
    """An RFC 3339 UTC time that names a real calendar instant; anything else refuses the call as an argument."""
    from .. import registry
    from . import store
    try:
        return store.parse_utc(value)
    except (TypeError, ValueError, OverflowError):
        raise registry.PlanArgumentError(field, "%s is not a valid RFC 3339 UTC time" % field) from None


def window(arguments: dict[str, Any], now: float, *, latest: float | None = None) -> tuple[float, float]:
    """(since_at, as_of) of a history_changes call; an impossible window refuses the whole call as an argument.

    `now` is the planning time of the call (plan["started_at"] in the tool), so the planner and the report use the
    same absolute bounds. An until after now (or after `latest`, the current clock of a later check) is an error,
    without tolerance.
    """
    from .. import registry
    from . import store
    until = arguments.get("until")
    as_of = _instant("until", until) if until is not None else now
    current = now if latest is None else max(now, latest)
    # Compared at the precision of the RFC 3339 text (1 microsecond): the as_of of a first page, sent back as until,
    # is never "in the future" because of the float round trip; one microsecond later already is.
    if as_of > max(current, store.parse_utc(store.utc_text(current))):
        raise registry.PlanArgumentError("until", "until is in the future; omit it or give a past RFC 3339 UTC time")
    since = arguments.get("since")
    if not isinstance(since, str) or not registry.valid_since(since):
        raise registry.PlanArgumentError("since", "since is an RFC 3339 UTC time or 1-9999 m/h/d")
    since_at = _instant("since", since) if registry.valid_utc(since) else as_of - int(since[:-1]) * UNITS[since[-1]]
    if not since_at < as_of:
        raise registry.PlanArgumentError("since", "since must be before until")
    if as_of - since_at > MAX_WINDOW_SECONDS:
        raise registry.PlanArgumentError("since", "The window is at most 90 days")
    return since_at, as_of


# ---- projection of normalized rows to key and compared values -------------------------------------------------

_SCOPE_FIELDS = ("vrf", "vdom")


def _value(row: dict[str, Any], name: str) -> Any:
    if name == "scope":
        for candidate in _SCOPE_FIELDS:
            if row.get(candidate) is not None:
                return row[candidate]
        return "default"
    if name == "members":
        members = row.get("members")
        return sorted(map(str, members)) if isinstance(members, list) else members
    if name == "tagged_vlans":
        tagged = row.get("tagged_vlans")
        return sorted(tagged, key=str) if isinstance(tagged, list) else tagged
    value = row.get(name)
    return value if isinstance(value, (str, int, float, bool)) or value is None else str(value)


def project(kind: Kind, records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Stored rows of one unit: the key fields and the compared values of every normalized record.

    Values that the parser did not measure stay None (never 0); the scope of a neighbor or route row is its VRF or
    VDOM label, otherwise ``default``. Rows are sorted by key so equal tables store equal files.
    """
    rows = []
    for record in records:
        if not isinstance(record, dict):
            continue
        row = {name: _value(record, name) for name in (*kind.key, *kind.values, *kind.multi)}
        # Retain the port-ID subtype for topology without treating it as a historical change.
        if kind.name == "lldp" and record.get("neighbor_port_subtype") == "ifName":
            row["neighbor_port_subtype"] = "ifName"
        rows.append(row)
    return sorted(rows, key=lambda row: _sort_key(tuple(row.get(name) for name in (*kind.key, *kind.multi))))


def _sort_key(values: tuple[Any, ...]) -> tuple[Any, ...]:
    return tuple((value is None, type(value).__name__, str(value)) for value in values)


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
        return sorted(([*member] for member in entry["members"]), key=lambda item: _sort_key(tuple(item)))
    if entry["variants"]:
        variants = [entry["values"], *entry["variants"]]
        return sorted(variants, key=lambda item: _sort_key(tuple(item.values())))
    return entry["values"]


def public_key(kind: Kind, key: tuple[Any, ...]) -> dict[str, Any]:
    return dict(zip(kind.key, key))


COUNTER_FIELDS = ("rx_errors", "tx_errors", "crc", "discards_in", "discards_out")
BYTE_FIELDS = ("rx_octets", "tx_octets")
SPEED_FIELD = "link_speed_bps"

# Warnings of a normalized read that leave a value this kind stores unresolved (a join or a name that did not
# resolve). Warnings about fields a kind does not store (EXOS interface trunk membership) do not count.
INCOMPLETE_WARNINGS: dict[str, frozenset[str]] = {
    "port_vlan": frozenset({"vlan_name_not_resolved", "allowed_vlans_all_context_missing"}),
    "mac": frozenset({"vlan_tag_join_not_enabled"}),
}


# Compared values that a catalogue source never prints, verified on its real output format. They stay None in every
# snapshot of that source, and snapshots read through different sources are never compared (changes.comparable),
# so such a value can neither appear nor disappear as a change. Any other compared field that a read lacks
# (coverage.missing_fields) makes the snapshot incomplete.
SOURCE_UNMEASURED: dict[tuple[str, str], frozenset[str]] = {
    # FortiLink `diagnose switch-controller switch-info lldp neighbors-summary <serial>` has the columns Portname,
    # Status, Device-name, TTL, Capability, MED-type and Port-ID, no management address (FortiGate-80F 8.0.2,
    # tests/fixtures/real/fortinet/fortigate80f_8.0.2_build0251/managed_switch_lldp_1.txt).
    ("fortinet", "managed_switch_lldp"): frozenset({"management_ip"}),
    # FortiGate-local `diagnose lldp rx neighbor summary` prints port, MAC, chassis, port ID and system name per
    # neighbour, no management address (FortiGate-80F 8.0.2, .../fortigate80f_8.0.2_build0251/local_20261110/lldp.txt).
    ("fortinet", "lldp_summary"): frozenset({"management_ip"}),
    ("fortinet", "dhcp_leases"): frozenset({"vlan_id", "lease_seconds"}),
    ("extreme_exos", "dhcp_server"): frozenset({"vlan_id", "hostname", "expiry"}),
    # Cisco DHCP snooping gives remaining seconds, with no host name or absolute expiry.
    **{(profile, "dhcp_snooping_binding"): frozenset({"hostname", "expiry"})
       for profile in ("cisco_ios", "cisco_xe", "cisco_nxos")},
}


def unmeasured_by_source(result: dict[str, Any]) -> frozenset[str]:
    """The compared fields that every source of this read never prints (SOURCE_UNMEASURED); all sources must agree."""
    profile = result.get("profile")
    queries = {item.get("query") for item in result.get("sources") or () if isinstance(item, dict)}
    if not isinstance(profile, str) or not queries:
        return frozenset()
    found = [SOURCE_UNMEASURED.get((profile, query), frozenset()) for query in queries]
    return frozenset.intersection(*found)


def compared(kind: Kind) -> tuple[str, ...]:
    """Every field of a row that a change compares: the key ("scope" is derived), the values and the members."""
    return tuple(name for name in (*kind.key, *kind.values, *kind.multi) if name != "scope")


def required(kind: Kind) -> tuple[str, ...]:
    """Fields that every row of a complete snapshot measures: the key ("scope" is derived, never missing)."""
    return tuple(name for name in kind.key if name != "scope")


def incomplete(kind: Kind, result: dict[str, Any], rows: list[dict[str, Any]]) -> str | None:
    """Why a read that the engine calls ok/empty is not a complete snapshot of this kind, or None.

    Completeness follows the kind's key and compared fields: an unparsed line, a coverage warning, a join that did
    not resolve, a missing field the kind compares, or a row whose key was not measured. Fields the kind does not
    compare (FortiLink port_vlan has no oper_status) do not count.
    """
    coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
    if result.get("unparsed") or coverage.get("unparsed_lines"):
        return "unparsed"
    if coverage.get("warnings") or INCOMPLETE_WARNINGS.get(kind.name, frozenset()) & set(result.get("warnings") or ()):
        return "incomplete"
    if coverage.get("complete") is False:
        # A counter table must be complete as a whole (its trend needs every sample). Other kinds must have measured
        # their key and every value they compare: an unmeasured compared value would become a change (or hide one)
        # between snapshots. Only fields this kind does not store (FortiLink port_vlan has no oper_status) are
        # tolerated in missing_fields.
        missing = coverage.get("missing_fields")
        if (kind.trend or not isinstance(missing, list) or not missing
                or set(compared(kind)) & (set(missing) - unmeasured_by_source(result))):
            return "incomplete"
    for row in rows:
        if any(row.get(name) is None for name in required(kind)):
            return "unmeasured_key"
    return None


def redacted_keys(kind: Kind, before: list[dict[str, Any]], after: list[dict[str, Any]]) -> bool:
    """True when redaction changed a key or required field (two records could fall together under one key)."""
    names = required(kind)
    return any(tuple(one.get(name) for name in names) != tuple(two.get(name) for name in names)
               for one, two in zip(before, after)) or len(before) != len(after)

Plan = Callable[[Any, dict[str, Any]], list[dict[str, Any]]]
