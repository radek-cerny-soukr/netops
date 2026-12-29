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

The table of kinds, the validation of the arguments, the step identifiers and the row helpers are the Core's
(``netops_core.history_kinds``). What belongs to a FortiGate (availability of a kind, its units and planned steps) is
the Fortinet plugin's, reached through ``plugin_host``; this module dispatches by the profile of the target and keeps
the rules of the other families.
"""

from __future__ import annotations

from dataclasses import replace
from functools import cache
import time
from typing import Any, Callable

from netops_core import history_kinds as core
from netops_core.history_kinds import (  # noqa: F401  (the public names of this module)
    BYTE_FIELDS, COUNTER_FIELDS, DEFAULT_ALIAS, DEFAULT_KINDS, INCOMPLETE_WARNINGS, KINDS, MAX_WINDOW_SECONDS,
    OVERVIEW_FACTS, SPEED_FIELD, UNITS, Kind, comparable, compared, explicit, keyed, parse_step_id, public_key,
    redacted_keys, requested, required, sort_key as _sort_key, step_id,
)
from netops_core.platforms import MANIFEST
from netops_core.tools import PlanArgumentError

# registry, tables and plugin_host are imported when a call runs: the registry imports this package.

FORTINET = "fortinet"

# The scope of a neighbor or route row is its VRF or VDOM label, otherwise ``default``.
_SCOPE_FIELDS = ("vrf", "vdom")

# Only the Linux IPv4 table reports these attributes for every path.
ROUTE_FIELDS = ("metric", "linkdown", "dead")
LINUX_ROUTE4 = replace(KINDS["route4"], multi=(*KINDS["route4"].multi, *ROUTE_FIELDS))
# FortiOS alone among the Fortinet profiles uses the extended paths.
ROUTE_PATH_PLATFORMS = frozenset(
    spec.helper for spec in MANIFEST.values()
    if spec.helper and (spec.vendor in {"cisco", "extreme", "arista", "juniper"} or spec.helper == FORTINET)
)


def for_platform(name: str, platform: str) -> Kind:
    if name in core.ROUTE_PATH_KINDS and platform in ROUTE_PATH_PLATFORMS:
        return core.ROUTE_PATH_KINDS[name]
    return LINUX_ROUTE4 if platform == "linux" and name == "route4" else KINDS[name]


def _plugin(name: str, platform: str, request: dict[str, Any]) -> Any:
    from .. import plugin_host
    return plugin_host.plugin_call("history." + name, platform, request)


def _fortinet() -> Any:
    from .. import plugin_host
    return plugin_host.family_layer(FORTINET, "read.topology_fortinet")


def extreme() -> Any:
    """The Extreme part of the snapshot history, of topology and of the Admin ledger."""
    from .. import plugin_host
    return plugin_host.family_layer("exos", "read.topology_exos")


def availability(kind: Kind, scope: Any, managed_switch: str | None = None) -> str | None:
    """None when one whole-table read serves the kind on this profile, else the reason code of the unit."""
    fortinet = _fortinet()
    if scope.platform in fortinet.PLATFORMS:
        return fortinet.history_availability(kind, scope, managed_switch, call=_plugin)
    from .. import tables
    if kind.name in OVERVIEW_FACTS:
        return "source_limit"
    if managed_switch is not None and not kind.managed:
        return "unsupported_platform"
    profile = scope.platform
    if kind.name == "wifi_clients":
        return None if profile == "ruckus_unleashed" else "unsupported_platform"
    if kind.name == "user_devices":
        return "unsupported_platform"
    if (reason := extreme().kind_unavailable(kind, profile)) is not None:
        return reason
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
    if kind.table == "interface_errors":
        from .. import port_errors
        return None if profile in port_errors.PROFILES else "unsupported_platform"
    if kind.table == "port_vlan":
        return None if query is not None or tables.BINDINGS.get(profile, {}).get("port_vlan") else "unsupported_platform"
    return None if query is not None else "unsupported_platform"


def step(kind: Kind, managed_switch: str | None = None, *, profile: str | None = None) -> dict[str, Any]:
    from .. import plugin_host
    fortinet = _fortinet()
    if profile in fortinet.PLATFORMS:
        return fortinet.history_step(kind, managed_switch, call=_plugin)
    if kind.name == "user_devices":
        return {"id": kind.name, "tool": "ssh_read", "arguments": {"platform": profile, "query": "user_devices"}}
    if kind.name == "wifi_clients":
        planned = plugin_host.ru_layer("read.history_ruckus").wifi_clients_step(kind, profile)
        return planned or {"id": kind.name, "tool": "wifi_clients", "arguments": {}}
    arguments: dict[str, Any] = {"table": kind.table, **kind.arguments}
    if managed_switch is not None:
        arguments["managed_switch"] = managed_switch
    return {"id": step_id(kind.name, managed_switch), "tool": "switch_read", "arguments": arguments}


def units(scope: Any, arguments: dict[str, Any], *, every: bool = False) -> list[tuple[str, str | None, str | None]]:
    """Every unit of one target in plan order: (kind, managed switch, reason or None when it is planned).

    FortiLink units follow the local unit of the same kind, serial by serial. managed_switches narrows the
    enrolled serials (it never adds one); a serial that is not enrolled is reported as policy_scope.
    """
    fortinet = _fortinet()
    if scope.platform in fortinet.PLATFORMS:
        return fortinet.history_units(scope, arguments, every, call=_plugin)
    # Omitted = the local unit and every enrolled serial; [] = the local units only; [serials] = exactly
    # those serials (no local unit). Only a FortiGate has managed switches.
    chosen = arguments.get("managed_switches")
    local = chosen is None or not chosen
    return [(name, None, availability(KINDS[name], scope)) for name in requested(arguments, every=every)
            if local and (KINDS[name].on_target or not KINDS[name].managed)]


def plan(scope: Any, arguments: dict[str, Any]) -> list[dict[str, Any]]:
    """PLANNERS['history_capture']: the switch_read step of every available unit of one target, in plan order.

    A store-backed call (history_changes, client_inventory: it has no managed_switches and reads every kind
    without kinds) lists the reads that the current policy would authorize; a stored snapshot outside them is
    withheld.
    """
    fortinet = _fortinet()
    if scope.platform in fortinet.PLATFORMS:
        from . import store
        return fortinet.history_plan(scope, arguments, store=store, call=_plugin)
    every = "since" in arguments or "new_since" in arguments or "mac" in arguments
    if "since" in arguments:
        window(arguments, time.time())
    return [step(KINDS[kind], serial, profile=scope.platform) for kind, serial, reason in units(scope, arguments, every=every)
            if reason is None]


def _instant(field: str, value: str) -> float:
    """An RFC 3339 UTC time that names a real calendar instant; anything else refuses the call as an argument."""
    from . import store
    try:
        return store.parse_utc(value)
    except (TypeError, ValueError, OverflowError):
        raise PlanArgumentError(field, "%s is not a valid RFC 3339 UTC time" % field) from None


def window(arguments: dict[str, Any], now: float, *, latest: float | None = None) -> tuple[float, float]:
    """(since_at, as_of) of a history_changes call; an impossible window refuses the whole call as an argument.

    `now` is the planning time of the call (plan["started_at"] in the tool), so the planner and the report use the
    same absolute bounds. An until after now (or after `latest`, the current clock of a later check) is an error,
    without tolerance.
    """
    from . import store
    return core.window(arguments, now, parse_utc=store.parse_utc, utc_text=store.utc_text, latest=latest)


# ---- projection of normalized rows to key and compared values -------------------------------------------------

def project(kind: Kind, records: Any) -> list[dict[str, Any]]:
    """Stored rows of one unit: the key fields and the compared values of every normalized record.

    Values that the parser did not measure stay None (never 0); the scope of a neighbor or route row is its VRF or
    VDOM label, otherwise ``default``. Rows are sorted by key so equal tables store equal files.
    """
    rows = []
    for record in records:
        if not isinstance(record, dict):
            continue
        row = {name: core.row_value(record, name, _SCOPE_FIELDS) for name in (*kind.key, *kind.values, *kind.multi)}
        # Retain the port-ID subtype for topology without treating it as a historical change.
        if kind.name == "lldp" and record.get("neighbor_port_subtype") == "ifName":
            row["neighbor_port_subtype"] = "ifName"
        rows.append(row)
    return sorted(rows, key=lambda row: _sort_key(tuple(row.get(name) for name in (*kind.key, *kind.multi))))


# Compared values that a catalogue source never prints, verified on its real output format. They stay None in every
# snapshot of that source, and snapshots read through different sources are never compared (changes.comparable),
# so such a value can neither appear nor disappear as a change. Any other compared field that a read lacks
# (coverage.missing_fields) makes the snapshot incomplete. The sources of a FortiGate are the plugin's; these are the
# sources of the other families.
OTHER_SOURCE_UNMEASURED: dict[tuple[str, str], frozenset[str]] = {
    ("exos", "dhcp_server"): frozenset({"vlan_id", "hostname", "expiry"}),
}


@cache
def source_unmeasured() -> dict[tuple[str, str], frozenset[str]]:
    """The unmeasured values of every source: the plugin's table and the other families'."""
    from .. import plugin_host
    from netops_core.api import Family
    from netops_core.registry import layer
    return {**plugin_host.capability("history.SOURCE_UNMEASURED", FORTINET), **OTHER_SOURCE_UNMEASURED,
            **layer(Family.CISCO, "read.hcfg").history_kinds__source_unmeasured()}


def unmeasured_by_source(result: dict[str, Any]) -> frozenset[str]:
    """The compared fields that every source of this read never prints; all sources must agree."""
    return core.unmeasured_by_source(result, source_unmeasured())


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


Plan = Callable[[Any, dict[str, Any]], list[dict[str, Any]]]
