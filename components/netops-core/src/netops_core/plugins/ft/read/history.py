"""Fortinet rules of the history reads and of live topology.

The generic kinds, argument checks and row helpers are in ``netops_core.history_kinds``. This module adds what is
specific to FortiOS and FortiLink:

* which snapshot kinds one FortiGate (or one managed FortiLink switch) serves, and the planned step of a unit;
* the projection of normalized rows and the completeness of a FortiOS read;
* the reads of live topology on a FortiGate (local and per FortiLink child) and its coverage;
* the stored-output scope of a FortiOS snapshot and the VDOM proof of the sources of a read.

Services of the role are passed as arguments: ``request`` (the table dispatcher ``tables.request``),
``switch_sources`` (``sources.switch_sources``), ``parse_utc`` and ``utc_text`` (RFC 3339 converters of the store).
Policy refusals are ``netops_core.api.PolicyScopeError``; the role translates them to its own.

FortiOS rules of the stored snapshot history: output scope of a stored source, comparability of two snapshots,
the units of a window and the validation of a stored source list.

The role keeps the locks, the store, the audit and the dispatcher (`store.admit`, `changes._units`) and calls these
pure functions for the Fortinet part of each unit. Everything the role holds (the enrolled identity, the stored
listing, the kinds of the capture plan) arrives as a parameter, so the plugin imports only its own modules. A refusal
is `ValueError` with the text of the Helper 1.0.23; the role converts it to its own `StoreError`. Behaviour,
including the original refusals, is that of the Helper 1.0.23 (`history/changes.py`, `history/store.py`).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from netops_core import api
from netops_core.history_kinds import (
    INCOMPLETE_WARNINGS, KINDS, OVERVIEW_FACTS, ROUTE_PATH_KINDS, Kind, compared, requested, required, row_value,
    sort_key, step_id, table_step, unmeasured_by_source, window,
)

from . import fortios_vdom
from .clients import LEASE_SCOPE
from .triage_plan import needs_fortios_scope

# The scope of a neighbor or route row is its VRF, else its VDOM (the order of the 1.0.23 projection).
SCOPE_FIELDS = ("vrf", "vdom")

FORTINET = "fortinet"
ROUTE_KINDS = {FORTINET: ROUTE_PATH_KINDS}
LINK_KINDS = ("lldp", "interface", "lag", "port_vlan", "vlan")

# Compared values that a FortiOS catalogue source never prints, verified on its real output format. They stay None in
# every snapshot of that source, and snapshots read through different sources are never compared, so such a value
# can neither appear nor disappear as a change. Any other compared field that a read lacks (coverage.missing_fields)
# makes the snapshot incomplete.
SOURCE_UNMEASURED: dict[tuple[str, str], frozenset[str]] = {
    # FortiLink `diagnose switch-controller switch-info lldp neighbors-summary <serial>` has the columns Portname,
    # Status, Device-name, TTL, Capability, MED-type and Port-ID, no management address (FortiGate-80F 8.0.2,
    # tests/fixtures/real/fortinet/fortigate80f_8.0.2_build0251/managed_switch_lldp_1.txt).
    ("fortinet", "managed_switch_lldp"): frozenset({"management_ip"}),
    # FortiGate-local `diagnose lldp rx neighbor summary` prints port, MAC, chassis, port ID and system name per
    # neighbour, no management address (FortiGate-80F 8.0.2, .../fortigate80f_8.0.2_build0251/local_20261110/lldp.txt).
    ("fortinet", "lldp_summary"): frozenset({"management_ip"}),
    ("fortinet", "dhcp_leases"): frozenset({"vlan_id", "lease_seconds"}),
}

# The extra redundancy read of a FortiGate (ReadSpec arguments: id, query, fields); the overview adapters add theirs.
REDUNDANCY_READ = ("system_status", "system_status", ("redundancy",))

FORTI_REASONS = frozenset({
    "vdom_unverified", "vdom_scope_required", "vdom_membership_unverified", "vdom_context_unverified",
    "vdom_not_found", fortios_vdom.VDOM_ADMIN_GLOBAL,
})


# ---- kinds of one FortiGate ------------------------------------------------------------------------------------

def availability(kind: Kind, scope: Any, managed_switch: str | None = None, *,
                 request: Callable[..., tuple]) -> str | None:
    """None when one whole-table read serves the kind on this FortiGate (or managed switch), else the unit's reason.

    `request` is the role's table dispatcher (``tables.request``): an unavailable whole-table binding generally
    gives ``unsupported_platform``; a table that needs a per-port, per-address or per-aggregate selector gives
    ``source_limit``.
    """
    if kind.name in OVERVIEW_FACTS:
        return "source_limit"
    if managed_switch is not None and not kind.managed:
        return "unsupported_platform"
    if kind.name in ("wifi_clients", "user_devices"):
        return None
    if kind.name == "dhcp_binding":
        return "unsupported_platform"  # Compatibility kind for existing Cisco snapshots.
    if kind.name == "dhcp" and not scope.read_inventory.get(LEASE_SCOPE[0]):
        return "policy_scope"
    try:
        query, _, _ = request(FORTINET, kind.table, device_types=tuple(scope.device_types),
                              managed_switch=managed_switch, enabled_queries=tuple(scope.enabled_queries),
                              **kind.arguments)
    except ValueError as error:
        # The table exists, but only as a lookup of one port, address or aggregate: not a whole-table unit.
        text = str(error)
        if " is required" in text or "requires ip" in text:
            return "source_limit"
        return "unsupported_platform"
    if kind.table == "mac_entry" and managed_switch is None:
        # The FortiGate-local MAC table has its own reader (fortigate_tables.read_mac): it reads the enrolled
        # software switches; without one (or without its query) the answer would be "not applicable", not a table.
        if not scope.read_inventory.get("switches"):
            return "unsupported_platform"
        return None if "bridge_mac_table" in scope.enabled_queries else "policy_scope"
    return None if query is not None else "unsupported_platform"


def units(scope: Any, arguments: dict[str, Any], *, request: Callable[..., tuple],
          every: bool = False) -> list[tuple[str, str | None, str | None]]:
    """Every unit of one target in plan order: (kind, managed switch, reason or None when it is planned).

    FortiLink units follow the local unit of the same kind, serial by serial. managed_switches narrows the
    enrolled serials (it never adds one); a serial that is not enrolled is reported as policy_scope.
    """
    enrolled = tuple(scope.read_inventory.get("managed_switches", ())) if scope.platform == FORTINET else ()
    chosen = arguments.get("managed_switches")
    # Omitted = the local unit and every enrolled serial; [] = the local units only; [serials] = exactly
    # those serials (no local unit), so a continuation repeats exactly its (target, kind, serial).
    serials = list(enrolled) if chosen is None else list(dict.fromkeys(chosen))
    local = chosen is None or not chosen
    found = []
    for name in requested(arguments, every=every):
        kind = KINDS[name]
        if local and (kind.on_target or not kind.managed):
            found.append((name, None, availability(kind, scope, request=request)))
        if kind.managed and scope.platform == FORTINET:
            for serial in serials:
                reason = ("policy_scope" if serial not in enrolled
                          else availability(kind, scope, serial, request=request))
                found.append((name, serial, reason))
    return found


def step(kind: Kind, managed_switch: str | None = None) -> dict[str, Any]:
    """The planned step of one unit on a FortiGate: a table read, or the wifi/user-device read."""
    if kind.name == "user_devices":
        return {"id": kind.name, "tool": "ssh_read", "arguments": {"platform": FORTINET, "query": "user_devices"}}
    if kind.name == "wifi_clients":
        return {"id": kind.name, "tool": "wifi_clients", "arguments": {}}
    arguments: dict[str, Any] = {"table": kind.table, **kind.arguments}
    if managed_switch is not None:
        arguments["managed_switch"] = managed_switch
    return {"id": step_id(kind.name, managed_switch), "tool": "switch_read", "arguments": arguments}


def plan(scope: Any, arguments: dict[str, Any], *, request: Callable[..., tuple],
         parse_utc: Callable[[str], float], utc_text: Callable[[float], str],
         now: float | None = None) -> list[dict[str, Any]]:
    """PLANNERS['history_capture'] of a FortiGate: the switch_read step of every available unit, in plan order.

    A store-backed call (history_changes, client_inventory: it has no managed_switches and reads every kind
    without kinds) lists the reads that the current policy would authorize; a stored snapshot outside them is
    withheld.
    """
    every = "since" in arguments or "new_since" in arguments or "mac" in arguments
    if "since" in arguments:
        window(arguments, time.time() if now is None else now, parse_utc=parse_utc, utc_text=utc_text)
    return [step(KINDS[kind], serial) for kind, serial, reason in units(scope, arguments, request=request, every=every)
            if reason is None]


# ---- rows and completeness -------------------------------------------------------------------------------------

def project(kind: Kind, records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Stored rows of one unit: the key fields and the compared values of every normalized record.

    Values that the parser did not measure stay None (never 0); the scope of a neighbor or route row is its VRF or
    VDOM label, otherwise ``default``. Rows are sorted by key so equal tables store equal files.
    """
    rows = []
    for record in records:
        if not isinstance(record, dict):
            continue
        row = {name: row_value(record, name, SCOPE_FIELDS) for name in (*kind.key, *kind.values, *kind.multi)}
        # Retain the port-ID subtype for topology without treating it as a historical change.
        if kind.name == "lldp" and record.get("neighbor_port_subtype") == "ifName":
            row["neighbor_port_subtype"] = "ifName"
        rows.append(row)
    return sorted(rows, key=lambda row: sort_key(tuple(row.get(name) for name in (*kind.key, *kind.multi))))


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
                or set(compared(kind)) & (set(missing) - unmeasured_by_source(result, SOURCE_UNMEASURED))):
            return "incomplete"
    for row in rows:
        if any(row.get(name) is None for name in required(kind)):
            return "unmeasured_key"
    return None


# ---- live topology of a FortiGate ------------------------------------------------------------------------------

def snapshot_kind(spec: dict[str, Any]) -> tuple[str, str | None]:
    """One independently authorized store unit per concrete source, with a FortiLink serial when present."""
    identifier = spec["id"]
    if identifier.startswith("redundancy:"):
        # The unit name is limited to 32 characters. Overview read IDs are unique within a profile.
        return "red_" + identifier.split(":", 1)[1], None
    return identifier.split("@", 1)[0], spec["arguments"].get("managed_switch")


def topology_plan(scope: Any, *, switch_sources: Callable[[Any, dict[str, Any]], Any],
                  redundancy_queries: Iterable[tuple[str, str]],
                  ssh_step: Callable[[str, str, str], dict[str, Any]]) -> list[dict[str, Any]]:
    """The reads of live topology and snapshot capture on a FortiGate, neighbor and port identity evidence first.

    `switch_sources` is the role's ``sources.switch_sources`` (a table without a source is left out).
    `redundancy_queries` are the (read id, query) pairs of the redundancy reads that the role's overview adapters
    declare, after `REDUNDANCY_READ` and the identity read; `ssh_step` builds their step.
    """
    serials = scope.read_inventory.get("managed_switches", ())
    specs: list[dict[str, Any]] = []

    def add(kind: str, table: str, serial: str | None = None) -> None:
        spec = table_step(kind, table, serial)
        try:
            supported = bool(switch_sources(scope, spec["arguments"]))
        except ValueError:
            supported = False
        if supported:
            specs.append(spec)

    # Keep each enrolled FortiLink child's LLDP and port proof adjacent. A controller may
    # have more children than the live command budget; the proxy reports the omitted reads.
    for serial in sorted(serials):
        add("lldp", "lldp_neighbor", serial)
        add("interface", "interface", serial)
    add("lldp", "lldp_neighbor")
    add("interface", "interface")
    add("port_vlan", "port_vlan")
    # FortiOS offers an aggregate lookup for an explicitly selected interface.
    # The generic interface allowlist also contains physical ports, so it cannot
    # serve as a list of known aggregates. FortiLink lag uses the registered FortiLink reader.
    for serial in sorted(serials):
        add("lag", "lag", serial)
        add("port_vlan", "port_vlan", serial)
        add("vlan", "vlan", serial)
    add("vlan", "vlan")

    for name, query in redundancy_queries:
        specs.append(ssh_step(f"redundancy:{name}", FORTINET, query))
    return specs


def unavailable(scope: Any, specs: list[dict[str, Any]]) -> list[tuple[str, str | None]]:
    """Required coverage that has no qualified read for this FortiGate or FortiLink child."""
    available = {snapshot_kind(spec) for spec in specs}
    coverage: list[tuple[str, str | None]] = [("lldp", None)]
    coverage.extend((kind, None) for kind in LINK_KINDS[1:])
    coverage.extend((kind, serial) for serial in scope.read_inventory.get("managed_switches", ())
                    for kind in LINK_KINDS)
    if not any(kind.startswith("red_") for kind, _ in available):
        coverage.append(("redundancy", None))
    return sorted(set(coverage) - available, key=lambda unit: (unit[1] or "", unit[0]))


# ---- scope of the output of a FortiOS read ---------------------------------------------------------------------

def expected_disk_scope(auth: Any, item: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any] | None:
    """Bind stored output to the current enrollment and the semantics of that exact query."""
    names = auth.read_inventory.get("diagnostic_vdoms", ())
    if not names:
        return {"vdom_mode": "disable", "vdom": "root", "data_scope": "device"}
    if len(names) != 1:
        return None
    query = item["query"]
    if query == fortios_vdom.MEMBERSHIP_QUERY:
        if spec["arguments"].get("table") in {"vlan", "port_vlan"}:
            return {"vdom_mode": "multiple", "vdom": names[0], "data_scope": "vdom"}
        return {"vdom_mode": "multiple", "vdom": names[0], "data_scope": "all_vdoms",
                "projection": "interface_membership"}
    scope = fortios_vdom.DATA_SCOPES.get(query, "vdom")
    if query in fortios_vdom.MEMBERSHIP_READS:
        # The normalized reader projects these tables using the separately admitted membership proof.
        scope = "vdom"
    if scope == "vdom":
        return {"vdom_mode": "multiple", "vdom": names[0], "data_scope": scope}
    return None


def output_scope(auth: Any, source_scope: list[dict[str, Any]]) -> tuple[str, ...]:
    """All applicable FortiOS selectors carry consistent, proven output scope: () or (mode, vdom).

    Raises `api.PolicyScopeError` when a scope is unproven, device-wide, not owned or inconsistent.
    """
    if auth.ssh_platform != FORTINET:
        return ()
    applicable = [item for item in source_scope if needs_fortios_scope(item)]
    if not applicable:
        return ()
    found = set()
    for item in applicable:
        proof = item.get("data_scope", {})
        mode, vdom, output = (proof.get(key) for key in ("vdom_mode", "vdom", "data_scope"))
        if (mode, vdom, output) == ("disable", "root", "device"):
            found.add((mode, vdom))
            continue
        projected = (item["query"] == fortios_vdom.MEMBERSHIP_QUERY and output == "all_vdoms"
                     and proof.get("projection") == "interface_membership")
        if (mode != "multiple" or vdom not in auth.read_inventory.get("diagnostic_vdoms", ())
                or output != "vdom" and not projected):
            raise api.PolicyScopeError("unverified topology output scope")
        if output == "vdom" and fortios_vdom.DATA_SCOPES.get(item["query"]) == "device":
            raise api.PolicyScopeError("device-wide output is not a VDOM projection")
        if item["query"] in fortios_vdom.MEMBERSHIP_READS and not any(
            candidate["query"] == fortios_vdom.MEMBERSHIP_QUERY
            and candidate.get("data_scope") == {"vdom_mode": mode, "vdom": vdom, "data_scope": "all_vdoms",
                                               "projection": "interface_membership"}
            for candidate in applicable
        ):
            raise api.PolicyScopeError("interface ownership is not proven")
        found.add((mode, vdom))
    if len(found) != 1:
        raise api.PolicyScopeError("inconsistent topology output scope")
    return next(iter(found))


def result_reason(result: dict[str, Any], reasons: Iterable[str]) -> str:
    """The reason code of a read that is not usable for topology; `reasons` is the role's reason vocabulary."""
    for key in ("error_code", "reason", "status"):
        reason = result.get(key)
        if reason in FORTI_REASONS:
            return "policy_scope"
        if reason in reasons:
            return reason
        if reason == "unsupported":
            return "source_limit"
    if result.get("coverage", {}).get("missing_fields"):
        return "source_limit"
    return "unparsed"


SOURCE_KEYS = frozenset({"profile", "query", "parameters"})
SOURCE_OPTIONAL_KEYS = frozenset({"data_scope", "transport"})
DATA_SCOPE_KEYS = frozenset({"vdom", "vdom_mode", "data_scope", "projection"})
REST_SCOPE = {"vdom": "root", "data_scope": "vdom"}


# --- output scope of a stored source ----------------------------------------------------------------------------

def data_scope(read_inventory: Mapping[str, Any]) -> Callable[[dict[str, Any]], object]:
    """The output scope a stored FortiOS source may still have: no-VDOM root, or a VDOM enrolled now."""
    enrolled = tuple(read_inventory.get("diagnostic_vdoms", ()))

    def current(source: dict[str, Any]) -> object:
        stored = source.get("data_scope")
        if not isinstance(stored, dict):
            return None
        if stored.get("vdom_mode") == "disable" and stored.get("vdom") == "root":
            return stored
        if stored.get("vdom_mode") == "multiple" and stored.get("vdom") in enrolled:
            return stored
        return None
    return current


def check_rest_source(supplied: dict[str, Any], https_enrolled: object) -> None:
    """A stored FortiOS REST source needs an enrolled REST credential and the proven root VDOM scope.

    The role first requires the REST port of the enrolled identity, then calls this."""
    if not https_enrolled or supplied.get("data_scope") != REST_SCOPE:
        raise ValueError("FortiOS REST scope is not proven")


def check_output_scope(supplied: dict[str, Any], item: dict[str, Any], *, standard_verified: object,
                       current_scope: Callable[[dict[str, Any]], object] | None,
                       read_inventory: Mapping[str, Any]) -> bool:
    """The stored output scope of a FortiOS source (one for which `triage_plan.needs_fortios_scope` holds) against
    the enrollment now. Answers whether the VDOM membership read is a required source of the step too (a
    multi-VDOM read that depends on it); the role then adds that source to its required set."""
    proof = supplied.get("data_scope")
    if not standard_verified or not proof or current_scope is None:
        raise ValueError("FortiOS output scope is absent")
    mode, vdom, output = (proof.get(name) for name in ("vdom_mode", "vdom", "data_scope"))
    projected_membership = (supplied["query"] == fortios_vdom.MEMBERSHIP_QUERY
                            and output == "all_vdoms"
                            and proof.get("projection") == "interface_membership")
    if (mode == "disable" and (vdom, output) != ("root", "device")
            or mode == "multiple" and (
                vdom not in read_inventory.get("diagnostic_vdoms", ())
                or not (output == "vdom" or projected_membership))
            or mode not in ("disable", "multiple") or current_scope(item) != proof):
        raise ValueError("FortiOS output scope changed")
    return mode == "multiple" and supplied["query"] in fortios_vdom.MEMBERSHIP_READS


# --- comparability of two snapshots -----------------------------------------------------------------------------

def _sources(record: dict[str, Any]) -> dict[str, Any]:
    found = {}
    for source in record["source_scope"]:
        handle = json.dumps({"profile": source["profile"], "query": source["query"],
                             "parameters": source["parameters"], "transport": source.get("transport", "ssh")},
                            sort_keys=True)
        found[handle] = source.get("data_scope")
    return found


def comparable(one: dict[str, Any], two: dict[str, Any]) -> bool:
    """Whether two snapshots of a unit measured the same thing: the same step and the same executed sources with
    the same parameters, transport and proven output scope. A different catalogue source, join, VLAN or VDOM
    coverage is not comparable. The only accepted difference: an empty table skips the joins of its rows, so a
    snapshot without rows may have a subset of the other's sources (with equal scopes where both have one)."""
    if one["step"] != two["step"]:
        return False
    first, second = _sources(one), _sources(two)
    if any(first[handle] != second[handle] for handle in first.keys() & second.keys()):
        return False
    if first.keys() == second.keys():
        return True
    if not one["rows"] and first.keys() < second.keys():
        return True
    return not two["rows"] and second.keys() < first.keys()


# --- the units of a window --------------------------------------------------------------------------------------

Unit = tuple[str, str | None]


def enrolled_switches(platform: str, read_inventory: Mapping[str, Any]) -> set[str]:
    """Only a FortiGate enrollment can disclose managed switch serials in a history window."""
    return set(read_inventory.get("managed_switches", ())) if platform == FORTINET else set()


def window_units(*, authorized: set[Unit], explicit: frozenset[str], wanted: list[str], default_kinds: Iterable[str],
                 kind_order: Iterable[str], requested: Iterable[tuple[str, str | None, str | None]],
                 stored: Iterable[Unit], enrolled_switches: set[str]) -> tuple[list[Unit], list[tuple[Unit, str]]]:
    """(units to evaluate, units with a public reason) of the selected kinds for this enrolled identity.

    Evaluated: every authorized unit that is stored, every authorized unit of a default kind, and with kinds every
    authorized unit of an explicitly named kind (no snapshot yet = no_baseline). Reasons: an explicitly named kind
    that the platform or the current policy does not serve on this target keeps its reason (unsupported_platform,
    source_limit, policy_scope), as does an available unit the policy refuses; a stored unit that is no longer
    authorized is policy_scope of its kind, with its managed switch only when that switch is enrolled now (else by
    kind only, next to any other reason of that kind).

    The role passes `authorized` (the units of the authorized steps), `requested` (the (kind, managed switch,
    reason) triples of the capture plan for the explicit kinds; empty without them), `stored` (the (kind, managed
    switch) of every stored unit), `enrolled_switches` (the managed switches enrolled now, empty off FortiGate),
    the default kinds and the kinds in their display order.
    """
    default_kinds = frozenset(default_kinds)
    found = {item for item in authorized if item[0] in explicit or item[0] in default_kinds}
    reasons: dict[tuple[str, str | None], str] = {}
    if explicit:
        served = {name for name, _ in authorized}
        for name, serial, reason in requested:
            if (name, serial) in authorized:
                found.add((name, serial))
            elif name not in served or reason is None:
                # A kind this target serves through other units (FortiGate counters per FortiLink switch) does not
                # report its unavailable local unit; a kind it does not serve at all keeps the reason.
                reasons[(name, serial)] = reason or "policy_scope"
    withheld: set[str] = set()
    for kind, managed_switch in stored:
        item = (kind, managed_switch)
        if kind not in wanted:
            continue
        if item in authorized:
            found.add(item)
        elif item[1] is None or item[1] in enrolled_switches:
            reasons.setdefault(item, "policy_scope")
        else:
            withheld.add(kind)  # a serial that is not enrolled now: reported by kind only
    order = {name: index for index, name in enumerate(kind_order)}

    def position(item):
        return order[item[0]], item[1] or ""
    evaluated = sorted((item for item in found if item[0] in wanted), key=position)
    listed = [((item[0], item[1]), reasons[item]) for item in sorted(reasons, key=position)
              if item[0] in wanted and item not in found]
    listed += [((kind, None), "policy_scope") for kind in sorted(withheld, key=order.get)
               if reasons.get((kind, None)) != "policy_scope"]
    return evaluated, sorted(listed, key=lambda pair: position(pair[0]))


# --- the stored source list -------------------------------------------------------------------------------------

def check_sources(source_scope: object) -> list[dict[str, Any]]:
    """The source list of a stored snapshot: every source with its profile, query, parameters, transport and scope."""
    if not isinstance(source_scope, list) or not source_scope:
        raise ValueError("source_scope lists every source of the snapshot")
    for source in source_scope:
        if (not isinstance(source, dict) or not SOURCE_KEYS <= set(source) <= SOURCE_KEYS | SOURCE_OPTIONAL_KEYS
                or not isinstance(source["profile"], str) or not isinstance(source["query"], str)
                or source.get("transport", "ssh") not in ("ssh", "https")
                or ("data_scope" in source and (
                    not isinstance(source["data_scope"], dict)
                    or not set(source["data_scope"]) <= DATA_SCOPE_KEYS
                    or not all(isinstance(value, str) for value in source["data_scope"].values())))
                or not isinstance(source["parameters"], dict)
                or not all(isinstance(k, str) and isinstance(v, (str, int)) and not isinstance(v, bool)
                           for k, v in source["parameters"].items())):
            raise ValueError("invalid source scope")
    return source_scope
