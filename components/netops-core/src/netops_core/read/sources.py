"""Concrete catalogue inputs shared by planned reads and stored snapshots."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from netops_core import api


def source(profile, query, parameters=None, *, transport="ssh", required=True):
    return {"profile": profile, "query": query, "parameters": dict(parameters or {}),
            "transport": transport, "required": required}


def add_source(result, profile, enabled, name, values=None, *, required=True, optional_query=False):
    """Append a table selector or join in reader order."""
    if name is not None and (not optional_query or name in enabled):
        result.append(source(profile, name, values, required=required))


def step_sources(scope, tool, arguments, *, switch_sources, rest_clients, rest_profile, rest_queries):
    if tool == "switch_read":
        return switch_sources(scope, arguments)
    if tool == "ssh_read":
        return [source(arguments["platform"], arguments["query"], arguments.get("parameters"))]
    if tool == rest_clients and not set(arguments) - {"target"}:
        return [source(rest_profile, query, transport="https") for query in rest_queries]
    raise ValueError("unsupported planned source")


def commands(item, inventory, *, policy, single_cost=None):
    """Validate the rendered read before counting the adapter's wire commands."""
    profile, query, parameters = item["profile"], item["query"], item["parameters"]
    if policy.is_read_sequence(profile, query):
        return len(policy.render_read_sequence(profile, query, parameters, inventory)[1])
    policy.render_read_query(profile, query, parameters, inventory)
    return 1 if single_cost is None else single_cost(profile, query)


def session_scope(item):
    return {field: item[field] for field in ("profile", "query", "parameters", "transport")}


def switch_sources(scope, args, *, request, selectors):
    """Resolve the table request before the adapter selects readers and joins."""
    query, parameters, _ = request(
        scope.platform, args["table"], args.get("vlan_id"), args.get("mac"), args.get("ip"),
        scope.device_types, args.get("interface"), args.get("managed_switch"), vr=args.get("vr"),
        vrf=args.get("vrf"), address_family=args.get("address_family"), enabled_queries=scope.enabled_queries,
    )
    return selectors(scope, args, query, parameters)


def identity_query(profile, profiles, queries):
    return queries.get(profile) if profile in profiles else None


# ---- Planned reads and table selection: the computing core of the role's read functions.
#
# The role keeps the audit decorator, the context variables, the exit stack, the locks and the services; what it
# keeps it hands to these functions as parameters. They raise only the errors of this module and of `api`; the role
# converts them to its own types at its boundary (same text and code).

class ReadLimit(api.PluginError):
    """A per-target limit of the endpoint location was reached; `str()` is the reason code."""


def run_planned(spec, budget, *, new_counter, bind, dispatch, exceeded):
    """One authorized plan step: validate the plan, run the reader under the reserved cost, check the sources.

    new_counter  new_counter(cost) -> the counter of the reserved commands (with `sent` and `exceeded`); it is
                 built after the plan is validated
    bind         bind(allowed, used, counter) -> context manager that publishes the allowed sources, the list the
                 reader appends the sources it ran to and the counter to the reader, and restores them on exit
    dispatch     dispatch(tool, arguments, step_id) -> result of the reader of the tool
    exceeded     the error type for a spent reservation, constructed with the number of commands sent

    A refusal or failure after the plan was accepted carries `planned_commands` (a spent reservation: `sent`) and
    `planned_sessions`, what the step really used.
    """
    if not spec.get("sources") or type(spec.get("cost")) is not int or spec["cost"] < 1:
        raise api.PolicyScopeError("read has no authorized source plan")
    allowed = [session_scope(item) for item in spec["sources"]]
    used = []
    counter = new_counter(spec["cost"])
    started = None

    def sessions():
        return 0 if started is None else budget.sessions - started

    def over():
        error = exceeded(counter.sent)
        error.planned_sessions = sessions()
        return error

    def spent(error):
        try:
            error.planned_commands, error.planned_sessions = counter.sent, sessions()
        except AttributeError:
            pass
        return error

    try:
        with bind(allowed, used, counter):
            budget.begin_read()
            started = budget.sessions
            result = dispatch(spec["tool"], spec["arguments"], spec["id"])
            budget.remaining()
    except Exception as error:
        if counter.exceeded:
            raise over() from None
        spent(error)
        raise
    if counter.exceeded:
        # A reader may turn the refusal into a failed table result: the cause is the reservation.
        raise over()
    expected = [session_scope(item) for item in spec["sources"] if item["required"]]
    actual = [session_scope(item) for item in used]
    if result.get("ok") and any(item not in actual for item in expected):
        raise spent(api.PolicyScopeError("a required source did not run"))
    return {**result, "source_scope": used, "sessions": sessions(), "commands": counter.sent}


@dataclass(frozen=True, slots=True)
class TableAsk:
    """What the family hooks of `switch_table_data` are asked about."""

    auth: Any
    profile: str
    table: str
    query: str | None
    parameters: dict | None
    filters: dict
    vlan_id: Any = None
    mac: Any = None
    ip: Any = None
    interface: Any = None
    managed_switch: Any = None
    vrf: Any = None


def _first(families, name, *args):
    for family in families:
        hook = getattr(family, name, None)
        if hook is not None and (answer := hook(*args)) is not None:
            return answer
    return None


def _any(families, name, *args):
    return any(hook(*args) for family in families if (hook := getattr(family, name, None)) is not None)


def switch_table_data(auth, table, vlan_id=None, mac=None, ip=None, interface=None, managed_switch=None,
                      baseline=None, summary=None, vr=None, vrf=None, address_family=None, *, s):
    """The complete normalized result of one switch_read table before paging (every branch of the reader).

    Services `s` (a namespace the caller supplies):
      families            ordered family objects; a family without a hook is not asked, the first answer other
                          than None wins unless said otherwise
      tables              request parse literal longest_prefix vlan MANAGED_READERS (the table registry)
      port_errors         SUMMARY_MODES key decode_baseline shape read(auth, interface, normalized_query)
      port_vlan           read(auth, reader, interface) join_vlans(auth, result, reader)
      ip_interfaces       join(profile, result, enabled_queries, reader)
      normalized_query    normalized_query(auth, profile, query, table, parameters=None)
      read_queries        the catalogue {profile: {query: Query}}
    Hooks (`ask` is the `TableAsk`, `read(query, table, parameters=None)` one normalized read of the target):
      table_counters(s, profile) -> bool    the family reads the counters through the table path
      preflight(s, ask)                     refuse before any read
      table_claim(s, ask, read)             whole read of a table, before the unsupported-table check
      unsupported_exempt(s, ask) -> bool    a request without a query that is still served
      unsupported_detail(s, ask, result)    the unsupported answer of the family
      table_claim_late(s, ask, read)        whole read of a table, after the unsupported-table check
      join_early(s, ask, result, read)      joins of the table before the VLAN join
      join_late(s, ask, result, read)       joins of the table after the managed switch is named (the generic
                                            ip_interface join runs when no family answers)
      narrow(s, ask, result)                edit the filters (in place) and the result before they apply
    """
    families, tables, port_errors = s.families, s.tables, s.port_errors
    profile = auth.ssh_platform
    counters_key = previous = None
    if table == "interface_errors":
        if summary is not None and summary not in port_errors.SUMMARY_MODES:
            raise ValueError("summary is counts or changes")
        # The baseline is checked before any device read.
        counters_key = port_errors.key(auth.alias, profile, interface, managed_switch)
        previous = port_errors.decode_baseline(baseline, counters_key) if baseline is not None else None
    elif baseline is not None or summary is not None:
        raise ValueError("baseline and summary apply only to table interface_errors")
    if table == "interface_errors" and not _any(families, "table_counters", s, profile):
        tables.request(profile, table, vlan_id, mac, ip, auth.device_types, interface, managed_switch, vr=vr, vrf=vrf,
                       address_family=address_family)
        result = port_errors.shape(port_errors.read(auth, interface, s.normalized_query), counters_key, previous, summary)
        return {"target": auth.alias, **result}
    query, parameters, filters = tables.request(profile, table, vlan_id, mac, ip, auth.device_types, interface,
                                                managed_switch, vr=vr, vrf=vrf, address_family=address_family,
                                                enabled_queries=auth.enabled_queries)
    ask = TableAsk(auth, profile, table, query, parameters, filters, vlan_id, mac, ip, interface, managed_switch, vrf)

    def read(name, output_table, slots=None):
        return s.normalized_query(auth, profile, name, output_table, slots)

    for family in families:
        if (hook := getattr(family, "preflight", None)) is not None:
            hook(s, ask)
    result = _first(families, "table_claim", s, ask, read)
    if result is not None:
        pass
    elif query is None and not _any(families, "unsupported_exempt", s, ask):
        result = tables.parse(profile, table, None, "", status="unsupported")
        for family in families:
            if (hook := getattr(family, "unsupported_detail", None)) is not None:
                hook(s, ask, result)
    elif (result := _first(families, "table_claim_late", s, ask, read)) is not None:
        pass
    elif table == "port_vlan":
        result = s.port_vlan.read(auth, lambda name, output_table, slots=None: read(name, output_table, slots), interface)
    else:
        result = read(query, table, parameters)
    if (joined := _first(families, "join_early", s, ask, result, read)) is not None:
        result = joined
    if table == "vlan":
        result = s.port_vlan.join_vlans(auth, result, lambda name, other: read(name, other))
    if managed_switch is not None:
        result["managed_switch"] = managed_switch
    joined = _first(families, "join_late", s, ask, result, read)
    if joined is not None:
        result = joined
    elif table == "ip_interface":
        result = s.ip_interfaces.join(profile, result, auth.enabled_queries, lambda name, other: read(name, other))
    # The filter is applied after the full capture has been classified. A bad
    # line outside the matching rows must still make coverage incomplete.
    for family in families:
        if (hook := getattr(family, "narrow", None)) is not None and (narrowed := hook(s, ask, result)) is not None:
            result = narrowed
    result["records"] = [row for row in result["records"] if all(row.get(k) == v for k, v in filters.items())]
    if table == "route" and ip is not None and query is not None \
            and "{address}" not in s.read_queries[profile][query].command:
        result["records"] = tables.longest_prefix(result["records"], tables.literal(ip)[1])
    if table == "interface_errors":
        result = port_errors.shape(result, counters_key, previous, summary)
    return {"target": auth.alias, **result, "ok": result["status"] in ("ok", "empty", "not_applicable")}


def charge_target_read(target_reads, alias, limit, take=None):
    """Charge one read of an endpoint-location run to the target: its limit first, then the shared cap `take`.

    `target_reads` maps the alias to the reads sent so far; the caller holds the lock of the budget.
    """
    if target_reads[alias] >= limit:
        raise ReadLimit("target_read_limit")
    if take is not None:
        take()
    target_reads[alias] += 1


def with_resolution(result, resolved, identity):
    """The location result of a host name: the resolution step in front of the wired and wireless result."""
    coverage = result["coverage"]
    missing = list(result["missing"])
    verdict = result["verdict"]
    if verdict == "not_found_in_checked_data":
        verdict = "incomplete"
        missing.append({"vantage": None, "table": "endpoint", "reason": "location_not_observed"})
        coverage = {**coverage, "complete": False}
    return {**result, "endpoint": resolved["endpoint"], "resolution": identity, "verdict": verdict,
            "vantage": resolved["vantage"] + result["vantage"], "missing": missing, "coverage": coverage}
