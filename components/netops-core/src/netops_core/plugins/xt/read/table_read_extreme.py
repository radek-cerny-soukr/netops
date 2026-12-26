"""The steps of the normalized and planned reads of the Helper that only Switch Engine (EXOS) and Fabric Engine have.

The Helper asks for a step by its name at a fixed point and hands over what the step needs of the role: `engine` (its
names are read at each use), the state `p` of one normalized read, or the services `s` and the request `ask` of a whole
table. STEPS lists the platforms that each step serves."""

from __future__ import annotations

_EXOS, _FABRIC_ENGINE = frozenset({"exos"}), frozenset({"fabric_engine"})
STEPS = {
    # one normalized read
    "session_table": _FABRIC_ENGINE, "read_state": _EXOS, "accepted_exit": _EXOS,
    # a whole table of switch_read
    "switch_table": _FABRIC_ENGINE, "table_claim": _EXOS, "join_early": _EXOS,
    # planned reads
    "planned_read": _FABRIC_ENGINE, "bind_planned_login": _EXOS,
}


def session_table(engine, p):
    return engine._fabric_engine_table(p.auth, p.table, p.query, p.command, p.parameters or {})


def read_state(engine, p):
    state = p.state
    if p.query in p.tables.EXOS_ROUTING_QUERIES.values():
        if p.holder.get('unexpected_stderr'):
            state = 'unparsed'
        elif p.query == 'ospf_neighbors' and p.rc == 250 and p.cleaned == '\n':
            state = 'empty'
    if p.query == 'lag_summary' and state == 'empty':
        # A valid empty EXOS sharing table has a zero-group footer.
        state = 'unparsed'
    return state


def accepted_exit(engine, p):
    return engine.normalization.exos_exit_250(p.profile, p.rc, p.cleaned, command=p.command)


def switch_table(engine, tables, auth, table, vlan_id, mac, ip, interface, managed_switch, baseline, summary, vr, vrf,
                 address_family):
    if baseline is not None or summary is not None:
        raise ValueError("Fabric Engine reads return current counters without a baseline or summary")
    profile = auth.ssh_platform
    query, parameters, filters = tables.request(profile, table, vlan_id, mac, ip, auth.device_types,
                                                interface, managed_switch, vr, vrf, address_family,
                                                enabled_queries=auth.enabled_queries)
    if query is None:
        return {"target": auth.alias, **engine._fabric_engine_table(auth, table, None, None, {})}
    result = engine.normalized_query(auth, profile, query, table, parameters)
    prefix_lookup = filters.pop("prefix_lookup", None)
    result["records"] = [row for row in result["records"] if all(row.get(k) == v for k, v in filters.items())]
    if prefix_lookup is not None:
        result["records"] = tables.longest_prefix(result["records"], prefix_lookup)
    if filters or prefix_lookup is not None:
        result["coverage"]["parsed_records"] = len(result["records"])
    if result["status"] == "ok" and not result["records"]:
        result["status"] = "empty"
    return {"target": auth.alias, **result}


def table_claim(engine, s, ask, read):
    if ask.table == 'dhcp_binding':
        return s.read_leases(ask.auth, ask.interface, lambda slots: read(ask.query, ask.table, slots))
    return None


def join_early(engine, s, ask, result, read):
    if ask.table == 'interface':
        return s.port_vlan.join_interfaces(ask.auth, result, read)
    return None


def planned_read(engine, auth, arguments):
    profile, query = arguments["platform"], arguments["query"]
    parameters = arguments.get("parameters") or {}
    _, command, _ = engine._ssh_read_state(auth, profile, query, parameters)
    text, rc, _, _, details, failure = engine._fabric_engine_capture(auth, query, command, parameters)
    result = {"ok": details["status"] in {"ok", "empty", "not_applicable"},
              "status": details["status"], "text": text, "rc": rc, "normalized": details, **failure}
    engine._record_planned_scope(profile, query, parameters, result)
    return result


def bind_planned_login(engine, auth, stack):
    token = engine._PLANNED_EXOS_EXEC.set({"stack": stack, "credential": engine.DeviceCredential(auth)})
    stack.callback(engine._PLANNED_EXOS_EXEC.reset, token)
