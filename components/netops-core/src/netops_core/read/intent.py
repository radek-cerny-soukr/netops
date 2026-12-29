"""The intent check of a planned read: declared checks against normalized switch table results.

Pure function. The caller supplies the LAG and VLAN selectors, whether a LAG read lists LACP alone
and when a VLAN read counts as complete despite incomplete coverage."""
from __future__ import annotations

import math


def check_intent(plan_name, plans, read_switch, *, steps, normalize_port, membership, lag_flags, max_bytes, max_limit,
                 lag_selector, port_selector, lacp_only, complete_vlan):
    """Compare declared checks against normalized switch_read results for one invocation.

    steps(total) returns the progress reporter, normalize_port(value) the port record (ValueError for a name it
    refuses), membership(record, vlan_id) the VLAN membership of a port record and lag_flags the (letter, state)
    pairs of the aggregate member states. lag_selector(platform, name) and port_selector(platform, name) select
    the interface for LAG and VLAN reads (None for the whole table). A whole VLAN table must have exactly one
    row for the physical port. lacp_only(platform) says whether the LAG table omits static aggregates and
    complete_vlan(payload, coverage, complete) the completeness of a VLAN read.
    """
    def port_key(value, field="name"):
        try:
            return normalize_port(value)[field]
        except ValueError:
            # an enrolled aggregate name may carry characters that the port grammar refuses
            return value

    states = {name for _, name in lag_flags}
    reads, checks = {}, []
    progress = steps(sum(len(rows) for _, _, plan in plans for rows in plan.values()))
    for target, platform, plan in plans:
        for kind, rows in plan.items():
            for expected in rows:
                selector = expected["name"] if kind == "lag" else expected["port"]
                table = {"lag": "lag", "vlan": "port_vlan", "poe": "poe_port"}[kind]
                interface = selector
                if kind == "lag":
                    interface = lag_selector(platform, selector)
                elif kind == "vlan":
                    interface = port_selector(platform, selector)
                serial = expected.get("managed_switch")
                key = (target, table, interface, serial)
                if key not in reads:
                    args = {"target": target, "table": table, "max_bytes": max_bytes, "limit": max_limit}
                    if interface is not None:
                        args["interface"] = interface
                    if serial is not None:
                        args["managed_switch"] = serial
                    reads[key] = read_switch(args)
                progress.read(table)
                payload = reads[key]
                check = {"target": target, "kind": kind, "expected": expected}
                if "firmware_support" in payload:
                    check["firmware_support"] = payload["firmware_support"]

                coverage = payload.get("coverage", {})
                complete = coverage.get("complete") is True
                if kind == "vlan":
                    complete = complete_vlan(payload, coverage, complete)
                if (payload.get("status") not in ("ok", "empty") or not complete or payload.get("unparsed")
                        or payload.get("has_more") is not False or coverage.get("warnings")):
                    check.update(status="incomplete", reason="read_incomplete",
                                 read_status=payload.get("status", "unavailable"))
                    checks.append(check)
                    continue

                column = "name" if kind == "lag" else "port"
                field = "physical" if kind == "vlan" and interface is None else "name"
                wanted = port_key(selector, field)
                matches = [record for record in payload.get("records", ())
                           if port_key(record.get(column), field) == wanted]
                if kind == "lag" and len(matches) == 1:
                    members = matches[0].get("members")
                    if members is not None and all(
                        member.get("state") in states and isinstance(member.get("port"), str) for member in members
                    ):
                        ports = [port_key(member["port"]) for member in members]
                        if len(ports) == len(set(ports)):
                            active = sorted(port for port, member in zip(ports, members) if member["state"] == "bundled")
                            check.update(actual=active, status="pass" if active == sorted(
                                {port_key(member) for member in expected["active_members"]}) else "fail")
                elif kind == "lag" and not matches and not lacp_only(platform):
                    check.update(actual=None, status="fail", reason="lag_absent")
                elif kind == "vlan" and len(matches) == 1:
                    carried = membership(matches[0], expected["vlan_id"])
                    if carried["carries_vlan"] is not None:
                        actual = carried["tagging"] if carried["carries_vlan"] else "absent"
                        check.update(actual=actual, status="pass" if actual == expected["membership"] else "fail")
                elif kind == "poe" and len(matches) == 1:
                    actual = matches[0].get("power_w")
                    if type(actual) in (int, float) and 0 <= actual and math.isfinite(actual):
                        check.update(actual=actual, status="pass" if expected["min_w"] <= actual <= expected["max_w"] else "fail")
                if "status" not in check:
                    check.update(status="incomplete", reason="observation_missing_or_ambiguous")
                checks.append(check)
    statuses = {check["status"] for check in checks}
    status = "incomplete" if not checks or "incomplete" in statuses else "fail" if "fail" in statuses else "pass"
    return {"plan": plan_name, "status": status, "checks": checks}
