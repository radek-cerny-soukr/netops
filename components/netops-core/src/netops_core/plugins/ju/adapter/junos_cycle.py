"""Port bounce and PoE cycle of one Junos port.

New requests use the shared one-shot journal. The timer-based runner below describes
the historical operation whose records still need recovery.

Both run as one journaled operation through the same admission as apply (target, enrollment, budgets, blocking, audit
log, notification) and behind the commit confirmed safeguard of exec_junos.py. The plan is a plan of an action-only
table (port-bounce, inline-power): its commands are the change session "set interfaces <if> disable" (bounce) or
"set poe interface <if> disable" (PoE) ending with "commit confirmed 10 comment netops-change", its inverse the delete
of that statement.

Order: the state before, the margin of the own timer, the change session (the commit confirmed restarts the timer),
postcheck and audit of the off state, the observed off state, a pause of HOLD_SECONDS, the immediate return of
exec_junos.revert_now (the inverse lines committed with a plain "commit comment netops-<id>-revert", which ends the
own timer and keeps the state before; it is never committed with commit confirmed, because an expiry would return the
state before the newest commit confirmed, which is the disabled port, measured in verification), the check of the
configuration against the state before and the observed on state. Until the plain commit the expiry of the timer
returns the port to the state before, so an interrupted operation settles like any other Junos change (execute.py
recover). A link or a powered device that does not return within the wait leaves the configuration as before, with the
operational failure recorded; a PoE cycle without restored power finishes as reverted.

Not measured on a physical port: the time until a link is up again (vJunos: ge-0/0/9 is a virtual port) and all of PoE
(vJunos has no PoE controller): the PoE layout comes from the Juniper EX documentation
(tests/fixtures/junos_junos_port_maintenance/PROVENANCE.md).
"""
from __future__ import annotations

import json

from netops_core import plan_state
from netops_core.api import ANSWER_UNREADABLE, DEVICE_STATE_CHANGED, OPERATION_UNFINISHED, Rejected
from netops_core.domain import Role
from netops_core.host import current_host, role_callback

from ..plan import junos

fortios = plan_state

BOUNCE = "port-bounce"
POE = "poe-cycle"
TABLES = {BOUNCE: junos.BOUNCE_TABLE, POE: junos.POE_CYCLE_TABLE}
ACTION_CHANGES = {action: {"admin-state": "disabled"} for action in TABLES}
OFF_WAIT_SECONDS = 10
HOLD_SECONDS = 5
LINK_WAIT_SECONDS = 30
POE_ON_WAIT_SECONDS = 60
POLL_SECONDS = 2
LINK_NOT_BACK = "link not up after the bounce"
PD_NOT_BACK = "powered device not powered after the cycle"
TIME_LIMIT = "cycle exceeded the safeguard time budget"


def request(action: str, device: str, port: str, reason: str, user_request: str, request_id: str,
            endpoint_impact: str | None = None):
    body = {"device": device, "table": TABLES[action], "op": "update", "key": str(port),
            "changes": {"admin-state": "disabled"}, "reason": reason, "user_request": user_request,
            "request_id": request_id}
    if endpoint_impact is not None:
        body["endpoint_impact"] = endpoint_impact
    return current_host(Role.ADMIN).request.parse_request(json.dumps(body).encode("utf-8"))


def _admissible(runtime, device_name, action, cycle_request):
    """Platform and measured profile of the target, from the configuration only: no device read or write."""
    device = runtime.config.devices.get(device_name)
    if device is not None and device.platform != "junos":
        raise Rejected(["operation %s of this module is for Junos switches" % action],
                       reason_codes=["action_unsupported"])
    if device is not None:
        current_host(Role.ADMIN).execute.measured(runtime, device, cycle_request)


def preview(runtime, device_name: str, action: str, cycle_request) -> dict:
    execute = current_host(Role.ADMIN).execute
    try:
        _admissible(runtime, device_name, action, cycle_request)
        result, refused = execute.preview_plan(runtime, device_name, cycle_request, action=action)
    except Exception as exc:
        if execute.counts_as_rejection(exc):
            execute.count_rejection(runtime)
        raise
    if refused:
        execute.count_rejection(runtime)
    if result.get("result") in ("ready", "rejected") and "commands" in result:
        result = dict(result, operation=action, hold_seconds=HOLD_SECONDS)
    return result


def apply(runtime, device_name: str, action: str, cycle_request, *, expected_plan_sha256=None) -> dict:
    execute = current_host(Role.ADMIN).execute
    try:
        _admissible(runtime, device_name, action, cycle_request)
        if expected_plan_sha256 is None:
            raise Rejected(["Junos cycle apply requires the plan_sha256 from preview"], reason_codes=["plan_changed"])
        expected_plan = execute.expected_plan(cycle_request, expected_plan_sha256)
    except Rejected:
        execute.count_rejection(runtime)
        raise
    return execute.apply_counted(runtime, device_name, cycle_request, expected_plan=expected_plan, action=action)


def _state(access, action, port, *, check=False) -> dict:
    from . import exec_junos

    if action == BOUNCE:
        row = junos.interface_row(exec_junos._read(access, "show interfaces %s terse" % port, query=access.check_query), port)
        if row is None:
            raise Rejected(["the switch does not report interface %s" % port], reason_codes=["port_usage_unreadable"])
        return {"admin": row["admin"], "link": row["link"]}
    command = "show poe interface %s" % port
    answer = exec_junos._read(access, command, query=access.check_query if check else None)
    state = junos.poe_state(answer, port)
    if state is None:
        raise Rejected(["port %s has no PoE controller" % port], reason_codes=["poe_not_capable"])
    return state


def _off(action, state) -> bool:
    if action == BOUNCE:
        return state["admin"] == "down"
    return state["configured"] == "disabled" and state["state"] == "disabled"


def _on(action, state) -> bool:
    if action == BOUNCE:
        return state["admin"] == "up"
    return state["configured"] == "enabled"


def _back(action, before, state) -> bool:
    if action == BOUNCE:
        return before["link"] != "up" or state["link"] == "up"
    return before["state"] == "powered" and state["state"] == "powered"


def _shown(state) -> str:
    return "%s/%s" % ((state["admin"], state["link"]) if "admin" in state else (state["configured"], state["state"]))


def oneshot_plan(profile, key, before):
    off = junos.render_update(profile, key, {"admin-state": "disabled"}, [])
    on = junos.render_update(profile, key, {}, ["admin-state"])
    for commands in (off, on):
        commands[-2] = 'commit comment "netops-port-action"'
    wait = LINK_WAIT_SECONDS if profile.action == BOUNCE else POE_ON_WAIT_SECONDS
    oneshot = current_host(Role.ADMIN).oneshot
    return oneshot.off_on_plan(profile.action, off, on, pause=HOLD_SECONDS, on_seconds=wait)


def _action_off(action, state):
    if action == BOUNCE:
        return state == {"admin": "down", "link": "down"}
    return state["configured"] == "disabled" and state["state"] in ("disabled", "off")


def _action_restored(action, before, state):
    return _on(action, state) and _back(action, before, state)


def _action_ready(plan, state):
    expected = plan["cycle_state"]
    if plan["oneshot"]["action"] == BOUNCE:
        return state["admin"] == "up" and state["link"] == expected["link"]
    return state["configured"] == "enabled" and state["state"] == expected["poe"] == "powered"


def _action_send(access, commands, spec):
    from . import exec_junos

    oneshot = current_host(Role.ADMIN).oneshot

    def answered(number, answer):
        if number == 3 and exec_junos.pending_banner(answer):
            raise Rejected(["a Junos commit confirmed is pending"], reason_codes=[OPERATION_UNFINISHED])

    oneshot.send(access, commands, spec, mutation_line=len(commands) - 2, answered=answered)


def _action_state(access, action, port):
    return _state(current_host(Role.ADMIN).execute.as_api(access), action, port, check=True)


def _action_link(access, action, port, state):
    host = current_host(Role.ADMIN)
    endpoint_neighbors = host.endpoint_neighbors
    access = host.execute.as_api(access)
    link = state["link"] if action == BOUNCE else _state(access, BOUNCE, port, check=True)["link"]
    return endpoint_neighbors.link_flag(link, ("up",), ("down",))


ACTION_PLATFORM = junos.PLATFORM


def action_adapter(adapter, off_on, as_api):
    """The factory is optional and its callbacks are bound only at execution time."""
    return adapter if hasattr(adapter, "ONESHOT_DRIVER") else None


def make_oneshot_driver(adapter, off_on, converting):
    return adapter.ONESHOT_DRIVER(off_on, converting())


def ONESHOT_DRIVER(off_on, bind):
    """The host binds callbacks to the operation and owns the journal driver."""
    from . import exec_junos

    return off_on(
        bind(_action_state), _action_off, _action_restored, _action_ready, bind(_action_send),
        "On the console, delete the interface or PoE disable statement as shown in the on step, then commit.",
        read_neighbors=bind(exec_junos.port_neighbors), read_link=bind(_action_link),
        neighbor_ages=bind(exec_junos.port_neighbor_ages),
    )


def _observe(runtime, deadline, access, action, port, wanted, seconds):
    until = runtime.monotonic() + seconds
    while True:
        last = role_callback(deadline.read)(access, _state, action, port)
        remaining = until - runtime.monotonic()
        if remaining >= 0 and wanted(last):
            return last, True
        if remaining <= 0:
            return last, False
        pause = min(POLL_SECONDS, remaining, deadline.left())
        if pause <= 0:
            raise Rejected([TIME_LIMIT], reason_codes=[ANSWER_UNREADABLE])
        runtime.sleep(pause)


def run(runtime, adapter, access, record, plan, device, due, requested=None) -> dict:
    from . import exec_junos

    host = current_host(Role.ADMIN)
    execute, engine = host.execute, host.engine
    audit_gate, prediction = host.audit_gate, host.prediction
    step, finish, settle = execute.step, execute.finish, execute.settle_after_expiry
    spec, port, action = execute.spec(record), plan["key"], record["kind"]
    prefix = "port" if action == BOUNCE else "poe"
    timer_end = due
    deadline = execute.Deadline(runtime, timer_end - runtime.monotonic(), TIME_LIMIT)
    try:
        before = role_callback(deadline.read)(access, _state, action, port)
    except Exception as exc:
        step(runtime, record, "%s_state_unreadable" % prefix, type(exc).__name__)
        return settle(runtime, access, record, plan, "check identity unavailable", timer_end, failure=exc)
    record["cycle"] = {"before": before}
    step(runtime, record, "%s_before" % prefix, _shown(before))
    planned = plan["cycle_state"]["link" if action == BOUNCE else "poe"]
    seen = ("up" if before["link"] == "up" else "down") if action == BOUNCE else before["state"]
    if not _on(action, before) or (action == POE and before["state"] != "powered") or seen != planned:
        return settle(runtime, access, record, plan, "cycle port state changed after preflight", timer_end)
    refused = adapter.before_write(access, record, timer_end - runtime.monotonic(), device)
    if refused is not None:
        step(runtime, record, "change_not_written", refused)
        return settle(runtime, access, record, plan, "no time left to write", timer_end)
    access.line_guard = adapter.line_guard_for(plan["commands"], lambda: timer_end - runtime.monotonic())
    step(runtime, record, "change_start")
    sent = runtime.monotonic()
    try:
        try:
            access.apply(plan["commands"], spec)
        finally:
            access.line_guard = None
        step(runtime, record, "change_applied")
    except Exception as exc:
        step(runtime, record, "change_failed", "%s after %d lines" % (type(exc).__name__,
                                                                      getattr(exc, "accepted_lines", 0)))
        return settle(runtime, access, record, plan, "change failed", timer_end, failure=exc)
    answered = runtime.monotonic()
    host.access.fresh_ssh_readback(access)
    failure = None
    try:
        problems = adapter.safeguard_rearmed(access, record)
    except Exception as exc:
        failure = exc
        problems = ["the timer after the change is unreadable (%s)" % type(exc).__name__]
    role_callback(runtime.store.save)(record)
    if problems:
        step(runtime, record, "safeguard_rearm_unverified", problems[0])
        return settle(runtime, access, record, plan, "safeguard not verified after the change", timer_end,
                      failure=failure)
    step(runtime, record, "safeguard_rearmed", record["safeguard"].get("device_expiry"))
    timer_end = execute.restarted_end(adapter, device, record, sent if requested is None else requested, sent, answered)
    deadline = execute.Deadline(runtime, timer_end - runtime.monotonic(), TIME_LIMIT)
    cause = "administrator table"
    try:
        off_text = role_callback(deadline.read)(access, lambda target: target.snapshot())
        if role_callback(adapter.accounts_check)(access, device, off_text) != record["accounts"]:
            raise Rejected(["the administrator accounts changed during the operation"],
                           reason_codes=[DEVICE_STATE_CHANGED])
        cause = "postcheck rejected"
        verdict = engine.verify(plan, off_text.encode("utf-8"), expect="after")
    except Rejected as exc:
        cause = getattr(exc, "category", cause)
        step(runtime, record, "postcheck_failed", cause)
        return settle(runtime, access, record, plan, cause, timer_end, failure=exc)
    except Exception as exc:
        step(runtime, record, "postcheck_failed", type(exc).__name__)
        return settle(runtime, access, record, plan, "postcheck unavailable", timer_end, failure=exc)
    if verdict["result"] != "match":
        step(runtime, record, "postcheck_failed", "%d differences" % len(verdict["differences"]))
        record["postcheck_differences"] = verdict["differences"]
        return settle(runtime, access, record, plan, "prediction mismatch", timer_end)
    step(runtime, record, "postcheck_passed")
    try:
        policy = record.get("audit_policy")
        audited = prediction.audited(off_text, plan)
        record["audit_coverage"] = audit_gate.evaluate(device.platform, audited, policy, plan["table"],
                                                       record["audit_before"])
        audit_gate.check_policy(plan, policy, audited, record["audit_before"])
        found = audit_gate.new_blocking(device.platform, record["audit_before"], audited, device.name, policy,
                                        fortios.SAFEGUARD_PREFIX + record["change_id"][:12] + "-")
    except audit_gate.Incomplete as exc:
        step(runtime, record, "audit_incomplete", exc.summary)
        return settle(runtime, access, record, plan, "audit incomplete", timer_end, failure=exc)
    except Exception as exc:
        step(runtime, record, "audit_failed", type(exc).__name__)
        return settle(runtime, access, record, plan, "audit unavailable", timer_end, failure=exc)
    if found:
        record["audit_findings"] = found
        step(runtime, record, "audit_failed", "%d new findings" % len(found))
        return settle(runtime, access, record, plan, "audit finding", timer_end)
    step(runtime, record, "audit_passed", "%d rules, %d findings before, none new%s"
         % (audit_gate.rule_count(device.platform), audit_gate.finding_count(record["audit_before"]),
            audit_gate.unevaluated_note(record["audit_before"])))
    try:
        off, met = _observe(runtime, deadline, access, action, port, lambda state: _off(action, state), OFF_WAIT_SECONDS)
    except Exception as exc:
        step(runtime, record, "check_identity_failed", type(exc).__name__)
        return settle(runtime, access, record, plan, "check identity unavailable", timer_end, failure=exc)
    record["cycle"]["off"] = off
    if not met:
        step(runtime, record, "check_identity_failed", "not off: %s" % _shown(off))
        return settle(runtime, access, record, plan, "check identity mismatch", timer_end)
    step(runtime, record, "%s_off_observed" % prefix, _shown(off))
    if timer_end - runtime.monotonic() < exec_junos.REVERT_NOW_SECONDS + HOLD_SECONDS:
        return settle(runtime, access, record, plan, TIME_LIMIT, timer_end)
    runtime.sleep(HOLD_SECONDS)
    step(runtime, record, "off_held", "%d s" % HOLD_SECONDS)
    step(runtime, record, "%s_enable_start" % prefix)
    try:
        returned = adapter.revert_now(access, record, spec)
    except Exception as exc:
        step(runtime, record, "%s_enable_failed" % prefix, type(exc).__name__)
        return settle(runtime, access, record, plan, "change failed", timer_end, failure=exc)
    if not returned:
        step(runtime, record, "%s_enable_failed" % prefix, "the return was not proven")
        return settle(runtime, access, record, plan, "change failed", timer_end)
    step(runtime, record, "%s_enable_applied" % prefix)
    try:
        back = engine.verify(plan, access.snapshot().encode("utf-8"), expect="before")
    except Exception as exc:
        step(runtime, record, "%s_enable_check_failed" % prefix, type(exc).__name__)
        return finish(runtime, record, "unknown", "final check unavailable")
    if back["result"] != "match":
        step(runtime, record, "%s_enable_check_failed" % prefix, "%d differences" % len(back["differences"]))
        record["postcheck_differences"] = back["differences"]
        return finish(runtime, record, "unknown", "foreign change after the return", back["differences"])
    step(runtime, record, "%s_enable_verified" % prefix)
    step(runtime, record, "confirm_start")
    failure = None
    try:
        wait = LINK_WAIT_SECONDS if action == BOUNCE else POE_ON_WAIT_SECONDS
        late = execute.Deadline(runtime, wait + 60, TIME_LIMIT)
        on, good = _observe(runtime, late, access, action, port,
                            lambda state: _on(action, state) and _back(action, before, state), wait)
        record["cycle"]["after"] = on
        if not _on(action, on):
            failure = "check identity mismatch"
        elif not good:
            failure = LINK_NOT_BACK if action == BOUNCE else PD_NOT_BACK
        step(runtime, record, "%s_on_observed" % prefix, _shown(on) if not failure else "%s, %s" % (_shown(on), failure))
    except Exception as exc:
        step(runtime, record, "check_identity_failed", type(exc).__name__)
        failure = "check identity unavailable"
    if failure:
        record["cycle"]["return_failure"] = failure
    result = "reverted" if action == POE and failure else "confirmed"
    return finish(runtime, record, result, failure)
