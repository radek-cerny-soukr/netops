"""Journal and verify bounded port operations with an adapter-provided state reader."""
from __future__ import annotations

import json

from netops_core.port_protection import port_name as port_name, port_protected as port_protected

from netops_admin import audit_gate, endpoint_neighbors, plugin_host, port_guard, profiles, slots
from netops_admin.errors import ANSWER_UNREADABLE, DEVICE_STATE_CHANGED, PRECONDITION_FAILED, Rejected

_ft = plugin_host.exports("oneshot")
_fortinet = plugin_host.family_layer("fortios", "adapter.readiness_fortinet")
_extreme = plugin_host.xt_layer("adapter.readiness_extreme")


ONESHOT = slots.ONESHOT_ACTIONS
if set(profiles.ACTIONS) != set(ONESHOT):
    raise RuntimeError("Admin action registry disagrees with the one-shot action kinds")


class _ActionAdapter(plugin_host.ConvertingObject):
    """Resolve lazy tables and the journal driver with the operation's Admin host."""

    def __getattr__(self, name):
        with plugin_host.converting():
            value = super().__getattr__(name)
        if name == "ONESHOT_DRIVER":
            return plugin_host.cisco_steps(value)
        return value


def action_adapter(platform):
    # Lazy imports keep the platform modules free to use the journal helpers below.
    execution = _fortinet.execution_actions.get(platform)
    if execution is not None:
        from netops_admin import fortinet_execution
        return getattr(fortinet_execution, execution)
    if platform == "eos":
        eos_cycle = plugin_host.family_layer(platform, "adapter.eos_cycle")
        if not hasattr(eos_cycle, "ONESHOT_DRIVER") and hasattr(eos_cycle, "bind_oneshot"):
            eos_cycle.bind_oneshot(eos_cycle, OffOn, plugin_host.as_api)
        return eos_cycle if hasattr(eos_cycle, "ONESHOT_DRIVER") else None
    with plugin_host.converting():
        adapter = plugin_host.cisco_layer("adapter.aback").oneshot__action_adapter(platform)
    if adapter is not NotImplemented:
        return None if adapter is None else plugin_host.cisco_steps(adapter, _ActionAdapter)
    if platform == "junos":
        junos_cycle = plugin_host.family_layer(platform, "adapter.junos_cycle")
        return junos_cycle if hasattr(junos_cycle, "ONESHOT_DRIVER") else None
    layer = _extreme.action_layers.get(platform)
    return None if layer is None else plugin_host.family_layer(platform, layer)


def kind(profile, platform):
    if profile is None or profile.platform != platform or profile.action not in ONESHOT:
        return None
    adapter = action_adapter(platform)
    if adapter is not None and adapter.TABLES.get(profile.action) == profile.table:
        return profile.action
    return None


class NotSent(Exception):
    """The adapter proved that no command could have reached the device."""


def off_on_plan(action, off, on, *, pause, on_seconds):
    bounce = action == "port-bounce"
    return {
        "action": action, "primitive": "off-on",
        "steps": [{"phase": "off", "commands": off}, {"phase": "on", "commands": on}],
        "criteria": {
            "off": "admin down and link down" if bounce else "PoE disabled and no power delivered",
            "on": ("admin up and link up if originally connected" if bounce
                   else "original PoE configuration and power delivered"),
            "outage_estimate": f"{pause}-second hold plus return of the link or powered endpoint",
            "off_seconds": 10, "pause_seconds": pause, "on_seconds": on_seconds,
        },
    }


def with_neighbor_return(action_plan, plan):
    suffix = " and return of the approved downstream switch chassis"
    criteria = action_plan["criteria"]
    if not endpoint_neighbors.approved_switch(plan):
        return action_plan
    return {**action_plan, "criteria": {**criteria,
            "on": criteria["on"].removesuffix(suffix) + suffix,
            "on_seconds": max(criteria["on_seconds"], endpoint_neighbors.SWITCH_RETURN_SECONDS)}}


def send(access, commands, spec, mutation_line, *, answered=None):
    """Classify a failure before the mutation line with the real transport's guard."""
    from netops_admin.access import DeviceAccess

    tracked = isinstance(access, DeviceAccess)
    position = -1
    previous_guard = getattr(access, "line_guard", None)
    previous_answered = getattr(access, "line_answered", None)

    def guard():
        nonlocal position
        if previous_guard is not None and not previous_guard():
            return False
        position += 1
        return True

    def on_answer(number, answer):
        if previous_answered is not None:
            previous_answered(number, answer)
        answered(number, answer)

    if tracked:
        access.line_guard = guard
    if answered is not None:
        access.line_answered = on_answer
    try:
        if access.apply(commands, spec) != len(commands):
            raise Rejected(["the port commands were not fully acknowledged"], reason_codes=[ANSWER_UNREADABLE])
    except Exception:
        if tracked and position < mutation_line:
            raise NotSent from None
        raise
    finally:
        if tracked:
            access.line_guard = previous_guard
        if answered is not None:
            access.line_answered = previous_answered


class OffOn:
    def __init__(self, read, off, on, ready, send_commands, instruction, *, read_neighbors, read_link,
                 neighbor_ages=None):
        self.read = read
        self.off = off
        self.on = on
        self.ready = ready
        self.oneshot_send = send_commands
        self.instruction = instruction
        self.read_neighbors = read_neighbors
        # read_link(access, action, key, state) -> True (up), False (down) or None; neighbor_ages(answers, key) reads
        # the age of each LLDP entry from the discovery answers, None where the platform prints no age.
        self.read_link = read_link
        self.neighbor_ages = neighbor_ages

    def sample(self, access, plan):
        return self.read(access, plan["oneshot"]["action"], plan["key"])

    def oneshot_prepare(self, access, plan):
        state = self.sample(access, plan)
        if not self.ready(plan, state):
            raise Rejected(["the port state changed after preflight"], reason_codes=["plan_changed"])
        return state

    def oneshot_baseline(self, plan, baseline):
        return baseline

    def oneshot_wait(self, runtime, access, plan, baseline, side):
        from netops_admin.execute import _Deadline

        down = side == "down"
        action = plan["oneshot"]["action"]
        criteria = plan["oneshot"]["criteria"]
        deadline = _Deadline(runtime, criteria["off_seconds" if down else "on_seconds"],
                             "the expected port state was not observed")
        switch = [] if down else endpoint_neighbors.approved_switch(plan)
        # A confirmed bounce needs the off readback (admin down and link down); a PoE cycle reads the link here.
        watch = endpoint_neighbors.ReturnWatch(self.read_neighbors, plan, runtime.monotonic(),
                                               ages=self.neighbor_ages, gap=action == "port-bounce",
                                               **self.context(plan)) if switch else None

        def query(command):
            return deadline.read(access, lambda reader: reader.check_query(command))

        while True:
            try:
                state = deadline.read(access, self.sample, plan)
            except endpoint_neighbors.retryable_read_errors():
                if not switch:
                    raise
                deadline.pause(2)
                continue
            observed = self.off(action, state) if down else self.on(action, baseline, state)
            if not switch:
                if observed:
                    return state
            elif observed or watch.needs_gap():
                now = runtime.monotonic()
                link = self.port_link(deadline, access, plan, state)
                if watch.returned(query, link, now, check=observed):
                    return {**state, "neighbor_chassis": endpoint_neighbors.chassis_ids(switch)}
            deadline.pause(2)

    def port_link(self, deadline, access, plan, state):
        try:
            return deadline.read(access, self.read_link, plan["oneshot"]["action"], plan["key"], state)
        except endpoint_neighbors.retryable_read_errors():
            return None

    def oneshot_readback(self, access, plan):
        try:
            return self.sample(access, plan)
        except Exception:
            return {"admin": None, "link": None, "poe": None}

    @staticmethod
    def context(plan):
        return plugin_host.cisco_layer("adapter.aback").oneshot__OffOn_context(plan)

    def oneshot_restored(self, access, plan, cycle, *, since_on=None):
        """The current state after an interruption, with the port link up for an approved downstream switch.

        The switch is accepted only when the journal holds its proven return (neighbor_chassis in the on_observed
        state, written only by the wait through ReturnWatch) and the approved chassis is still the single neighbor,
        or when this reading proves a fresh entry itself by the rules of ReturnWatch: every approved entry younger
        than since_on, the seconds since the journaled on_sent step. A platform without an age, or no since_on,
        confirms nothing without that journal proof."""
        action = plan["oneshot"]["action"]
        state = self.sample(access, plan)
        if not self.on(action, cycle["before"], state):
            return False
        switch = endpoint_neighbors.approved_switch(plan)
        if not switch:
            return True
        if self.read_link(access, action, plan["key"], state) is not True:
            return False
        if (cycle.get("after") or {}).get("neighbor_chassis") == endpoint_neighbors.chassis_ids(switch):
            return endpoint_neighbors.switch_returned(self.read_neighbors, access.check_query, plan,
                                                      **self.context(plan))
        if self.neighbor_ages is None or since_on is None:
            return False
        watch = endpoint_neighbors.ReturnWatch(self.read_neighbors, plan, 0.0, ages=self.neighbor_ages,
                                               **self.context(plan))
        return watch.returned(access.check_query, True, since_on)

    def oneshot_recovered(self, access, plan, cycle):
        action = plan["oneshot"]["action"]
        switch = endpoint_neighbors.approved_switch(plan)
        try:
            return (self.ready(plan, cycle["before"]) and self.off(action, cycle["down"])
                    and self.on(action, cycle["before"], cycle["after"])
                    and (not switch or cycle["after"].get("neighbor_chassis") == endpoint_neighbors.chassis_ids(switch))
                    and self.oneshot_restored(access, plan, cycle))
        except Exception:
            return False

    def oneshot_recovery_instruction(self, plan):
        return f"Port {plan['key']}. {self.instruction} Verify with admin_unblock_preview."


def driver_for(plan):
    adapter = action_adapter(plan["platform"])
    if plan["platform"] in _extreme.action_layers and adapter is not None:
        # Keep the journal driver in Admin. Resolve its plugin callbacks only for this operation.
        return _extreme.oneshot_driver(plan, adapter, OffOn, plugin_host.as_api)
    if plan["platform"] == "junos" and adapter is not None:
        return adapter.ONESHOT_DRIVER(OffOn, plugin_host.converting())
    return getattr(adapter, "ONESHOT_DRIVER", adapter)


def recheck(access, device, adapter, plan):
    """Repeat the port and discovery checks immediately before a device write."""
    from netops_admin import engine

    text = access.snapshot()
    if engine.verify(plan, text.encode("utf-8"), expect="before")["result"] != "match":
        raise Rejected(["configuration changed after preflight"], reason_codes=["plan_changed"])
    fresh = dict(plan, prechecks=list(plan["prechecks"]))
    for field in ("cycle_state", "port_impact"):
        fresh.pop(field, None)
    with port_guard.observing() as facts:
        try:
            with plugin_host.converting():
                reasons = adapter.plan_prechecks(access, device, fresh, text)
        except Rejected as exc:
            port_guard.before_consent(fresh, facts, exc)
            raise
    if reasons:
        raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])
    port_guard.enforce(fresh, facts)
    if any(fresh.get(field) != plan.get(field) for field in ("cycle_state", "port_impact")):
        raise Rejected(["port usage changed after preflight"], reason_codes=["plan_changed"])


def _phase(runtime, record, event, adapter, access, spec, commands, *, before_send=None):
    from netops_admin import execute
    from netops_admin.access import fresh_ssh_readback

    execute._step(runtime, record, event + "_sending")
    if before_send is not None:
        before_send()
    try:
        adapter.oneshot_send(access, commands, spec)
    except NotSent:
        execute._step(runtime, record, event + "_not_sent")
        return "not_sent"
    except Exception as exc:
        execute._step(runtime, record, event + "_uncertain", type(exc).__name__)
        fresh_ssh_readback(access)
        return "uncertain"
    execute._step(runtime, record, event + "_sent")
    fresh_ssh_readback(access)
    return "sent"


def _observed(runtime, record, adapter, access, baseline, side, event, *, options=None):
    from netops_admin import execute

    plan = record["plan"]
    wait_options = audit_gate.own(plan["platform"], "wait_options")
    if wait_options is not None:
        options = wait_options(plan, record["cycle"], side) or options
    try:
        state = adapter.oneshot_wait(runtime, access, plan, baseline, side, **(options or {}))
    except Exception as exc:
        execute._step(runtime, record, event + "_unverified", type(exc).__name__)
        return False
    failure = _fortinet.observation_failure(state, options)
    if failure:
        record["cycle"].setdefault("phase_failures", {})[side] = failure
        execute._step(runtime, record, event + "_unverified", failure)
        return False
    record["cycle"][side] = state
    execute._step(runtime, record, event, json.dumps(state, sort_keys=True))
    return True


def _rejected(runtime, record, reason, code):
    from netops_admin import execute

    return execute._finish(runtime, record, "rejected", reason, reason_code=code)


def _unknown(runtime, record, adapter, access, code, *, detail=None):
    from netops_admin import execute

    plan = record["plan"]
    readback = adapter.oneshot_readback(access, plan)
    record.setdefault("cycle", {})["current"] = readback
    execute._step(runtime, record, "action_readback", json.dumps(readback, sort_keys=True))
    reason = detail or adapter.oneshot_recovery_instruction(plan)
    return execute._finish(runtime, record, "unknown", reason, reason_code=code)


def _postcheck(runtime, record, adapter, access, device):
    from netops_admin import admin_accounts, audit_gate, engine, execute, prediction
    from netops_admin.fortinet_execution import exec_fortios

    plan = record["plan"]
    try:
        audit_export = audit_gate.has(plan["platform"], "audit_export")
        snapshot, raw = _fortinet.audit_snapshot(exec_fortios, access) if audit_export else (access.snapshot(), None)
        if engine.verify(plan, snapshot.encode("utf-8"), expect="before")["result"] != "match":
            raise Rejected(["configuration differs from before the action"], reason_codes=[DEVICE_STATE_CHANGED])
        options = {"before": True} if audit_export else {}
        expected = engine.check_view(plan, plan["predicted"]["before"])
        if engine.observed_state(plan, adapter.observe(access, plan, **options)) != expected:
            raise Rejected(["the check account sees different configuration"], reason_codes=[DEVICE_STATE_CHANGED])
        accounts = admin_accounts.observe(runtime, adapter, access, device, snapshot)
        if not admin_accounts.match(record, accounts):
            raise Rejected(["the administrator accounts changed during the action"],
                           reason_codes=[DEVICE_STATE_CHANGED])
        policy = record["audit_policy"]
        if audit_export:
            raw = _fortinet.audit_source(exec_fortios, access, snapshot, raw)
        audited = prediction.audited(raw or snapshot, plan)
        coverage = audit_gate.evaluate(device.platform, audited, policy, audit_gate.plan_tables(plan),
                                       record["audit_before"])
        audit_gate.check_policy(plan, policy, audited, record["audit_before"])
        if audit_gate.new_blocking(device.platform, record["audit_before"], audited, device.name, policy):
            raise Rejected(["the action introduced blocking audit findings"], reason_codes=[DEVICE_STATE_CHANGED])
        record["audit_coverage"] = coverage
    except Exception as exc:
        execute._step(runtime, record, "postcheck_failed", type(exc).__name__)
        return False
    execute._step(runtime, record, "postcheck_passed")
    return True


def run(runtime, adapter, access, record, plan, device, *, approval_issued_at=None):
    from netops_admin import execute

    action = plan["oneshot"]
    driver = driver_for(plan)
    reset = _fortinet.is_reset(action)
    own_recheck = audit_gate.has(plan["platform"], "own_recheck")
    checked_reset = reset and own_recheck

    def check_approval():
        now = runtime.store.budget_now() if approval_issued_at is not None else None
        _ft.check_approval(approval_issued_at, now, execute.PREVIEW_TICKET_SECONDS)

    def before_reset():
        check_approval()
        driver.oneshot_before_reset(access, plan)
        check_approval()

    try:
        spec = execute._spec(record)
        if not own_recheck:
            recheck(access, device, adapter, plan)
        baseline = driver.oneshot_prepare(access, plan)
        before = driver.oneshot_baseline(plan, baseline)
        if own_recheck and not reset:
            before = _fortinet.approved_port_state(driver, access, plan, before)
    except Exception as exc:
        execute._step(runtime, record, "action_preflight_failed", type(exc).__name__)
        code = next(iter(exc.reason_codes), "state_unreadable") if isinstance(exc, Rejected) else "state_unreadable"
        return _rejected(runtime, record, "could not recheck the port before the action", code)
    record["cycle"] = {"before": before}
    execute._step(runtime, record, "change_start")
    try:
        first = _phase(runtime, record, "reset" if reset else "off", driver, access, spec,
                       action["steps"][0]["commands"], before_send=before_reset if checked_reset else None)
    except Rejected as exc:
        execute._step(runtime, record, "reset_not_sent")
        return _rejected(runtime, record, "could not recheck the port before the action",
                         next(iter(exc.reason_codes), "state_unreadable"))
    if first == "not_sent":
        return _rejected(runtime, record, "the action was not sent", "interrupted_before_mutation")

    off = (first == "sent" or checked_reset) and _observed(
        runtime, record, driver, access, baseline, "down", "depleted_observed" if reset else "off_observed")
    if not reset:
        runtime.sleep(action["criteria"]["pause_seconds"])
        if _phase(runtime, record, "on", driver, access, spec, action["steps"][-1]["commands"]) != "sent":
            return _unknown(runtime, record, driver, access, "action_up_failed")
    after = _observed(runtime, record, driver, access, baseline, "after",
                      "restored_observed" if reset else "on_observed")
    if first == "sent" and off and after and _postcheck(runtime, record, adapter, access, device):
        return execute._finish(runtime, record, "confirmed")
    code = "action_up_failed" if not reset and not after else "action_effect_unverified"
    detail = None
    if checked_reset:
        detail = _fortinet.reset_failure_detail(first, off, after, action["criteria"])
    elif failures := record["cycle"].get("phase_failures"):
        detail = _ft.bounce_failure_detail(failures, driver.oneshot_recovery_instruction(plan))
    return _unknown(runtime, record, driver, access, code, detail=detail)


def recover(runtime, device, record, plan, adapter):
    from netops_admin import execute
    from netops_admin.access import operation

    reset = _fortinet.is_reset(plan["oneshot"])
    driver = driver_for(plan)
    first = "reset" if reset else "off"
    required = ({"reset_sending", "reset_sent", "depleted_observed", "restored_observed"} if reset else
                {"off_sending", "off_sent", "off_observed", "on_sending", "on_sent", "on_observed"})
    steps = {event["step"] for event in record["steps"]}
    execute._step(runtime, record, "recovery_start")
    if first + "_sending" not in steps or first + "_not_sent" in steps:
        return _rejected(runtime, record, "interrupted before the action was sent", "interrupted_before_mutation")
    opened = False
    try:
        with operation(runtime.access_factory(device)) as access:
            opened = True
            if (required <= steps and driver.oneshot_recovered(access, plan, record.get("cycle", {}))
                    and _postcheck(runtime, record, adapter, access, device)):
                return execute._finish(runtime, record, "confirmed")
            return _unknown(runtime, record, driver, access, "action_interrupted")
    except Exception:
        # An unavailable read session still has an explicit unreadable readback.
        if opened:
            raise
        return _unknown(runtime, record, driver, None, "action_interrupted")
