"""Journal and verify bounded port operations with an adapter-provided state reader."""
from __future__ import annotations

import json

from netops_core.port_protection import port_name as port_name, port_protected as port_protected

from netops_admin import endpoint_neighbors, port_guard, profiles, slots
from netops_admin.errors import Rejected


ONESHOT = slots.ONESHOT_ACTIONS
if set(profiles.ACTIONS) != set(ONESHOT):
    raise RuntimeError("Admin action registry disagrees with the one-shot action kinds")


def action_adapter(platform):
    # Lazy imports keep the platform modules free to use the journal helpers below.
    if platform == "fortios":
        from netops_admin import exec_fortios
        return exec_fortios
    if platform == "eos":
        from netops_admin import eos_cycle
        return eos_cycle if hasattr(eos_cycle, "ONESHOT_DRIVER") else None
    if platform in ("ios", "iosxe"):
        from netops_admin import ios_cycle
        return ios_cycle if hasattr(ios_cycle, "ONESHOT_DRIVER") else None
    if platform == "junos":
        from netops_admin import junos_cycle
        return junos_cycle if hasattr(junos_cycle, "ONESHOT_DRIVER") else None
    if platform == "exos":
        from netops_admin import exos_poe
        return exos_poe if hasattr(exos_poe, "ONESHOT_DRIVER") else None
    return None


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
            raise Rejected(["the port commands were not fully acknowledged"])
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
        if plan["platform"] in ("ios", "iosxe"):
            return {"xe": plan["platform"] == "iosxe",
                    "trunk": plan.get("port_impact", {}).get("discovery_tagged") is True}
        return {}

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
            reasons = adapter.plan_prechecks(access, device, fresh, text)
        except Rejected as exc:
            port_guard.before_consent(fresh, facts, exc)
            raise
    if reasons:
        raise Rejected(reasons)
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


def _observed(runtime, record, adapter, access, baseline, side, event):
    from netops_admin import execute

    plan = record["plan"]
    options = {}
    if (plan["platform"], plan["oneshot"]["action"]) == ("fortios", "port-bounce"):
        options["samples"] = record["cycle"].setdefault("samples", {}).setdefault(side, [])
    try:
        state = adapter.oneshot_wait(runtime, access, plan, baseline, side, **options)
    except Exception as exc:
        execute._step(runtime, record, event + "_unverified", type(exc).__name__)
        return False
    if options and state is None:
        samples = options["samples"]
        failure = ("unreadable" if samples and all(sample["outcome"] == "unreadable" for sample in samples)
                   else "not_observed")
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


def _postcheck(runtime, record, adapter, access, device, *, recovering=False):
    from netops_admin import admin_accounts, audit_gate, engine, exec_fortios, execute, prediction

    plan = record["plan"]
    try:
        raw = None
        if plan["platform"] == "fortios":
            snapshot, raw = exec_fortios.snapshot_for_audit(access)
        else:
            snapshot = access.snapshot()
        if engine.verify(plan, snapshot.encode("utf-8"), expect="before",
                         allow_legacy_poe_reset=recovering)["result"] != "match":
            raise Rejected(["configuration differs from before the action"])
        options = {"before": True} if plan["platform"] == "fortios" else {}
        expected = engine.check_view(plan, plan["predicted"]["before"])
        if engine.observed_state(plan, adapter.observe(access, plan, **options)) != expected:
            raise Rejected(["the check account sees different configuration"])
        accounts = admin_accounts.observe(runtime, adapter, access, device, snapshot)
        if not admin_accounts.match(record, accounts):
            raise Rejected(["the administrator accounts changed during the action"])
        policy = record["audit_policy"]
        if plan["platform"] == "fortios":
            raw = exec_fortios.audit_source(access, snapshot, raw)
        audited = prediction.audited(raw or snapshot, plan)
        coverage = audit_gate.evaluate(device.platform, audited, policy, audit_gate.plan_tables(plan),
                                       record["audit_before"])
        audit_gate.check_policy(plan, policy, audited, record["audit_before"])
        if audit_gate.new_blocking(device.platform, record["audit_before"], audited, device.name, policy):
            raise Rejected(["the action introduced blocking audit findings"])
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
    reset = action["primitive"] == "reset"
    fortios_poe = reset and plan["platform"] == "fortios"

    def check_approval():
        if (approval_issued_at is None
                or not 0 <= runtime.store.budget_now() - approval_issued_at <= execute.PREVIEW_TICKET_SECONDS):
            raise Rejected(["the FortiOS PoE cycle preview expired"], reason_codes=["plan_changed"])

    def before_reset():
        check_approval()
        driver.oneshot_before_reset(access, plan)
        check_approval()

    try:
        spec = execute._spec(record)
        if plan["platform"] != "fortios":
            recheck(access, device, adapter, plan)
        baseline = driver.oneshot_prepare(access, plan)
        before = driver.oneshot_baseline(plan, baseline)
        if plan["platform"] == "fortios" and not reset:
            approved = plan["cycle_state"]
            if any(approved.get(field) != value for field, value in before.items()):
                raise Rejected(["the port state changed after preflight"], reason_codes=["plan_changed"])
            before = driver.switch_port_preflight(access, plan, state=before)
            if before != approved:
                raise Rejected(["the port state changed after preflight"], reason_codes=["plan_changed"])
    except Exception as exc:
        execute._step(runtime, record, "action_preflight_failed", type(exc).__name__)
        code = next(iter(exc.reason_codes), "state_unreadable") if isinstance(exc, Rejected) else "state_unreadable"
        return _rejected(runtime, record, "could not recheck the port before the action", code)
    record["cycle"] = {"before": before}
    execute._step(runtime, record, "change_start")
    try:
        first = _phase(runtime, record, "reset" if reset else "off", driver, access, spec,
                       action["steps"][0]["commands"], before_send=before_reset if fortios_poe else None)
    except Rejected as exc:
        execute._step(runtime, record, "reset_not_sent")
        return _rejected(runtime, record, "could not recheck the port before the action",
                         next(iter(exc.reason_codes), "state_unreadable"))
    if first == "not_sent":
        return _rejected(runtime, record, "the action was not sent", "interrupted_before_mutation")

    off = (first == "sent" or fortios_poe) and _observed(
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
    if fortios_poe:
        if first != "sent":
            detail = "The FortiOS CLI did not acknowledge the PoE reset."
        elif not off:
            detail = "No power drop or LLDP neighbor loss was verified within %s seconds." % action["criteria"]["off_seconds"]
        elif not after:
            detail = "The port did not verify restored power within %s seconds." % action["criteria"]["on_seconds"]
        else:
            detail = "The configuration, accounts or audit could not be verified after the PoE reset."
        detail += " Inspect the port and powered endpoint."
    elif failures := record["cycle"].get("phase_failures"):
        messages = []
        for side, failure in failures.items():
            phase = "Shutdown" if side == "down" else "Restoration"
            outcome = "readback unreadable" if failure == "unreadable" else "state not observed"
            messages.append(f"{phase} {outcome}.")
        detail = " ".join([*messages, driver.oneshot_recovery_instruction(plan)])
    return _unknown(runtime, record, driver, access, code, detail=detail)


def recover(runtime, device, record, plan, adapter):
    from netops_admin import execute
    from netops_admin.access import operation

    reset = plan["oneshot"]["primitive"] == "reset"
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
                    and _postcheck(runtime, record, adapter, access, device, recovering=True)):
                return execute._finish(runtime, record, "confirmed")
            return _unknown(runtime, record, driver, access, "action_interrupted")
    except Exception:
        # An unavailable read session still has an explicit unreadable readback.
        if opened:
            raise
        return _unknown(runtime, record, driver, None, "action_interrupted")
