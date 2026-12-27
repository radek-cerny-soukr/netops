"""The Junos branches of a change under the device safeguard (execute_change).

The host supplies the execution adapter and journal callbacks."""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host


def observe_arguments(adapter) -> dict:
    return {"operational": True} if adapter is current_host(Role.ADMIN).execute.adapters()["junos"] else {}


def refuses_foreign_commit(adapter) -> bool:
    """The confirmation reads the commit history and refuses a commit of someone else above the own one
    (exec_junos.remove_safeguard), so the configuration is not read again before it."""
    return adapter is current_host(Role.ADMIN).execute.adapters()["junos"]


def commits_batch(adapter, plan) -> bool:
    """The batch is one candidate that the installation of its commit-confirmed timer activates."""
    return adapter is current_host(Role.ADMIN).execute.adapters()["junos"] and "batch_steps" in plan


def install_steps(atomic_batch) -> tuple:
    """The steps journaled before the installation: it already writes the change."""
    return ("change_start",) if atomic_batch else ()


def install_batch(runtime, adapter, access, record, plan, spec, requested, next_batch_step, batch_line_sent, *, started_batch_steps):
    """(problems, start of the timer on the monotonic clock, index of the failed step or None)."""
    access.line_sent = batch_line_sent
    try:
        problems, commit_start, failed_index = adapter.apply_batch(
            access, record, plan, spec, next_batch_step, runtime.monotonic)
    finally:
        access.line_sent = None
    if commit_start is not None:
        requested = commit_start
    if (problems and failed_index is None and record["safeguard"].get("install") != "refused"
            and not started_batch_steps(record)):
        failed_index = 1
    if failed_index is not None:
        record["batch_results"][failed_index - 1]["result"] = "failed"
    return problems, requested, failed_index


def candidate_discarded(atomic_batch, record, *, started_batch_steps) -> bool:
    """The unverified batch never left the candidate, so its started steps are returned."""
    if atomic_batch and record["safeguard"].get("install") == "candidate-discarded":
        started_steps = started_batch_steps(record)
        for result in record["batch_results"]:
            if str(result["index"]) in started_steps:
                result["rollback"] = "candidate-discarded"
        return True
    return False


def runs_cycle(device, record, cycle_kinds) -> bool:
    return record.get("kind") in cycle_kinds and device.platform == "junos"


def run_cycle(runtime, adapter, access, record, plan, device, due, requested):
    from . import junos_cycle

    access = current_host(Role.ADMIN).execute.as_api(access)

    # PoE cycle and port bounce of a Junos port
    return junos_cycle.run(runtime, adapter, access, record, plan, device, due, requested)


def write_spec(tag_key, access, spec, plan, chosen):
    """The prompt spec of an AAA secret, else the chosen one. tag_key: the role's reader of the key of its state."""
    from ..plan import junos_aaa

    access = current_host(Role.ADMIN).execute.as_api(access)

    if junos_aaa.STATE in plan:
        if plan["op"] == "delete":
            current = junos_aaa.capture(access.snapshot(), plan["table"], plan["key"])
            if junos_aaa.tag(tag_key(), plan, current) != plan[junos_aaa.STATE]["tag"]:
                raise Rejected([current_host(Role.ADMIN).execute.PLAN_CHANGED], reason_codes=["plan_changed"])
        chosen = junos_aaa.spec_for_secret(access, spec)
    return chosen


def restarted_timer(atomic_batch, adapter, access, record):
    """(problems, failure) of the timer that the change commit restarted (Junos commit confirmed): its expiry moves
    with it. None when the change restarts no timer."""
    rearmed = getattr(adapter, "safeguard_rearmed", None)
    if rearmed is None or atomic_batch:
        return None
    try:
        return rearmed(access, record), None
    except Exception as exc:
        return ["the timer after the change is unreadable (%s)" % type(exc).__name__], exc


def bind_committed_secret(tag_key, access, plan, after_text) -> None:
    from ..plan import junos_aaa

    if junos_aaa.STATE in plan and plan["op"] == "create":
        value = junos_aaa.capture(after_text, plan["table"], plan["key"])
        committed_tag = junos_aaa.tag(tag_key(), plan, value)
        intended = getattr(access, "junos_aaa_secret", "")
        if junos_aaa.SECRET.fullmatch(intended) and value != intended:
            raise Rejected(["Junos did not restore the original AAA setting"],
                           reason_codes=["secret_readback_unverified"])
        plan[junos_aaa.STATE]["committed_tag"] = committed_tag


def check_plans(atomic_batch, adapter, plan, after_text, plans):
    """Every step of an atomic batch is read back, else the given plans."""
    from ..plan import junos

    if atomic_batch:
        snapshot = junos.load(after_text, plan["firmware"])
        plans = [adapter.batch_step_for_read(step, snapshot, "after") for step in plan["batch_steps"]]
    return plans


def verifies_step(atomic_batch, record, index) -> bool:
    if atomic_batch:
        record["batch_results"][index - 1]["result"] = "verified"
    return atomic_batch
