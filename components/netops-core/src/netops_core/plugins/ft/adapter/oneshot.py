"""FortiOS port action decisions. The caller owns the clock, reads and journal."""
from __future__ import annotations

from netops_core.api import Rejected


def observation_failure(state, samples):
    """Only port-bounce supplies samples. An empty trace differs from no trace."""
    if samples is None or state is not None:
        return None
    if samples and all(sample["outcome"] == "unreadable" for sample in samples):
        return "unreadable"
    return "not_observed"


def check_approval(issued_at, now, lifetime):
    if issued_at is None or not 0 <= now - issued_at <= lifetime:
        raise Rejected(["the FortiOS PoE cycle preview expired"], reason_codes=["plan_changed"])


def check_port_state(approved, before, *, complete):
    """The baseline has fewer fields than the subsequent switch preflight."""
    changed = (before != approved if complete else
               any(approved.get(field) != value for field, value in before.items()))
    if changed:
        raise Rejected(["the port state changed after preflight"], reason_codes=["plan_changed"])


def reset_failure_detail(first, off, after, criteria):
    if first != "sent":
        detail = "The FortiOS CLI did not acknowledge the PoE reset."
    elif not off:
        detail = "No power drop or LLDP neighbor loss was verified within %s seconds." % criteria["off_seconds"]
    elif not after:
        detail = "The port did not verify restored power within %s seconds." % criteria["on_seconds"]
    else:
        detail = "The configuration, accounts or audit could not be verified after the PoE reset."
    return detail + " Inspect the port and powered endpoint."


def bounce_failure_detail(failures, instruction):
    messages = []
    for side, failure in failures.items():
        phase = "Shutdown" if side == "down" else "Restoration"
        outcome = "readback unreadable" if failure == "unreadable" else "state not observed"
        messages.append(f"{phase} {outcome}.")
    return " ".join([*messages, instruction])
