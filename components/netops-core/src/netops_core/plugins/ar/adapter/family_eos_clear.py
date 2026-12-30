"""The Arista EOS part of execute_clear: the save and clear steps of EOS."""

from __future__ import annotations

import hashlib

from netops_core.api import Rejected

SAVE_UNREADABLE = "eos_save_diff_unreadable"


def save_digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_save(access, approved):
    """The save diff and the snapshot digest right before the save."""
    from . import eos_save, exec_eos

    eos_save.compare_check(access, approved)
    diff = eos_save.read_diff(access)
    current = save_digest(access.snapshot())
    sessions = exec_eos.sessions(access)
    if any(item["state"] in ("pending", "timer_active") for item in sessions["sessions"].values()):
        raise Rejected(["a configuration session is active"], reason_codes=["foreign_config_session"])
    return diff, current


def unsaved(access, expected):
    """None: the comparison itself refuses a save that is not confirmed."""
    from . import eos_save

    eos_save.compare_check(access, expected)


CLEAR_CLOCK = "readback"


def clear_traits(plan, target):
    """What the shared clear asks of this family (see execute_clear._execute_clear)."""
    from . import eos_clear

    return frozenset(("timed",) if plan["table"] == eos_clear.COUNTERS else ())


def read_back_clear(runtime, access, record, target, *, spec, sent, before, now):
    from . import eos_clear, exec_eos

    plan = record["plan"]
    for attempt in range(eos_clear.BGP_READBACK_ATTEMPTS if plan["table"] == eos_clear.BGP else 1):
        if attempt:
            runtime.sleep(eos_clear.BGP_READBACK_WAIT_SECONDS)
        observed = exec_eos.observe_clear(access, plan["table"], target)
        since_send = None if sent is None else runtime.monotonic() - sent
        matches, record["readback"] = eos_clear.readback(
            plan, observed, now() - record["created_at_epoch"], since_send=since_send)
        if matches:
            break
    return matches, eos_clear.config_digest(access.snapshot())
