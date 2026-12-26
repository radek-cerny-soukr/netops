"""The EOS branches of a change under the device safeguard (execute_change).

The modules that import execute are imported on the first call."""

from __future__ import annotations

import netops_admin
from netops_admin import eos_services


def polls_readback(adapter, plan) -> bool:
    """The state of an NTP server settles only some time after the write."""
    from netops_admin import exec_eos

    return adapter is exec_eos and plan["table"] == eos_services.NTP


def changes_in_session(adapter, plan) -> bool:
    from netops_admin import exec_eos

    return adapter is exec_eos and exec_eos.changes_in_session(plan)


def session_returned(staged, adapter, access, record, plan, spec):
    """Whether an unverified configuration session left the configuration as it was; None without a session."""
    if not staged:
        return None
    try:
        cleaned = adapter.discard_routing_session(access, record, spec)
        returned = cleaned and netops_admin.execute._returned(plan, access.snapshot().encode("utf-8"))
    except Exception:
        returned = False
    return bool(returned)


def runs_cycle(device, record, cycle_kinds) -> bool:
    return record.get("kind") in cycle_kinds and device.platform == "eos"


def run_cycle(runtime, adapter, access, record, plan, device, due, requested):
    # PoE cycle and port bounce of an EOS port
    from netops_admin import eos_cycle

    return eos_cycle.run(runtime, adapter, access, record, plan, device, due)
