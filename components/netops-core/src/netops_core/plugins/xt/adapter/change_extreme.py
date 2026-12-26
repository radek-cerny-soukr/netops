"""The Switch Engine (EXOS) branches of the Admin change under the device safeguard (A/execute_change).

The role keeps the order of the steps, the journal, the write and the confirmation. It asks these functions at the place
of each former branch. A function whose branch does not apply returns None or the value it was given. Errors are
``netops_core.api`` errors, which the role translates.
"""

from __future__ import annotations

from functools import partial

from netops_core.domain import Role
from netops_core.host import current_host

from ..plan import exos_aaa as aaa, exos_poe, exos_secrets
from . import exec_exos
from .exec_exos import saved_check_result, saved_snapshot


def write_spec(spec, access, plan):
    """The prompt spec of a write with vault values."""
    if plan.get("exos_secret"):
        spec = exos_secrets.spec(spec, access, plan)
    return spec


def runs_cycle(device, record, cycle_kinds) -> bool:
    return record.get("kind") in cycle_kinds and device.platform == "exos"


def run_cycle(runtime, adapter, access, record, plan, device, due, requested):
    return exos_poe.run(runtime, adapter, current_host(Role.ADMIN).execute.as_api(access), record, plan, device, due)


def new_login(access, device, plan):
    """(step, step of a failure, reason of the return, the new logins) of an account or AAA server change."""
    if plan.get("platform") == "exos" and plan["table"] in aaa.FRESH_LOGIN_TABLES:
        # an account or AAA server change is confirmed only after new SSH logins of the write and check accounts
        # (and of a changed account itself) succeed; otherwise the timed safeguard returns the change
        adapter = current_host(Role.ADMIN).execute.adapters()["exos"]
        return ("aaa_fresh_logins", "aaa_login_failed", "new login unverified",
                partial(adapter.fresh_logins, access, device, plan))
    return None


def separate_save_refusal(adapter_key, access, plan):
    """(detail of the step, reason, differences) when the running configuration is not the verified one."""
    if adapter_key == "exec_exos" and plan["table"] in exec_exos.SEPARATE_SAVE:
        # A whole-device EXOS save has no condition binding it to the snapshot.
        # Check the last observable running state and leave persistence to its own approved plan.
        try:
            running = current_host(Role.ADMIN).engine.verify(plan, access.snapshot().encode("utf-8"), expect="after")
        except Exception as exc:
            return type(exc).__name__, "running configuration could not be verified; save skipped", None
        if running["result"] != "match":
            return ("%d differences" % len(running["differences"]), "running configuration changed; save skipped",
                    running["differences"])
    return None
