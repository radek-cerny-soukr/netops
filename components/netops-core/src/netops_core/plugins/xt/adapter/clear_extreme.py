"""The Switch Engine part of the Admin's irreversible operations: the approved save and the readback of a clear.

The role keeps the lock, the journal and the dispatcher; its services come through the host of the call."""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host, role_callback

from . import exos_restore, exos_save

# Fabric Engine has no operation in the shared clear.
PLATFORMS = frozenset({"exos"})


def _execute_exos_save(runtime, access, record):
    execute = current_host(Role.ADMIN).execute
    exec_exos = execute.adapters()["exos"]

    plan, spec = record["plan"], execute.spec(record)
    if record["foreign_sessions"] != 0:
        return execute.finish(runtime, record, "rejected", "Other Switch Engine sessions are present or unreadable",
                              reason_code="exos_save_sessions")
    try:
        exos_save.prewrite(execute.as_api(access), spec, plan)
    except Rejected as exc:
        return execute.finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return execute.finish(runtime, record, "rejected", "Switch Engine could not recheck the approved save",
                              reason_code="exos_save_diff_unreadable")
    execute.step(runtime, record, "change_start")
    try:
        if not role_callback(exec_exos.persist)(access, spec):
            raise RuntimeError("save was not accepted")
        execute.step(runtime, record, "change_applied")
        record["readback"] = exos_save.readback(execute.as_api(access), spec, plan)
    except Rejected as exc:
        execute.step(runtime, record, "postcheck_failed", exc.reason_codes[0])
        return execute.finish(runtime, record, "unknown", exc.reasons[0])
    except Exception:
        execute.step(runtime, record, "postcheck_failed", "save acceptance or readback unavailable")
        return execute.finish(runtime, record, "unknown", "Switch Engine save acceptance or readback is unverified")
    execute.step(runtime, record, "postcheck_passed")
    # the saved file with the switch identity and the running build, for the admin gate of a later exos-restore
    # (best effort: a file without this record is gated at its restore)
    exos_restore.record_save(runtime, record["device"], access, plan["predicted"]["after"]["selected"])
    return execute.finish(runtime, record, "confirmed")


def clear_traits(plan, target):
    """What the shared clear of the role asks of this family: nothing beyond the readback."""
    return frozenset()


def read_back_clear(runtime, access, record, target, *, spec, sent, before):
    exec_exos = current_host(Role.ADMIN).execute.adapters()["exos"]
    plan = record["plan"]
    observed = exec_exos.observe_clear(access, plan["table"], target)
    matches, record["readback"] = exec_exos.clear_readback(plan, observed)
    return matches, None
