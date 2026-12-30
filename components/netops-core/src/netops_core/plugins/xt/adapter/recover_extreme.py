"""The Extreme decisions and steps of the Admin recover; the role keeps the locks, the journal and their order."""

from netops_core.api import Rejected

from ..plan import exos_acl, exos_poe, fabric_engine_pair
from . import exec_exos_acl


def export_armed(record, index):
    """None leaves account changes and older records to the common safeguard check."""
    if "pair_transactions" in record:
        transaction = record["pair_transactions"][index]
    else:
        transaction = record.get("fabric_engine_transaction")
    if transaction and transaction.get("mode") != "account":
        return transaction["phase"] in {"arming", "armed", "applying", "verified", "canceling",
                                        "unknown", "recovery_pending"}
    return None


def recover_pair(runtime, record):
    return fabric_engine_pair.recover(runtime, record["change_id"], record["pair_devices"])


def settled_as_pair(record, pair_kind):
    """The record of a pair is settled under both device locks, before the records of one device."""
    return record.get("kind") == pair_kind


def owns(record, *kinds):
    return record.get("kind") in kinds


def recover_transaction(runtime, device, record, *, restart_kind, pending, restart, transaction):
    """Settle a Fabric Engine record that keeps its own journal; pending, restart and transaction are role steps."""
    if device.platform != "fabric_engine":
        return pending(runtime, record, "plan_changed")
    if record["kind"] == restart_kind:
        try:
            return restart(runtime, device, record)
        except Rejected as exc:
            return pending(runtime, record, exc.reason_codes[0])
    return transaction(runtime, device, record)


def transfers_file(plan):
    """The plan writes a Switch Engine policy file, not the configuration."""
    return plan["platform"] == "exos" and plan["table"] == exos_acl.POLICY


def file_access(access, record, plan):
    """The access to the policy file of the plan; the staging file of a started change is removed first."""
    access = exec_exos_acl.wrap_access(access, plan["key"])
    access.bind_plan(plan)
    if any(step["step"] == "change_start" for step in record["steps"]):
        access.recover_stage()
    return access


def cycle_needs_proof(device, record, cycle_kinds):
    # the cycle may be done although its safeguard is installed: confirmed only on fresh proof
    return record.get("kind") in cycle_kinds and device.platform == "exos" and any(
        step.get("step") == "confirm_start" for step in record.get("steps", []))


def recover_cycle(runtime, adapter, access, record, plan, device):
    return exos_poe.recover_installed(runtime, adapter, access, record, plan, device)
