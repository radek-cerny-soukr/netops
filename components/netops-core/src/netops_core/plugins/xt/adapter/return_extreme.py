"""The Extreme decisions and steps of the Admin return; the role keeps the locks, the journal and their order."""

from ..plan.state_extreme import EXOS_SAVE_MODES
from .dispatch_extreme import adapter_key, is_file_access

__all__ = ["configures", "same_dump_end", "is_file_access", "record_save", "recover_stage", "running_only", "writes_file"]


def configures(plan):
    """The plan writes the Switch Engine configuration, not a policy file."""
    return adapter_key(plan["platform"], plan["table"]) == "exec_exos"


def running_only(mode):
    return mode == EXOS_SAVE_MODES[1]


def record_save(runtime, access, record, plan):
    if configures(plan):
        # the automatic save after a confirmed change wrote the selected file as exos-save does: remember it for the
        # admin gate of a later exos-restore (best effort: a file without this record is gated at its restore)
        from . import exos_restore

        exos_restore.record_save(runtime, record.get("device"), access)


def writes_file(plan):
    """The plan writes a Switch Engine policy file through a staging file."""
    return adapter_key(plan["platform"], plan["table"]) == "exec_exos_acl"


def recover_stage(access):
    access.recover_stage()


def same_dump_end(access, record):
    """On a model with no known terminal module the first read of recover has no other completeness check."""
    end = getattr(access, "exos_unverified_end", None)
    return end is None or end[2] == record["safeguard"].get("last_module")
