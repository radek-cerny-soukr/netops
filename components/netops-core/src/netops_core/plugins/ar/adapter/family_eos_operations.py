"""The Arista EOS part of the planned operations: the batch, the save and the clear of EOS.

engine_operations.py calls a step at a fixed point; only that module imports this one."""

from __future__ import annotations

import hashlib

from netops_core import tested

# A batch of these platforms changes each object in one step.
BATCH_ONE_STEP = ("eos",)


def save_module(platform):
    """The module with the table, the command and the undo text of the save."""
    from . import eos_save

    return eos_save


def save_digest(platform, snapshot_text, before):
    return hashlib.sha256(snapshot_text.encode("utf-8")).hexdigest()


def saved(platform, before):
    """The predicted difference after the save."""
    from . import eos_save

    return eos_save.parse_diff("")


def clear(device, snapshot_text, request, target, before, firmware):
    """The decision of a clear, or None for another platform: after, scope, commands, firmware, support, snapshot hash,
    checks and rollback."""
    from . import eos_clear

    if device.platform != "eos":
        return None
    after, scope, command = eos_clear.prediction(request.table, target, before)
    commands = [command]
    snapshot_hash = eos_clear.config_digest(snapshot_text)
    support = tested.support("eos", firmware, eos_clear.FIRMWARE, function="this clear operation")
    checks = ["target read with the check account"]
    rollback = "Cleared counters, cache entries and the earlier BGP exchange cannot be restored by Admin."
    return after, scope, commands, firmware, support, snapshot_hash, checks, rollback


def clear_tables():
    """The clear tables by platform."""
    from . import eos_clear

    return {"eos": eos_clear.TABLES}
