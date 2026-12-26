"""The EOS steps of the Admin recover.

The modules that import execute are imported on the first call."""

from __future__ import annotations

import netops_admin
from netops_admin import family_eos_dispatch


def boot(record):
    from netops_admin import eos_maintenance

    return record.get("kind") == eos_maintenance.BOOT_KIND


def finish_boot(runtime, record):
    """The device of the record is not configured any more: its boot stays unknown and blocks the device."""
    from netops_admin import eos_maintenance

    return netops_admin.execute._finish(runtime, record, "unknown", eos_maintenance.BOOT_RETURN,
                                        reason_code=eos_maintenance.BOOT_READ_CODE, block=True)


def individual(record):
    """A boot, a restore or an SNMP user: each has its own recovery."""
    return record.get("kind") in family_eos_dispatch._eos_individual_kinds().values()


def recover_individual(runtime, device, record):
    from netops_admin import eos_maintenance, eos_snmp_user
    from netops_admin.access import AccessError, operation

    netops_admin.execute._stored_plan(runtime, record)
    recover_operation = {
        eos_maintenance.BOOT_KIND: eos_maintenance.recover_boot,
        eos_maintenance.RESTORE_KIND: eos_maintenance.recover_restore,
        eos_snmp_user.KIND: eos_snmp_user.recover,
    }[record["kind"]]
    try:
        with operation(runtime.access_factory(device)) as access:
            return recover_operation(runtime, access, record)
    except AccessError:
        return netops_admin.execute._finish(runtime, record, "unknown", record["plan"]["rollback_evidence"], block=True)


def cycle(device, record, cycle_kinds):
    return device.platform == "eos" and record.get("kind") in cycle_kinds


def cycle_failures(record):
    """(reason of the return, reason of an unsaved return) of an interrupted cycle; the reason can be None."""
    from netops_admin import eos_cycle

    failure = eos_cycle._cycle_failure(record)
    return failure, eos_cycle._persistence_failure(failure)


def recover_cycle(runtime, adapter, access, record, is_before):
    from netops_admin import eos_cycle

    return eos_cycle.recover_disarmed(runtime, adapter, access, record, is_before)
