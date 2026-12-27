"""Arista EOS in the apply, its dispatch and the preview; the shared order is in execute_apply and execute_preview."""

from __future__ import annotations

from netops_core.api import Rejected

from . import family_eos_dispatch

# the part of the family in the refusal of an unknown clear
CLEAR_HELP = " EOS port-counters, mac-address-table, ip-arp, ipv6-neighbor and bgp-refresh,"


# _action --------------------------------------------------------------------------------

def refuse_batched(platform, change):
    if platform == "eos" and change.table in family_eos_dispatch._eos_individual_kinds():
        raise Rejected(["EOS maintenance requires an individual operation"], reason_codes=["action_unsupported"])


def individual_action(platform, request, action) -> bool:
    """True for a valid request of an SNMPv3 user or of a maintenance table."""
    from ..plan import eos_snmp_user
    from . import eos_maintenance

    if platform == "eos" and request.table == eos_snmp_user.TABLE:
        if request.op not in ("create", "update", "delete") or action is not None:
            raise Rejected(["EOS SNMPv3 users accept create, update and delete"], reason_codes=["action_unsupported"])
        return True
    if platform == "eos" and request.table in eos_maintenance.TABLES:
        if request.op != "update" or action is not None:
            raise Rejected(["EOS maintenance tables accept only an EOS update"], reason_codes=["action_unsupported"])
        return True
    return False


def saves_startup(platforms, platform, request) -> bool:
    """The one form of a save; platforms are those that offer it."""
    from . import eos_save

    return (platform in platforms and request.table == request.key == eos_save.TABLE
            and not request.changes and request.endpoint_impact is None)


# _apply and _preview --------------------------------------------------------------------

def individual_kind(platform, plan):
    """The record kind of an operation with its own run, None for any other plan."""
    return family_eos_dispatch._eos_individual_kinds().get(plan["table"]) if platform == "eos" else None


def keeps_baseline(device, *, baseline_document, eos_1_0_15_baseline) -> bool:
    """The enrollment updates a baseline of EOS that 1.0.16 migrated only after its self-test."""
    return (device.platform == "eos"
            and eos_1_0_15_baseline(device, baseline_document(device.name)))


def runs(kind) -> bool:
    from ..plan import eos_snmp_user
    from . import eos_maintenance

    return kind in (eos_maintenance.BOOT_KIND, eos_maintenance.RESTORE_KIND, eos_snmp_user.KIND)


def run(kind, runtime, access, record, device, request):
    from ..plan import eos_snmp_user
    from . import eos_maintenance

    if kind == eos_maintenance.BOOT_KIND:
        return eos_maintenance.execute_boot(runtime, access, record)
    if kind == eos_maintenance.RESTORE_KIND:
        return eos_maintenance.execute_restore(runtime, access, record, device, request)
    return eos_snmp_user.apply(runtime, access, record)
