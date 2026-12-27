"""What the preparation before a write (execute_prepare) asks about the Arista EOS adapter.

The shared step keeps the order, the locks, the journal, the store and the audit; it asks these functions at the place
of each condition. A function whose condition does not apply returns None, the value it was given, or does nothing."""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from . import family_eos_dispatch

# the plan fields of the family that are bound in plan_sha256 after the prechecks
DIGEST_FIELDS = frozenset(("acl_attachment_links",))


def owns(adapter) -> bool:
    exec_eos = current_host(Role.ADMIN).execute.adapters()["eos"]

    return adapter is exec_eos


# --- the request --------------------------------------------------------------------------------------------------

def clear_target(platform, request):
    from . import eos_clear

    if platform == "eos":
        return eos_clear.target(request.table, request.key, request.changes)
    return None


def is_individual(device, request, transaction) -> bool:
    """An operation with its own plan: the boot image, a complete restore or an SNMP user."""
    EOS_INDIVIDUAL_KINDS = family_eos_dispatch._eos_individual_kinds()
    return not transaction and device.platform == "eos" and request.table in EOS_INDIVIDUAL_KINDS


def refuse_changeset(individual, changeset) -> None:
    if individual and changeset:
        raise Rejected(["EOS maintenance requires an individual operation"],
                       reason_codes=["changeset_step_not_returnable"])


# --- the reads before the plan ------------------------------------------------------------------------------------

def leftover_codes(adapter):
    """The reason codes of a safeguard that an earlier operation left on the device."""
    return ["eos_config_session_pending"] if owns(adapter) else None


def clears_runtime(adapter) -> bool:
    """A clear is checked by the device alone: it writes no configuration, so the preconditions of a timed return do
    not apply."""
    return owns(adapter)


# --- the plan -----------------------------------------------------------------------------------------------------

def read_save_diff(adapter, access, device, before_text):
    """The difference that an EOS save writes."""
    from . import eos_save

    return eos_save.read_diff(access)


def save_refusal(adapter, access, diff):
    """The refusal of a save whose difference the check account sees otherwise, or None."""
    from . import eos_save

    if owns(adapter):
        try:
            eos_save.compare_check(access, diff)
        except Rejected as exc:
            return exc
    return None


def needs_baseline(request) -> bool:
    """A complete restore is compared with the enrolled accounts."""
    from . import eos_maintenance

    return request.table == eos_maintenance.RESTORE_TABLE


def individual_plan(runtime, access, device, request, before_text, baseline, *, inventory):
    """(plan, predicted configuration or None) of an individual operation; baseline: the enrolled accounts of a
    request that needs_baseline."""
    from ..plan import eos_snmp_user
    from . import eos_maintenance

    if request.table == eos_maintenance.BOOT_TABLE:
        return eos_maintenance.prepare_boot(access, device, request, before_text), None
    if request.table == eos_maintenance.RESTORE_TABLE:
        enrolled = inventory(device, baseline)
        return eos_maintenance.prepare_restore(access, device, request, before_text, enrolled)
    return eos_snmp_user.prepare(runtime, access, device, request, before_text), None


# --- the comparison of an undo ------------------------------------------------------------------------------------

def undo_view(undo_plan, plan, expected, observed):
    """(expected, observed) of an interface as an undo of a plan without state_schema compares them."""
    from ..plan import eos

    if undo_plan and plan["platform"] == "eos" and plan["table"] == "interface" and "state_schema" not in undo_plan:
        observed = eos.legacy_interface_state(observed)
        expected = eos.legacy_interface_state(expected)
    return expected, observed
