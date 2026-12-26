"""Fortinet part of the Admin undo, its preview and the observed unblock.

The role asks one module at the place of each decision. The rules that the plugin already had stay in undo and
recover and are offered here under their names; the errors raised here leave as the role's own.
"""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan import fortiadc_certificate_import as certificates, fortios_ntp, fortios_scoped_actions, normalize
from ..plan import schema_runtime
from ..plan.fortios_write_scope import require_plan as require_write_scope
from . import exec_fortios
from .recover import ntp_leftovers, require_ntp_cleanup, require_unblock_kind, require_unblock_plan
from .undo import (adc_snmp_undo_changes, batch_undo_request, create_undo_changes, move_undo, refuse_unreversible,
                   require_banned_ip_undo_hash, require_snmp_undo_hash, undo_impact, undo_key)

__all__ = [
    "PLANLESS_KINDS", "adc_snmp_undo_changes", "batch_undo_request", "create_undo_changes", "is_schema_plan",
    "move_undo", "observe_arguments", "own_undo_request", "refuse_schema_unblock", "refuse_unreversible",
    "require_banned_ip_undo_hash", "require_ntp_cleanup", "require_snmp_undo_hash", "require_unblock_kind",
    "require_unblock_plan", "require_write_scope", "schema_access", "tracked_identity", "unblock_leftovers",
    "undo_impact", "undo_key",
]

# Records without a stored profile plan.
PLANLESS_KINDS = (certificates.KIND,)


# undo_request ----------------------------------------------------------------------------------------------------

def own_undo_request(record, plan, reason):
    """(request, expected state) of a schema transaction or of a banned IP; None for a profile plan."""
    if schema_runtime.is_plan(plan):
        return schema_runtime.undo_request(record, reason, host=current_host(Role.ADMIN))
    if record.get("kind") == fortios_scoped_actions.QUARANTINE_KIND:
        return fortios_scoped_actions.undo_request(record, plan, reason, request=current_host(Role.ADMIN).request)
    return None


def tracked_identity(record, plan, expected):
    if plan["platform"] == "fortios" and normalize.tracks_registered_fortios_uuid(
            plan, profiles=current_host(Role.ADMIN).profiles):
        expected = {**expected, "uuid": record.get("fortios_object_uuid")}
    return expected


# _unblock_check --------------------------------------------------------------------------------------------------

def is_schema_plan(plan) -> bool:
    return schema_runtime.is_plan(plan)


def refuse_schema_unblock(device, record, plan):
    if schema_runtime.is_plan(plan):
        raise Rejected(["the block of device %s belongs to schema transaction %s; MCP admin_unblock does not lift it:"
                        " a person checks the device, runs admin recover if needed and lifts the block with the"
                        " operator command admin unblock" % (device.name, record["change_id"])],
                       reason_codes=["unblock_operator_only"])


def schema_access(access, device, plan):
    if schema_runtime.is_plan(plan):
        access = schema_runtime.Access(access, device, host=current_host(Role.ADMIN))
    return access


def unblock_leftovers(access, plan, record, leftovers):
    if fortios_ntp.applies(plan) and not exec_fortios.safeguard_absent(access, record):
        leftovers = ntp_leftovers(leftovers, record)
    return leftovers


def observe_arguments(plan, side):
    kwargs = {}
    if "policy_order" in plan:
        kwargs["before"] = side == "before"
    return kwargs
