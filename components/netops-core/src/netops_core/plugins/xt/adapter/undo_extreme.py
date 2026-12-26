"""Extreme part of the Admin undo, its preview and the observed unblock.

The role keeps the order of the steps, the locks, the journal, the budgets, the tickets and the audit. It asks these
functions at the place of the decision and translates the errors raised here into its own.
"""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan import exos, exos_aaa as aaa, fabric_engine_pair
from . import exec_exos_acl, exos_save

# The kinds of the journal records, as the Admin stores them (execute_values).
KIND = "fabric-engine-guarded"
RESTART_KIND = "fabric-engine-restart-restore"
PAIR_KIND = "fabric-engine-pair"
# Records without a stored profile plan.
PLANLESS_KINDS = (KIND, RESTART_KIND)
# The undo of a repeated request answers that it is done; the preview reports the reused request.
UNDO_REPORTS_REPEAT = True


# undo_request and _profile_undo ----------------------------------------------------------------------------------

def refuse_unreversible(record):
    if record is not None and record.get("kind") in (KIND, RESTART_KIND):
        raise Rejected(["Fabric Engine operations without a registered inverse need a separate restore or save plan"],
                       reason_codes=["undo_not_applicable"])


def irreversible_save(record) -> bool:
    return record["kind"] == exos_save.KIND


def requested_impact(plan, endpoint_impact):
    if (endpoint_impact is not None and plan.get("platform") == "exos"
            and endpoint_impact == plan.get("endpoint_impact")):
        # The undo of an ExtremeXOS change carries the endpoint_impact of the approved operation; the same value
        # given again is that approval, not a new one (5320 flood limit, 4220 PoE budget, 2026-12-06).
        endpoint_impact = None
    return endpoint_impact


def vlan_kind(plan, before, after):
    return exos.plan_kind(before, after) if plan["platform"] == "exos" else None


def port_changes(after):
    return {name: after[name] for name in exos.PORT_ATTRIBUTES if name in after}


def secret_changes(plan, changes):
    if plan.get("exos_secret"):
        # the undo names the vault entries of the original write (an account password rotates back, a deleted
        # account returns with the password its delete proved); a secret object of another table goes by delete
        changes.update(aaa.undo_refs(plan))
    return changes


# _undo and _preview_undo -----------------------------------------------------------------------------------------

def undoes_pair(original) -> bool:
    return original.get("kind") == PAIR_KIND


def undo_pair(runtime, original, reason, endpoint_impact, expected_plan_sha256, *, changeset_owner):
    if changeset_owner is not None:
        raise Rejected(["Fabric Engine pair undo requires its own approval"], reason_codes=["action_unsupported"])
    return fabric_engine_pair.undo(runtime, original, reason, endpoint_impact,
                                   apply=True, expected=expected_plan_sha256)


def preview_pair(runtime, original, reason, endpoint_impact, *, issue):
    return fabric_engine_pair.undo(runtime, original, reason, endpoint_impact, issue=issue)


def undoes(original) -> bool:
    return original.get("kind") == KIND


def undo(runtime, original, reason, expected_plan_sha256, *, changeset_owner, endpoint_impact, undo_request, apply):
    """undo_request and apply are the role's _fabric_engine_undo_request and _fabric_engine_apply."""
    if changeset_owner is not None:
        raise Rejected(["Fabric Engine undo requires standalone approval"], reason_codes=["action_unsupported"])
    device, request = undo_request(runtime, original, reason, endpoint_impact)
    return apply(runtime, device, request, expected_plan_sha256, original=original)


def preview_plan(runtime, device, original, request, *, undo_attempt, known, budgets, prepared):
    """The plan of the undo preview; the role holds the locks of the device and issues the ticket.

    The services are the role's _fabric_engine_undo_attempt, _known and _budgets; prepared(request) opens the
    sessions and prepares the plan."""
    request = undo_attempt(runtime, original, request)
    if known(runtime, device, request) is not None:
        raise Rejected([current_host(Role.ADMIN).execute.UNDO_DONE], reason_codes=["undo_already_done"])
    budgets(runtime, device)
    _, _, plan, _ = prepared(request)
    return plan


# _unblock_check --------------------------------------------------------------------------------------------------

def file_access(adapter_key, access, plan):
    """The access that also reads the policy file of the plan; None for an operation of the configuration."""
    if adapter_key == "exec_exos_acl":
        access = exec_exos_acl.wrap_access(access, plan["key"])
        access.bind_plan(plan)
        return access
    return None
