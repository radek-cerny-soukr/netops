"""What the preparation before a write (execute_prepare) asks about the Junos adapter.

The shared step keeps the order, the locks, the journal, the store and the audit; it asks these functions at the place
of each condition. A function whose condition does not apply returns None, the value it was given, or does nothing."""

from __future__ import annotations

from netops_admin import engine, junos_aaa, junos_clear, junos_maintenance
from netops_admin.errors import Rejected

# the plan fields of the family that are bound in plan_sha256 after the prechecks
DIGEST_FIELDS = frozenset(("link_before", junos_aaa.AUTHORIZATION))


def owns(adapter) -> bool:
    from netops_admin import exec_junos

    return adapter is exec_junos


# --- the request --------------------------------------------------------------------------------------------------

def action_target(platform, request):
    """The target of a restart (which refuses any other platform) or of a chassis cluster failover."""
    if request.op == "reboot":
        return junos_maintenance.target(platform, request)
    if platform == "junos" and request.op == "failover":
        return engine.junos.srx.failover_target(request.key, request.changes)
    return None


def clear_target(request):
    return junos_clear.clear_target(request.table, request.key, request.changes)


def refuse_changeset(device, request, transaction, changeset) -> None:
    if changeset and not transaction and device.platform == "junos" and getattr(
            request, "table", None) in junos_aaa.TABLES:
        raise Rejected(["Junos AAA changes require an individual operation"],
                       reason_codes=["changeset_step_not_returnable"])


# --- the reads before the plan ------------------------------------------------------------------------------------

def restarts(clear_target) -> bool:
    return isinstance(clear_target, junos_maintenance.Target)


def checks_clear(adapter, clear_target) -> bool:
    """A clear or failover has the adapter prechecks of a clear."""
    return clear_target is not None and owns(adapter)


def refuse_read(adapter, request, exc) -> None:
    from netops_admin import exec_junos
    from netops_admin.access import AccessError

    if adapter is exec_junos and request.table in engine.junos.ADMIN_PROFILES and isinstance(
            exc, (AccessError, TimeoutError)):
        exec_junos.admin_profile_read_failure(exc)


# --- the plan -----------------------------------------------------------------------------------------------------

def restart_plan(access, device, request, clear_target, before_text, spec):
    observed, _ = junos_maintenance.observe(access)
    plan = engine.build_clear_plan(device, before_text, request, clear_target, observed)
    plan["prechecks"].extend(junos_maintenance.prechecks(access, before_text, spec))
    return plan


def batch_options(adapter, before_text):
    """The options of the adapter's prechecks of a batch step."""
    return {"baseline_text": before_text} if owns(adapter) else {}


def binds_authorization(device, request) -> bool:
    return device.platform == "junos" and request.table in junos_aaa.TARGETS


def bind_authorization(access, tag_key, plan, request, before_text, undo_plan, *, applying) -> None:
    junos_aaa.bind(access, tag_key, plan, request, before_text, undo_plan, applying=applying)
    plan["plan_sha256"] = engine.plan_digest(plan)


# --- the comparison of an undo ------------------------------------------------------------------------------------

def undo_view(undo_plan, plan, observed):
    """The observed interface without the link parameters that the original operation did not journal."""
    if undo_plan and plan["platform"] == "junos" and plan["table"] == "interface" and "state_schema" not in undo_plan:
        # Before junos port maintenance, link parameters were outside the object state and stayed untouched by an undo.
        link = set(engine.junos.LINK_PARAMETERS)
        if all(link.isdisjoint(state or {}) for state in undo_plan["predicted"].values()):
            observed = {name: value for name, value in observed.items() if name not in link}
    return observed
