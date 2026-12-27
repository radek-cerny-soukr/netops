"""What the preparation before a write (execute_prepare) asks about the Junos adapter.

The shared step keeps the order, the locks, the journal, the store and the audit; it asks these functions at the place
of each condition. A function whose condition does not apply returns None, the value it was given, or does nothing."""

from __future__ import annotations

from netops_core.api import AccessError, Rejected
from netops_core.domain import Role
from netops_core.host import current_host

# the plan fields of the family that are bound in plan_sha256 after the prechecks
DIGEST_FIELDS: frozenset[str]


def __getattr__(name: str):
    """Resolve plan constants only when the corresponding Junos layer is used."""
    if name == "DIGEST_FIELDS":
        global DIGEST_FIELDS
        from ..plan import junos_aaa

        DIGEST_FIELDS = frozenset(("link_before", junos_aaa.AUTHORIZATION))
        return DIGEST_FIELDS
    raise AttributeError(name)


def owns(adapter) -> bool:
    return adapter is current_host(Role.ADMIN).execute.adapters()["junos"]


# --- the request --------------------------------------------------------------------------------------------------

def action_target(platform, request):
    """The target of a restart (which refuses any other platform) or of a chassis cluster failover."""
    from ..plan import junos
    from . import junos_maintenance

    if request.op == "reboot":
        return junos_maintenance.target(platform, request)
    if platform == "junos" and request.op == "failover":
        return junos.srx.failover_target(request.key, request.changes)
    return None


def clear_target(request):
    from . import junos_clear

    return junos_clear.clear_target(request.table, request.key, request.changes)


def refuse_changeset(device, request, transaction, changeset) -> None:
    from ..plan import junos_aaa

    if changeset and not transaction and device.platform == "junos" and getattr(
            request, "table", None) in junos_aaa.TABLES:
        raise Rejected(["Junos AAA changes require an individual operation"],
                       reason_codes=["changeset_step_not_returnable"])


# --- the reads before the plan ------------------------------------------------------------------------------------

def restarts(clear_target) -> bool:
    from . import junos_maintenance

    return isinstance(clear_target, junos_maintenance.Target)


def checks_clear(adapter, clear_target) -> bool:
    """A clear or failover has the adapter prechecks of a clear."""
    return clear_target is not None and owns(adapter)


def refuse_read(adapter, request, exc) -> None:
    from ..plan import junos
    from . import exec_junos

    if adapter is current_host(Role.ADMIN).execute.adapters()["junos"] and request.table in junos.ADMIN_PROFILES and isinstance(
            exc, (AccessError, TimeoutError)):
        exec_junos.admin_profile_read_failure(exc)


# --- the plan -----------------------------------------------------------------------------------------------------

def restart_plan(access, device, request, clear_target, before_text, spec, *, build_clear_plan):
    from . import junos_maintenance

    access = current_host(Role.ADMIN).execute.as_api(access)

    observed, _ = junos_maintenance.observe(access)
    plan = build_clear_plan(device, before_text, request, clear_target, observed)
    plan["prechecks"].extend(junos_maintenance.prechecks(access, before_text, spec))
    return plan


def batch_options(adapter, before_text):
    """The options of the adapter's prechecks of a batch step."""
    return {"baseline_text": before_text} if owns(adapter) else {}


def binds_authorization(device, request) -> bool:
    from ..plan import junos_aaa

    return device.platform == "junos" and request.table in junos_aaa.TARGETS


def bind_authorization(access, tag_key, plan, request, before_text, undo_plan, *, applying, plan_digest) -> None:
    from ..plan import junos_aaa

    junos_aaa.bind(access, tag_key, plan, request, before_text, undo_plan, applying=applying)
    plan["plan_sha256"] = plan_digest(plan)


# --- the comparison of an undo ------------------------------------------------------------------------------------

def undo_view(undo_plan, plan, observed):
    """The observed interface without the link parameters that the original operation did not journal."""
    from ..plan import junos

    if undo_plan and plan["platform"] == "junos" and plan["table"] == "interface" and "state_schema" not in undo_plan:
        # Before junos port maintenance, link parameters were outside the object state and stayed untouched by an undo.
        link = set(junos.LINK_PARAMETERS)
        if all(link.isdisjoint(state or {}) for state in undo_plan["predicted"].values()):
            observed = {name: value for name, value in observed.items() if name not in link}
    return observed
