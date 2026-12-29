"""Cisco (IOS, IOS XE and NX-OS) in the plan step that holds the state before and after a change; the shared order is
in engine_build_state. p is the state that the steps of one plan share."""

from __future__ import annotations

from netops_core.api import ACTION_UNSUPPORTED, OUTSIDE_PROFILE, Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.plan_state import _without_defaults


def refuse_unsupported(p):
    from ..plan import nxos

    if p.nxos_service:
        raise nxos.service_unrestorable()


def effective_before(p):
    from ..plan import cisco_tracking_profiles

    if (p.undo_plan and cisco_tracking_profiles.ios_vrrp(p.platform, p.profile.table)
            and (p.undo_plan["predicted"]["after"] or {}).get("preempt") == "enabled"):
        # Restore the plan's explicit form when IOS omits it from running-config.
        p.before = cisco_tracking_profiles.vrrp_effective_state(p.before)


def update_after(p):
    from ..plan import ios

    if p.platform in ios.PLATFORMS and p.profile.table in ios.POE_TABLES:
        p.after = ios.poe_after(p.profile.table, p.key, p.before, p.after, p.changes)


def keeps_poe_state(p) -> bool:
    """An unchanged inline power of IOS has the general refusal of an update that changes nothing."""
    from ..plan import ios

    return p.platform in ios.PLATFORMS


def render_poe(p):
    from ..plan import ios

    if p.platform in ios.PLATFORMS and p.profile.table in ios.POE_TABLES:
        # one "power inline" line replaces the earlier one; the inverse writes the earlier line
        p.commands, p.inverse = ios.render_poe(p.key, p.after), ios.render_poe(p.key, p.before)


def check_recreation(p):
    from ..plan import ios

    if p.platform == "ios" and p.profile.table == ios.L3_TABLE:
        # Undo sends the saved state as a create request. Validate it before rendering the delete.
        if "create" not in p.profile.ops and "create" not in p.profile.undo_ops:
            raise Rejected(["operation create is not enabled in the profile"], reason_codes=[ACTION_UNSUPPORTED])
        restoration = current_host(Role.ADMIN).engine.canonical_changes(p.profile, p.before)
        current_host(Role.ADMIN).engine.check_value_requirements(p.profile, restoration)
        current_host(Role.ADMIN).engine.check_create_values(p.profile, restoration)
        if _without_defaults(p.profile, restoration) != p.before:
            raise Rejected(["object %r cannot be recreated with the same values by the inverse" % p.key],
                           reason_codes=[OUTSIDE_PROFILE])
