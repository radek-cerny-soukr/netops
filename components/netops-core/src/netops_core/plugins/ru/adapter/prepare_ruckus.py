"""Ruckus Unleashed branches of the Admin preparation before a write (A/execute_prepare).

The role asks these functions at the place of each former branch. A function whose branch does not apply returns the
value it was given or does nothing. Errors are ``netops_core.api`` errors, which the role translates.
"""

from __future__ import annotations

from netops_core.api import Rejected

from ..plan import ruckus, ruckus_management_profiles as management, zoneflex_admin

OWN_PROFILE_PREFIX = zoneflex_admin.PROFILE_PREFIX
# Unleashed creates the selected WLAN disabled and removes it during the same self-test.
enrollment__PROBES = {
    "ruckus": lambda key, probe: ("wlan", "create", {"ssid": probe, "service": "disabled"}),
}
enrollment__INTERFACE_PROBES = tuple(enrollment__PROBES)

# the plan fields of the family that the role binds in plan_sha256 after the prechecks
DIGEST_FIELDS = frozenset(("ruckus_community_tag",))


def require_trap_community(plan, undo_plan) -> None:
    """The undo of the trap receiver finds the community of the original operation."""
    if plan["platform"] == "ruckus" and plan["table"] == management.TRAP_TABLE and undo_plan:
        original_tag = undo_plan.get("ruckus_community_tag")
        if original_tag != plan["ruckus_community_tag"]:
            raise Rejected(["the sole SNMPv2 receiver community differs from its approved tag"],
                           reason_codes=["ruckus_trap_readback_mismatch"])


def undo_view(undo_plan, plan, expected, observed):
    """The observed WLAN without the security fields that the original operation did not journal."""
    if (undo_plan and plan["platform"] == "ruckus" and plan["table"] == ruckus.TABLE
            and expected is not None and observed is not None
            and ruckus.SECURITY_FIELDS.keys().isdisjoint(expected)):
        observed = {name: value for name, value in observed.items() if name not in ruckus.SECURITY_FIELDS}
    return observed


def refuse_earlier_approval(earlier) -> None:
    """earlier: the approved plan_sha256 is the one of the first public form."""
    if earlier:
        raise Rejected(["the approved Ruckus preview used an earlier redaction form; run a new preview"],
                       reason_codes=["redaction_version_changed"])
