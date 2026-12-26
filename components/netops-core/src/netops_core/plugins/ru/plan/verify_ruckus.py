"""Ruckus Unleashed step of the plan verification: the security fields of a WLAN and whether it can be recreated. The
adapter checks the WLAN groups of a deletion (exec_ruckus.plan_prechecks, observe): the snapshot does not hold them."""

from __future__ import annotations

from netops_core.api import Rejected

from . import ruckus


def wlan_states(plan, snapshot, profile, entry, actual, wanted, expect, *, without_security) -> tuple:
    """(observed state, expected state, differences) of a WLAN plan; any other plan keeps its states.

    without_security tells whether the plan predates the security fields."""
    differences = []
    legacy = plan["platform"] == "ruckus" and without_security(plan)
    if legacy and wanted is not None:
        if plan["op"] == "create":
            wanted = {**wanted, **ruckus.CREATE_SECURITY}
        elif actual is not None:
            actual = {name: value for name, value in actual.items() if name not in ruckus.SECURITY_FIELDS}
    if (plan["platform"] == "ruckus" and plan["op"] == "delete" and profile.table == ruckus.TABLE
            and expect == "before" and entry is not None and not legacy):
        try:
            ruckus.require_restorable(snapshot, profile, entry)
        except Rejected as exc:
            differences.extend(exc.reasons)
    return actual, wanted, differences
