"""What Ruckus ZoneFlex adds to the Admin's doctor and enrollment; Unleashed takes the shared steps. The shared steps
are in the role (netops_admin readiness and enrollment), which asks here; `family` is the role's link to the family
(netops_admin.family_ruckus)."""
from __future__ import annotations

from netops_core.api import ACTION_UNSUPPORTED, Rejected

ZONEFLEX = "ruckus_zoneflex"

# The doctor and the enrollment of the platform are its own.
own_doctor = frozenset({ZONEFLEX})
own_enrollment = frozenset({ZONEFLEX})


def enroll(runtime, device, probe, *, oneshot, fabric_engine, family):
    if probe is not None or oneshot or fabric_engine:
        raise Rejected(["ZoneFlex enrollment records the account and identity evidence only"],
                       reason_codes=[ACTION_UNSUPPORTED])
    return family.zoneflex_execution().enroll(runtime, device)


def doctor(runtime, device, report, family):
    return family._zoneflex_doctor(runtime, device, report)
