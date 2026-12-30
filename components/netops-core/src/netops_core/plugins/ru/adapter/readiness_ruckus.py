"""ZoneFlex enrollment and independent identity checks. Unleashed uses the shared doctor."""

from __future__ import annotations

from netops_core.api import ACTION_UNSUPPORTED, Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan.zoneflex_admin import PLATFORM as ZONEFLEX

# The doctor and the enrollment of the platform are its own.
own_doctor = frozenset({ZONEFLEX})
own_enrollment = frozenset({ZONEFLEX})


def enroll(runtime, device, probe, *, oneshot, fabric_engine, family):
    if probe is not None or oneshot or fabric_engine:
        raise Rejected(["ZoneFlex enrollment records the account and identity evidence only"],
                       reason_codes=[ACTION_UNSUPPORTED])
    return family.zoneflex_execution().enroll(runtime, device)


def _zoneflex_identity(zoneflex, runtime, device):
    """The identity read in both sessions; the sessions open in the plugin call of the caller."""
    try:
        with zoneflex._session(runtime, device) as shell:
            identity, _support = zoneflex._identity(shell)
        with zoneflex._session(runtime, device, check=True) as checker:
            zoneflex._identity(checker)
    except zoneflex.ERRORS:
        raise zoneflex._unavailable() from None
    return identity


def doctor(runtime, device, report, family):
    """Use the write identity for enrollment only after both sessions succeeded."""
    zoneflex = family.zoneflex_execution()
    reached, identity = report.attempt("ZoneFlex identity, super account and check session",
                                       lambda: _zoneflex_identity(zoneflex, runtime, device))
    if reached:
        report.attempt("enrollment", lambda: zoneflex._require_enrollment(runtime, device, identity))
    else:
        report.skip("enrollment")
    return current_host(Role.ADMIN).readiness.result(report, device, identity.version if reached else None)
