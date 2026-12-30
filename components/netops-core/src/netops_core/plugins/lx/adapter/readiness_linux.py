"""What Linux adds to the Admin's doctor and enrollment. The shared steps are in the role (netops_admin readiness and
enrollment), which asks here; `family` is the role's link to the family (netops_admin.family_linux)."""
from __future__ import annotations

from netops_core.api import ACTION_UNSUPPORTED, Rejected

PLATFORM = "linux"
import_state__OWN_ENROLLMENT = {"linux": ("--linux", ())}
profiles__KEY_ONLY_TABLES = {PLATFORM: ("ip-address", "vlan", "ntp-server", "ssh-key")}

# The doctor and the enrollment of the platform are its own.
own_doctor = frozenset({PLATFORM})
own_enrollment = frozenset({PLATFORM})
# The gate reports the operations that the doctor lists.
listed_operations = frozenset({PLATFORM})


def enroll(runtime, device, probe, *, oneshot, fabric_engine, family):
    if probe is not None or oneshot or fabric_engine:
        raise Rejected(["Linux enrollment runs its own safeguard self-test without a probe"],
                       reason_codes=[ACTION_UNSUPPORTED])
    return family.operations().enroll(runtime, device)


def doctor(runtime, device, report, family):
    return family.operations().doctor(runtime, device, report)
