"""Fortinet-specific exclusions and inverse plan options for changeset steps."""

from netops_core.api import Rejected

from . import fortiadc, fortiadc_certificate_import, fortios_tables


def checks_step(platform):
    return platform in ("fortios", "fortiadc")


def eligibility(platform, table, op, index):
    """Check a single item after the shared exclusions, preserving the caller's batch index."""
    registered = fortios_tables.hooks(table) if platform == "fortios" else None
    if ((registered and registered.secret_attrs and op in ("create", "delete"))
            or (platform == "fortiadc" and table in (fortiadc.CERT_MEMBER, fortiadc_certificate_import.KIND))):
        code = "changeset_step_unsupported"
        reason = "This operation cannot be a changeset step"
    elif registered is not None and registered.changeset_step is False:
        code = "changeset_step_not_returnable"
        reason = "This table has no supported persistent return"
    else:
        return
    raise Rejected([reason], reason_codes=[code], reason_details=[dict(code=code, index=index)])


def inverse_manual_policy_uuid(plan, *, platform="fortios"):
    """Use the original UUID mode when rebuilding both sides of a FortiOS plan."""
    return platform != "fortios" or all(
        "policy_uuid_generated" not in step for step in plan.get("batch_steps", [plan]))


def inverse_commands(platform, returned):
    """Check each FortiOS step separately and the complete return on other platforms."""
    return returned["batch_steps"] if platform == "fortios" else [returned]
