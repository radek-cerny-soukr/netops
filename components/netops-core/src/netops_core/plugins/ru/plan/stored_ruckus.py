"""The Ruckus Unleashed fields and operations of a stored Admin plan, asked by the Admin plan reader in its order."""
from __future__ import annotations

import re

from netops_core.api import Rejected, STATE_UNREADABLE, StateUnreadable
from netops_core.domain import Role
from netops_core.host import current_host

from . import ruckus

# the fields that only a plan of the family may hold
OPTIONAL_FIELDS = frozenset((
    "ruckus_community_tag", "ruckus_rest_bound", "ruckus_smart_roam_bound", "ruckus_user_login",
    "ruckus_user_password_tag",
))


def check_fields(plan) -> None:
    """The markers and tags of the family; a plan of another platform must hold none of them."""
    predicted = plan["predicted"]
    if "ruckus_rest_bound" in plan and (plan["platform"] != "ruckus" or plan["ruckus_rest_bound"] is not True):
        raise Rejected(["plan holds an invalid Ruckus rest digest marker"], reason_codes=[STATE_UNREADABLE])
    if plan["platform"] == "ruckus" and "ruckus_rest_bound" not in plan:
        raise Rejected(["the Ruckus plan must bind the rest digest"], reason_codes=[STATE_UNREADABLE])
    roaming = plan["platform"] == "ruckus" and plan["table"] == ruckus.radio.ROAMING_TABLE
    if "ruckus_smart_roam_bound" in plan and (not roaming or plan["ruckus_smart_roam_bound"] is not True):
        raise Rejected(["plan holds an invalid SmartRoam transition marker"], reason_codes=[STATE_UNREADABLE])
    if (roaming and (predicted["before"] or {}).get("smart-roam") != (predicted["after"] or {}).get("smart-roam")
            and "ruckus_smart_roam_bound" not in plan):
        raise Rejected(["the original Ruckus plan does not bind the SmartRoam factor transition"],
                       reason_codes=["ruckus_smart_roam_unbound"])
    if "ruckus_community_tag" in plan and (
            plan["platform"] != "ruckus" or plan["table"] not in (ruckus.management.SNMP_TABLE,
                                                                     ruckus.management.TRAP_TABLE)
            or not isinstance(plan["ruckus_community_tag"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", plan["ruckus_community_tag"])):
        raise Rejected(["plan holds an invalid Ruckus community tag"], reason_codes=[STATE_UNREADABLE])
    local_user = plan["platform"] == "ruckus" and plan["table"] == ruckus.ruckus_users.TABLE
    tag = plan.get("ruckus_user_password_tag")
    if "ruckus_user_password_tag" in plan and (
            not local_user or plan["op"] not in ("create", "delete")
            or not isinstance(tag, str) or re.fullmatch(r"[0-9a-f]{64}", tag) is None):
        raise Rejected(["plan holds an invalid Ruckus user password tag"], reason_codes=[STATE_UNREADABLE])
    if "ruckus_user_login" in plan and (
            not local_user or plan["op"] != "create" or type(plan["ruckus_user_login"]) is not bool or tag is None):
        raise Rejected(["plan holds an invalid Ruckus user login proof requirement"], reason_codes=[STATE_UNREADABLE])


def accepts_endpoint_impact(plan) -> bool:
    ruckus_impact = (plan["platform"] == "ruckus" and plan["table"] in (ruckus.TABLE, *ruckus.radio.TABLES)
                     and plan["op"] == "update")
    return ruckus_impact


def read_snapshot_input(plan, *, marked) -> bool:
    """Check the snapshot form of a plan of the family; False for a plan of another family."""
    if plan.get("platform") != "ruckus":
        return False
    if not marked:
        raise current_host(Role.ADMIN).errors.redaction_changed()
    if plan.get("snapshot_input") != ruckus.SNAPSHOT_INPUT or "secret_digest" in plan:
        raise StateUnreadable(["the plan names a snapshot input form this Admin does not read"])
    return True
