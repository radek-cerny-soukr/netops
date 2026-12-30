"""Extreme part of the Admin apply, its dispatch and the preview: Switch Engine (EXOS) and the Fabric Engine entry.

The role keeps the order of the steps, the locks, the journal and the audit, and runs the Fabric Engine transaction. It
asks these functions at the place of each former branch; the errors raised here leave as the role's own.
"""

from __future__ import annotations

from netops_core import tested
from netops_core.api import Rejected

from ..plan import exos
from . import exos_save
from .device_access_extreme import preview_warnings

# the name of the system in the refusal of an unknown clear
CLEAR_HELP = "Extreme Switch Engine (EXOS)"


# --- apply --------------------------------------------------------------------------------------------------------

def runs_apply(platform) -> bool:
    """Fabric Engine: the role runs its own transaction instead of the common apply."""
    return platform == "fabric_engine"


def refuse_shared(shared) -> None:
    """shared: the request belongs to a changeset or expects a state."""
    if shared:
        raise Rejected(["Fabric Engine operations need standalone approval"], reason_codes=["action_unsupported"])


def preview_evidence(request, platform, plan, find_profile):
    # A save already includes its own text in the bound plan.
    if request.op == "save":
        return {}
    return {"rollback_evidence": find_profile(platform, plan["table"], plan["firmware"]).rollback_evidence}


def require_save_preview(platform) -> None:
    """A save without the approved hash."""
    if platform == "exos":
        raise Rejected(["save requires the approved preview's plan_sha256"],
                       reason_codes=["exos_save_preview_required"])


def bind_file_plan(adapter_key, access, plan) -> bool:
    """Bind policy writes to their file and report whether this adapter owns configuration saves."""
    if adapter_key == "exec_exos_acl":
        access.bind_plan(plan)
    return adapter_key == "exec_exos"


# --- action -------------------------------------------------------------------------------------------------------

def save_action(platform, request) -> bool:
    """True for a valid save; the startup configuration takes no other operation."""
    if getattr(request, "op", None) == "save" and platform == "exos":
        exos_save.validate(platform, request)
        return True
    if platform == "exos" and request.table == exos_save.TABLE:
        raise Rejected(["startup-config accepts only save"], reason_codes=["action_unsupported"])
    return False


def cycle_action(platform, request, action) -> bool:
    """True for a valid PoE cycle or port bounce."""
    if platform == "exos" and (request.table, action) in (
            ("inline-power", "poe-cycle"), (exos.BOUNCE_TABLE, "port-bounce")):
        if request.op != "update" or request.changes != {"admin-state": "disabled"}:
            raise Rejected(["Switch Engine cycles require update with admin-state=disabled"],
                           reason_codes=["action_unsupported"])
        return True
    return False


def other_operation(platform, request, record, action) -> bool:
    """The recorded request was a PoE cycle and this one is not, or the reverse."""
    return (platform == "exos" and getattr(request, "table", None) == "inline-power"
            and (record.get("kind") == "poe-cycle") != (action == "poe-cycle"))


# --- the firmware support of the preview --------------------------------------------------------------------------

def lacks_model(platform, support) -> bool:
    """The plan of a switch names no model; the reply takes the one of show switch."""
    return platform == "exos" and isinstance(support, dict) and support.get("model") is None


def names_refused_support(platform) -> bool:
    return platform == "exos"


def clear_support(request, table, firmware):
    """The configured firmware against the measured clear builds, as the plan of a clear; None for another request."""
    if getattr(request, "op", None) == "clear" and table in exos.CLEAR_TABLES:
        return tested.support("exos", firmware, exos.CLEAR_FIRMWARE, function="this clear operation")
    return None
