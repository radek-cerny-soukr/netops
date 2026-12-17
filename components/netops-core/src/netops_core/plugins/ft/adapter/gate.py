"""FortiOS parts of the Admin gate replies and of the apply-needs-preview check (pure functions).

The role keeps the gate state (mode, firmware support of the device, observed model) and passes it in; nothing here
reads or holds state, and the refusals themselves stay with the role.
"""
from __future__ import annotations

from ..plan import fortios, fortios_tables

IPSEC_PREVIEW_REQUIRED = "fortios_ipsec_preview_required"
BATCH_STEP_FIELDS = ("table", "op", "key", "commands", "firmware_support")


def refused_reply(device_name: str, exc, support) -> dict:
    """The reply of a preview that the gate refused: no plan_sha256, the plan for information only.

    exc carries `plan`, `reasons`, `reason_codes` and `reason_details` (gate.Refused of the role or api.Refused);
    support is the firmware_support the role chose for the reply (its model-aware support or the schema support)."""
    plan = exc.plan
    return {
        "result": "refused", "device": device_name, "reasons": list(exc.reasons),
        "reason_codes": list(exc.reason_codes), "reason_details": list(exc.reason_details),
        "platform": plan.get("platform"), **({"vdom": plan["vdom"]} if "vdom" in plan else {}),
        "firmware": plan.get("firmware"),
        "firmware_support": support,
        "table": plan.get("table"), "op": plan.get("op"), "key": plan.get("key"),
        "commands": list(plan.get("commands") or []),
        **({"operations": [{field: step[field] for field in BATCH_STEP_FIELDS if field in step}
                           for step in plan["batch_steps"]]} if "batch_steps" in plan else {}),
    }


def preview_reason(platform: str, table, composite: bool):
    """The reason code of an apply without the approved preview for a FortiOS change, None when the FortiOS rules do
    not name it (the role then keeps its generic code). composite: the request is a batch or a schema transaction."""
    if platform != "fortios":
        return None
    if table == fortios.PHASE2_TABLE:
        return IPSEC_PREVIEW_REQUIRED
    if not composite:
        hooks = fortios_tables.hooks(table)
        if hooks is not None:
            # every table of the FortiOS registry keeps the preview code of its registration
            return hooks.preview_code
    return None
