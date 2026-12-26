"""Ruckus part of the Admin apply and its preview: the ZoneFlex dispatch and the fields of an Unleashed preview.

The role selects the device and counts the refusals; the errors raised here leave as its own.
"""

from __future__ import annotations

from netops_core.api import Rejected

from ..plan import ruckus


def runs_apply(platform) -> bool:
    """ZoneFlex: the whole operation runs in zoneflex_execution."""
    return platform == "ruckus_zoneflex"


def apply(runtime, device, request, expected_plan, *, shared, composite, execution):
    """shared: the request belongs to a changeset or expects a state; composite: it is a schema transaction or a batch.
    execution() gives the ZoneFlex execution with the profile directory of the role."""
    if shared or composite:
        raise Rejected(["ZoneFlex operations need standalone approval"], reason_codes=["action_unsupported"])
    return execution().apply(runtime, device, request, expected_plan)


def preview(runtime, device, request, *, composite, execution):
    if composite:
        raise Rejected(["ZoneFlex operations need standalone approval"], reason_codes=["action_unsupported"])
    return execution().preview(runtime, device, request)


def shows_impact(plan) -> bool:
    return plan["platform"] == "ruckus" and plan["table"] in ruckus.radio.TABLES


def preview_fields(plan) -> dict:
    return {"snapshot_input": plan["snapshot_input"]} if plan["platform"] == "ruckus" else {}
