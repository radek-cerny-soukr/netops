"""The Switch Engine (EXOS) fields and operations of a stored Admin plan, asked by the Admin plan reader in its order."""
from __future__ import annotations

import re

from netops_core.api import Rejected, STATE_UNREADABLE

from ..adapter import exos_save
from . import exos, exos_g46, exos_services, membership
from . import exos_acl as acl
from .state_extreme import EXOS_SAVE_MODE, EXOS_SAVE_MODES

# Additional fields beyond the shared document schema.
OPTIONAL_FIELDS = frozenset((
    "ports", "cycle_action", "lag_members", "exos_acl_file_sha256", "exos_secret", exos_services.FACTORY_FIELD,
))


def valid_save_mode(plan) -> bool:
    """Older plans without a mode use the first (persistent) mode."""
    return plan.get(EXOS_SAVE_MODE, EXOS_SAVE_MODES[0]) in EXOS_SAVE_MODES


def is_family_plan(plan) -> bool:
    return plan["platform"] == "exos"


def check_bindings(plan, *, aaa_rest) -> None:
    """The ACL file digest and the secret binding; `aaa_rest` names the field of the secret object module digest."""
    if "exos_acl_file_sha256" in plan and (
            (plan.get("platform"), plan.get("table")) != ("exos", acl.BINDING)
            or not isinstance(plan["exos_acl_file_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", plan["exos_acl_file_sha256"])):
        raise Rejected(["plan holds an invalid Switch Engine ACL file digest"], reason_codes=[STATE_UNREADABLE])
    if "exos_secret" in plan and not exos.exos_secrets.valid_plan_field(plan):
        raise Rejected(["plan holds an invalid Switch Engine secret binding"], reason_codes=[STATE_UNREADABLE])
    if aaa_rest in plan and ("exos_secret" not in plan or not isinstance(plan[aaa_rest], str)
                             or not re.fullmatch(r"[0-9a-f]{64}", plan[aaa_rest])):
        raise Rejected(["plan holds an invalid Switch Engine secret object module digest"],
                       reason_codes=[STATE_UNREADABLE])


def _port_impact(plan) -> bool:
    exos_impact = plan["platform"] == "exos" and plan["table"] in (
        "ports", exos.BOUNCE_TABLE, exos.POE_CYCLE_TABLE, *exos.DHCP_TABLES, *exos.SCOPED_TABLES)
    return exos_impact


def accepts_endpoint_impact(plan) -> bool:
    exos_impact = _port_impact(plan)
    exos_endpoint_impact = exos_impact or (plan["platform"] == "exos"
                                          and plan["table"] in (exos_g46.PEER, acl.BINDING)) or (
        # the VLAN membership of ports (1.0.19): a removal on a trunk, a master or a port with a Bridge neighbor
        plan["platform"] == "exos" and (plan["table"] == "vlan-membership" or (
            plan["table"] == "vlan" and exos.plan_kind(plan["predicted"]["before"], plan["predicted"]["after"]) == "ports")))
    return exos_endpoint_impact


def discovers_neighbors(plan) -> bool:
    return plan["platform"] == "exos" and "oneshot" in plan


def port_impact_fields(plan) -> set[str]:
    return {"tagged_vlans", "lag_ports", "link", "lldp", "learned_macs"} if _port_impact(plan) else set()


def valid_cycle_action(plan) -> bool:
    return not (plan["platform"] != "exos" or plan["op"] != "update" or
            {"inline-power": "poe-cycle", exos.BOUNCE_TABLE: "port-bounce"}.get(plan["table"]) != plan["cycle_action"])


def check_save(plan) -> None:
    if plan["op"] == "save" and plan["platform"] == "exos" and plan["table"] == exos_save.TABLE:
        exos_save.valid_plan(plan)


def valid_save(plan) -> bool:
    predicted = plan["predicted"]
    return not (
            plan["platform"] != "exos" or plan["table"] != exos_save.TABLE
            or plan["key"] != exos_save.TABLE or plan["commands"] != [exos_save.COMMAND]
            or plan["inverse"] or plan["safeguard_id"] is not None
            or any(side is None for side in predicted.values()))


def state_schemas() -> dict:
    return {("exos", "ports"): exos.PORT_STATE_SCHEMA}


def valid_lag_members(plan) -> bool:
    return not (plan["platform"] != "exos" or plan["table"] != "vlan-membership"
                or not isinstance(plan["lag_members"], list) or not plan["lag_members"]
                or not all(isinstance(port, str) and membership.PORT_NUMBER.fullmatch(port)
                           for port in plan["lag_members"]))


def valid_ports(plan) -> bool:
    return not (plan["platform"] != "exos" or not isinstance(plan["ports"], list)
                or not all(isinstance(port, str) for port in plan["ports"]))


def cycles_poe(plan) -> bool:
    exos_poe_cycle = (plan["platform"], plan["table"]) == ("exos", exos.POE_CYCLE_TABLE)
    return exos_poe_cycle


def accepts_cycle_state(plan) -> bool:
    return (plan["platform"] == "exos" and plan.get("oneshot")
            and plan["table"] in (exos.BOUNCE_TABLE, exos.POE_CYCLE_TABLE))
