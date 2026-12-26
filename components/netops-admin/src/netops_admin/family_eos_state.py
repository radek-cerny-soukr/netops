"""Arista: the part of the plan state that only EOS has, with its constants of engine_values.py.

engine_state.py and engine_digest.py ask at a fixed point, for every platform. engine_values.py imports this module with
the engine, so the EOS planning modules load on their first use."""

from __future__ import annotations

from netops_admin import eos_clear

BATCH_SYSTEM = "EOS"
UNMEASURED_FIELDS = {("eos", "interface"): frozenset({"poe"})}


def check_view(plan, state):
    from netops_admin import eos

    if plan.get("platform") == "eos":
        return eos.check_view(plan["table"], state)
    return state


def binds_object(plan):
    """Whether the digest binds the table, the key and the rest of the configuration."""
    from netops_admin import eos

    return (plan["platform"] == "eos" and plan["table"] in eos.eos_l2.TABLES | eos.eos_services.TABLES
            | eos.E21_TABLES | {eos.eos_bgp.TABLE})


def bind_maintenance(plan, bound):
    from netops_admin import eos_maintenance, eos_snmp_user

    if plan["platform"] == "eos" and plan["table"] in eos_maintenance.TABLES | {eos_snmp_user.TABLE}:
        bound.update(table=plan["table"], op=plan["op"], key=plan["key"], request_sha256=plan["request_sha256"],
                     snapshot_sha256=plan["snapshot_sha256"], endpoint_impact=plan.get("endpoint_impact"))
        if eos_snmp_user.VAULT in plan:
            bound.update(rest_sha256=plan["rest_sha256"], eos_snmp_vault=plan[eos_snmp_user.VAULT])


def stable_rows(plan):
    """The function that drops the changing values of a clear, None for another operation."""
    return eos_clear.stable if plan["op"] == "clear" and plan["platform"] == "eos" else None
