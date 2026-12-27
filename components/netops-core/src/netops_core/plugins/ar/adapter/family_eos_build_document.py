"""Arista: the steps of the plan document that only EOS has.

engine_build_document.py calls a step at a fixed point and hands over the state `p` of the plan. Only that module
imports this one, on its first plan."""

from __future__ import annotations

# The platforms whose prechecks take the undo flag.
UNDO_PRECHECKS = ("eos",)


def add_state_schema(p, document):
    from ..plan import eos

    if p.platform == "eos" and p.profile.table == "interface":
        document["state_schema"] = eos.INTERFACE_STATE_SCHEMA


def impact_table(p):
    """Whether endpoint_impact applies to the table or the object, besides the port tables of every platform."""
    from ..plan import eos

    return (p.platform == "eos" and (p.profile.table in (eos.BOUNCE_TABLE, eos.POE_TABLE)
            or (p.profile.table == eos.eos_l3.INTERFACE and eos.ETHERNET.fullmatch(p.key))
            or p.profile.table in eos.eos_acl.TABLES | eos.eos_dhcp.TABLES or p.eos_service_state or p.eos_bgp_state
            or p.eos_e21_state))
