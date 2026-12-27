"""Juniper: the steps of the plan input that only Junos has.

engine_build_input.py calls a step at a fixed point and hands over the state `p` of the plan. A field that another step
of the plan reads is set for every platform. Only engine_build_input.py imports this module, on its first plan."""

from __future__ import annotations

from netops_core.api import Rejected


def check_operation(p):
    from ..plan import junos_aaa

    p.junos_target = p.platform == "junos" and p.profile.table in junos_aaa.TARGETS
    if p.batch_step and p.platform == "junos" and p.profile.table in junos_aaa.TABLES:
        raise Rejected(["Junos AAA changes require an individual operation"], reason_codes=["action_unsupported"])


def table_state(p):
    """The kinds of the table that the later steps ask for."""
    from ..plan import junos_g140

    p.junos_link_change = p.platform == "junos" and p.profile.table in junos_g140.TABLES
    p.lag_capacity = p.rstp_root = None


def scoped(p):
    return p.junos_link_change


def check_interface(p):
    if p.platform == "junos" and p.profile.table in ("interface", "vlan-membership"):
        protected_interfaces = {name.casefold() for name in (p.protected or {}).get("interface", ())}
        if {p.key.casefold(), p.key.casefold() + ".0"} & protected_interfaces:
            raise Rejected(["interface %r is protected" % p.key], reason_codes=["port_protected"])


def port_action(p):
    from ..plan import junos

    # Junos port maintenance: a protected interface is protected for its bounce, PoE cycle and PoE too
    return p.platform == "junos" and p.profile.table in (junos.POE_TABLE, *junos.CYCLE_TABLES)


def convert(p):
    from ..plan import junos

    if p.platform == "junos" and p.profile.table in junos.G139_TABLES:
        p.changes = junos.l3_changes(p.profile.table, p.key, p.changes)
    if p.platform == "junos" and p.profile.table in junos.routing.TABLES:
        p.changes = junos.routing.canonical_changes(p.profile.table, p.changes)
    if p.platform == "junos" and p.profile.table in junos.fltr.TABLES:
        p.changes = junos.fltr.canonical_changes(p.profile.table, p.key, p.changes)
    if p.platform == "junos" and p.profile.table in junos.srx.TABLES:
        junos.srx.split_key(p.profile.table, p.key)
        p.changes = junos.srx.canonical_changes(p.profile.table, p.changes)
    if p.platform == "junos" and p.profile.table in junos.dhcp.TABLES:
        p.changes = junos.dhcp.canonical_changes(p.profile.table, p.changes)
