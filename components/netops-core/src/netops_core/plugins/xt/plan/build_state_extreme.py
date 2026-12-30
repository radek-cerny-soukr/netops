"""Switch Engine (EXOS) branches of the plan step that holds the state before and after a change
(A/engine_build_state).

The role asks these functions at the place of each former branch. ``p`` is the state that the steps of one plan share.
A function whose branch does not apply returns the value it was given, a neutral value, or does nothing. Errors are
``netops_core.api`` errors, which the role translates.
"""

from __future__ import annotations

from netops_core.api import Rejected, VALUE_INVALID

from . import exos, exos_services


def factory_state(p):
    """ExtremeXOS with its factory system name: no configure snmp sysName line; the name in effect is the SysName
    of show switch that this operation read (exos_sysname), and the inverse writes it back explicitly."""
    return (exos_services.factory_state(p.exos_sysname)
            if p.platform == "exos" and p.profile.table == exos_services.NAME and p.entry is None else None)


def current_state(p, exos_factory, unsupported):
    """The state before the change in p.before; returns the unsupported configuration that remains."""
    if exos_factory is not None:
        p.before = exos_factory
    if p.vlan_change == "rename" or (p.platform == "exos" and p.profile.table == "vlan" and p.op == "update"
                           and not p.snapshot.owns_vlan_l3(p.key) and set(exos.L3_ATTRIBUTES).isdisjoint(p.changes)):
        p.before, unsupported = exos.without_l3(p.before, unsupported, p.entry)
    if p.vlan_change == "rename":
        p.before[exos.RENAME] = p.entry.name
    elif p.vlan_change == "ports":
        p.before.update(exos.vlan_ports(p.snapshot, p.entry.name))
    if unsupported and p.exos_dhcp:
        raise exos.dhcp_refusal("the VLAN holds DHCP settings that cannot be independently verified",
                                "exos_dhcp_readback_unreadable")
    return unsupported


def references(p, found):
    """A VLAN plan with its ports does not count the ports as references."""
    if p.vlan_change == "ports":
        found = exos.references_without_members(p.snapshot, p.key)
    return found


def cycles_poe(p) -> bool:
    return (p.platform, p.profile.table) == ("exos", exos.POE_CYCLE_TABLE)


def skips_unchanged(p) -> bool:
    """The commands leave out the requested values that a port already has."""
    return p.platform == "exos" and p.profile.table in p.PORT_TABLES


def deletes_ports(p) -> bool:
    """A delete that names ports, which its exact check accepted; False for any other delete."""
    if p.vlan_change == "ports":
        # a VLAN with ports is deleted only by a request that names exactly its current ports
        if any(p.changes.get(name, "") != p.before.get(name, "") for name in exos.PORT_ATTRIBUTES) \
                or set(p.changes) - set(exos.PORT_ATTRIBUTES):
            raise Rejected(["a delete that names ports must name exactly the current ports of the VLAN"],
                           reason_codes=[VALUE_INVALID])
        return True
    return False


def writes_references(p) -> bool:
    """Reference-only updates still write commands even if the public state is unchanged."""
    return bool(p.exos_refs)
