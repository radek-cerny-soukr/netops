"""Arista EOS in the plan step that holds the state before and after a change; the shared order is in
engine_build_state. p is the state that the steps of one plan share."""

from __future__ import annotations


def missing_port(p) -> bool:
    """The absent object is a port whose VLAN membership cannot be read."""
    return (p.platform, p.profile.table) == ("eos", "vlan-membership")


def skips_unchanged(p) -> bool:
    """The commands leave out the requested values that a port already has."""
    return p.platform == "eos" and p.profile.table == "vlan-membership"
