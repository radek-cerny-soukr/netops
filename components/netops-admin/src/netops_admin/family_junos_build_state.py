"""Junos in the plan step that holds the state before and after a change; the shared order is in engine_build_state.
p is the state that the steps of one plan share."""

from __future__ import annotations

from netops_admin import junos, junos_aaa


def create_after(p):
    if p.junos_target:
        p.after.pop(junos_aaa.REF, None)


def update_after(p):
    if p.platform == "junos" and p.profile.table == "vlan-membership":
        junos.membership_target(p.before, p.after, p.undo)
