"""user local and user group.

``user local`` (type password) is created outside every group (secret-create, password from ``passwd-ref``); its undo
(secret-remove) needs it outside every group, administrator and policy (secret_object_active otherwise).

``user group`` (firewall groups) holds no secret: create, update and delete run the ordinary path with the safeguard
and the ordinary undo. A group an administrator uses (remote-auth, accprofile-override, any reference of system admin)
is never changed (fortios_admin_scope); a group of a protected firewall policy neither, one of an active policy only
with endpoint_impact naming it.
"""
from __future__ import annotations

from netops_admin import fortios_secrets
from netops_admin.errors import Rejected
from netops_admin.fortios_tables import TableHooks

LOCAL = "user local"
GROUP = "user group"
ORDER = ("type",)


def _admin_names(snapshot) -> set:
    names = set()
    for entry in (snapshot.entries("system admin") or {}).values():
        for attr in entry.attrs.values():
            names.update(token.casefold() for token in attr.values)
        for section in entry.sub.values():
            for child in section.entries.values():
                for attr in child.attrs.values():
                    names.update(token.casefold() for token in attr.values)
    return names


def _group_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    from netops_admin import fortios

    if key.casefold() in _admin_names(snapshot):
        raise Rejected(["user group %s is used by an administrator account" % key],
                       reason_codes=["fortios_admin_scope"])
    guarded, active = fortios.policy_use(snapshot, {key}, ("groups",), protected)
    if guarded:
        # a group of a protected firewall policy is in the scope of the administration as well
        raise Rejected(["user group %s is used by the protected firewall policies %s" % (key, ", ".join(guarded))],
                       reason_codes=["fortios_admin_scope"])
    changed = op == "delete" or (before or {}).get("member") != (after or {}).get("member")
    if active and changed and impact is None and not undo:
        raise Rejected(["user group %s is used by the active firewall policies %s: the change alters who they admit;"
                        " endpoint_impact naming the group is required" % (key, ", ".join(active))],
                       reason_codes=["fortios_policy_impact_required"])
    reasons = []
    if after is not None:
        users = {name.casefold() for name in (snapshot.entries(LOCAL) or {})}
        groups = {name.casefold() for name in (snapshot.entries(GROUP) or {})}
        for member in (after.get("member") or "").split():
            if member.casefold() not in users | groups:
                reasons.append("member %s of user group %s does not exist" % (member, key))
    return reasons


TABLES = {
    LOCAL: TableHooks(LOCAL, kind="object", changeset_step=False, secret_attrs=("passwd",),
                      render=fortios_secrets.renderer(ORDER), rest_permission="authgrp"),
    # the policy use is checked by the hook
    GROUP: TableHooks(GROUP, kind="object", changeset_step=False, impact=True, prechecks=_group_prechecks,
                      rest_permission="authgrp"),
}

DERIVED = {}
IN_USE_CODE = {LOCAL: "secret_object_active"}
