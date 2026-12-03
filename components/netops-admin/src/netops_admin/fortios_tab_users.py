"""user local and user group.

``user local`` (type password) is created outside every group (secret-create, password from ``passwd-ref``); its undo
(secret-remove) needs it outside every group, administrator and policy (secret_object_active otherwise).

``user group`` (firewall groups) holds no secret: create, update and delete run the ordinary path with the safeguard
and the ordinary undo. A group an administrator uses (remote-auth, accprofile-override, any reference of system admin)
is never changed (fortios_admin_scope); a group of a protected firewall policy neither, one of an active policy only
with endpoint_impact naming it.

A change of ``status`` of a local user (FG-46, 1.0.16) is allowed also while the user is in use. The references are
searched in the whole snapshot, directly and through every group that holds the user (also nested groups):
``firewall policy`` and ``firewall proxy-policy`` (``users``, ``groups``), ``vpn ipsec phase1-interface``
(``usrgrp``), ``vpn ssl settings`` (``config authentication-rule``: ``users``, ``groups``) and ``system admin``.
A user an administrator uses, or a protected firewall policy uses, is never changed (fortios_admin_scope); an
enabled reference needs endpoint_impact naming the user (fortios_policy_impact_required). An attribute that can name
a user or a group (REFERENCE_ATTRS) and names one of them in any other table is refused (fortios_reference_unknown):
Admin cannot tell what the change does there.
"""
from __future__ import annotations

from netops_admin import fortios_secrets
from netops_admin.errors import Rejected
from netops_admin.fortios_tables import TableHooks

LOCAL = "user local"
GROUP = "user group"
ORDER = ("type",)
POLICY = "firewall policy"
PROXY_POLICY = "firewall proxy-policy"
PHASE1 = "vpn ipsec phase1-interface"
SSL_SETTINGS = "vpn ssl settings"
UNKNOWN_REFERENCE = "fortios_reference_unknown"
# the attributes that may name a local user or a user group anywhere in a FortiOS configuration
# (the members of a user group are resolved by holders; ``member`` of other tables names addresses and services)
REFERENCE_ATTRS = frozenset(("users", "groups", "usrgrp", "user-group", "user-groups", "auth-users", "remote-group",
                             "usergroup", "security-groups"))
# the references Admin knows how to judge: (table path, attribute)
KNOWN = {
    (POLICY,): ("users", "groups"),
    (PROXY_POLICY,): ("users", "groups"),
    (PHASE1,): ("usrgrp",),
    (SSL_SETTINGS, "authentication-rule"): ("users", "groups"),
}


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


def _walk(node, tables=()):
    """(table path, entry key, entry node) of every entry of the configuration; the table path names the config
    sections only (the edit keys of the parents are left out)."""
    for name, section in node.sub.items():
        path = (*tables, name)
        if section.attrs:
            yield path, None, section
        yield from _walk(section, path)  # the sections of a singleton (vpn ssl settings / authentication-rule)
        for key, entry in section.entries.items():
            yield path, key, entry
            yield from _walk(entry, path)


def holders(snapshot, key: str) -> set:
    """The casefolded names that stand for the object: its own name and every user group that holds it (nested)."""
    from netops_admin import fortios
    return {key.casefold()} | {name.casefold() for name in fortios.containing_groups(snapshot.entries(GROUP), key)}


def references(snapshot, key: str, protected) -> dict:
    """Where the configuration names the object or a group holding it: {"admin": [...], "protected": [...],
    "active": [...], "inactive": [...], "unknown": [...]} (each a list of readable places)."""
    names = holders(snapshot, key)
    guarded = {str(item) for item in (protected or {}).get(POLICY, ())}
    found = {"admin": [], "protected": [], "active": [], "inactive": [], "unknown": []}
    if key.casefold() in _admin_names(snapshot) or names & _admin_names(snapshot):
        found["admin"].append("system admin")
    for path, entry_key, node in _walk(snapshot.root):
        if path[0] in (GROUP, LOCAL, "system admin"):
            continue  # the groups are resolved by holders, the administrators by _admin_names
        known = KNOWN.get(path, ())
        for attribute in REFERENCE_ATTRS:
            values = {item.casefold() for item in node.values(attribute)}
            if not values & names:
                continue
            place = "%s %s" % (" / ".join(path), entry_key if entry_key is not None else "")
            if attribute not in known:
                found["unknown"].append("%s (%s)" % (place.strip(), attribute))
                continue
            if path == (POLICY,) and entry_key in guarded:
                found["protected"].append(place.strip())
            elif node.value("status", "enable") == "enable":
                found["active"].append(place.strip())
            else:
                found["inactive"].append(place.strip())
    return found


def _local_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if op != "update" or (before or {}).get("status") == (after or {}).get("status"):
        return []
    found = references(snapshot, key, protected)
    if found["admin"] or found["protected"]:
        raise Rejected(["user local %s is used by %s" % (key, ", ".join(found["admin"] + found["protected"]))],
                       reason_codes=["fortios_admin_scope"])
    if found["unknown"]:
        raise Rejected(["user local %s is named where Admin cannot judge the effect: %s"
                        % (key, ", ".join(found["unknown"]))], reason_codes=[UNKNOWN_REFERENCE])
    if found["active"] and impact is None and not undo:
        raise Rejected(["user local %s is used by %s: the status change alters who they admit; endpoint_impact naming"
                        " the user is required" % (key, ", ".join(found["active"]))],
                       reason_codes=["fortios_policy_impact_required"])
    return []


def _group_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if key.casefold() in _admin_names(snapshot):
        raise Rejected(["user group %s is used by an administrator account" % key],
                       reason_codes=["fortios_admin_scope"])
    found = references(snapshot, key, protected)
    if found["protected"] or found["admin"]:
        # a group of a protected firewall policy is in the scope of the administration as well
        raise Rejected(["user group %s is used by the protected firewall policies %s"
                        % (key, ", ".join(found["protected"] + found["admin"]))], reason_codes=["fortios_admin_scope"])
    changed = op == "delete" or (before or {}).get("member") != (after or {}).get("member")
    if found["unknown"] and changed:
        raise Rejected(["user group %s is named where Admin cannot judge the effect: %s"
                        % (key, ", ".join(found["unknown"]))], reason_codes=[UNKNOWN_REFERENCE])
    if found["active"] and changed and impact is None and not undo:
        raise Rejected(["user group %s is used by %s: the change alters who they admit;"
                        " endpoint_impact naming the group is required" % (key, ", ".join(found["active"]))],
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
    LOCAL: TableHooks(LOCAL, kind="object", changeset_step=False, secret_attrs=("passwd",), impact=True,
                      prechecks=_local_prechecks, render=fortios_secrets.renderer(ORDER), rest_permission="authgrp"),
    # the policy use is checked by the hook
    GROUP: TableHooks(GROUP, kind="object", changeset_step=False, impact=True, prechecks=_group_prechecks,
                      rest_permission="authgrp"),
}

DERIVED = {}
IN_USE_CODE = {LOCAL: "secret_object_active"}
