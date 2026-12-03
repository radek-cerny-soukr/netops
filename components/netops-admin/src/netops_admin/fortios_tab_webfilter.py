"""webfilter urlfilter/entries: targeted URL entries of a URL filter table that a web filter profile uses (FOS-18).

The key is ``<table id>:<entry id>`` (both numeric). A create names an entry ID the table does not hold yet (FortiOS
appends the new entry at the end of the table; the first entry that matches decides); a delete removes only the
last entry of the table, so its undo (``edit <id>`` with the earlier attributes) puts it back at the same place. The
undo of a delete runs only while the rest of the configuration is the one the delete was planned against
(fortios_tables.EXACT_UNDO); the readback reads the whole table and refuses an entry that is not the last one.

Only ``simple`` and ``wildcard`` entries with the actions ``exempt``, ``allow`` and ``block`` are managed; ``regex``
entries, ``move``, ``exempt`` lists other than the default (every check of FortiOS, measured on 7.6.8), the status
and the binding of a table to a profile are not. A URL table no web filter profile uses is refused
(fortios_webfilter_unbound). The profiles that use the table are followed into ``firewall policy`` and
``firewall proxy-policy`` (``webfilter-profile``, ``profile-group``) and ``firewall profile-group``: a protected
firewall policy refuses the change, an enabled one needs endpoint_impact naming the key, and any other place that
names the table, a profile or a profile group of it refuses the change (fortios_reference_unknown).
"""
from __future__ import annotations

from fnmatch import fnmatchcase

from netops_admin.errors import Rejected
from netops_admin.fortios_tables import EXACT_UNDO, TableHooks

TABLE = "webfilter urlfilter"
ENTRIES = "webfilter urlfilter/entries"
PROFILE = "webfilter profile"
PROFILE_GROUP = "firewall profile-group"
POLICY = "firewall policy"
PROXY_POLICY = "firewall proxy-policy"
UNBOUND = "fortios_webfilter_unbound"
ORDER = "fortios_webfilter_order"
UNKNOWN_REFERENCE = "fortios_reference_unknown"
# the attributes that can name a URL table, a web filter profile or a profile group
REFERENCE_ATTRS = ("urlfilter-table", "webfilter-profile", "profile-group")
KNOWN = {
    (PROFILE, "web"): ("urlfilter-table",),
    (PROFILE_GROUP,): ("webfilter-profile",),
    (POLICY,): ("webfilter-profile", "profile-group"),
    (PROXY_POLICY,): ("webfilter-profile", "profile-group"),
}
# the attributes of an entry Admin manages; an entry with any other attribute is not deleted (its undo could not
# restore it)
MANAGED = frozenset(("url", "type", "action"))


def _split(key):
    table, _, entry = key.rpartition(":")
    return table, entry


def preview_warnings(snapshot, key, after):
    """Report likely shadowing by an enabled entry, in the order FortiOS evaluates the table."""
    table_id, _ = _split(key)
    parent = snapshot.entries(TABLE)[table_id]
    section = parent.section("entries")
    if section is None:
        return []
    url = after["url"]
    kind = after.get("type", "simple")
    for entry_id, entry in section.entries.items():
        if entry.value("status", "enable") != "enable":
            continue
        earlier = entry.value("url")
        earlier_kind = entry.value("type", "simple")
        if not earlier or earlier_kind not in ("simple", "wildcard"):
            continue
        same = earlier == url and earlier_kind == kind
        wildcard = (earlier_kind == "wildcard" and kind == "simple"
                    and not any(char in earlier for char in "[]") and fnmatchcase(url, earlier))
        if same or wildcard:
            return [{
                "code": "fortios_webfilter_shadowed",
                "message": f"URL filter entry {key} may be shadowed by earlier entry {table_id}:{entry_id}.",
                "earlier_entry": f"{table_id}:{entry_id}",
            }]
    return []


def _walk(node, tables=()):
    for name, section in node.sub.items():
        path = (*tables, name)
        if section.attrs:
            yield path, None, section
        yield from _walk(section, path)
        for key, entry in section.entries.items():
            yield path, key, entry
            yield from _walk(entry, path)


def users(snapshot, table_id: str, protected) -> dict:
    """The profiles, profile groups and policies that use the URL table, by kind of use."""
    names = {"urlfilter-table": {table_id}, "webfilter-profile": set(), "profile-group": set()}
    found = {"profiles": [], "protected": [], "active": [], "inactive": [], "unknown": []}
    for _key, entry in sorted((snapshot.entries(PROFILE) or {}).items()):
        web = entry.section("web")
        if web is not None and table_id in web.values("urlfilter-table"):
            names["webfilter-profile"].add(_key.casefold())
            found["profiles"].append(_key)
    for key, entry in (snapshot.entries(PROFILE_GROUP) or {}).items():
        if {item.casefold() for item in entry.values("webfilter-profile")} & names["webfilter-profile"]:
            names["profile-group"].add(key.casefold())
    guarded = {str(item) for item in (protected or {}).get(POLICY, ())}
    for path, key, node in _walk(snapshot.root):
        known = KNOWN.get(path, ())
        for attribute in REFERENCE_ATTRS:
            values = {item.casefold() for item in node.values(attribute)}
            if not values & names[attribute]:
                continue
            place = ("%s %s" % (" / ".join(path), key if key is not None else "")).strip()
            if attribute not in known:
                found["unknown"].append("%s (%s)" % (place, attribute))
            elif path in ((PROFILE, "web"), (PROFILE_GROUP,)):
                continue  # resolved above
            elif path == (POLICY,) and key in guarded:
                found["protected"].append(place)
            elif node.value("status", "enable") == "enable":
                found["active"].append(place)
            else:
                found["inactive"].append(place)
    return found


def prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    table_id, entry_id = _split(key)
    tables = snapshot.entries(TABLE)
    parent = None if tables is None else tables.get(table_id)
    if parent is None:
        raise Rejected(["URL filter table %s does not exist" % table_id], reason_codes=[UNBOUND])
    found = users(snapshot, table_id, protected)
    if not found["profiles"]:
        raise Rejected(["URL filter table %s is used by no web filter profile" % table_id], reason_codes=[UNBOUND])
    if found["unknown"]:
        raise Rejected(["URL filter table %s is named where Admin cannot judge the effect: %s"
                        % (table_id, ", ".join(found["unknown"]))], reason_codes=[UNKNOWN_REFERENCE])
    if found["protected"]:
        raise Rejected(["URL filter table %s is used by the protected firewall policies %s"
                        % (table_id, ", ".join(found["protected"]))], reason_codes=["fortios_admin_scope"])
    if found["active"] and impact != key and not undo:
        raise Rejected(["URL filter table %s is used by %s: the entry changes what they allow or block;"
                        " endpoint_impact naming %s is required" % (table_id, ", ".join(found["active"]), key)],
                       reason_codes=["fortios_policy_impact_required"])
    section = parent.section("entries")
    order = list(section.entries) if section is not None else []
    if op == "delete":
        if not undo and order[-1:] != [entry_id]:
            raise Rejected(["only the last entry of URL filter table %s is deleted (the first matching entry decides;"
                            " its undo appends it again at the end)" % table_id], reason_codes=[ORDER])
        extra = sorted(set(before or {}) - MANAGED)
        if extra and not undo:
            raise Rejected(["URL filter entry %s holds attributes Admin does not manage: %s" % (key, ", ".join(extra))],
                           reason_codes=["fortios_service_scope"])
    if op == "create" and undo and undo != EXACT_UNDO:
        # the undo of a delete appends the entry; only the exact earlier rest puts it back at its old place
        raise Rejected(["URL filter table %s changed since the entry was deleted; its undo would put it at another"
                        " place" % table_id], reason_codes=[ORDER])
    return []


def restore(profile, state) -> dict:
    """The create that recreates a deleted entry: show omits type simple and action exempt (measured), the create
    names them."""
    restored = dict(state)
    for name in ("type", "action"):
        if restored.get(name) is None:
            restored[name] = profile.attributes[name].default
    return restored


def readback_command(plan):
    return "show %s %s" % (TABLE, _split(plan["key"])[0])


def readback_parse(text, plan):
    """The entry as the check account reads it; an entry that is not the last of its table is a mismatch."""
    from netops_admin import fortios
    from netops_auditor import l1_fortios

    state = fortios.shown_object(text, ENTRIES, plan["key"])
    if state is None:
        return None
    start = text.find("config " + TABLE)
    tree = l1_fortios.parse(text[start:])
    table_id, entry_id = _split(plan["key"])
    section = tree.section(TABLE).entries[table_id].section("entries")
    if list(section.entries)[-1:] != [entry_id]:
        return dict(state, **{"netops-position": "not-last"})
    return state


TABLES = {
    ENTRIES: TableHooks(ENTRIES, kind="nested", parent=(TABLE, "entries"), changeset_step=False, impact=True,
                        prechecks=prechecks, readback_command=readback_command, readback_parse=readback_parse,
                        restore=restore, rest_permission="utmgrp"),
}
