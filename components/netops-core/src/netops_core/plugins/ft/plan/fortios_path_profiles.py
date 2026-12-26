"""FortiOS SD-WAN path profiles (E14.3): the members, the rules (config service) and the health-check probe server of
``config system sdwan``.

Measured on FortiGate-60F 7.6.8 build3744 (2026-12-02):

- ``system sdwan`` is a singleton; its members, health checks and rules are tables nested in it (``config members``,
  ``config health-check``, ``config service``), keyed ``-:<seq-num>``, ``-:<name>`` and ``-:<id>`` like the NTP
  servers below ``system ntp``. Show omits ``status disable`` of the SD-WAN, an empty members table and every
  member attribute at its default (zone virtual-wan-link, priority 1, cost 0, status enable, empty comment); unset
  returns an attribute to that default and to the show before;
- a member can be created while the SD-WAN is disabled; a member whose seq-num a health check (``members``) or a rule
  (``priority-members``) names is not deleted (-23, "The entry is used by other 1 entries");
- a health check keeps its ``config sla`` entries below it; ``set server`` takes one or two quoted servers and
  replaces the list (the warning that a health check without members may not work does not refuse the write).

Admin never changes the singleton itself (no profile): enabling or disabling the SD-WAN, its zones and its
neighbours stay outside. The members on the management path (a protected interface, an interface with
administrative access, a zone with such a member) are never changed, nor is the server of a health check that
probes such a member (members 0 or none of an enabled SD-WAN probe every member).
"""
from __future__ import annotations

import copy
import ipaddress
import re

from . import fortios, fortios_tables
from netops_core.api import PRECONDITION_FAILED, Rejected, VALUE_INVALID
from ..identity import fortios as l1_fortios

TABLE = "system sdwan"
MEMBERS = TABLE + "/members"
HEALTH = TABLE + "/health-check"
SERVICE = TABLE + "/service"
SECTIONS = {MEMBERS: "members", HEALTH: "health-check", SERVICE: "service"}
TABLE_NAMES = frozenset((TABLE, *SECTIONS))
READBACK_CODE = "fortios_service_readback_unreadable"
IMPACT_CODE = "fortios_service_impact_required"
DEFAULT_ZONE = "virtual-wan-link"
# the member seq-num range of FortiOS 7.6 (config members, seq-num 1-512)
MEMBER_MAX = 512
SERVICE_MAX = 4000
# the attributes that name members by their seq-num; a member named by one is not deleted (-23, measured)
MEMBER_REFERENCES = ("members", "priority-members", "member")
# a health check of protocol twamp may hold an authentication password; Admin never reads a plan that holds one
EXCLUDED = ("password",)
# the attributes of a health check that list quoted values; every other attribute of the profiles has one value
LISTS = frozenset(("server", "members", "priority-members", "dst", "src", "link-cost-factor"))
SERVER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,61}[A-Za-z0-9])?|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")


def _unreadable():
    return Rejected(["the SD-WAN configuration cannot be read completely"], reason_codes=[READBACK_CODE])


def parent(root):
    """The system sdwan section of a parsed configuration (a missing or keyed section is unreadable)."""
    node = root.section(TABLE)
    if node is None or node.entries:
        raise _unreadable()
    for table, name in SECTIONS.items():
        section = node.section(name)
        if section is not None and (section.attrs or section.sub):
            raise _unreadable()
    return node


def _snapshot_parent(snapshot):
    node = parent(snapshot.root)
    if any(path[:1] == (TABLE,) for path in fortios._repetitions(snapshot._text)):
        raise _unreadable()
    return node


def children(node, table):
    section = node.section(SECTIONS[table])
    return {} if section is None else section.entries


def singleton_entries(snapshot):
    return {fortios_tables.SINGLETON_KEY: _snapshot_parent(snapshot)}


def _entries(table):
    def entries(snapshot):
        node = _snapshot_parent(snapshot)
        return {"-:" + key: entry for key, entry in children(node, table).items()}
    return entries


def _active(node) -> bool:
    return node.value("status", "disable") == "enable"


def _require_impact(impact, key, undo, why):
    if not undo and impact != key:
        raise Rejected(["%s; endpoint_impact naming the request key is required" % why],
                       reason_codes=[IMPACT_CODE])


def _member_ids(key):
    _, child = fortios.split_nested(MEMBERS, key)
    return child


def _referencing(node, seq) -> list:
    """The health checks, rules and neighbours of the SD-WAN that name the member seq-num."""
    found = []
    for name, section in node.sub.items():
        if name == SECTIONS[MEMBERS]:
            continue
        for entry_name, entry in section.entries.items():
            for attribute in MEMBER_REFERENCES:
                if seq in entry.values(attribute):
                    found.append("%s %s (%s)" % (name, entry_name, attribute))
    return found


def _management_member(snapshot, protected, interface, zone) -> list:
    """Refusals for a member on the management path: a protected interface or one built on it, an interface with
    administrative access, a zone with such a member (fail-closed for a missing interface)."""
    reasons = []
    interfaces = snapshot.entries(fortios.INTERFACE_TABLE) or {}
    guarded = (protected or {}).get(fortios.INTERFACE_TABLE, [])
    if not guarded:
        return ["changes of the SD-WAN need protected system interface (the management path) in the device"
                " configuration"]
    closure = fortios.protected_closure(snapshot, guarded)
    if not interface or interface not in interfaces:
        return ["the member interface %s is missing from the snapshot" % (interface or "''")]
    if interface.casefold() in closure:
        reasons.append("interface %s is on the management path (protected system interface); Admin never changes"
                       " its SD-WAN member" % interface)
    access = set(interfaces[interface].values("allowaccess")) - set(fortios.UNMANAGED_ACCESS)
    if access:
        reasons.append("interface %s allows administrative access (%s); Admin never changes the SD-WAN member of a"
                       " management interface" % (interface, " ".join(sorted(access))))
    if zone.casefold() in fortios.management_zones(snapshot, closure):
        reasons.append("SD-WAN zone %s has a member on the management path" % zone)
    return reasons


def member_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    seq = _member_ids(key)
    if not seq.isdigit() or not 1 <= int(seq) <= MEMBER_MAX:
        raise Rejected(["the SD-WAN member seq-num must lie in 1..%d" % MEMBER_MAX], reason_codes=[VALUE_INVALID])
    node = _snapshot_parent(snapshot)
    reasons = []
    for side in (before, after):
        if side:
            interface = side.get("interface", "")
            zone = side.get("zone", DEFAULT_ZONE)
            reasons.extend(_management_member(snapshot, protected, interface, zone))
            if zone not in (node.section("zone").entries if node.section("zone") is not None else {}):
                reasons.append("SD-WAN zone %s does not exist" % zone)
    if op == "create":
        interface = after.get("interface", "")
        members = children(node, MEMBERS)
        if any(entry.value("interface") == interface for entry in members.values()):
            reasons.append("interface %s is already an SD-WAN member" % interface)
        used = [item for item in snapshot.references(fortios.INTERFACE_TABLE, interface)
                if not item.startswith(fortios.INTERFACE_TABLE + " / ")]
        if used:
            reasons.append("interface %s is used by %s; Admin adds only an unused interface to the SD-WAN"
                           % (interface, ", ".join(used)))
    if op == "delete":
        used = _referencing(node, seq)
        if used:
            reasons.append("SD-WAN member %s is used by %s" % (seq, ", ".join(used)))
    reasons = list(dict.fromkeys(reasons))
    if reasons:
        raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])
    if _active(node):
        _require_impact(impact, key, undo, "the SD-WAN is enabled: a member change alters the path of its traffic")
    return []


def _probed_management(snapshot, node, protected, before, after) -> list:
    """Refusals for a health check that probes a member on the management path: a failing probe server drops the
    SLA, and with update-static-route enable (the default) FortiOS withdraws the static routes through the member.
    Every seq-num the health check names (before and after) is checked like a member change; members 0 or none
    while the SD-WAN is enabled is taken as every member (fail-closed), a named seq-num without a member too."""
    members = children(node, MEMBERS)
    named = []
    for side in (before, after):
        for item in (side or {}).get("members", "").split():
            if item not in named:
                named.append(item)
    if not [item for item in named if item != "0"]:
        named = list(members) if _active(node) else []
    reasons = []
    for item in named:
        if item == "0":
            continue
        entry = members.get(item)
        if entry is None:
            reasons.append("the health check names SD-WAN member %s, which does not exist" % item)
            continue
        reasons.extend(_management_member(snapshot, protected, entry.value("interface", ""),
                                          entry.value("zone", DEFAULT_ZONE)))
    return list(dict.fromkeys(reasons))


def health_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    node = _snapshot_parent(snapshot)
    reasons = []
    if (before or {}).get("system-dns") == "enable":
        reasons.append("health check %s probes the system DNS servers (system-dns enable); its server is not used"
                       % fortios.split_nested(HEALTH, key)[1])
    servers = (after or {}).get("server", "").split(" ")
    if not 1 <= len(servers) <= 2 or not all(SERVER.fullmatch(item) for item in servers):
        reasons.append("the health check server takes one or two host names or IP addresses")
    for item in servers:
        if ":" in item:
            try:
                ipaddress.IPv6Address(item)
            except ValueError:
                reasons.append("the health check server %s is no IPv6 address" % item)
    if reasons:
        raise Rejected(reasons, reason_codes=[VALUE_INVALID])
    reasons = _probed_management(snapshot, node, protected, before, after)
    if reasons:
        raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])
    if _active(node) and (before or {}).get("members"):
        _require_impact(impact, key, undo,
                        "the health check probes SD-WAN members of an enabled SD-WAN: a new server changes the SLA"
                        " its rules select the path by")
    return []


def service_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    rule = fortios.split_nested(SERVICE, key)[1]
    if not rule.isdigit() or not 1 <= int(rule) <= SERVICE_MAX:
        raise Rejected(["the SD-WAN rule id must lie in 1..%d" % SERVICE_MAX], reason_codes=[VALUE_INVALID])
    node = _snapshot_parent(snapshot)
    members = children(node, MEMBERS)
    reasons = []
    wanted = (after or {}).get("priority-members", "").split()
    if len(set(wanted)) != len(wanted):
        reasons.append("an SD-WAN rule names a member twice")
    missing = [item for item in wanted if item not in members]
    if missing:
        reasons.append("the SD-WAN rule names members that do not exist: %s" % ", ".join(missing))
    for item in wanted:
        if item in members:
            entry = members[item]
            reasons.extend(_management_member(snapshot, protected, entry.value("interface", ""),
                                              entry.value("zone", DEFAULT_ZONE)))
    for item in (before or {}).get("priority-members", "").split():
        if item in members:
            entry = members[item]
            reasons.extend(_management_member(snapshot, protected, entry.value("interface", ""),
                                              entry.value("zone", DEFAULT_ZONE)))
    reasons = list(dict.fromkeys(reasons))
    if reasons:
        raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])
    if _active(node) and "enable" in ((before or {}).get("status", "enable"), (after or {}).get("status", "enable")):
        _require_impact(impact, key, undo, "the SD-WAN rule is active: the change moves the traffic it matches")
    return []


def _tokens(name, value):
    return tuple(value.split(" ")) if name in LISTS else (value,)


def _set_line(name, value):
    if name in ("priority-members", "members"):
        return "set %s %s" % (name, value)
    if name in ("priority", "cost", "status", "gateway"):
        return "set %s %s" % (name, value)
    return "set %s %s" % (name, " ".join(fortios._quoted(item) for item in _tokens(name, value)))


# the order of a create: the interface before the zone and the gateway
ORDER = ("interface", "zone", "gateway", "priority", "cost", "status", "comment")


def _set_lines(assign, remove):
    names = sorted(assign, key=lambda name: (ORDER.index(name) if name in ORDER else len(ORDER), name))
    return [_set_line(name, assign[name]) for name in names] + ["unset %s" % name for name in sorted(remove)]


def _edit(table, key):
    child = fortios.split_nested(table, key)[1]
    return child if child.isdigit() else fortios._quoted(child)


def _render(table):
    def render(profile, op, key, assign, remove):
        lines = ["delete %s" % _edit(table, key)] if op == "delete" else [
            "edit %s" % _edit(table, key), *_set_lines(assign, remove), "next"]
        return ["config " + TABLE, "config " + SECTIONS[table], *lines, "end", "end"]
    return render


def _predict(table):
    def predict(tree, plan):
        node = parent(tree)
        name = SECTIONS[table]
        section = node.sub.setdefault(name, l1_fortios.Node((TABLE, name), 0))
        key = fortios.split_nested(table, plan["key"])[1]
        before, after = plan["predicted"]["before"], plan["predicted"]["after"]
        if after is None:
            section.entries.pop(key, None)
            if not section.entries and table == MEMBERS:
                node.sub.pop(name)
            return
        entry = section.entries.get(key)
        entry = l1_fortios.Node((TABLE, name, key), 0) if entry is None else copy.deepcopy(entry)
        for attribute in set(before or {}) | set(after):
            if (before or {}).get(attribute) == after.get(attribute) and attribute in entry.attrs:
                continue  # an unchanged value keeps the tokens the device shows
            if attribute in after:
                entry.attrs[attribute] = l1_fortios.Attr(_tokens(attribute, after[attribute]), 0)
            else:
                entry.attrs.pop(attribute, None)
        section.entries[key] = entry
    return predict


readback_command = fortios.singleton_readback_command(TABLE)


def _readback(text):
    start = text.find("config " + TABLE + "\n")
    body = text[start:] if start >= 0 else ""
    if (start < 0 or text[:start].strip() or not body.rstrip().endswith("\nend") or "--More--" in text
            or fortios.cli_error("\n" + text)):
        raise _unreadable()
    try:
        root = l1_fortios.parse(body)
        if root.sub.keys() != {TABLE} or any(path[:1] == (TABLE,) for path in fortios._repetitions(body)):
            raise _unreadable()
    except (l1_fortios.ParseError, l1_fortios.TruncatedError):
        raise _unreadable() from None
    return parent(root)


def _readback_parse(table):
    def readback(text, plan):
        node = _readback(text)
        entry = children(node, table).get(fortios.split_nested(table, plan["key"])[1])
        if entry is None:
            return None
        if entry.entries or set(entry.sub) - set(TABLES[table].child_sections):
            raise _unreadable()
        fortios_tables.observed_scope(TABLES[table], entry.attrs)
        if any(attr.unset for attr in entry.attrs.values()):
            raise _unreadable()
        return fortios._shown_attributes(entry)
    return readback


def _nested(table, prechecks, child_sections=(), excluded=()):
    return fortios_tables.TableHooks(
        table, kind="nested", parent=(TABLE, SECTIONS[table]), entries=_entries(table), prechecks=prechecks,
        predict=_predict(table), render=_render(table), readback_command=readback_command,
        readback_parse=_readback_parse(table), child_sections=child_sections, excluded=excluded, impact=True,
        rest_permission="netgrp", readback_code=READBACK_CODE, changeset_step=False,
    )


TABLES = {
    # the parent of the three tables; it has no profile, so Admin never changes the SD-WAN settings themselves
    TABLE: fortios_tables.TableHooks(
        TABLE, kind="singleton", entries=singleton_entries, rest_permission="netgrp", readback_code=READBACK_CODE,
        changeset_step=False,
    ),
    MEMBERS: _nested(MEMBERS, member_prechecks),
    HEALTH: _nested(HEALTH, health_prechecks, child_sections=("sla",), excluded=EXCLUDED),
    SERVICE: _nested(SERVICE, service_prechecks),
}
