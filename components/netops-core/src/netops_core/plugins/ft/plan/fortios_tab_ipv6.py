"""FortiOS tables (firewall address6, firewall addrgrp6, router static6).

Registered in fortios_tables.MODULES as TABLES = {table: TableHooks(...)}. The shared code (fortios_tables, engine,
execute, exec_fortios) plans, renders, reads back and returns these tables; this module adds what is specific to IPv6:

- ``firewall address6`` (an IPv6 prefix, an IPv6 range or an FQDN) and ``firewall addrgrp6`` (members only
  ``firewall address6`` or ``firewall addrgrp6`` objects, no cycle, never empty; quoted member names can include
  spaces) follow the rules of their IPv4
  counterparts. A change of an object a firewall policy uses through ``srcaddr6``/``dstaddr6`` (directly or through an
  address group) needs ``endpoint_impact`` naming the object when the policy is active and is refused when the policy is
  protected. IPv6 local-in rules are checked on apply and undo. An update affecting an enabled rule needs
  the same impact acknowledgement on apply. Unsupported rules and references on protected or unproven
  interfaces block both apply and undo. Other references outside policies and
  group membership still block an address or membership change. A referenced object is never deleted
  (``fortios_object_referenced``, the shared delete check).
- A create is checked with the values it writes (``explicit_create``): an IPv6 prefix needs ip6. FortiOS 7.6.8 asks
  for an interactive confirmation when an IPv6 prefix at ::/0 (all IPv6 addresses) is saved, so a create or an update
  that leaves an address6 at ::/0 is refused before any write. show omits type ipprefix and ip6 ::/0; the undo of a
  delete names them (``restore``), so the IPv6 safety check of the undo plan refuses the delete of an object at ::/0 before any
  write instead of a delete that could not be undone.
- ``router static6`` follows the rules of ``router static`` (rules a-f, ``fortios_route6_protected``). As
  for IPv4, a default route through the management path stays protected by itself (its device and its ::/0
  destination refuse any change of it); every destination overlaps ::/0, so that route does not refuse the others.
- On FortiOS 8.0.1 and later no operation of these tables is verified with the webhook safeguard, so every change is
  refused there before any write with ``safeguard_no_rest_inverse`` (rest_verified is empty).
"""
from __future__ import annotations

import ipaddress

from ..identity import fortios as l1_fortios

from . import fortios
from netops_core.api import OBJECT_PROTECTED, Rejected
from .fortios_tables import TableHooks

ADDRESS6 = "firewall address6"
GROUP6 = "firewall addrgrp6"
ROUTE6 = fortios.ROUTE6_TABLE
POLICY_ATTRIBUTES = ("srcaddr6", "dstaddr6")
LOCAL_IN6 = "firewall local-in-policy6"
LOCAL_IN6_ADDRESSES = ("srcaddr", "dstaddr")
LOCAL_IN6_ATTRIBUTES = frozenset((*LOCAL_IN6_ADDRESSES, "intf", "action", "service", "schedule", "status",
                                 "comments", "uuid"))
# the attributes of each address6 type (with no explicit type FortiOS uses ipprefix and omits it in show)
ADDRESS6_FIELDS = {"ipprefix": ("ip6",), "iprange": ("start-ip", "end-ip"), "fqdn": ("fqdn",)}
TYPED_FIELDS = frozenset(name for names in ADDRESS6_FIELDS.values() for name in names)
UNMANAGED_CHANGE = frozenset(("comment",))


def _changed(before, after) -> set:
    return {name for name in set(before or {}) | set(after or {})
            if (before or {}).get(name) != (after or {}).get(name)} - UNMANAGED_CHANGE


ALL_IPV6_REFUSAL = ("firewall address6 %s would be an IPv6 prefix at ::/0 (all IPv6 addresses): FortiOS 7.6.8 asks for an"
                    " interactive confirmation when such an entry is saved, which Admin and its safeguard cannot give;"
                    " Admin does not write it")


def _all_ipv6(state) -> bool:
    """An IPv6 prefix at ::/0 (ip6 named as ::/0 or omitted at its default, as show prints it)."""
    if state.get("type", "ipprefix") != "ipprefix":
        return False
    network = fortios._network6(state.get("ip6", "::/0"))
    return network is not None and network.prefixlen == 0


def _address6_fields(state, creating=False) -> list:
    kind = state.get("type", "ipprefix")
    if kind not in ADDRESS6_FIELDS:
        return ["firewall address6 type %s is not managed" % kind]
    wanted = ADDRESS6_FIELDS[kind]
    foreign = sorted(name for name in TYPED_FIELDS - set(wanted) if name in state)
    if foreign:
        return ["firewall address6 of type %s does not take %s" % (kind, ", ".join(foreign))]
    if creating:
        missing = [name for name in wanted if name not in state]
        if missing:
            return ["creating a firewall address6 of type %s needs %s" % (kind, ", ".join(missing))]
    if kind == "iprange" and "start-ip" in state and "end-ip" in state:
        try:
            if ipaddress.IPv6Address(state["start-ip"]) > ipaddress.IPv6Address(state["end-ip"]):
                return ["start-ip must be less than or equal to end-ip"]
        except ValueError:
            return ["the IPv6 range bounds are not IPv6 addresses"]
    return []


def _policy_use(snapshot, key, names, protected, impact, undo) -> None:
    """A change of an address6 object or address group an IPv6 policy matches (directly or through an addrgrp6 that
    holds it): refused for a protected policy, only with endpoint_impact for an active one."""
    guarded, active = fortios.policy_use(snapshot, names, POLICY_ATTRIBUTES, protected)
    if guarded:
        raise Rejected(["%s is used by the protected firewall policies %s" % (key, ", ".join(guarded))],
                       reason_codes=[OBJECT_PROTECTED])
    if active and impact is None and not undo:
        raise Rejected(["%s is used by the active firewall policies %s: the change alters the traffic they match;"
                        " endpoint_impact naming the object is required" % (key, ", ".join(active))],
                       reason_codes=["fortios_policy_impact_required"])


def _reference_entries(snapshot, table):
    """Read the table as printed by the unqualified FortiOS show command."""
    section = snapshot.root.section(table)
    reading, entry = False, None
    for number, raw in snapshot.logical_lines():
        line = raw.strip().removeprefix("\ufeff")
        if not line or line.startswith("#"):
            continue
        command = line.split(None, 1)[0]
        if command not in ("config", "edit", "set", "unset", "next", "end"):
            break
        if not reading and command != "config":
            continue
        tokens = l1_fortios.tokenize(line)
        if command == "config" and " ".join(tokens[1:]) == table:
            if section is None or number != section.line or line.split() != ["config", *table.split()]:
                break
            reading = True
        elif reading:
            if entry is None and tokens == ["end"]:
                reading = False
            elif entry is None and len(tokens) == 2 and tokens[0] == "edit":
                key = tokens[1]
                entry = section.entries.get(key)
                if (entry is None or entry.line != number or not key
                        or (table == LOCAL_IN6 and not fortios.valid_policy_id(key))):
                    break
            elif entry is not None and tokens == ["next"]:
                if table == GROUP6 and (not entry.values("member") or any(
                        not name for attr in fortios.GROUP_MEMBERS for name in entry.values(attr))):
                    break
                entry = None
            elif entry is not None and len(tokens) >= 3 and tokens[0] == "set":
                if entry.line_of(tokens[1]) != number:
                    break
            else:
                break
    else:
        if not reading and snapshot.root.sub and not (snapshot.root.attrs or snapshot.root.entries):
            # A full show omits empty tables. The snapshot parser has already checked for open blocks.
            return {} if section is None else section.entries
    raise Rejected(["the %s configuration could not be read unambiguously" % table],
                   reason_codes=["fortios_local_in_unsupported"])


def _local_in6_rules(snapshot):
    rules = []
    for policy_id, entry in _reference_entries(snapshot, LOCAL_IN6).items():
        addresses = {name.casefold() for attribute in LOCAL_IN6_ADDRESSES for name in entry.values(attribute)}
        unknown = entry.attrs.keys() - LOCAL_IN6_ATTRIBUTES
        if unknown:
            raise Rejected(["firewall local-in-policy6 rule %s has unsupported attributes: %s"
                            % (policy_id, ", ".join(sorted(unknown)))],
                           reason_codes=["fortios_local_in_unsupported"])
        status = entry.value("status", "enable")
        intf = entry.values("intf") if "intf" in entry.attrs else ("any",)
        if status not in ("enable", "disable") or len(intf) != 1 or not intf[0] or "" in addresses:
            raise Rejected(["firewall local-in-policy6 rule %s has unreadable attributes" % policy_id],
                           reason_codes=["fortios_local_in_unsupported"])
        rules.append((policy_id, addresses, status, intf))
    return rules


def local_in6_use(snapshot, key, names, protected, impact, undo=False) -> None:
    """Assess direct and nested address references against the current local-in rules, including on undo.

    Undo repeats the reference, shape, effective state and management path checks over the live rules; like the
    firewall policy check (_policy_use) it takes the impact of the plan and does not ask for a new one, so a rule
    enabled after a change applied without endpoint_impact does not lock the way back."""
    names = {name.casefold() for name in names}
    # the management path of every other FortiOS check: protected "system interface" and "interface" with the
    # interfaces built on them (protected_exposure adds the zones, the SD-WAN zones and any)
    interfaces = fortios.protected_interfaces(snapshot, protected)
    configured = {name.casefold() for name in (*(protected or {}).get(fortios.INTERFACE_TABLE, ()),
                                               *(protected or {}).get("interface", ()))}
    known = {name.casefold() for table in (fortios.INTERFACE_TABLE, "system switch-interface")
             for name in (snapshot.entries(table) or {})}
    zones = {name.casefold(): {item.casefold() for item in entry.values("interface")}
             for name, entry in (snapshot.entries("system zone") or {}).items()}
    sdwan = fortios.sdwan_zones(snapshot)
    for zone in sdwan["zones"]:
        zones.setdefault(zone.casefold(), set())
    for interface, zone in sdwan["members"].items():
        zones.setdefault(zone.casefold(), set()).add(interface.casefold())
    active = []
    for policy_id, addresses, status, intf in _local_in6_rules(snapshot):
        if names.isdisjoint(addresses):
            continue
        if not configured or configured - known:
            # fail-closed: without a protected interface the snapshot can evaluate, no rule is proven to stay off the
            # management path (protected_exposure alone would only refuse any)
            raise Rejected(["%s is used by firewall local-in-policy6 rule %s and the management path is unproven: the"
                            " snapshot must show every protected interface in the inventory" % (key, policy_id)],
                           reason_codes=["fortios_local_in_protected"])
        blocked = fortios.protected_exposure(snapshot, interfaces, intf)
        if blocked:
            raise Rejected(["%s is used by firewall local-in-policy6 rule %s on a protected interface (%s)"
                            % (key, policy_id, ", ".join(blocked))], reason_codes=["fortios_local_in_protected"])
        interface = intf[0].casefold()
        members = zones.get(interface)
        if (members is not None and (not members or members - known)) or (members is None and interface not in known):
            raise Rejected(["firewall local-in-policy6 rule %s has an unproven interface or zone (%s)"
                            % (policy_id, intf[0])], reason_codes=["fortios_local_in_protected"])
        if status == "enable":
            active.append(policy_id)
    if active and impact is None and not undo:
        raise Rejected(["%s is used by active firewall local-in-policy6 rules %s; endpoint_impact naming the object"
                        " is required" % (key, ", ".join(active))], reason_codes=["fortios_policy_impact_required"])


def _foreign_references(snapshot, table, key, groups) -> list:
    """References outside IPv6 policy matches, local-in addresses and IPv6 address group membership."""
    def handled(item):
        path, _, name = item.rpartition(": ")
        return ((path.startswith(fortios.POLICY_TABLE + " / ") and name in POLICY_ATTRIBUTES)
                or (path.startswith(LOCAL_IN6 + " / ") and name in LOCAL_IN6_ADDRESSES)
                or (path.startswith(GROUP6 + " / ") and name == "member"))
    found = [item for item in snapshot.references(table, key) if not handled(item)]
    for group in sorted(groups):
        found.extend("%s through %s %s" % (item, GROUP6, group)
                     for item in snapshot.references(GROUP6, group) if not handled(item))
    return found


def _address_use_prechecks(snapshot, table, op, key, before, after, protected, impact, undo) -> list:
    if op != "delete" and (op != "update" or not _changed(before, after)):
        return []
    groups = fortios.containing_groups(_reference_entries(snapshot, GROUP6), key)
    names = {key} | groups
    if op == "delete":
        _local_in6_rules(snapshot)
    if op == "update":
        local_in6_use(snapshot, key, names, protected, impact, undo)
        foreign = _foreign_references(snapshot, table, key, groups)
        if foreign:
            return ["%s %s is referenced outside IPv6 policies and address groups (%s); Admin does not change it"
                    % (table, key, "; ".join(foreign))]
    _policy_use(snapshot, key, names, protected, impact, undo)
    return []


def address6_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo) -> list:
    if op == "create":
        reasons = _address6_fields(after or {}, creating=True)
    else:
        reasons = _address6_fields(before or {}) or (_address6_fields(after) if after is not None else [])
    if reasons:
        return reasons
    if op in ("create", "update") and _all_ipv6(after or {}):
        # measured on FortiGate-60F 7.6.8: "The IPv6 address is set to ::/0 which means all IPv6
        # addresses." and no prompt after next; the undo of a delete of such an object is refused the same way
        # (the restoration names ip6 ::/0, the IPv6 safety check of the undo plan refuses the delete before any write)
        return [ALL_IPV6_REFUSAL % key]
    return _address_use_prechecks(snapshot, ADDRESS6, op, key, before, after, protected, impact, undo)


def addrgrp6_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo) -> list:
    state = before if op == "delete" else after
    members = set(l1_fortios.tokenize((state or {}).get("member", "")))
    if not members or (before is not None and not before.get("member")):
        return ["an IPv6 address group must retain at least one member"]
    groups = snapshot.entries(GROUP6) or {}
    known = {name.casefold() for name in (snapshot.entries(ADDRESS6) or {})} | {name.casefold() for name in groups}
    folded = {name.casefold() for name in members}
    if key.casefold() in folded or key.casefold() in fortios.member_closure(groups, members):
        return ["the group cannot include itself directly or through another group"]
    if folded - known:
        return ["the group names a member that is no firewall address6 or addrgrp6 object in the visible snapshot"]
    return _address_use_prechecks(snapshot, GROUP6, op, key, before, after, protected, impact, undo)


def route6_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo) -> list:
    """The router static rules a-e for the state before and after the change (rule f, management over IPv4 literals,
    runs in exec_fortios.plan_prechecks where the device address is known). Like router static, a default route
    through the management path does not refuse the other routes (every destination overlaps ::/0); it stays
    protected itself."""
    if op == "create" and int(key) > fortios.SEQ_NUM_MAX:
        raise Rejected(["the route sequence number exceeds %d" % fortios.SEQ_NUM_MAX],
                       reason_codes=["fortios_route6_protected"])
    routes = snapshot.entries(ROUTE6) or {}
    # a route to a named address (dstaddr) is no default route, whatever its omitted dst
    defaults = {seq for seq, entry in routes.items()
                if seq != key and (network := fortios.route_destination(snapshot, ROUTE6, entry)[0]) is not None
                and network.prefixlen == 0}
    view = _RoutesWithout(snapshot, defaults) if defaults else snapshot
    fortios.route6_prechecks(view, key, before, after, protected)
    return []


class _RoutesWithout:
    """The snapshot as route6_prechecks reads it, without the other default routes in router static6 (the IPv4 rule
    of router static: router static6 has the rules of router static)."""

    def __init__(self, snapshot, hidden):
        self._snapshot = snapshot
        self._hidden = frozenset(hidden)

    def entries(self, table):
        entries = self._snapshot.entries(table)
        if table != ROUTE6 or entries is None:
            return entries
        return {seq: entry for seq, entry in entries.items() if seq not in self._hidden}

    def __getattr__(self, name):
        return getattr(self._snapshot, name)


def restore_address6(profile, state) -> dict:
    """The create that recreates a deleted address6 from its stored state: show omits type ipprefix and ip6 ::/0 (and
    the default :: of a range bound), so the stored state of an object at those defaults lacks them; the recreation
    names the type and the measured default of each attribute of the type the state omits, and the hook
    judges the real values (an IPv6 prefix at ::/0 is refused, and with it the delete). An FQDN has no default and
    stays missing (the hook refuses it, and with it the delete)."""
    kind = state.get("type", "ipprefix")
    if kind not in ADDRESS6_FIELDS:
        return state
    restored = dict(state, type=kind)
    for name in ADDRESS6_FIELDS[kind]:
        default = profile.attributes[name].default if name in profile.attributes else None
        if restored.get(name) is None and default is not None:
            restored[name] = default
    return restored


def render_address6(profile, op, key, assign, remove):
    """Create establishes the type before its fields (an IPv6 range takes start-ip and end-ip only once its type is
    iprange); update and delete use the shared rendering."""
    if op != "create" or "type" not in assign:
        return None
    values = dict(assign)
    lines = ["config " + ADDRESS6, "    edit " + fortios._quoted(key),
             "        set type " + values.pop("type")]
    for name in ("start-ip", "end-ip"):
        if name in values:
            lines.append("        set %s %s" % (name, fortios._value(profile, name, values.pop(name))))
    lines += ["        set %s %s" % (name, fortios._value(profile, name, values[name])) for name in sorted(values)]
    return lines + ["    next", "end"]


TABLES = {
    ADDRESS6: TableHooks(ADDRESS6, changeset_step=True, rest_path="firewall/address6", rest_key="name", rest_permission="fwgrp",
                         impact=True, prechecks=address6_prechecks, render=render_address6,
                         restore=restore_address6, explicit_create=True),
    GROUP6: TableHooks(GROUP6, changeset_step=True, rest_path="firewall/addrgrp6", rest_key="name", rest_permission="fwgrp",
                       impact=True, prechecks=addrgrp6_prechecks),
    ROUTE6: TableHooks(ROUTE6, changeset_step=True, rest_permission="netgrp", prechecks=route6_prechecks),
}
