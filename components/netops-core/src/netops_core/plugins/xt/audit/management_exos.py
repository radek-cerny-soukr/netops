"""The Switch Engine (EXOS) part of the Auditor's management rules: the VLAN and port views of a configuration,
the hits and states of the exos management rules and their checks management_exos_* (declarations()). The Auditor's
management module keeps the shared dispatchers (hits, rule_status) and the policy facts; its rule engine takes the
checks of this module through the registry (registry.layer "audit.management_exos")."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from functools import cache, partial
from types import MappingProxyType

import fnmatch
import re

from netops_core import audit_shared
from netops_core.config.policy import PolicyError
from netops_core.port_protection import EXOS_PORT as PORT
from netops_core.rules import EVALUATED, NOT_EVALUATED, POLICY_NOT_CONFIGURED, Check

from .policy_fields import EXOS_RULES

PLATFORM = "exos"
POLICY_FIELD = {"address-policy": "address_networks", "vlan-policy": "vlan_tags",
                "port-policy": "port_vlans", "port-description": "description_glob"}
RESERVED_VLANS = {"default": "1", "mgmt": None}
ALL_PORTS = "all"
MEMBERSHIP_LIST = "membership-list"
MEMBERSHIP_FORM = "membership-form"
DESCRIPTION_LIST = "description-list"
UNRESOLVED = {
    MEMBERSHIP_LIST: ("unresolved-port-list", "unsupported port list"),
    MEMBERSHIP_FORM: ("unsupported-membership-form", "unsupported VLAN membership form"),
    DESCRIPTION_LIST: ("unresolved-port-list", "unsupported port list"),
}
EXOS_NEEDS = {
    "port-policy": (MEMBERSHIP_LIST, MEMBERSHIP_FORM),
    "port-native": (MEMBERSHIP_LIST, MEMBERSHIP_FORM),
    "port-description": (DESCRIPTION_LIST,),
}


def _port_order(port):
    slot, _, number = port.rpartition(":")
    return int(slot) if slot else 0, int(number)


def _slot_range(match, inventory, ordered=None):
    if not inventory or match[1] is None or match[3] is None:
        raise PolicyError("unsupported port list")
    first, last = "%s:%s" % (match[1], match[2]), "%s:%s" % (match[3], match[4])
    if first not in inventory or last not in inventory or _port_order(first) > _port_order(last):
        raise PolicyError("port range outside the port inventory")
    if ordered is None:
        ordered = []
    if not ordered:
        ordered.extend(sorted((_port_order(port), port) for port in inventory))
    start = bisect_left(ordered, _port_order(first), key=lambda item: item[0])
    end = bisect_right(ordered, _port_order(last), key=lambda item: item[0])
    return {port for _order, port in ordered[start:end]}


def ports(value, inventory=None):
    return _ports(value, inventory, [])


def _ports(value, inventory, ordered):
    result = set()
    for item in value.split(","):
        if re.fullmatch(PORT, item):
            result.add(item)
            continue
        if item == ALL_PORTS and inventory:
            result.update(inventory)
            continue
        match = re.fullmatch(r"(?:([0-9]+):)?([0-9]+)-(?:([0-9]+):)?([0-9]+)", item)
        if not match:
            raise PolicyError("unsupported port list")
        if match[3] not in (None, match[1]):
            result.update(_slot_range(match, inventory, ordered))
            continue
        start, end = int(match[2]), int(match[4])
        if not 1 <= start <= end <= 4096:
            raise PolicyError("invalid port range")
        result.update(("%s:" % match[1] if match[1] else "") + str(n) for n in range(start, end + 1))
    if len(result) > 4096:
        raise PolicyError("port list is too large")
    return result


def port_inventory(tree):
    found = set()
    for command in tree.active:
        t = command.tokens
        if len(t) == 6 and t[0] == "configure" and t[1].casefold() == "vr" and t[3] in ("add", "delete") \
                and t[4] == "ports":
            try:
                found |= ports(t[5])
            except PolicyError:
                return None
    return frozenset(found) or None


def _exos_view(tree, inventory=None, strict=False):
    vlans, descriptions, members, populated, unresolved = {}, {}, {}, set(), set()
    ordered = []

    def expand(value, kind):
        try:
            return _ports(value, inventory, ordered)
        except PolicyError:
            if strict:
                raise
            unresolved.add(kind)
            return set()

    for command in tree.active:
        t = command.tokens
        if t[:2] == ("create", "vlan") and len(t) >= 3:
            vlans.setdefault(t[2], {})
            if len(t) == 5 and t[3] == "tag":
                vlans[t[2]]["tag"] = t[4]
        elif t[:2] == ("configure", "vlan") and len(t) >= 5:
            name = t[2]
            vlans.setdefault(name, {})
            if t[3] == "tag" and len(t) == 5:
                vlans[name]["tag"] = t[4]
            elif t[3:5] == ("add", "ports"):
                populated.add(name)
                if len(t) == 7 and t[6] in ("tagged", "untagged"):
                    for port in expand(t[5], MEMBERSHIP_LIST):
                        members.setdefault(port, {"tagged": set(), "untagged": set()})[t[6]].add(name)
                elif strict:
                    raise PolicyError(UNRESOLVED[MEMBERSHIP_FORM][1])
                else:
                    unresolved.add(MEMBERSHIP_FORM)
        elif t[:2] == ("configure", "ports") and len(t) == 5 and t[3] == "display-string":
            for port in expand(t[2], DESCRIPTION_LIST):
                descriptions[port] = t[4]
    if strict and tree.unterminated_upm:
        raise PolicyError("unterminated UPM profile")
    return vlans, members, descriptions, populated, unresolved


def exos_model(tree, inventory=None):
    vlans, members, descriptions, _populated, _unresolved = _exos_view(tree, inventory, strict=True)
    return vlans, members, descriptions


def _exos_content(tree) -> bool:
    return any(
        command.tokens[:2] in (("create", "vlan"), ("configure", "vlan"))
        or (command.tokens[:2] == ("configure", "ports") and "display-string" in command.tokens)
        for command in tree.active
    )


# The hit record of a management rule, shared with the Fortinet plugin (one definition in Core).
_hit = audit_shared.hit


def _lag_masters(tree, inventory):
    """Master port of every port of a link aggregation (the switch prints the VLANs of a group on its master)."""
    masters = {}
    for command in tree.active:
        t = command.tokens
        if t[:2] == ("enable", "sharing") and len(t) >= 5 and t[3] in ("grouping", "group"):
            try:
                group = _ports(t[4], inventory, [])
            except PolicyError:
                # an unreadable group leaves its members without the master's VLANs (they are reported)
                continue
            for port in group | {t[2]}:
                masters[port] = t[2]
    return masters


def _exos(name, tree, policy):
    if tree.unterminated_upm:
        raise PolicyError("unterminated UPM profile")
    inventory = port_inventory(tree)
    vlans, members, descriptions, populated, unresolved = _exos_view(tree, inventory)
    for kind in EXOS_NEEDS.get(name, ()):
        if kind in unresolved:
            raise PolicyError(UNRESOLVED[kind][1])
    if name == "vlan-empty":
        for vlan in sorted(vlan for vlan in set(vlans) - populated if vlan.casefold() not in RESERVED_VLANS):
            yield _hit("vlan/" + vlan, "vlan", 0, "no-visible-ports")
    elif name == "vlan-policy":
        ranges = policy.get("vlan_tags", [])
        for vlan, attrs in vlans.items():
            tag = attrs.get("tag", RESERVED_VLANS.get(vlan.casefold(), ""))
            if tag is None:
                continue
            if ranges and (not (tag.isascii() and tag.isdigit()) or
                           not any(lo <= int(tag) <= hi for lo, hi in ranges)):
                yield _hit("vlan/" + vlan, "vlan", 0, "tag-outside-policy")
    elif name == "port-policy":
        for port, modes in members.items():
            allowed = policy.get("port_vlans", {}).get(port)
            if allowed is None:
                continue
            for mode, names in modes.items():
                for vlan in sorted(names - set(allowed[mode])):
                    yield _hit("ports/" + port + "/" + mode + "/" + vlan, "vlan", 0,
                               "membership-outside-policy")
    elif name == "port-native":
        masters = _lag_masters(tree, inventory)
        for port in sorted(set(members) | set(policy.get("port_vlans", {}))):
            native = members.get(port, {}).get("untagged", set())
            allowed = policy.get("port_vlans", {}).get(port)
            # an empty untagged allowlist declares a tagged-only trunk: the port has no native VLAN
            expected = 0 if allowed is not None and not allowed["untagged"] else 1
            if len(native) > 1 or (allowed is not None and len(native) != expected):
                yield _hit("ports/" + port, "vlan", 0, "native-vlan-count", len(native))
            elif expected == 0 and not members.get(masters.get(port, port), {}).get("tagged"):
                # a declared trunk carries at least one tagged VLAN; a port without any VLAN is no trunk (a member of
                # a link aggregation carries the VLANs of its master)
                yield _hit("ports/" + port, "vlan", 0, "trunk-without-tagged-vlan", 0)
    elif name == "port-description":
        pattern = policy.get("description_glob")
        if pattern:
            for port, description in descriptions.items():
                if not fnmatch.fnmatchcase(description, pattern):
                    yield _hit("ports/" + port, "ports", 0, "description-policy")


def _exos_status(name, tree, policy) -> tuple:
    if tree.unterminated_upm:
        return NOT_EVALUATED, "unterminated-upm-profile"
    if POLICY_FIELD.get(name) and POLICY_FIELD[name] not in policy:
        return NOT_EVALUATED, POLICY_NOT_CONFIGURED
    if not _exos_content(tree):
        return NOT_EVALUATED, "no-vlan-content"
    unresolved = _exos_view(tree, port_inventory(tree))[4]
    for kind in EXOS_NEEDS.get(name, ()):
        if kind in unresolved:
            return NOT_EVALUATED, UNRESOLVED[kind][0]
    return EVALUATED, ""


def _declared(name):
    """The check management_exos_<name> (contextual: it takes the management policy) with its status."""
    def evaluate(tree, policy=None):
        yield from _exos(name, tree, policy or {})

    def status(tree, policy=None):
        return _exos_status(name, tree, policy or {})

    evaluate.__name__ = "management_exos_" + name.replace("-", "_")
    return Check(evaluate.__name__, evaluate, True, status)


@cache
def declarations() -> tuple:
    """The checks of the exos management rules, in the order of EXOS_RULES, for the Auditor's rule engine."""
    return tuple(_declared(name) for name in EXOS_RULES)


def rule_names() -> dict:
    return {PLATFORM: EXOS_RULES}


@cache
def named_checks():
    return MappingProxyType(dict(zip(EXOS_RULES, declarations(), strict=True)))


def management_check(name) -> Check:
    # Direct calls historically accept names outside the policy catalogue.
    check = named_checks().get(name)
    if check is not None:
        return check
    return Check("management_exos", partial(_exos, name), True, partial(_exos_status, name))
