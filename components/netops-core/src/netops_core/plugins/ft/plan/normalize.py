"""Normalize Fortinet profile changes and compare their references."""
from __future__ import annotations

import re

from netops_core import profile_request
from netops_core.api import ANSWER_UNREADABLE, ATTRIBUTE_UNSUPPORTED, Rejected, VALUE_INVALID
from netops_core.host import AdminProfiles, AdminRequests, HelperConfiguration
from netops_core.profiles import LIST_TYPES

from ..disclosure import fortios_redact
from . import (fortios, fortios_secrets, fortios_tab_admin, fortios_tab_snmp,
               fortios_tables, fortios_write_scope)

FORTIOS_ONESHOT_TABLES = (fortios.SWITCH_BOUNCE, fortios.SWITCH_POE_CYCLE)
UNMEASURED_FIELDS = {
    ("fortios", fortios.SWITCH_PORT): frozenset({"poe-status", "allowed-vlans-all"}),
}
REFERENCE_TEXT_ATTRIBUTES = {fortios.POLICY_TABLE: ("schedule",), fortios.ADDRESS_TABLE: ("interface",)}


def normalize(profile, attributes: dict):
    state, unsupported = {}, []
    for name, value in attributes.items():
        if name in profile.volatile:
            continue
        if name in profile.fixed:
            if value != profile.fixed[name]:
                if (profile.table == fortios_redact.SNMP_COMMUNITY and name in fortios_tab_snmp.V1_FLAGS
                        and value == "enable"):
                    # FortiOS creates communities with v1 enabled by default. Admin disables it on create
                    # and compares, but never changes, the flags on a community it updates.
                    state[name] = value
                else:
                    unsupported.append("%s %s" % (name, value))
            continue
        attribute = profile.attributes.get(name)
        if attribute is None:
            unsupported.append(name)
            continue
        if attribute.default is not None and value == attribute.default:
            continue
        quoted_fortios_list = profile.platform == "fortios" and (
            (profile.table in fortios.QUOTED_MEMBER_TABLES and name == "member") or
            (profile.table == fortios.POLICY_TABLE and name in fortios.FORTIOS_POLICY_LIST_FIELDS)
            or (profile.table == fortios.SWITCH_PORT and name in fortios.FORTIOS_PORT_VLAN_LISTS)
        )
        if attribute.type == "name-list" and not quoted_fortios_list:
            value = " ".join(sorted(value.split()))
        if attribute.type in ("mac-address", "mac-address-list"):
            value = value.lower()
        state[name] = value
    return state, unsupported


def tracks_registered_fortios_uuid(plan, *, profiles: AdminProfiles):
    """A FortiOS create whose object UUID both accounts read back and the journal keeps (fortios_object_uuid): the
    objects of a registered table with a volatile uuid and a firewall policy. Its undo deletes only the object that
    still holds this UUID."""
    if plan["platform"] != "fortios" or plan["op"] != "create":
        return False
    if plan["table"] == fortios.POLICY_TABLE:
        # every policy create, also one journaled before the plan kept the policy order (Admin 1.0.11): without a
        # journaled UUID its undo is refused, never planned against the policy that now holds the ID
        return True
    return (fortios_tables.hooks(plan["table"]) is not None
            and "uuid" in profiles.find_profile("fortios", plan["table"], plan["firmware"]).volatile)


def without_secret_attrs(profile, attributes):
    """The state of an object of a table with secret attributes never holds them; the device
    form of a secret is judged only by its mark and tag (fortios_redact), never by a value of a plan state."""
    names = fortios_tables.secret_attrs(profile.table) if profile.platform == "fortios" else ()
    if not names or attributes is None:
        return attributes
    return {name: value for name, value in attributes.items() if name not in names}


def _entry_state(snapshot, profile, entry):
    lists = [name for name, attribute in profile.attributes.items() if attribute.type in LIST_TYPES]
    attributes, unsupported = snapshot.entry_state(entry, lists)
    attributes = without_secret_attrs(profile, attributes)
    if (profile.platform, profile.table) == ("fortios", fortios_tab_admin.TABLE):
        for family in (4, 6):
            fortios_tab_admin.networks(attributes, family)
        attributes = fortios_tab_admin.clean(attributes)
    if profile.platform == "fortios" and profile.table in FORTIOS_ONESHOT_TABLES:
        attributes = {name: value for name, value in attributes.items() if name in profile.attributes}
    state, unknown = normalize(profile, attributes)
    return state, unsupported + unknown


def default_restorations(profile, changes, *, op, undo):
    """Return the attributes that an internal undo update restores to an explicit measured default."""
    if not (undo and op == "update" and profile.platform == "fortios"
            and fortios_tables.hooks(profile.table) is not None):
        return frozenset()
    return frozenset(name for name, value in changes.items()
                     if value is None and fortios_tables.explicit_default(profile.attributes.get(name)))


def _quoted_text(name, value):
    if not re.fullmatch(r"[ -~]*", value):
        raise Rejected(["attribute %s may hold printable ASCII only" % name], reason_codes=[VALUE_INVALID])


def _canonical_value(profile, attribute, value, requests):
    if profile.platform == "fortiadc":
        return profile_request.canonical_value(attribute, value, reject=Rejected, network_prefix=True)
    if attribute.type == "text":
        return profile_request.canonical_value(attribute, value, reject=Rejected, validate_text=_quoted_text)
    return fortios.canonical_value(attribute, value, requests=requests)


def canonical_changes(profile, changes, defaults=frozenset(), *, requests: AdminRequests, undo=False):
    """Accept the shared undo flag. FortiOS undo defaults are resolved by default_restorations before this call."""
    if profile.platform == "fortios":
        # A vault placeholder (or a part of one) is resolved only in the line of a secret-ref attribute;
        # in the value of any other attribute the transport would write the vault value in clear text
        placed = sorted(name for name, value in changes.items() if isinstance(name, str)
                        and getattr(profile.attributes.get(name), "type", None) != "secret-ref"
                        and fortios_secrets.names_placeholder(value))
        if placed:
            raise Rejected(["attribute %s holds a vault placeholder; only a secret-ref attribute names a vault entry"
                            % name for name in placed], reason_codes=[fortios_secrets.REF_UNUSABLE])
    canonical, reasons, reason_codes, unsupported = {}, [], [], 0
    for name, value in sorted(changes.items()):
        attribute = profile.attributes.get(name)
        if attribute is None:
            reasons.append("attribute %s is not in the profile" % name)
            unsupported += 1
            continue
        if value is None:
            if attribute.unset or name in defaults:
                canonical[name] = None
            else:
                reasons.append("attribute %s cannot be removed" % name if attribute.default is None else
                               "attribute %s cannot be removed; set its default %s explicitly" % (name, attribute.default))
                unsupported += 1
            continue
        if attribute.type == "secret-ref":
            # the request names a vault entry, never the secret (fortios_secrets)
            try:
                canonical[name] = fortios_secrets.reference(value, name)
            except Rejected as exc:
                reasons.extend(exc.reasons)
                reason_codes.extend(code for code in exc.reason_codes if code not in reason_codes)
            continue
        try:
            canonical[name] = _canonical_value(profile, attribute, value, requests)
        except Rejected as exc:
            reasons.extend(exc.reasons)
            continue
        if canonical[name] in profile.reserved_values.get(name, ()):
            reasons.append("attribute %s: value %s is reserved on this platform" % (name, canonical[name]))
    if reasons:
        shared = [ATTRIBUTE_UNSUPPORTED] * bool(unsupported) + [VALUE_INVALID] * (len(reasons) > unsupported)
        raise Rejected(reasons, reason_codes=reason_codes or shared)
    return canonical


def _referenced(profile, state, *, requests: AdminRequests) -> set:
    names = set()
    for name, value in (state or {}).items():
        attribute = profile.attributes.get(name)
        if attribute is not None and (attribute.type == "name-list"
                                      or name in REFERENCE_TEXT_ATTRIBUTES.get(profile.table, ())):
            if (profile.platform, profile.table, name) == ("fortios", fortios.POLICY_TABLE, "schedule"):
                names.add(str(value))
            else:
                names.update(requests.list_items(attribute, str(value), profile.platform))
    return names


def _linked(snapshot, profile, key, before, after, guarded) -> set:
    if profile.platform == "fortios" and profile.table == "firewall addrgrp":
        return fortios.containing_groups(snapshot.entries("firewall addrgrp"), key)
    return set()


def _protected_references(snapshot, profile, protected, key, before, after, *, requests: AdminRequests) -> list:
    guarded = {name.casefold() for names in (protected or {}).values() for name in names}
    if not guarded:
        return []
    try:
        names = _referenced(profile, before, requests=requests) | _referenced(profile, after, requests=requests)
        names |= _linked(snapshot, profile, key, before, after, guarded)
        if profile.platform == "fortios" and profile.table in ("firewall addrgrp", "firewall policy"):
            names |= fortios.member_closure(snapshot.entries("firewall addrgrp"), names)
    except Rejected as exc:
        raise Rejected(["the references of the object to protected names cannot be evaluated: %s"
                        % "; ".join(exc.reasons)], reason_codes=[ANSWER_UNREADABLE]) from None
    return sorted(name for name in names if name.casefold() in guarded)


def _fortios_plan_input(raw, vdom, *, configuration: HelperConfiguration):
    if vdom is not None and not isinstance(raw, fortios_redact.PublicBytes):
        text = fortios_redact.decode_config(raw)
        raw = fortios_write_scope.project(text, vdom)
    return fortios_redact.public_bytes(raw, configuration=configuration)
