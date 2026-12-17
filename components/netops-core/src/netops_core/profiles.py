"""Profile declarations and measurement evidence shared by platform adapters."""
from __future__ import annotations

import datetime
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from netops_core import platforms

OPS = ("create", "update", "delete", "move")
LIST_TYPES = ("name-list", "mac-address-list")
SECRET_REF = "secret-ref"
ATTRIBUTE_TYPES = ("ipv4-network", "ipv4-address", "ipv4-interface", "mac-address", *LIST_TYPES, "text", "integer",
                   "ipv6-network", "ipv6-address", SECRET_REF)
PROFILE_FIELDS = frozenset((
    "platform", "table", "versions", "ops", "key_pattern", "protected_keys", "attributes",
    "fixed", "volatile", "reserved_values", "inverse_identity_changes", "rollback_evidence", "measured",
))
ATTRIBUTE_FIELDS = frozenset((
    "type", "default", "required_on_create", "update", "unset", "referenced_update",
    "max_length", "minimum", "maximum", "forbidden_values", "pattern", "undo_to_default",
    "writes", "length", "alphabet",
))
OPTIONAL_PROFILE_FIELDS = frozenset((
    "implicit_keys", "undo_ops", "exact_versions", "table_scoped_key", "create_values", "create_position",
    "isolated_update", "provisional", "value_requires", "measured_evidence", "action",
))
# Every profile states measured explicitly; a measured profile names its live measurements, each with
# the device type and firmware it ran on (product type only), the day (or the month when only that is recorded, null
# when the record does not hold it) and the operations it covered: apply (a confirmed live write read back by the
# check account), undo (the return through Admin) and rollback (the return by the safeguard of an unconfirmed change)
EVIDENCE_FIELDS = frozenset(("platform", "version", "date", "operations"))
LAB_EVIDENCE_FIELDS = frozenset(("change_id", "device", "plan_sha256", "lab"))
EVIDENCE_OPERATIONS = ("apply", "undo", "rollback")
EVIDENCE_DATE = re.compile(r"20[0-9]{2}-[0-9]{2}(-[0-9]{2})?")


@dataclass(frozen=True, kw_only=True)
class ProfileRules:
    """Exceptions supplied by the adapter for one platform and table."""

    save_profile: bool = False
    attribute_free: bool = False
    allow_empty: bool = False
    alphabets: Mapping[str, Callable[[str], bool]] = field(default_factory=dict)
    vault_backed: bool = False
    secret_update: Callable[[str], bool] | None = None
    check_slots: Callable[[set[str]], None] | None = None
    actions: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    neighbor_actions: tuple[str, ...] = ()
    build_version: Callable[[str], str | None] | None = None


class ProfileError(Exception):
    pass


@dataclass(frozen=True)
class Attribute:
    name: str
    type: str
    default: str | None
    required_on_create: bool
    update: bool
    unset: bool
    referenced_update: bool
    max_length: int | None
    minimum: int | None
    maximum: int | None
    forbidden_values: tuple
    pattern: re.Pattern | None = None
    undo_to_default: bool = False
    # secret-ref only: the device attribute written, the length bounds and the alphabet of the secret value
    writes: str | None = None
    length: tuple | None = None
    alphabet: str | None = None


@dataclass(frozen=True)
class Profile:
    platform: str
    table: str
    versions: tuple
    ops: tuple
    key_pattern: re.Pattern
    protected_keys: tuple
    attributes: dict
    fixed: dict
    volatile: tuple
    reserved_values: dict
    inverse_identity_changes: dict
    rollback_evidence: str
    implicit_keys: bool = False
    undo_ops: tuple = ()
    exact_versions: bool = False
    table_scoped_key: bool = False
    create_values: dict = None
    create_position: str | None = None
    isolated_update: tuple = ()
    provisional: bool = False
    value_requires: dict = None
    measured: bool = False
    action: str | None = None
    measured_evidence: tuple = ()


@dataclass(frozen=True)
class Evidence:
    platform: str
    version: str
    date: str | None
    operations: tuple
    profile_version: str = None
    change_id: str | None = None
    device: str | None = None
    plan_sha256: str | None = None
    lab: bool = False
    neighbor_class: str | None = None


def _require(condition, message):
    if not condition:
        raise ProfileError(message)


def _strings(value, label):
    _require(isinstance(value, list) and all(isinstance(item, str) and item for item in value),
             "%s must be a list of non-empty strings" % label)
    _require(len(set(value)) == len(value), "%s holds duplicates" % label)
    return tuple(value)


def _attribute(name, data, rules):
    _require(isinstance(data, dict), "attribute %s must be an object" % name)
    unknown = set(data) - ATTRIBUTE_FIELDS
    _require(not unknown, "attribute %s has unknown fields: %s" % (name, sorted(unknown)))
    kind = data.get("type")
    _require(kind in ATTRIBUTE_TYPES, "attribute %s has an unknown type" % name)
    for flag in ("required_on_create", "update", "unset", "referenced_update"):
        _require(isinstance(data.get(flag), bool), "attribute %s needs boolean %s" % (name, flag))
    default = data.get("default")
    _require(default is None or isinstance(default, str), "attribute %s default must be a string" % name)
    max_length = data.get("max_length")
    minimum, maximum = data.get("minimum"), data.get("maximum")
    if kind == "text":
        _require(isinstance(max_length, int) and not isinstance(max_length, bool) and max_length > 0,
                 "text attribute %s needs max_length" % name)
    else:
        _require(max_length is None, "attribute %s: max_length is only for text" % name)
    if kind == "integer":
        _require(all(isinstance(item, int) and not isinstance(item, bool) for item in (minimum, maximum))
                 and minimum <= maximum, "integer attribute %s needs minimum <= maximum" % name)
    else:
        _require(minimum is None and maximum is None, "attribute %s: bounds are only for integers" % name)
    forbidden = _strings(data.get("forbidden_values", []), "attribute %s forbidden_values" % name)
    pattern = data.get("pattern")
    if pattern is not None:
        _require(kind == "text" and isinstance(pattern, str) and pattern.startswith("^") and pattern.endswith("$"),
                 "attribute %s: pattern must be an anchored expression of a text attribute" % name)
        try:
            pattern = re.compile(pattern)
        except re.error as exc:
            raise ProfileError("attribute %s: pattern does not compile: %s" % (name, exc)) from exc
    _require(not (data["required_on_create"] and data["unset"]),
             "attribute %s cannot be both required and unsettable" % name)
    undo_to_default = data.get("undo_to_default", False)
    _require(isinstance(undo_to_default, bool), "attribute %s: undo_to_default must be true or false" % name)
    _require(not undo_to_default or (default is not None and not data["unset"]),
             "attribute %s: undo_to_default needs a default and excludes unset" % name)
    writes, length, alphabet = _secret_ref(name, kind, data, rules)
    return Attribute(
        name=name, type=kind, default=default,
        required_on_create=data["required_on_create"], update=data["update"], unset=data["unset"],
        referenced_update=data["referenced_update"], max_length=max_length,
        minimum=minimum, maximum=maximum,
        forbidden_values=tuple(item.casefold() for item in forbidden), pattern=pattern,
        undo_to_default=undo_to_default, writes=writes, length=length, alphabet=alphabet,
    )


def _secret_ref(name, kind, data, rules):
    """A secret is written from a vault reference with an explicit profile write path."""
    fields = ("writes", "length", "alphabet")
    if kind != SECRET_REF:
        _require(all(field not in data for field in fields), "attribute %s: %s are only for secret-ref"
                 % (name, ", ".join(fields)))
        return None, None, None
    _require(name.endswith("-ref") and len(name) > 4, "secret-ref attribute %s must end with -ref" % name)
    _require(data.get("writes") == name[:-4], "secret-ref attribute %s writes %s" % (name, name[:-4]))
    length = data.get("length")
    _require(isinstance(length, list) and len(length) == 2
             and all(isinstance(item, int) and not isinstance(item, bool) for item in length)
             and 1 <= length[0] <= length[1] <= 128, "secret-ref attribute %s needs length [minimum, maximum]" % name)
    _require(data.get("alphabet") in rules.alphabets, "secret-ref attribute %s needs an alphabet of %s"
             % (name, sorted(rules.alphabets)))
    secret_update = rules.secret_update and rules.secret_update(name)
    _require((secret_update or not data["update"]) and not data["unset"] and not data["referenced_update"]
             and data.get("default") is None and not data.get("undo_to_default", False)
             and not data.get("forbidden_values") and data.get("pattern") is None,
             "secret-ref attribute %s is written on create only: no update, unset, default or value rules" % name)
    return data["writes"], tuple(length), data["alphabet"]


def secret_value_valid(attribute: Attribute, value, rules: ProfileRules) -> bool:
    """Whether a secret value read from the vault may be written (length and alphabet of the profile);
    the caller refuses another value with secret_value_unsupported and never shows it."""
    if attribute.type != SECRET_REF or not isinstance(value, str):
        return False
    minimum, maximum = attribute.length
    return minimum <= len(value) <= maximum and bool(rules.alphabets[attribute.alphabet](value))


def _evidence_date(date) -> bool:
    """A real calendar day (YYYY-MM-DD) or month (YYYY-MM) as the whole string, or null."""
    if date is None:
        return True
    if not isinstance(date, str) or not EVIDENCE_DATE.fullmatch(date):
        return False
    try:
        datetime.date.fromisoformat(date if len(date) == 10 else date + "-01")
    except ValueError:
        return False
    return True


def _evidence_version(version, versions, rules):
    if not isinstance(version, str):
        return None
    if version in versions:
        return version
    if rules.build_version:
        base = rules.build_version(version)
        if base in versions:
            return base
    return None


def _evidence(data, measured, versions, rules) -> tuple:
    platform = data["platform"]
    if not measured:
        # an explicit null is a stated field, not a missing one
        _require("measured_evidence" not in data, "measured_evidence belongs only to a measured profile")
        return ()
    action = data.get("action")
    data = data.get("measured_evidence")
    _require(isinstance(data, list) and data, "a measured profile needs measured_evidence")
    records = []
    for item in data:
        _require(isinstance(item, dict) and set(item) - {"neighbor_class"} in (
            EVIDENCE_FIELDS, EVIDENCE_FIELDS | LAB_EVIDENCE_FIELDS),
                 "measured_evidence records need exactly %s, plus %s on lab records"
                 % (sorted(EVIDENCE_FIELDS), sorted(LAB_EVIDENCE_FIELDS)))
        _require(isinstance(item["platform"], str) and item["platform"].strip() == item["platform"] != "",
                 "measured_evidence platform must be a non-empty string")
        profile_version = _evidence_version(item["version"], versions, rules)
        _require(profile_version is not None, "measured_evidence version must be a version of the profile")
        date = item["date"]
        _require(_evidence_date(date), "measured_evidence date must be YYYY-MM-DD, YYYY-MM or null")
        operations = _strings(item["operations"], "measured_evidence operations")
        _require(operations and set(operations) <= set(EVIDENCE_OPERATIONS),
                 "measured_evidence operations must be a non-empty subset of %s" % (EVIDENCE_OPERATIONS,))
        provenance = {field: item[field] for field in LAB_EVIDENCE_FIELDS} if "lab" in item else {}
        if provenance:
            _require(item["lab"] is True, "measured_evidence lab must be true")
            for field, pattern in (("change_id", r"[0-9a-f]{32}"), ("device", r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
                                   ("plan_sha256", r"[0-9a-f]{64}")):
                _require(isinstance(item[field], str) and re.fullmatch(pattern, item[field]) is not None,
                         "measured_evidence has invalid lab %s" % field)
        if "neighbor_class" in item:
            _require(action in rules.actions and platform in rules.actions[action] and action in rules.neighbor_actions
                     and item["neighbor_class"] == "downstream_switch",
                     "measured_evidence neighbor_class must be downstream_switch on a supported port action")
        records.append(Evidence(item["platform"], item["version"], date, operations, profile_version,
                                neighbor_class=item.get("neighbor_class"), **provenance))
    _require(any("apply" in record.operations for record in records),
             "measured_evidence needs a live write (apply)")
    return tuple(records)


def parse_profile(data, rules: ProfileRules) -> Profile:
    _require(isinstance(data, dict), "profile must be an object")
    _require(PROFILE_FIELDS <= set(data) <= PROFILE_FIELDS | OPTIONAL_PROFILE_FIELDS,
             "profile fields differ: missing %s, unknown %s"
             % (sorted(PROFILE_FIELDS - set(data)), sorted(set(data) - PROFILE_FIELDS - OPTIONAL_PROFILE_FIELDS)))
    implicit = data.get("implicit_keys", False)
    _require(isinstance(implicit, bool), "implicit_keys must be true or false")
    _require(not implicit or tuple(data["ops"]) == ("update",),
             "a table whose objects always exist allows update only")
    _require(data["platform"] in platforms.ADMIN_PROFILES, "unknown platform")
    _require(isinstance(data["table"], str) and data["table"], "table must be a non-empty string")
    versions = _strings(data["versions"], "versions")
    _require(versions, "a profile needs at least one tested version")
    ops = _strings(data["ops"], "ops")
    save_profile = rules.save_profile
    if save_profile:
        _require(ops == ("save",), "startup-config has only the save operation")
    else:
        _require(set(ops) <= set(OPS) and ops, "ops must be a subset of %s" % (OPS,))
    _require(isinstance(data["key_pattern"], str), "key_pattern must be a string")
    try:
        key_pattern = re.compile(data["key_pattern"])
    except re.error as exc:
        raise ProfileError("key_pattern does not compile: %s" % exc) from exc
    _require(key_pattern.pattern.startswith("^") and key_pattern.pattern.endswith("$"),
             "key_pattern must be anchored")
    attributes_data = data["attributes"]
    attribute_free = save_profile or rules.attribute_free
    _require(isinstance(attributes_data, dict) and (not attributes_data if attribute_free else
             attributes_data or rules.allow_empty),
             "attribute-free operations need empty attributes" if attribute_free else
             "attributes must be a non-empty object")
    attributes = {name: _attribute(name, value, rules) for name, value in attributes_data.items()}
    fixed = data["fixed"]
    _require(isinstance(fixed, dict) and all(isinstance(v, str) for v in fixed.values()),
             "fixed must map attribute names to strings")
    volatile = _strings(data["volatile"], "volatile")
    overlap = (set(attributes) & set(fixed)) | (set(attributes) & set(volatile)) | (set(fixed) & set(volatile))
    _require(not overlap, "an attribute is listed twice: %s" % sorted(overlap))
    reserved = data["reserved_values"]
    _require(isinstance(reserved, dict), "reserved_values must be an object")
    for name, values in reserved.items():
        _require(name in attributes, "reserved_values names an unknown attribute: %s" % name)
        _strings(values, "reserved_values %s" % name)
    identity = data["inverse_identity_changes"]
    _require(isinstance(identity, dict) and set(identity) <= set(OPS), "inverse_identity_changes is invalid")
    for op, names in identity.items():
        _require(set(_strings(names, "inverse_identity_changes %s" % op)) <= set(volatile),
                 "an identity change must be a volatile attribute")
    _require(isinstance(data["rollback_evidence"], str) and data["rollback_evidence"],
             "rollback_evidence must describe the rollback evidence")
    undo_ops = _strings(data.get("undo_ops", []), "undo_ops")
    _require(set(undo_ops) <= set(OPS), "undo_ops must be a subset of %s" % (OPS,))
    exact = data.get("exact_versions", False)
    scoped = data.get("table_scoped_key", False)
    provisional = data.get("provisional", False)
    _require(all(isinstance(flag, bool) for flag in (exact, scoped, provisional)),
             "exact_versions, table_scoped_key and provisional must be true or false")
    slots = {item.writes for item in attributes.values() if item.type == SECRET_REF}
    _require(rules.vault_backed or not slots, "secret-ref attributes require a supported vault-backed profile")
    if rules.check_slots:
        rules.check_slots(slots)
    _require(not any(item.type == SECRET_REF for item in attributes.values())
             or not (set(volatile) | set(fixed)) & {item.writes for item in attributes.values()},
             "the device attribute of a secret-ref cannot also be fixed or volatile")
    measured = data["measured"]
    _require(isinstance(measured, bool), "measured must be true or false")
    evidence = _evidence(data, measured, versions, rules)
    action = data.get("action")
    _require(action is None or (action in rules.actions and data["platform"] in rules.actions[action]),
             "action must name an operation of the platform: %s" % sorted(rules.actions))
    create_values = data.get("create_values")
    if create_values is not None:
        _require("create" in ops and isinstance(create_values, dict) and create_values
                 and all(name in attributes and isinstance(value, str) and value
                         for name, value in create_values.items()),
                 "create_values must give strings for profile attributes of a creatable table")
    position = data.get("create_position")
    _require(position in (None, "last"), "create_position must be last")
    _require(position is None or "create" in ops, "create_position needs the create operation")
    isolated = _strings(data.get("isolated_update", []), "isolated_update")
    _require(all(name in attributes and attributes[name].update for name in isolated),
             "isolated_update names an attribute that cannot be updated")
    _require(not isolated or all(attributes[name].undo_to_default or attributes[name].default is not None
                                 for name in isolated),
             "an isolated attribute needs a default to return to")
    requires = data.get("value_requires", {})
    _require(isinstance(requires, dict) and all(
        name in attributes and isinstance(values, dict) and values and all(
            isinstance(value, str) and isinstance(needed, list) and needed
            and all(isinstance(other, str) and other in attributes and other > name for other in needed)
            for value, needed in values.items())
        for name, values in requires.items()),
        "value_requires must map a profile attribute and value to later profile attributes")
    return Profile(
        platform=data["platform"], table=data["table"], versions=versions, ops=ops,
        key_pattern=key_pattern, protected_keys=_strings(data["protected_keys"], "protected_keys"),
        attributes=attributes, fixed=dict(fixed), volatile=volatile,
        reserved_values={name: tuple(values) for name, values in reserved.items()},
        inverse_identity_changes={op: tuple(names) for op, names in identity.items()},
        rollback_evidence=data["rollback_evidence"], implicit_keys=implicit,
        undo_ops=undo_ops, exact_versions=exact, table_scoped_key=scoped,
        create_values=None if create_values is None else dict(create_values),
        create_position=position, isolated_update=isolated, provisional=provisional,
        value_requires={name: {value: tuple(needed) for value, needed in values.items()}
                        for name, values in requires.items()} or None,
        measured=measured, action=action, measured_evidence=evidence,
    )
