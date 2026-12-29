"""Profile plan comparisons and checks shared by platform adapters."""
from __future__ import annotations

import re

from .api import ACTION_UNSUPPORTED, OBJECT_EXISTS, Rejected, SNAPSHOT_UNREADABLE, SnapshotRejected, VALUE_INVALID
from .config.policy import policy_digest as _digest
from .disclosure.public import public_value
from .host import AdminEngine

PLAN_FORMAT = "netops-admin-plan/1"
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
SECURITY_MODES = "security_modes"
# Marker shared by adapters to identify their own temporary safeguards during audit.
SAFEGUARD_PREFIX = "netops-sg-"
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _refuse_clear(why):
    raise Rejected(["the selected clear scope includes a protected object: " + why],
                   reason_codes=["clear_protected_target"])


def checked_text(value: str) -> str:
    if CONTROL.search(value) or value != value.strip():
        raise Rejected(["the value cannot be written safely"], reason_codes=[VALUE_INVALID])
    return value


def port_usage_unreadable(what: str):
    return Rejected(["the %s is not recognised" % what], reason_codes=["port_usage_unreadable"])


def adapter_for(platform: str, *, adapters):
    adapter = adapters.get(platform)
    if adapter is None:
        raise Rejected(["unknown platform %r" % platform], reason_codes=[ACTION_UNSUPPORTED])
    return adapter


def decode_snapshot(raw: bytes) -> str:
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise SnapshotRejected(["snapshot is larger than %d bytes" % MAX_SNAPSHOT_BYTES], SNAPSHOT_UNREADABLE)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SnapshotRejected(["snapshot is not UTF-8"], SNAPSHOT_UNREADABLE) from None


def full_state(profile, attributes: dict, *, normalize, opaque=False) -> dict:
    """The whole existing state of an object of an isolated update: profile attributes normalized, a fixed attribute
    with its fixed value dropped, any other value (outside the profile, or a fixed attribute with another value such
    as role lan of a VLAN) kept as it is, so the readback compares it unchanged."""
    state = {}
    for name, value in attributes.items():
        if name in profile.volatile:
            continue
        if name in profile.fixed and value != profile.fixed[name]:
            state[name] = _digest(value) if opaque else value
        elif name in profile.attributes or name in profile.fixed:
            known, _unknown = normalize(profile, {name: value})
            state.update(known)
        else:
            state[name] = _digest(value) if opaque else value
    return state


def is_isolated_plan(profile, plan) -> bool:
    if not profile.isolated_update or plan["op"] != "update":
        return False
    before = plan["predicted"]["before"] or {}
    return any(name not in profile.attributes and name not in profile.volatile
               and (name not in profile.fixed or before[name] != profile.fixed[name])
               for name in before)


def tracks_policy_uuid(plan):
    return "policy_order" in plan and (
        "policy_uuid_generated" in plan or any("uuid" in (state or {}) for state in plan["predicted"].values()))


def observed_side(plan, snapshot_raw: bytes, *, engine: AdminEngine):
    """The side of the plan ("after" or "before") the snapshot matches exactly, or None.

    a block after an unknown result is lifted over MCP only when the device was read on one side; the
    side is reported, it never confirms or reverts the operation."""
    for side in ("after", "before"):
        if engine.verify(plan, snapshot_raw, expect=side)["result"] == "match":
            return side
    return None


def _difference(name, wanted, actual, *, mask: str) -> str:
    """Report differences using only the public form of both values."""
    return "%s: expected %s, found %s" % (name, public_value(wanted.get(name), mask),
                                          public_value(actual.get(name), mask))


def _find_entry(entries: dict, key: str):
    if key in entries:
        return entries[key]
    if any(name.casefold() == key.casefold() for name in entries):
        raise Rejected(["key %r differs only in letter case from an existing object" % key],
                       reason_codes=[OBJECT_EXISTS])
    return None


def _check_value_requirements(profile, changes):
    for name, values in sorted((profile.value_requires or {}).items()):
        needed = values.get(changes.get(name)) if isinstance(changes.get(name), str) else None
        if needed and any(other not in changes for other in needed):
            raise Rejected(["%s %s needs %s in the same request" % (name, changes[name], ", ".join(needed))],
                           reason_codes=[VALUE_INVALID])


def _check_create_values(profile, changes):
    missing = [name for name, attribute in sorted(profile.attributes.items())
               if attribute.required_on_create and changes.get(name) is None]
    if missing:
        raise Rejected(["create needs %s" % ", ".join(missing)], reason_codes=[VALUE_INVALID])
    wrong = sorted(name for name, wanted in (profile.create_values or {}).items() if changes.get(name) != wanted)
    if wrong:
        raise Rejected(["create needs %s" % ", ".join("%s %s" % (name, profile.create_values[name]) for name in wrong)],
                       reason_codes=[VALUE_INVALID])


def _without_defaults(profile, values: dict) -> dict:
    return {
        name: value for name, value in values.items()
        if value is not None and value != profile.attributes[name].default
    }


def unmeasured_fields(platform, table, *, fields) -> frozenset:
    """The fields of a profile table with a firmware support of their own: a change of one of them was not measured
    live (untested with no tested versions), whatever the measured table (the doctor reports them one by one)."""
    return fields.get((platform, table), frozenset())


def unmeasured_key(platform, table, key, *, keys) -> bool:
    """A change of this key has a firmware support of its own (UNMEASURED_KEYS; the doctor reports it apart)."""
    family = keys.get((platform, table))
    return family is not None and isinstance(key, str) and family[1](key)


# The parts of an execution adapter whose platform has no on-device safeguard, no extra prechecks and no separate save.
def safeguard_label(change_id: str) -> str:
    return "compensation-%s" % change_id[:12]


def prechecks(access, device, snapshot_text, spec) -> list:
    return []


def ports(access, table):
    return None


def leftovers(access) -> list:
    return []


def install_safeguard(access, record, plan, device, spec) -> list:
    return []


def remove_safeguard(access, record, spec) -> bool:
    return True


def safeguard_absent(access, record) -> bool:
    return True


def remove_remaining(access, record, spec) -> bool:
    return True


def safeguard_disarmed(access, record) -> bool:
    return False


def safeguard_fired(access, record) -> bool:
    return False


def persist(access, spec) -> bool:
    return False
