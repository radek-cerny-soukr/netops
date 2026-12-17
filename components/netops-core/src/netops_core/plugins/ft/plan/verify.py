"""FortiOS rest scope and firewall address rename verification."""
import hashlib

from netops_core.plan_state import _difference, _find_entry

from ..disclosure import fortios_redact
from . import fortios, fortios_tables
from .normalize import _entry_state


def _fortios_rest_scope(profile, before, after) -> dict:
    """Keep the unmanaged parts of registered singletons and community host entries in the rest digest."""
    if profile.table == fortios_redact.SNMP_COMMUNITY:
        return {"community_scope": True}
    if fortios_tables.hooks(profile.table).kind == "singleton":
        return {"singleton_names": fortios_tables.state_names(profile, before, after)}
    return {}


def _rename_verify(plan, snapshot, profile, entries, expect, snapshot_raw) -> dict:
    """verify of a firewall address rename: the address is looked up by its name on the expected side, the
    name of the other side must be absent, the uuid must be the one the plan recorded, and the rest compares every
    reference the rename carries over through a placeholder for the name (fortios.Snapshot.rest_digest renamed)."""
    wanted = plan["predicted"][expect]
    other = plan["predicted"]["after" if expect == "before" else "before"][fortios.RENAME]
    name = wanted[fortios.RENAME]
    differences = []
    if _find_entry(entries, other) is not None:
        differences.append("firewall address %s still exists" % other)
    entry = _find_entry(entries, name)
    actual = None
    if entry is not None:
        actual, unsupported = _entry_state(snapshot, profile, entry)
        differences.extend("object holds configuration outside the profile: %s" % item for item in unsupported)
        actual = {**actual, fortios.RENAME: name, "uuid": fortios.object_uuid(entry.value("uuid"))}
    if actual is None:
        differences.append("object absent, expected present")
    else:
        for attribute in sorted(set(actual) | set(wanted)):
            if actual.get(attribute) != wanted.get(attribute):
                differences.append(_difference(attribute, wanted, actual, mask=fortios_redact.SECRET))
    object_matches = not differences
    rest_matches = snapshot.rest_digest(profile.table, name, plan.get("safeguard_id"), renamed=True) == plan["rest_sha256"]
    if not rest_matches:
        differences.append("configuration outside the planned object changed")
    return {
        "result": "match" if not differences else "mismatch",
        "object_matches": object_matches,
        "rest_matches": rest_matches,
        "expect": expect,
        "key": plan["key"],
        "plan_sha256": plan["plan_sha256"],
        "snapshot_sha256": hashlib.sha256(snapshot_raw).hexdigest(),
        "differences": differences,
    }
