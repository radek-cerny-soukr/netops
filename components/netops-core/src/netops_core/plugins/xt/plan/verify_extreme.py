"""Switch Engine (EXOS) steps of the plan verification: the scope of the rest digest, VLAN changes and system name."""

from __future__ import annotations

import hashlib

from . import exos, exos_aaa, exos_g44, exos_g46, exos_services


def prepare_snapshot(plan, profile, snapshot) -> None:
    """Refuse a snapshot without the module of the table and give a virtual router snapshot the type of its line."""
    if plan["platform"] != "exos":
        return
    if profile.table in exos_g46.TABLES:
        exos_g46.require_module(snapshot, profile.table, plan["key"])
    if profile.table == exos.exos_vlan_vr.VR:
        # the VR line of the option this plan creates (on 5320 none, exos_vlan_vr.vr_type)
        snapshot.vr_type = exos.exos_vlan_vr.plan_type(plan)


def verify_vlan(plan, snapshot, profile, entries, expect, snapshot_raw, **steps) -> dict | None:
    """The result of a VLAN rename or port plan, None for any other plan. steps are those of _g43_verify."""
    if plan["platform"] != "exos":
        return None
    kind = exos.plan_kind(plan["predicted"]["before"], plan["predicted"]["after"])
    return None if kind is None else _g43_verify(plan, snapshot, profile, entries, expect, snapshot_raw, kind, **steps)


def without_preserved_l3(plan, profile, snapshot, entry, actual, unsupported) -> tuple:
    if plan["platform"] == "exos" and profile.table == "vlan" and _preserves_exos_vlan_l3(plan, snapshot):
        return exos.without_l3(actual, unsupported, entry)
    return actual, unsupported


def factory_sysname(plan, entry, actual):
    if entry is None and plan.get(exos_services.FACTORY_FIELD) is not None:
        # no configure snmp sysName line: the factory system name that the plan read from show switch is in effect
        return {"sysname": plan[exos_services.FACTORY_FIELD]}
    return actual


def legacy_port(plan, profile, actual) -> bool:
    """Whether a port plan predates the description string, which then leaves the observed state."""
    legacy = plan["platform"] == "exos" and profile.table == "ports" and "state_schema" not in plan
    if legacy and actual is not None:
        actual.pop("description-string", None)
    return legacy


def edge_rest_digest(plan, snapshot, profile, expect, rest_options) -> str | None:
    """The rest digest of a VLAN plan with allowed OSPF Edge markers, None for any other plan."""
    markers = _exos_edge_markers(plan["platform"], profile.table, snapshot, plan["key"],
                                 plan["predicted"]["before"], plan["predicted"]["after"], expect)
    if not markers:
        return None
    return _matching_digest(plan["rest_sha256"], (
        snapshot.rest_digest(profile.table, plan["key"], plan.get("safeguard_id"), edge=marker, **rest_options)
        for marker in markers))


def _lag_scope(profile, before, after, expected):
    if (profile.platform, profile.table) == ("exos", exos_g44.LAG):
        old, new = exos_g44.lag_members(before), exos_g44.lag_members(after)
        return {"scope": old | new, "expected": expected, "require_default": old != new}
    return {}


def _exos_exact_undo(snapshot, table, key, undo_plan, *, aaa_rest) -> bool:
    """Whether a plan is the exact undo of undo_plan: the rest of the configuration is that of the original plan. For
    a secret object (account, RADIUS or TACACS+ server, SNMPv3 user) only the rest of its own module counts, so an
    unrelated change (a VLAN, a port) between the create and its undo keeps the undo; a plan written before 1.0.18
    without that digest
    (its plan field: aaa_rest) compares the whole rest as before."""
    if aaa_rest in undo_plan and table in exos_aaa.SECRET_TABLES:
        return snapshot.aaa_rest_digest(table, key) == undo_plan[aaa_rest]
    return snapshot.rest_digest(table, key) == undo_plan["rest_sha256"]


def _exos_edge(platform, table, snapshot, key, before, after) -> dict:
    """An ExtremeXOS VLAN plan that turns IPv4 or IPv6 routing on or off leaves the OSPF Edge priority line of that
    family (ospf, ospfv3) out of the rest digest and records instead whether the line was there before
    (exos.edge_marker): the switch may add the line when routing goes on and remove it when routing goes off
    (exos.edge_expected, exos.edge_markers)."""
    modules = exos.edge_expected(before, after) if platform == "exos" and table == "vlan" else ()
    return {"edge": exos.edge_marker(snapshot, key, modules)} if modules else {}


def _exos_edge_markers(platform, table, snapshot, key, before, after, expect) -> list:
    """The plan markers of the OSPF Edge priority lines that the checked snapshot may follow (empty: no tolerance)."""
    if platform == "exos" and table == "vlan" and exos.edge_expected(before, after):
        return exos.edge_markers(snapshot, key, before, after, expect)
    return []


def _matching_digest(planned, digests) -> str:
    """The digest equal to the planned one, otherwise the first one (a difference)."""
    digests = list(digests)
    return planned if planned in digests else digests[0]


def _g43_rest(snapshot, key, before, after, expect, safeguard_id=None, planned=None) -> str:
    """The switch rest digest of an ExtremeXOS VLAN plan. Without planned (the plan) it records the OSPF Edge marker
    of the snapshot; with planned (the check) it returns the digest of an allowed marker equal to planned, if any."""
    kind = exos.plan_kind(before, after)
    state = after if expect == "after" else before
    name = (state or {}).get(exos.RENAME, key) if kind == "rename" else key
    touched = exos.touched_untagged(before, after)
    modules = exos.edge_expected(before, after)
    if not modules:
        return exos.g43_rest_digest(snapshot, kind, name, touched, safeguard_id)
    if planned is None:
        return exos.g43_rest_digest(snapshot, kind, name, touched, safeguard_id,
                                    edge=exos.edge_marker(snapshot, name, modules))
    return _matching_digest(planned, (
        exos.g43_rest_digest(snapshot, kind, name, touched, safeguard_id, edge=marker)
        for marker in exos.edge_markers(snapshot, name, before, after, expect)))


def _preserves_exos_vlan_l3(plan, snapshot) -> bool:
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    return (plan["op"] == "update" and not snapshot.owns_vlan_l3(plan["key"])
            and not exos.touches_l3("vlan", before, after))


def _g43_verify(plan, snapshot, profile, entries, expect, snapshot_raw, kind, *,
                find_entry, entry_state, difference) -> dict:
    """verify of a switch rest VLAN plan: a rename looks the VLAN up by its name on the expected side and needs the other
    name absent; a port plan compares the ports of the VLAN and the native VLAN of every untagged port it moves.
    find_entry, entry_state and difference are the steps of the role that every table shares."""
    before, after, key = plan["predicted"]["before"], plan["predicted"]["after"], plan["key"]
    wanted = plan["predicted"][expect]
    differences = []
    if kind == "rename":
        name, other = (after[exos.RENAME], before[exos.RENAME]) if expect == "after" else (before[exos.RENAME], after[exos.RENAME])
        if find_entry(entries, other) is not None:
            differences.append("VLAN %s still exists" % other)
    else:
        name = key
    entry = find_entry(entries, name)
    actual = None
    if entry is not None:
        actual, unsupported = entry_state(snapshot, profile, entry)
        if kind == "rename" or _preserves_exos_vlan_l3(plan, snapshot):
            actual, unsupported = exos.without_l3(actual, unsupported, entry)
        differences.extend("object holds configuration outside the profile: %s" % item for item in unsupported)
        if kind == "rename":
            actual[exos.RENAME] = entry.name
        else:
            actual.update(exos.vlan_ports(snapshot, entry.name))
    if (actual is None) != (wanted is None):
        differences.append("object %s, expected %s"
                           % ("absent" if actual is None else "present", "absent" if wanted is None else "present"))
    elif actual is not None:
        for attribute in sorted(set(actual) | set(wanted)):
            if actual.get(attribute) != wanted.get(attribute):
                differences.append(difference(attribute, wanted, actual))
    if kind == "ports":
        differences.extend(exos.native_differences(snapshot, key, exos.touched_untagged(before, after), wanted))
    object_matches = not differences
    rest_matches = _g43_rest(snapshot, key, before, after, expect, plan.get("safeguard_id"),
                             plan["rest_sha256"]) == plan["rest_sha256"]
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
