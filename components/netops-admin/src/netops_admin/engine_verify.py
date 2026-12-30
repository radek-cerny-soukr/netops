"""Compare a snapshot with a plan."""

from __future__ import annotations

import hashlib

import netops_admin
from netops_admin import family_ruckus, plugin_host
from netops_admin.engine_values import EXOS_AAA_REST, _EXTREME_STATE
from netops_admin.errors import (
    ACTION_UNSUPPORTED, Rejected, SNAPSHOT_INCOMPLETE, SnapshotRejected, VALUE_INVALID, require_current_plan,
)
from netops_core import api
from netops_core.config.policy import policy_digest as _digest
from netops_core.plan_state import is_isolated_plan


def verify(plan, snapshot_raw: bytes, expect: str = "after", *, offline: bool = False, trusthost_key=None) -> dict:
    """Compare a snapshot with the prediction of a plan. A FortiOS plan is compared over the public
    text and, besides, by the hash of its secret tags: a live read carries it, a file of the CLI (``offline``) has none
    and the result says so."""
    fortinet = plugin_host.family_layer("fortios", "plan.verify_fortinet")
    verdict = fortinet.verify_schema(plan, snapshot_raw, expect, offline)
    if verdict is not None:
        return verdict
    require_current_plan(plan)
    family_eos_verify = plugin_host.family_layer("eos", "adapter.family_eos_verify")
    family_eos_verify.require_verifiable(plan)
    with plugin_host.converting():
        plugin_host.cisco_layer("plan.aread").engine_verify__verify(
            plan, snapshot_raw, expect, offline=offline, trusthost_key=trusthost_key)
    if not fortinet.compares_secrets(plan):
        return _verify(plan, snapshot_raw, expect, trusthost_key=trusthost_key)
    public = netops_admin.engine._fortios_plan_input(snapshot_raw, plan.get("vdom"))
    verdict = _verify(plan, public, expect, trusthost_key=trusthost_key)
    # the safeguard of this operation may be on the device after its write: only its exact objects stay out
    observed = plugin_host.capability("plan.redaction", "fortios").observed_digest(public, plan.get("safeguard_id"))
    if offline and getattr(public, "secret_digest", None) is None:
        return dict(verdict, secrets="not-compared")
    if observed != plan["secret_digest"]:
        # a changed secret is a change of the rest of the configuration
        return dict(verdict, result="mismatch", rest_matches=False, secrets="changed",
                    differences=[*verdict["differences"], "a secret attribute of the configuration changed or could"
                                 " not be compared"])
    return dict(verdict, secrets="unchanged")


@plugin_host.converting()
def _verify(plan, snapshot_raw: bytes, expect: str = "after", *, trusthost_key=None) -> dict:
    from netops_admin.profiles import LIST_TYPES, RUNTIME_TABLES
    ruckus = plugin_host.ru_layer("plan.verify_ruckus")
    extreme = plugin_host.xt_layer("plan.verify_extreme")
    fortinet = plugin_host.family_layer("fortios", "plan.verify_fortinet")

    plan = netops_admin.engine._read_plan(plan)
    admin_slots = fortinet.admin_slots(plan, trusthost_key)
    checks = plugin_host.planning_steps(plugin_host.cisco_layer("plan.aread").engine_verify___verify(
        plan, snapshot_raw, expect, trusthost_key=trusthost_key))
    if (plan["op"] in ("clear", "save", "failover", "reboot", "execute", *checks.exec_actions)
            or plan["table"] in RUNTIME_TABLES.get(plan["platform"], ())):
        raise Rejected([f"{plan['op']} verification requires a live operational readback"],
                       reason_codes=[ACTION_UNSUPPORTED])
    if expect not in ("before", "after"):
        raise Rejected(["expect must be before or after"], reason_codes=[VALUE_INVALID])
    family_junos_verify = plugin_host.family_layer("junos", "adapter.family_junos_verify")
    verdict = family_junos_verify.verify_batch(plan, snapshot_raw, expect)
    if verdict is not None:
        return verdict
    if "batch_steps" in plan:
        # Each boundary verifies its object and the rest of the snapshot. The last step's rest
        # includes the effects of all preceding steps, as verified after each write.
        step = plan["batch_steps"][0 if expect == "before" else -1]
        verdict = _verify(dict(step, safeguard_id=plan["safeguard_id"]), snapshot_raw, expect)
        return dict(verdict, key=plan["key"], plan_sha256=plan["plan_sha256"],
                    object_matches=verdict["result"] == "match")
    adapter = netops_admin.engine.adapter_for(plan["platform"])
    text = netops_admin.engine.decode_snapshot(snapshot_raw)
    text = checks.batch_text(text)
    operations = plugin_host.family_layer("fortios", "plan.operations_fortinet")
    snapshot = operations.verification_snapshot(
        plan, load=lambda: adapter.load(text, plan["firmware"]),
        load_scoped=lambda vdom: netops_admin.engine.fortios.load(text, plan["firmware"], vdom=vdom))
    checks.set_platform(snapshot)
    if "ports" in plan:
        snapshot.inventory = frozenset(plan["ports"])
    profile = netops_admin.engine.find_profile(plan["platform"], plan["table"], snapshot.firmware)
    fortinet.check_secret_plan(plan, profile)
    platform, table, key = plan["platform"], profile.table, plan["key"]
    extreme.prepare_snapshot(plan, profile, snapshot)
    entries = checks.entries(platform, snapshot, table, key, adapter)
    if entries is None:
        raise SnapshotRejected(["snapshot holds no %s section" % profile.table], SNAPSHOT_INCOMPLETE)
    differences = []
    verdict = extreme.verify_vlan(
        plan, snapshot, profile, entries, expect, snapshot_raw, find_entry=netops_admin.engine._find_entry,
        entry_state=netops_admin.engine._entry_state, difference=netops_admin.engine._difference)
    if verdict is None:
        verdict = fortinet.verify_rename(plan, snapshot, profile, entries, expect, snapshot_raw)
    if verdict is not None:
        return verdict
    entry = netops_admin.engine._find_entry(entries, plan["key"])
    actual = {} if profile.implicit_keys else None
    moved = fortinet.moved_policy(plan, entry)
    if moved is not None:
        actual, changed = moved
        differences.extend(changed)
    elif entry is not None and is_isolated_plan(profile, plan):
        lists = [name for name, attribute in profile.attributes.items() if attribute.type in LIST_TYPES]
        attributes, unsupported = snapshot.entry_state(entry, lists)
        actual = netops_admin.engine.full_state(profile, netops_admin.engine.without_secret_attrs(profile, attributes), opaque="policy_order" in plan)
        differences.extend("object holds configuration outside the profile: %s" % item for item in unsupported)
    elif entry is not None:
        actual, unsupported = netops_admin.engine._entry_state(snapshot, profile, entry)
        actual, unsupported = extreme.without_preserved_l3(plan, profile, snapshot, entry, actual, unsupported)
        differences.extend("object holds configuration outside the profile: %s" % item for item in unsupported)
    actual = extreme.factory_sysname(plan, entry, actual)
    legacy_exos_port = extreme.legacy_port(plan, profile, actual)
    actual = fortinet.port_view(plan, actual)
    wanted = plan["predicted"][expect]
    actual, wanted = checks.effective_states(actual, wanted)
    wanted, changed, warnings = fortinet.policy_identity(plan, entry, actual, wanted, expect)
    differences.extend(changed)
    actual, wanted, changed = ruckus.wlan_states(plan, snapshot, profile, entry, actual, wanted, expect,
                                                 without_security=family_ruckus._ruckus_wlan_without_security)
    differences.extend(changed)
    actual, changed = checks.acl_sequence(profile, actual, wanted, expect)
    differences.extend(changed)
    if (actual is None) != (wanted is None):
        differences.append("object %s, expected %s"
                           % ("absent" if actual is None else "present", "absent" if wanted is None else "present"))
    elif actual is not None:
        for name in sorted(set(actual) | set(wanted)):
            if actual.get(name) != wanted.get(name):
                differences.append(netops_admin.engine._difference(name, wanted, actual))
    order = fortinet.policy_order(plan, snapshot, expect)
    if order is not None:
        differences.extend(order)
    elif (plan["op"] == "create" and (profile.create_position == "last" or fortinet.creates_last(plan, profile))
            and expect == "after"
            and entry is not None and list(entries)[-1] != plan["key"]):
        differences.append("new object is not placed after all existing objects")
    differences.extend(family_junos_verify.differences(plan, profile, snapshot, expect))
    family_eos_verify = plugin_host.family_layer("eos", "adapter.family_eos_verify")
    differences.extend(family_eos_verify.differences(plan, snapshot, expect))
    differences.extend(checks.nat_vfr_differences(snapshot, key, expect))
    object_matches = not differences
    rest_options = _EXTREME_STATE.legacy_rest_options(legacy_exos_port)
    rest_options.update(extreme._lag_scope(profile, plan["predicted"]["before"], plan["predicted"]["after"], wanted))
    rest_options.update(fortinet.rest_options(plan, profile, trusthost_key))
    try:
        rest_digest = checks.nat_rest_digest(snapshot, profile, key)
        if rest_digest is None:
            rest_digest = extreme.edge_rest_digest(plan, snapshot, profile, expect, rest_options)
        if rest_digest is None:
            rest_digest = snapshot.rest_digest(profile.table, plan["key"], plan.get("safeguard_id"), **rest_options)
    except (Rejected, api.Rejected):
        if not rest_options.get("scope"):
            raise
        rest_digest = None
    expected_rest = checks.expected_rest(profile, expect)
    rest_matches = (rest_digest == expected_rest
                    or fortinet.matches_with_empty_group(plan, snapshot, profile, expected_rest, rest_options))
    if not rest_matches:
        differences.append("configuration outside the planned object changed")
    uuid = fortinet.registered_uuid(plan, entry, expect)
    return {
        "result": "match" if not differences else "mismatch",
        "object_matches": object_matches,
        "rest_matches": rest_matches,
        "expect": expect,
        "key": plan["key"],
        "plan_sha256": plan["plan_sha256"],
        "snapshot_sha256": (_digest([rest_digest, plan["key"], actual]) if admin_slots
                            else hashlib.sha256(snapshot_raw).hexdigest()),
        "differences": differences,
        **({"warnings": warnings} if warnings else {}),
        **({"fortios_object_uuid": uuid} if uuid is not None else {}),
    }


def _exos_exact_undo(snapshot, table, key, undo_plan) -> bool:
    return plugin_host.family_layer("exos", "plan.verify_extreme")._exos_exact_undo(
        snapshot, table, key, undo_plan, aaa_rest=EXOS_AAA_REST)
