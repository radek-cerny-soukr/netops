"""Fortinet steps of the plan verification: schema plans, secrets, policy identity and order, and the rest digest."""

from __future__ import annotations

from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.plan_state import tracks_policy_uuid

from . import digest, fortios, fortios_tab_admin, fortios_tables, normalize, schema_runtime, secrets
from .verify import _fortios_rest_scope, _rename_verify


def verify_schema(plan, snapshot_raw, expect, offline) -> dict | None:
    """The result of a schema transaction plan, None for any other plan."""
    if schema_runtime.is_plan(plan):
        return schema_runtime.verify(plan, snapshot_raw, expect, offline=offline, host=current_host(Role.ADMIN))
    return None


def compares_secrets(plan) -> bool:
    """The plan records the digest of the FortiOS secrets, compared besides the public text."""
    return isinstance(plan, dict) and plan.get("platform") == "fortios" and "snapshot_input" in plan


def admin_slots(plan, trusthost_key) -> bool:
    """Whether the plan changes administrator trusthosts, whose comparison needs the local fingerprint key."""
    slots = plan["platform"] == "fortios" and plan["table"] == fortios_tab_admin.TABLE
    if slots and trusthost_key is None:
        raise fortios_tab_admin.refuse("trusthost verification requires the local fingerprint key and live readback")
    return slots


def check_secret_plan(plan, profile) -> None:
    if plan["platform"] == "fortios" and secrets.has_secret_attrs(profile.table):
        # Stored plans can come from outside build_plan. Check both predictions before comparison.
        secrets.secret_plan_check(profile, plan)


def verify_rename(plan, snapshot, profile, entries, expect, snapshot_raw) -> dict | None:
    """The result of a firewall address rename, None for any other plan."""
    if plan["platform"] == "fortios" and fortios.rename_plan(plan):
        return _rename_verify(plan, snapshot, profile, entries, expect, snapshot_raw)
    return None


def moved_policy(plan, entry) -> tuple | None:
    """(observed state, differences) of a moved firewall policy, None for any other plan or an absent policy."""
    if entry is None or "policy_move_sha256" not in plan:
        return None
    host = current_host(Role.ADMIN)
    actual = host.engine.observed_state(plan, fortios._shown_attributes(entry, requests=host.request))
    if fortios.policy_move_digest(entry) != plan["policy_move_sha256"]:
        return actual, ["the moved firewall policy configuration changed"]
    return actual, []


def port_view(plan, actual):
    if plan["platform"] == "fortios" and plan["table"] == fortios.SWITCH_PORT:
        return current_host(Role.ADMIN).engine.check_view(plan, actual)
    return actual


def policy_identity(plan, entry, actual, wanted, expect) -> tuple:
    """(expected state, differences, warnings) after the UUID of a firewall policy, which joins the observed state."""
    differences, warnings = [], []
    if tracks_policy_uuid(plan) and entry is not None and actual is not None:
        value = entry.value("uuid")
        if fortios.valid_policy_uuid(value):
            actual["uuid"] = value.lower()
    original_uuid = plan.get("policy_uuid_generated")
    if original_uuid is not None and wanted is not None:
        new_uuid = (actual or {}).get("uuid")
        if new_uuid is None or (plan["op"] == "create" and new_uuid == original_uuid):
            differences.append("a FortiOS-assigned firewall policy UUID could not be verified")
        elif new_uuid != original_uuid:
            wanted = {**wanted, "uuid": new_uuid}
            warnings.append({"code": "uuid_changed", "original_uuid": original_uuid, "new_uuid": new_uuid})
    if ("policy_order" in plan and plan["op"] == "delete" and expect == "before"
            and not tracks_policy_uuid(plan)):
        differences.append("the original firewall policy UUID was not recorded")
    return wanted, differences, warnings


def policy_order(plan, snapshot, expect) -> list | None:
    """The differences of the firewall policy order, None for a plan that records no order."""
    if "policy_order" not in plan:
        return None
    if snapshot.policy_order() != plan["policy_order"][expect]:
        return ["the firewall policy order differs from the planned order"]
    return []


def creates_last(plan, profile) -> bool:
    """A new firewall policy belongs after all existing ones."""
    return plan["platform"] == "fortios" and profile.table == fortios.POLICY_TABLE


def rest_options(plan, profile, trusthost_key) -> dict:
    """The options of the rest digest that the plan needs."""
    options = {}
    if plan["platform"] == "fortios" and plan.get("state_schema") == fortios.SWITCH_PORT_STATE_SCHEMA:
        options["switch_port_g18"] = True
    if plan["platform"] == "fortios" and plan.get(digest.REST_SCOPE) == fortios.ONESHOT_REST_SCOPE:
        options["oneshot_scope"] = True
    if plan["platform"] == "fortios" and fortios_tables.hooks(profile.table) is not None:
        options.update(_fortios_rest_scope(profile, plan["predicted"]["before"], plan["predicted"]["after"]))
    if "policy_order" in plan:
        options["omit_empty_policy"] = True
    if "batch_volatile" in plan:
        options["batch"] = True
        options["ignore_uuid"] = frozenset(tuple(item) for item in plan["batch_volatile"])
    if admin_slots(plan, trusthost_key):
        options["tag_key"] = trusthost_key
    return options


def matches_with_empty_group(plan, snapshot, profile, expected_rest, options) -> bool:
    if plan["platform"] == "fortios" and "policy_order" not in plan:
        # Previously journaled plans could include an empty addrgrp section in the digest.
        return snapshot.rest_digest(profile.table, plan["key"], plan.get("safeguard_id"),
                                    include_empty_group=True, **options) == expected_rest
    return False


def registered_uuid(plan, entry, expect) -> str | None:
    """The UUID of a created object that the journal keeps."""
    if (expect == "after" and entry is not None and plan["platform"] == "fortios"
            and normalize.tracks_registered_fortios_uuid(plan, profiles=current_host(Role.ADMIN).profiles)):
        return fortios.object_uuid(entry.value("uuid"))
    return None
