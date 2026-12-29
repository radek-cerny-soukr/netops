"""Cisco contributions to the Admin plan reader and state checks.

Bind the arguments common to a plan here. The caller runs each check at its
original position among the other families, including short-circuit checks.
"""

from __future__ import annotations

from functools import partial
import re
from types import SimpleNamespace

from netops_core.domain import Role
from netops_core.host import current_host


# The batch catalogue is read during startup, before loading either planner.
_IOS_PLATFORMS = ("ios", "iosxe")


def engine___adapters():
    from . import ios, nxos

    return {"ios": ios, "iosxe": ios}, {"nxos": nxos}


def engine___impact_platforms():
    from . import ios

    return ios.PLATFORMS, "nxos"


def engine___batch_platforms():
    return "nxos", _IOS_PLATFORMS


def engine___batch_rollback():
    from . import ios

    return ({"nxos": "timed NX-OS configuration return"},
            {platform: "IOS archive and timed configuration return" for platform in ios.PLATFORMS})


def engine___plan_ops():
    return current_host(Role.ADMIN).profiles.CISCO_EXEC_ACTIONS


def engine_operations__build_batch(platform, snapshot_raw, request, firmware=None, protected=None, *, device=None,
                                   check=None, undo_plan=None, manual_policy_uuid=False):
    from ..adapter import family_cisco_operations as operations

    return SimpleNamespace(
        batch_text=lambda text: operations.batch_text(platform, text, firmware),
        check_change=lambda change: operations.check_batch_change(platform, change),
        one_step=operations.BATCH_ONE_STEP,
        check_scope=lambda change: operations.check_batch_scope(platform, change, protected),
        mark_step=lambda step: operations.mark_batch_step(platform, step),
        step_fields=operations.STEP_FIELDS,
    )


def engine_operations__build_save_plan(device, snapshot_text, request, before):
    from ..adapter import family_cisco_operations as operations

    return operations if device.platform in operations.PLATFORMS else None


def engine_operations__build_clear_plan(device, snapshot_text, request, target, before, *, firmware=None, model=None,
                                        checksum=None):
    from ..adapter import family_cisco_operations as operations

    return SimpleNamespace(
        decide=partial(operations.clear, device, snapshot_text, request, target, before, firmware),
        refresh_impact=partial(operations.refresh_impact, device, request),
        clear_impact=partial(operations.clear_impact, device, request, target),
    )


def engine_operations___clear_tables(platform=None):
    from ..adapter import family_cisco_operations as operations

    return operations.clear_tables()


def engine_read___optional_plan_fields():
    from ..adapter import family_cisco_stored as stored

    return stored.OPTIONAL_FIELDS


def engine_read___read_plan(plan):
    from ..adapter import family_cisco_stored as stored

    return SimpleNamespace(
        check_notify_binding=partial(stored.check_notify_binding, plan),
        check_link_state=partial(stored.check_link_state, plan),
        check_batch_step=partial(stored.check_batch_step, plan),
        refuses_endpoint_impact=partial(stored.refuses_endpoint_impact, plan),
        discovers_neighbors=partial(stored.discovers_neighbors, plan),
        port_impact_fields=partial(stored.port_impact_fields, plan),
        reads_cdp=partial(stored.reads_cdp, plan),
        check_accounts=partial(stored.check_accounts, plan),
        lacks_batch_mark=partial(stored.lacks_batch_mark, plan),
        check_exec_actions=partial(stored.check_exec_actions, plan),
        check_wireless_clear=partial(stored.check_wireless_clear, plan),
        invalid_startup_save=partial(stored.invalid_startup_save, plan),
        check_maintenance=partial(stored.check_maintenance, plan),
        save_platforms=stored.SAVE_PLATFORMS,
        check_clear_entries=partial(stored.check_clear_entries, plan),
        poe_cycle_tables=stored.POE_CYCLE_TABLES,
        cycles_inline_power=partial(stored.cycles_inline_power, plan),
        accepts_cycle_state=partial(stored.accepts_cycle_state, plan),
        check_member_state=partial(stored.check_member_state, plan),
    )


def engine_read___read_secret_fields(plan):
    from ..adapter import family_cisco_stored as stored

    return SimpleNamespace(
        has_secret_object=partial(stored.has_secret_object, plan),
        secret_names=stored.secret_names,
        valid_create=partial(stored.valid_secret_create, plan),
        valid_remove=partial(stored.valid_secret_remove, plan),
    )


def engine_state__normalize(profile, attributes: dict):
    from ..adapter import family_cisco_state as state

    return partial(state.read_only_state, profile)


def engine_state__check_view(plan, state):
    from ..adapter import family_cisco_state

    return family_cisco_state.check_view(plan, state)


def engine_state__canonical_changes(profile, changes, defaults=frozenset(), *, undo=False):
    from ..adapter import family_cisco_state as state

    return (partial(state.restores_idle_timeout, profile, undo=undo),
            partial(state.is_view_mode, profile), partial(state.view_oids, undo=undo))


def engine_values__BATCH_UNSUPPORTED():
    from ..adapter import family_cisco_state as state

    return state.BATCH_NXOS, state.BATCH_IOS


def engine_verify__verify(plan, snapshot_raw: bytes, expect: str = "after", *, offline: bool = False, trusthost_key=None):
    from ..adapter import family_cisco_verify as verify

    verify.require_verifiable(plan)


def engine_verify___verify(plan, snapshot_raw: bytes, expect: str = "after", *, trusthost_key=None):
    from ..adapter import family_cisco_verify as verify

    def entries(platform, snapshot, table, key, adapter):
        from . import cisco_routing

        if cisco_routing.registered(platform, table):
            entries = cisco_routing.entries(platform, snapshot, table, key, adapter.Entry)
        elif verify.owns_entries(platform, table):
            entries = verify.entries(platform, snapshot, table, key, adapter.Entry)
        else:
            entries = snapshot.entries(table)
        return entries

    return SimpleNamespace(
        exec_actions=engine___plan_ops(),
        batch_text=partial(verify.batch_text, plan),
        set_platform=partial(verify.set_platform, plan),
        entries=entries,
        effective_states=partial(verify.effective_states, plan),
        acl_sequence=partial(verify.acl_sequence, plan),
        nat_vfr_differences=partial(verify.nat_vfr_differences, plan),
        nat_rest_digest=partial(verify.nat_rest_digest, plan),
        expected_rest=partial(verify.expected_rest, plan),
    )


SAFE_TEXT = re.compile(r"^[\x20-\x7e]{0,200}$")


def _text(value) -> bool:
    return isinstance(value, str) and SAFE_TEXT.fullmatch(value) is not None


def state___cisco_inventory_valid(document):
    return (isinstance(document, dict) and set(document) == {"names", "configured", "enrolled_accounts"}
            and isinstance(document["enrolled_accounts"], str)
            and re.fullmatch(r"[a-f0-9]{64}", document["enrolled_accounts"]) is not None
            and all(isinstance(document[field], list) and all(_text(name) for name in document[field])
                    and document[field] == sorted(set(document[field])) for field in ("names", "configured")))


def state___baseline_valid(document):
    return "cisco_inventory" not in document or state___cisco_inventory_valid(document["cisco_inventory"])


def state___cisco_transition_valid(document, *, before):
    fingerprint = "configured" if before else "target"
    if not isinstance(document, dict) or set(document) != {"accounts", "names", fingerprint}:
        return False
    names = document["names"]
    configured = document["configured"] if before else []
    digests = (document["accounts"],) if before else (document["accounts"], document["target"])
    return (all(isinstance(group, list) and all(_text(name) for name in group)
                and group == sorted(set(group)) for group in (names, configured))
            and all(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) for value in digests))


def state___operation_valid(document, name: str) -> bool:
    return (("cisco_before" not in document or state___cisco_transition_valid(document["cisco_before"], before=True))
            and ("cisco_after" not in document or state___cisco_transition_valid(document["cisco_after"], before=False)))


def state__Store_save_baseline(self, device: str, fingerprint: str, trust=None, *, pending=None, cisco_inventory=None):
    def add_inventory(document):
        if cisco_inventory is not None:
            document["cisco_inventory"] = cisco_inventory

    return add_inventory
