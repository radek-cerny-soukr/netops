"""Read and check a stored plan."""

from __future__ import annotations

import netops_admin
from netops_admin import endpoint_neighbors, gate, plugin_host
from netops_admin.engine_values import (
    EXOS_AAA_REST, EXOS_SAVE_MODE, EXOS_SAVE_MODES, PLAN_COUNTS, PLAN_FIELDS, PLAN_OPTIONAL_TEXTS, PLAN_TEXTS,
    PLAN_TEXT_LISTS, SECRET_PLAN_FIELDS, _HEX64,
)
from netops_admin.slots import SECRET_CREATE, SECRET_REMOVE
from netops_admin.errors import Rejected, STATE_UNREADABLE, StateUnreadable, require_current_plan
from netops_core import tested
from netops_core.plan_state import PLAN_FORMAT, SECURITY_MODES


def _texts(value) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _typed(plan) -> bool:
    ADAPTERS = netops_admin.engine._adapters()
    PLAN_OPS = netops_admin.engine._plan_ops()

    return (isinstance(plan["platform"], str) and plan["platform"] in ADAPTERS and plan["op"] in PLAN_OPS
            and all(isinstance(plan[name], str) for name in PLAN_TEXTS)
            and all(plan[name] is None or isinstance(plan[name], str) for name in PLAN_OPTIONAL_TEXTS)
            and all(isinstance(plan[name], int) and not isinstance(plan[name], bool) and plan[name] >= 0
                    for name in PLAN_COUNTS)
            and all(_texts(plan[name]) for name in PLAN_TEXT_LISTS)
            and all(side is None or isinstance(side, dict) for side in plan["predicted"].values()))


def _read_snapshot_input(plan) -> None:
    """Require the current public form for plans that use a configuration snapshot."""
    stored_fortinet = plugin_host.family_layer("fortios", "plan.stored_fortinet")
    stored_ruckus = plugin_host.ru_layer("plan.stored_ruckus")

    marked = "snapshot_input" in plan or "secret_digest" in plan
    if stored_ruckus.read_snapshot_input(plan, marked=marked) or stored_fortinet.read_snapshot_input(plan):
        return
    if marked:
        raise StateUnreadable(["the plan names a snapshot input form this Admin does not read"])


def _optional_plan_fields():
    from netops_admin import family_cisco_stored
    family_eos_stored = plugin_host.family_layer("eos", "adapter.family_eos_stored")
    family_junos_stored = plugin_host.family_layer("junos", "adapter.family_junos_stored")
    stored_extreme = plugin_host.xt_layer("plan.stored_extreme")
    stored_fortinet = plugin_host.family_layer("fortios", "plan.stored_fortinet")
    stored_ruckus = plugin_host.ru_layer("plan.stored_ruckus")

    return {
        "firmware_support", "endpoint_impact", "port_impact", "cycle_state", "state_schema", "batch_steps", "oneshot",
        "snapshot_input", "secret_digest", "host_key_fingerprint", EXOS_AAA_REST, EXOS_SAVE_MODE, SECURITY_MODES,
        plugin_host.family_layer("fortios", "plan.state_fortinet").REST_SCOPE, *SECRET_PLAN_FIELDS,
        *family_cisco_stored.OPTIONAL_FIELDS, *family_eos_stored.OPTIONAL_FIELDS, *family_junos_stored.OPTIONAL_FIELDS,
        *stored_extreme.OPTIONAL_FIELDS, *stored_fortinet.OPTIONAL_FIELDS, *stored_ruckus.OPTIONAL_FIELDS,
    }


@plugin_host.converting()
def _read_plan(plan) -> dict:
    from netops_admin import family_cisco_stored, oneshot
    from netops_admin.config import PIN
    from netops_admin.profiles import RUNTIME_TABLES
    from netops_admin.request import BATCH, MAX_BATCH_STEPS, endpoint_impact_scope
    family_eos_stored = plugin_host.family_layer("eos", "adapter.family_eos_stored")
    family_junos_stored = plugin_host.family_layer("junos", "adapter.family_junos_stored")
    stored_extreme = plugin_host.xt_layer("plan.stored_extreme")
    stored_fortinet = plugin_host.family_layer("fortios", "plan.stored_fortinet")
    stored_ruckus = plugin_host.ru_layer("plan.stored_ruckus")
    IMPACT_PLATFORMS = netops_admin.engine._impact_platforms()
    BATCH_PLATFORMS = netops_admin.engine._batch_platforms()

    if stored_fortinet.is_schema_plan(plan):
        return stored_fortinet.read_schema_plan(plan)
    require_current_plan(plan)
    if (not isinstance(plan, dict)
            or set(plan) - _optional_plan_fields() != PLAN_FIELDS
            or plan.get(EXOS_SAVE_MODE, EXOS_SAVE_MODES[0]) not in EXOS_SAVE_MODES
            or plan.get("format") != PLAN_FORMAT):
        raise Rejected(["plan is not a %s document" % PLAN_FORMAT], reason_codes=[STATE_UNREADABLE])
    predicted = plan["predicted"]
    if not isinstance(predicted, dict) or set(predicted) != {"before", "after"}:
        raise Rejected(["plan has no prediction"], reason_codes=[STATE_UNREADABLE])
    if not _typed(plan) or ("firmware_support" in plan and not tested.valid(plan["firmware_support"])):
        raise Rejected(["plan holds a value of the wrong type"], reason_codes=[STATE_UNREADABLE])
    if "target_model" in plan and not stored_fortinet.valid_target_model(plan):
        raise Rejected(["plan holds an invalid target model"], reason_codes=[STATE_UNREADABLE])
    if SECURITY_MODES in plan and not gate.valid_plan_field(plan[SECURITY_MODES]):
        raise Rejected(["plan holds invalid security modes"], reason_codes=[STATE_UNREADABLE])
    family_cisco_stored.check_notify_binding(plan)
    stored_ruckus.check_fields(plan)
    family_cisco_stored.check_link_state(plan)
    if plan["platform"] in stored_fortinet.PLATFORMS:
        netops_admin.engine._checks(plan["platform"]).check_admin_scope(plan)
    else:
        stored_fortinet._reject_foreign_fortinet_fields(
            plan, rest_scope=plugin_host.family_layer("fortios", "plan.state_fortinet").REST_SCOPE)
    invalid_host_key, invalid_link_before = plugin_host.family_layer("junos", "plan.aread").engine_read__read_plan(plan)
    if invalid_host_key(stored_fortinet.binds_host_key, lambda: (
            not isinstance(plan["host_key_fingerprint"], str) or not PIN.fullmatch(plan["host_key_fingerprint"]))):
        raise Rejected(["plan holds an invalid SSH host key fingerprint"], reason_codes=[STATE_UNREADABLE])
    stored_fortinet.check_measurement_pin(plan)
    stored_extreme.check_bindings(plan, aaa_rest=EXOS_AAA_REST)
    stored_fortinet.check_batch_volatile(plan, texts=_texts)
    family_cisco_stored.check_batch_step(plan)
    stored_fortinet.check_adc_scope(plan, texts=_texts)
    # Each family is asked for every plan: the question also checks the fields that belong to the confirmation.
    family_impact = [stored_extreme.accepts_endpoint_impact(plan), stored_ruckus.accepts_endpoint_impact(plan),
                     stored_fortinet.check_endpoint_impact(plan, texts=_texts)]
    # Accept legacy DHCP group receipts so they can be inspected and undone.
    impact_scopes = (plan["key"], endpoint_impact_scope(plan["table"], plan["key"]))
    if "endpoint_impact" in plan and (
            (plan["platform"] not in IMPACT_PLATFORMS and not any(family_impact))
            or family_cisco_stored.refuses_endpoint_impact(plan)
            or plan["endpoint_impact"] not in impact_scopes):
        raise Rejected(["plan holds an invalid endpoint impact confirmation"], reason_codes=[STATE_UNREADABLE])
    if "port_impact" in plan:
        impact = plan["port_impact"]
        discovery_action = any(family.discovers_neighbors(plan) for family in (
            family_cisco_stored, family_eos_stored, family_junos_stored, stored_extreme))
        fields = family_cisco_stored.port_impact_fields(plan) or stored_extreme.port_impact_fields(plan)
        if (not (fields or discovery_action) or "endpoint_impact" not in plan or not isinstance(impact, dict)
                or set(impact) - {"neighbors", "discovery_tagged"} != fields
                or not all(isinstance(impact[field], str) for field in fields)
                or ("neighbors" in impact and (not discovery_action or not endpoint_neighbors.valid(
                    impact["neighbors"], cdp=family_cisco_stored.reads_cdp(plan))))
                or ("discovery_tagged" in impact and (not family_cisco_stored.reads_cdp(plan)
                    or type(impact["discovery_tagged"]) is not bool
                    or not endpoint_neighbors.approved_switch(plan)))
                or not impact):
            raise Rejected(["plan holds invalid port impact"], reason_codes=[STATE_UNREADABLE])
    if "cycle_action" in plan and not stored_extreme.valid_cycle_action(plan):
        raise Rejected(["plan holds an invalid Switch Engine cycle action"], reason_codes=[STATE_UNREADABLE])
    stored_fortinet.check_vdom_commands(plan)
    family_eos_stored.check_operations(plan)
    family_cisco_stored.check_accounts(plan)
    stored_fortinet.check_wireless_impact(plan)
    family_junos_stored.check_batch_snapshots(plan)
    if "batch_steps" in plan:
        steps = plan["batch_steps"]
        if (plan["platform"] not in BATCH_PLATFORMS or plan["table"] != BATCH or plan["key"] != BATCH or plan["op"] != "update"
                or not isinstance(steps, list) or not 2 <= len(steps) <= MAX_BATCH_STEPS
                or any(not isinstance(step, dict) or "batch_steps" in step for step in steps)):
            raise Rejected(["plan holds an invalid profile batch"], reason_codes=[STATE_UNREADABLE])
        for step in steps:
            _read_plan(step)
            stored_fortinet.check_batch_snapshot(plan, step)
            if (step["format"] != PLAN_FORMAT or step["op"] not in ("create", "update", "delete")
                    or not step["commands"] or not step["inverse"] or step["safeguard_id"] is not None
                    or family_cisco_stored.lacks_batch_mark(plan, step)
                    or any(step[field] != plan[field] for field in ("device", "platform", "firmware"))):
                raise Rejected(["plan holds an invalid profile batch step"], reason_codes=[STATE_UNREADABLE])
        if (plan["commands"] != netops_admin.engine._batch_commands(plan["platform"], steps, "commands")
                or plan["inverse"] != netops_admin.engine._batch_commands(plan["platform"], reversed(steps), "inverse")
                or any(predicted[side] != {str(i): step["predicted"][side] for i, step in enumerate(steps, 1)}
                       for side in predicted)):
            raise Rejected(["plan holds inconsistent profile batch steps"], reason_codes=[STATE_UNREADABLE])
    if plan["table"] in RUNTIME_TABLES.get(plan["platform"], ()):
        stored_fortinet.check_runtime_plan(plan)
    if plan["op"] == "clear" and (plan["table"] not in netops_admin.engine._clear_tables(plan["platform"]).get(plan["platform"], ())
                                  or plan["inverse"] or plan["safeguard_id"] is not None
                                  or any(side is None for side in predicted.values())):
        raise Rejected(["plan holds an invalid clear operation"], reason_codes=[STATE_UNREADABLE])
    family_junos_stored.check_operations(plan)
    stored_fortinet.check_adc_actions(plan)
    family_cisco_stored.check_exec_actions(plan)
    stored_fortinet.check_station_command(plan)
    family_cisco_stored.check_wireless_clear(plan)
    invalid_startup_save, needs_switch_save_check, check_acl_attachment = plugin_host.family_layer(
        "eos", "plan.aread").engine_read__read_plan(plan)
    if invalid_startup_save() or family_cisco_stored.invalid_startup_save(plan):
        raise Rejected(["plan holds an invalid save operation"], reason_codes=[STATE_UNREADABLE])
    family_cisco_stored.check_maintenance(plan)
    stored_extreme.check_save(plan)
    if needs_switch_save_check(family_cisco_stored.SAVE_PLATFORMS) and not stored_extreme.valid_save(plan):
        raise Rejected(["plan holds an invalid Switch Engine save operation"], reason_codes=[STATE_UNREADABLE])
    family_cisco_stored.check_clear_entries(plan)
    state_schemas = {**family_eos_stored.state_schemas(), **stored_extreme.state_schemas(),
                     **family_junos_stored.state_schemas(), **stored_fortinet.state_schemas(plan)}
    if "state_schema" in plan and (type(plan["state_schema"]) not in (int, str)
                                   or state_schemas.get((plan["platform"], plan["table"])) != plan["state_schema"]):
        raise Rejected(["plan holds an unsupported interface state schema"], reason_codes=[STATE_UNREADABLE])
    if "lag_members" in plan and not stored_extreme.valid_lag_members(plan):
        raise Rejected(["plan holds an invalid link aggregation member list"], reason_codes=[STATE_UNREADABLE])
    if invalid_link_before():
        raise Rejected(["plan holds an invalid link state before speed removal"], reason_codes=[STATE_UNREADABLE])
    if "ports" in plan and not stored_extreme.valid_ports(plan):
        raise Rejected(["plan holds an invalid port list"], reason_codes=[STATE_UNREADABLE])
    if "oneshot" in plan:
        action_plan = plan["oneshot"]
        profile = netops_admin.engine.find_profile(plan["platform"], plan["table"], plan["firmware"])
        action = oneshot.kind(profile, plan["platform"])
        expected_action = (oneshot.action_adapter(plan["platform"]).oneshot_plan(
            profile, plan["key"], predicted["before"]) if action and profile.key_pattern.fullmatch(plan["key"])
            and predicted["before"] is not None else None)
        if expected_action:
            expected_action = oneshot.with_neighbor_return(expected_action, plan)
        if (not action or plan["op"] != "update" or plan["inverse"]
                or plan["safeguard_id"] is not None or plan["predicted"]["before"] is None
                or plan["predicted"]["before"] != plan["predicted"]["after"]
                or action_plan != expected_action
                or plan["commands"] != action_plan["steps"][0]["commands"]):
            raise Rejected(["plan holds an invalid one-shot port action"], reason_codes=[STATE_UNREADABLE])
    stored_fortinet.check_rest_scope(plan)
    if "cycle_state" in plan:
        state = plan["cycle_state"]
        fields = stored_fortinet.switch_cycle_fields(plan)
        switch_cycle = fields is not None
        if not switch_cycle:
            fields = {"link", "lldp", "learned_macs"}
        poe_tables = (*family_eos_stored.POE_CYCLE_TABLES, *family_junos_stored.POE_CYCLE_TABLES,
                      *family_cisco_stored.POE_CYCLE_TABLES)
        if (family_cisco_stored.cycles_inline_power(plan) or stored_extreme.cycles_poe(plan)
                or (not stored_extreme.is_family_plan(plan) and plan["table"] in poe_tables)):
            fields.add("poe")
        if (not (any(family.accepts_cycle_state(plan) for family in (
                    family_eos_stored, family_junos_stored, stored_extreme, family_cisco_stored)) or switch_cycle)
                or not isinstance(state, dict) or set(state) != fields
                or not all(isinstance(value, str) for value in state.values())):
            raise Rejected(["plan holds invalid cycle state"], reason_codes=[STATE_UNREADABLE])
    check_acl_attachment()
    family_junos_stored.check_layout(plan)
    family_cisco_stored.check_member_state(plan)
    _read_secret_fields(plan)
    legacy_adc_tls = (stored_fortinet.check_adc_credentials(plan)
                      and plan["plan_sha256"] == netops_admin.engine.plan_digest(plan, legacy_adc_tls=True))
    if plan["plan_sha256"] != netops_admin.engine.plan_digest(plan) and not legacy_adc_tls:
        raise Rejected(["plan content does not match its plan_sha256"], reason_codes=[STATE_UNREADABLE])
    _read_snapshot_input(plan)
    return plan


def _read_secret_fields(plan) -> None:
    from netops_admin import family_cisco_stored
    stored_fortinet = plugin_host.family_layer("fortios", "plan.stored_fortinet")

    present = [name for name in SECRET_PLAN_FIELDS if name in plan]
    if not present:
        return
    kind = plan.get("secret_operation")
    if stored_fortinet.read_secret_fields(plan, present=present, hex64=_HEX64):
        return
    if not family_cisco_stored.has_secret_object(plan):
        raise Rejected(["plan holds an invalid operation of an object with a secret"],
                       reason_codes=[STATE_UNREADABLE])
    refs, tags = plan.get("secret_refs"), plan.get("secret_tags")
    names = family_cisco_stored.secret_names()
    valid = names and plan["inverse"] == [] and plan["safeguard_id"] is None
    if kind == SECRET_CREATE:
        valid = valid and plan["op"] == "create" and set(present) <= {"secret_operation", "secret_refs", "secret_tags"}
        valid = valid and isinstance(refs, dict) and set(refs) == set(names) and all(
            isinstance(value, str) and stored_fortinet.SECRET_REFERENCE.fullmatch(value) for value in refs.values())
        valid = valid and (tags is None or (isinstance(tags, dict) and set(tags) == set(names) and all(
            isinstance(value, str) and _HEX64.fullmatch(value) for value in tags.values())))
        if valid:
            valid = family_cisco_stored.valid_secret_create(plan, refs, tags)
    elif kind == SECRET_REMOVE:
        valid = valid and plan["op"] == "delete"
        valid = (valid and set(present) == {"secret_operation"}
                 and family_cisco_stored.valid_secret_remove(plan))
    else:
        valid = False
    if not valid:
        raise Rejected(["plan holds an invalid operation of an object with a secret"],
                       reason_codes=[STATE_UNREADABLE])


def secret_plan_check(profile, plan) -> None:
    netops_admin.engine._checks().secret_plan_check(profile, plan)
