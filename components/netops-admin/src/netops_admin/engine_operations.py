"""Batches, saves, clears and the other planned operations."""

from __future__ import annotations

import netops_admin
from netops_admin import plugin_host
from netops_admin.engine_values import EXOS_SAVE_MODE
from netops_admin.errors import Rejected
from netops_core import tested
from netops_core.plan_state import PLAN_FORMAT


def fabric_engine_plan(device, request, enrolled, configs, writer, checker, *, original=None):
    return plugin_host.family_layer("exos", "plan.operations_extreme").fabric_engine_plan(
        device, request, enrolled, configs, writer, checker, original=original,
        fabric_engine_admin=plugin_host.xt_layer("plan.fabric_engine_admin"))


@plugin_host.converting()
def build_batch(platform, snapshot_raw, request, firmware=None, protected=None, *, device=None, check=None,
                undo_plan=None, manual_policy_uuid=False):
    """Plan ordered profile changes against each preceding predicted configuration."""
    batch = plugin_host.planning_steps(plugin_host.cisco_layer("plan.aread").engine_operations__build_batch(
        platform, snapshot_raw, request, firmware, protected, device=device, check=check,
        undo_plan=undo_plan, manual_policy_uuid=manual_policy_uuid))
    from netops_admin.request import BATCH
    fortinet = plugin_host.family_layer("fortios", "plan.operations_fortinet")
    junos = plugin_host.family_layer("junos", "adapter.family_junos_operations")
    eos_plan = plugin_host.family_layer("eos", "plan.aplan")
    junos_plan = plugin_host.family_layer("junos", "plan.aplan")
    BATCH_PLATFORMS = netops_admin.engine._batch_platforms()
    BATCH_ROLLBACK = netops_admin.engine._batch_rollback()

    if platform not in BATCH_PLATFORMS:
        raise Rejected([netops_admin.engine.BATCH_UNSUPPORTED], reason_codes=["action_unsupported"])
    adapter = netops_admin.engine.adapter_for(platform)
    snapshot_raw = fortinet.batch_input(platform, snapshot_raw, plan_input=netops_admin.engine._fortios_plan_input)
    text = netops_admin.engine.decode_snapshot(snapshot_raw)
    fortinet.check_batch_request(platform, request, text, firmware)
    text = batch.batch_text(text)
    start = text
    junos.check_batch_undo(platform, undo_plan, snapshot_raw, verify=netops_admin.engine.verify)
    steps = []
    originals = list(reversed(undo_plan["batch_steps"])) if undo_plan else []
    seen_objects = set()
    for index, change in enumerate(request.changes):
        junos.check_batch_change(change)
        batch.check_change(change)
        profile = netops_admin.engine.find_profile(platform, change.table, _batch_firmware(platform, adapter, text, firmware))
        if eos_plan.engine_operations__build_batch(platform, fortinet.BATCH_PLATFORMS, batch.one_step):
            # one object, one step: a second step would be planned against a prediction the device does not confirm
            if (change.table, change.key) in seen_objects:
                raise Rejected(["batch step %d repeats %s %s" % (index + 1, change.table, change.key)],
                               reason_codes=["action_unsupported"])
            seen_objects.add((change.table, change.key))
        if profile.action is not None:
            raise Rejected(["profile batches require reversible configuration changes"],
                           reason_codes=["action_only_table"])
        batch.check_scope(change)
        original = originals[index] if originals else None
        volatile = fortinet.batch_volatile(platform, request, index)
        step = netops_admin.engine.build_plan(platform, text.encode("utf-8"), change, firmware, protected,
                          undo=original is not None, undo_plan=original, device=device, batch_step=True,
                          batch_volatile=volatile, manual_policy_uuid=manual_policy_uuid)
        fortinet.complete_batch_step(platform, step, snapshot_raw, volatile)
        if not step["commands"] or not step["inverse"]:
            raise Rejected(["batch step %d does not change the configuration" % (index + 1)],
                           reason_codes=["action_unsupported"])
        if original is not None and not _batch_step_restored(platform, original, text, "after"):
            raise Rejected(["the configuration differs from the state the undo was planned against"],
                           reason_codes=["plan_changed"])
        if check:
            check(step, text, steps)
        batch.mark_step(step)
        step["plan_sha256"] = netops_admin.engine.plan_digest(step)
        text = _snapshot_after(platform, adapter, text, step)
        text = batch.batch_text(text)
        if original is not None and not _batch_step_restored(platform, original, text, "before"):
            raise Rejected(["the predicted undo does not restore the original configuration"],
                           reason_codes=["plan_changed"])
        steps.append(step)
    first = steps[0]
    support = next((step["firmware_support"] for step in steps if not tested.is_tested(step["firmware_support"])),
                   first["firmware_support"])
    plan = dict(first, table=BATCH, key=BATCH, op="update", firmware_support=support,
                request_sha256=request.fingerprint(), batch_steps=steps, ignored_attributes=[],
                inverse_identity_changes=[],
                rollback_evidence={**BATCH_ROLLBACK, **fortinet.BATCH_ROLLBACK}[platform],
                prechecks=junos_plan.engine_operations__build_batch(
                    platform, ["Each step is checked again on the device before it writes"]),
                predicted={side: {str(i): step["predicted"][side] for i, step in enumerate(steps, 1)}
                           for side in ("before", "after")},
                commands=_batch_commands(platform, steps, "commands"),
                inverse=_batch_commands(platform, reversed(steps), "inverse"))
    # the batch holds no field of its first step that is specific to one object (EOS interface state schema, ...)
    for field in ("target_model", "endpoint_impact", "port_impact", "state_schema", "ports", "cycle_action", "member_digests",
                  "service_outage", "cycle_state", "acl_attachment_links", "link_before", "lag_members",
                  *junos.STEP_FIELDS, *fortinet.STEP_FIELDS, *batch.step_fields, EXOS_SAVE_MODE):
        plan.pop(field, None)
    fortinet.check_batch(platform, plan, fortios=netops_admin.engine.fortios)
    junos.batch_snapshots(platform, plan, start, text, firmware, undo_plan)
    plan["plan_sha256"] = netops_admin.engine.plan_digest(plan)
    return plan, text


def _batch_firmware(platform, adapter, text, firmware):
    fortinet = plugin_host.family_layer("fortios", "plan.operations_fortinet")
    if platform in fortinet.BATCH_PLATFORMS:
        return fortinet.batch_firmware(text, firmware)
    return firmware or adapter.firmware_of(text)


def _snapshot_after(platform, adapter, text, step):
    fortinet = plugin_host.family_layer("fortios", "plan.operations_fortinet")
    if platform in fortinet.BATCH_PLATFORMS:
        return fortinet.snapshot_after(text, step)
    return adapter.snapshot_after(text, step)


def _batch_commands(platform, steps, field):
    plan = plugin_host.family_layer("junos", "plan.aplan")
    commands = plan.engine_operations__batch_commands(platform, steps, field)
    if commands is not None:
        return commands
    return [line for step in steps for line in step[field]]


def _batch_step_restored(platform, step, text, side):
    # Batch predictions preserve the secrets from the initial read, so this check compares the public state.
    result = netops_admin.engine._verify(step, text.encode("utf-8"), side)
    fortinet = plugin_host.family_layer("fortios", "plan.operations_fortinet")
    if platform in fortinet.BATCH_PLATFORMS:
        return fortinet.batch_step_restored(step, result)
    plan = plugin_host.family_layer("junos", "plan.aplan")
    return plan.engine_operations__batch_step_restored(platform, result)


@plugin_host.converting()
def build_save_plan(device, snapshot_text, request, before):
    platform = device.platform
    family = plugin_host.cisco_layer("plan.aread").engine_operations__build_save_plan(
        device, snapshot_text, request, before)
    if family is None:
        family = plugin_host.family_layer("eos", "adapter.family_eos_operations")
    else:
        family = plugin_host.planning_steps(family)
    save = family.save_module(platform)
    snapshot = netops_admin.engine.adapter_for(platform).load(snapshot_text, device.firmware)
    profile = netops_admin.engine.find_profile(platform, save.TABLE, snapshot.firmware)
    support = netops_admin.engine.firmware_support(profile, snapshot.firmware)
    snapshot_hash = family.save_digest(platform, snapshot_text, before)
    checks = ["Approve the plan_sha256 for the entire running/startup diff" if before["diff"]
              else "Running and startup configuration are identical"]
    plan = {
        "format": PLAN_FORMAT, "admin_version": netops_admin.__version__, "platform": platform, "firmware": snapshot.firmware,
        "firmware_support": support, "table": save.TABLE, "op": "save", "key": save.TABLE,
        "device": device.name, "request_id": request.request_id, "request_sha256": request.fingerprint(),
        "reason_characters": len(request.reason), "user_request_characters": len(request.user_request),
        "snapshot_sha256": snapshot_hash, "rest_sha256": snapshot_hash,
        "prechecks": checks, "commands": [save.COMMAND], "inverse": [],
        "predicted": {"before": before, "after": family.saved(platform, before)},
        "ignored_attributes": [], "inverse_identity_changes": [], "rollback_evidence": save.NO_UNDO,
        "safeguard_id": None,
    }
    plan["plan_sha256"] = netops_admin.engine.plan_digest(plan)
    return plan


def build_fortios_runtime_plan(device, request, prepared, *, firmware, model, checksum):
    return plugin_host.family_layer("fortios", "plan.operations_fortinet").build_fortios_runtime_plan(
        device, request, prepared, firmware=firmware, model=model, checksum=checksum,
        admin_version=netops_admin.__version__, plan_digest=netops_admin.engine.plan_digest)


@plugin_host.converting()
def build_clear_plan(device, snapshot_text, request, target, before, *, firmware=None, model=None,
                     checksum=None) -> dict:
    clear = plugin_host.planning_steps(plugin_host.cisco_layer("plan.aread").engine_operations__build_clear_plan(
        device, snapshot_text, request, target, before, firmware=firmware, model=model, checksum=checksum))

    eos = plugin_host.family_layer("eos", "adapter.family_eos_operations")
    junos = plugin_host.family_layer("junos", "adapter.family_junos_operations")
    fields = plugin_host.family_layer("fortios", "plan.operations_fortinet").clear(
        device, snapshot_text, request, target, before, firmware=firmware, model=model, checksum=checksum)
    if fields is None:
        extreme = plugin_host.family_layer("exos", "plan.operations_extreme")
        decision = clear.decide()
        for family in (junos, eos):
            decision = decision or family.clear(device, snapshot_text, request, target, before, firmware)
        after, scope, commands, firmware, support, snapshot_hash, checks, rollback = decision or extreme.clear(
            device, snapshot_text, request, target, before, adapters=netops_admin.engine._adapters())
        fields = dict(firmware=firmware, firmware_support=support, key=target.key,
                      snapshot_sha256=snapshot_hash, rest_sha256=snapshot_hash,
                      prechecks=[*checks, *scope], commands=commands,
                      predicted={"before": before, "after": after}, rollback_evidence=rollback)
    plan = {
        "format": PLAN_FORMAT, "admin_version": netops_admin.__version__, "platform": device.platform,
        "table": request.table, "op": request.op, "device": device.name,
        "request_id": request.request_id, "request_sha256": request.fingerprint(),
        "reason_characters": len(request.reason), "user_request_characters": len(request.user_request),
        "inverse": [], "ignored_attributes": [], "inverse_identity_changes": [], "safeguard_id": None, **fields,
    }
    clear.refresh_impact(plan)
    junos.complete_clear(device, request, target, plan)
    clear.clear_impact(plan)
    plan["plan_sha256"] = netops_admin.engine.plan_digest(plan)
    return plan


def _clear_tables(platform=None):
    # The execution export requests all tables. A reader needs only the current family.
    eos = plugin_host.family_layer("eos", "adapter.family_eos_operations")
    junos = plugin_host.family_layer("junos", "adapter.family_junos_operations")
    extreme = plugin_host.family_layer("exos", "plan.operations_extreme")

    return {**extreme.clear_tables(adapters=netops_admin.engine._adapters()),
            **plugin_host.family_layer("fortios", "plan.operations_fortinet").clear_tables(platform),
            **junos.clear_tables(), **eos.clear_tables(),
            **plugin_host.cisco_layer("plan.aread").engine_operations___clear_tables(platform)}
