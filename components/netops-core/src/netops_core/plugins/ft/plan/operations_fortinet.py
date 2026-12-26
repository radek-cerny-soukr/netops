"""The FortiOS and FortiADC steps of the Admin's planned operations: the batch, the clear, the FortiOS runtime action
and the predicted snapshot.

The role calls a step at a fixed point; what a step needs of the role is a parameter or comes from the host of the
call. `fortios` of check_batch is the FortiOS planning adapter of the role."""

from __future__ import annotations

from netops_core.domain import Role
from netops_core.host import current_host, role_callback
from netops_core.plan_state import PLAN_FORMAT

from ..adapter import fortiadc_maintenance
from . import batch, fortiadc_counter_actions, fortiadc_ha_action, prediction

PLATFORMS = ("fortios", "fortiadc")
# The platforms with a profile batch; its steps are predicted, checked and returned by this plugin.
BATCH_PLATFORMS = ("fortios",)
BATCH_ROLLBACK = {"fortios": batch.BATCH_ROLLBACK}
# The fields of one step that the plan of the batch does not keep.
STEP_FIELDS = ("policy_order", "policy_move_sha256", "policy_uuid_generated")


def batch_input(platform, snapshot_raw, *, plan_input):
    """The public form of the snapshot that a batch is planned over."""
    if platform == "fortios":
        snapshot_raw = plan_input(snapshot_raw, None)
    return snapshot_raw


def check_batch_request(platform, request, text, firmware):
    if platform == "fortios":
        batch.fortios_batch_allowed(request, batch_firmware(text, firmware))


def batch_volatile(platform, request, index):
    return batch.batch_volatile(request, index) if platform == "fortios" else []


def complete_batch_step(platform, step, snapshot_raw, volatile):
    if platform == "fortios":
        step.update(batch.batch_step_fields(snapshot_raw, volatile))


def check_batch(platform, plan, *, fortios):
    if platform == "fortios":
        # the one device safeguard script returns every step: all inverses together must fit its limit
        fortios.check_cli_inverse(plan["inverse"])


def batch_firmware(text, firmware):
    return batch.batch_firmware(text, firmware, requests=current_host(Role.ADMIN).request)


def batch_step_restored(step, result):
    return batch.batch_step_restored(step, result)


def snapshot_after(text, plan):
    return prediction.snapshot_after(text, plan, host=current_host(Role.ADMIN))


def build_fortios_runtime_plan(device, request, prepared, *, firmware, model, checksum, admin_version, plan_digest):
    plan = batch.build_fortios_runtime_plan(
        device, request, prepared, plan_format=PLAN_FORMAT, admin_version=admin_version,
        firmware=firmware, model=model, checksum=checksum)
    plan["plan_sha256"] = role_callback(plan_digest)(plan)
    return plan


def clear(device, snapshot_text, request, target, before, *, firmware, model, checksum):
    """The fields of a Fortinet clear plan, or None for another platform."""
    if device.platform not in PLATFORMS:
        return None
    maintenance_after = None
    if device.platform == "fortiadc":
        # execute may still supply a role target. Resolve it with the same validated request
        # so the plugin's HA and counter dispatch always sees its own action classes.
        if request.table in fortiadc_maintenance.TABLES:
            target = fortiadc_maintenance.target(request, device)
            maintenance_after = fortiadc_maintenance.prediction(target, before)
        elif request.table in fortiadc_ha_action.TABLES:
            target = fortiadc_ha_action.target(request, device)
        elif request.table in fortiadc_counter_actions.TABLES:
            target = fortiadc_counter_actions.target(request)
    return batch.build_clear_plan(
        device, snapshot_text, request, target, before, requests=current_host(Role.ADMIN).request,
        firmware=firmware, model=model, checksum=checksum, maintenance_after=maintenance_after)


def clear_tables(platform):
    """The clear tables by platform; a reader of another family needs none."""
    return batch.CLEAR_TABLES if platform is None or platform in PLATFORMS else {}
