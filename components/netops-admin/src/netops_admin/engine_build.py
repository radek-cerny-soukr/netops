"""Build the plan of one profile change."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

import netops_admin
import netops_admin.engine_build_commands
import netops_admin.engine_build_document
import netops_admin.engine_build_input
import netops_admin.engine_build_state
from netops_admin import plugin_host
from netops_admin.engine_values import UNMEASURED_FIELDS, UNMEASURED_KEYS
from netops_core import plan_state

if TYPE_CHECKING:
    from netops_admin.profiles import ProfileOperation


def _fortios_plan_input(raw, vdom):
    return plugin_host.family_layer("fortios", "plan.build_input_fortinet")._fortios_plan_input(
        raw, vdom, fortios_redact=plugin_host.exports("fortios_redact"),
        redaction=plugin_host.capability("plan.redaction", "fortios"))


def unmeasured_fields(platform, table) -> frozenset:
    """The fields of a profile table with a firmware support of their own: a change of one of them was not measured
    live (untested with no tested versions), whatever the measured table (the doctor reports them one by one)."""
    fields = plugin_host.family_layer("fortios", "plan.build_input_fortinet").unmeasured_fields(platform, UNMEASURED_FIELDS)
    return plan_state.unmeasured_fields(platform, table, fields=fields)


def unmeasured_key(platform, table, key) -> bool:
    """A change of this key has a firmware support of its own (UNMEASURED_KEYS; the doctor reports it apart)."""
    return plan_state.unmeasured_key(platform, table, key, keys=UNMEASURED_KEYS)


def build_plan(platform: str, snapshot_raw: bytes, request, *args, **kwargs) -> dict:
    plan, _ = netops_admin.engine.build_plan_with_operation(platform, snapshot_raw, request, *args, **kwargs)
    return plan


@plugin_host.converting()
def build_plan_with_operation(platform: str, snapshot_raw: bytes, request, firmware: str | None = None,
               protected: dict | None = None, enrollment_probe=False, ports=None, undo=False,
               device: str | None = None, undo_plan=None, batch_step=False, manual_policy_uuid=False,
               batch_volatile=(), trusthost_key=None, live_fortiadc_snmp=False, vdom=None, snmp_notify=None,
               exos_sysname=None, exos_model=None, defer_fortios_tagged_check=False) -> tuple[dict, ProfileOperation | None]:
    p = SimpleNamespace(
        platform=platform, snapshot_raw=snapshot_raw, request=request, firmware=firmware, protected=protected,
        enrollment_probe=enrollment_probe, ports=ports, undo=undo, device=device, undo_plan=undo_plan,
        batch_step=batch_step, manual_policy_uuid=manual_policy_uuid, batch_volatile=batch_volatile,
        trusthost_key=trusthost_key, live_fortiadc_snmp=live_fortiadc_snmp, vdom=vdom, snmp_notify=snmp_notify,
        exos_sysname=exos_sysname, exos_model=exos_model, defer_fortios_tagged_check=defer_fortios_tagged_check,
    )
    # only a batch has its finished plan after the first step
    done = netops_admin.engine_build_input.read_input(p)
    if done is not None:
        return done
    netops_admin.engine_build_state.plan_state(p)
    netops_admin.engine_build_commands.render_commands(p)
    return netops_admin.engine_build_document.write_document(p)


def _validate_fortios_undo(profile, plan, snapshot_raw, protected, *, trusthost_key=None):
    from netops_admin.request import profile_undo_request

    plugin_host.family_layer("fortios", "plan.build_input_fortinet")._validate_fortios_undo(
        profile, plan, snapshot_raw, protected, trusthost_key=trusthost_key, profile_undo_request=profile_undo_request)
