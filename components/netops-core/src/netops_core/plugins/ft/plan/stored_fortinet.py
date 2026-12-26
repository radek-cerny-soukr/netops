"""The Fortinet fields and operations of a stored Admin plan.

The Admin plan reader asks these functions in its own order, between the checks of the other families. The checks of
one field are in secrets.py; here they are bound to the platforms of the family.
"""
from __future__ import annotations

from netops_core.api import Rejected, STATE_UNREADABLE
from netops_core.domain import Role
from netops_core.host import current_host

from ..adapter import fortiadc_maintenance as maintenance
from . import fortios_scoped_actions, fortios_secrets, fortios_write_scope, schema_runtime
from . import secrets as checks

PLATFORMS = ("fortios", "fortiadc")
# the fields that only a plan of the family may hold
OPTIONAL_FIELDS = frozenset((
    "target_model", "service_outage", "fortiadc_ha_role", "fortiadc_audit_rest_sha256", "fortiadc_snmp",
    "policy_order", "policy_move_sha256", "policy_uuid_generated", "batch_volatile", "accounts_fp", "trust_before",
    "trust_after", "lab_measurement_pin", "wireless_impact", "vdom", "api_checksum", "api_return_checksum",
))
# the form of a vault reference, common to the plans of every family with a vault secret
SECRET_REFERENCE = fortios_secrets.REFERENCE


is_schema_plan = schema_runtime.is_plan


def read_schema_plan(plan) -> dict:
    return schema_runtime.read_plan(plan, host=current_host(Role.ADMIN))


def valid_target_model(plan) -> bool:
    return not (
            plan["platform"] != "fortios" or "batch_steps" in plan
            or not isinstance(plan["target_model"], str) or not plan["target_model"])


def _reject_foreign_fortinet_fields(plan, *, rest_scope):
    """Reject Fortinet-only operations and fields in a plan of another family."""
    if "vdom" in plan:
        raise fortios_write_scope.refuse("the plan has an invalid FortiOS VDOM scope")
    if {"accounts_fp", "trust_before", "trust_after"} & plan.keys():
        raise Rejected(["plan holds unexpected administrator and trusthost fingerprints"],
                       reason_codes=[STATE_UNREADABLE])
    if {"api_checksum", "api_return_checksum"} & plan.keys():
        raise Rejected(["plan holds invalid API administrator checksums"], reason_codes=[STATE_UNREADABLE])
    if "lab_measurement_pin" in plan:
        raise Rejected(["plan holds an invalid lab measurement SSH host key fingerprint"],
                       reason_codes=[STATE_UNREADABLE])
    if "batch_volatile" in plan:
        raise Rejected(["plan holds invalid objects of a FortiOS batch whose identity the rest ignores"],
                       reason_codes=[STATE_UNREADABLE])
    if "service_outage" in plan:
        raise Rejected(["plan holds an invalid service outage"], reason_codes=[STATE_UNREADABLE])
    if "fortiadc_audit_rest_sha256" in plan:
        raise Rejected(["plan holds an invalid FortiADC configuration scope digest"], reason_codes=[STATE_UNREADABLE])
    if "fortiadc_ha_role" in plan:
        raise Rejected(["plan holds an invalid FortiADC HA role"], reason_codes=[STATE_UNREADABLE])
    if "policy_order" in plan:
        raise Rejected(["plan holds an invalid firewall policy order"], reason_codes=[STATE_UNREADABLE])
    if plan["op"] == "move" or "policy_move_sha256" in plan:
        raise Rejected(["plan holds an invalid move operation"], reason_codes=[STATE_UNREADABLE])
    if "policy_uuid_generated" in plan:
        raise Rejected(["plan holds an invalid original UUID for firewall policy recreation"],
                       reason_codes=[STATE_UNREADABLE])
    if "wireless_impact" in plan:
        raise Rejected(["plan holds invalid FortiAP profile impact"], reason_codes=[STATE_UNREADABLE])
    if plan["op"] == "execute":
        raise Rejected(["plan holds an invalid FortiADC execute operation"], reason_codes=[STATE_UNREADABLE])
    if rest_scope in plan:
        raise Rejected(["plan holds an invalid rest scope"], reason_codes=[STATE_UNREADABLE])
    if "fortiadc_snmp" in plan:
        raise Rejected(["plan holds invalid FortiADC SNMPv3 credential references"], reason_codes=[STATE_UNREADABLE])


def binds_host_key(plan) -> bool:
    return plan["platform"] in PLATFORMS and checks.is_admin_plan(plan)


def check_measurement_pin(plan) -> None:
    if plan["platform"] in PLATFORMS:
        checks.check_measurement_pin(plan)


def check_batch_volatile(plan, *, texts) -> None:
    if plan["platform"] in PLATFORMS:
        checks.check_batch_volatile(plan, texts=texts)


def check_adc_scope(plan, *, texts) -> None:
    if plan["platform"] in PLATFORMS:
        checks.check_adc_scope(plan, texts=texts)


def check_endpoint_impact(plan, *, texts) -> bool:
    fortinet_impact = plan["platform"] in PLATFORMS and checks.check_endpoint_impact(
        plan, texts=texts, maintenance_tables=maintenance.TABLES)
    return fortinet_impact


def check_vdom_commands(plan) -> None:
    if plan["platform"] in PLATFORMS:
        checks.check_vdom_commands(plan)


def check_wireless_impact(plan) -> None:
    if plan["platform"] in PLATFORMS:
        checks.check_wireless_impact(plan)


def check_batch_snapshot(plan, step) -> None:
    if plan["platform"] in PLATFORMS:
        checks.check_batch_snapshot(plan, step)


def check_runtime_plan(plan) -> None:
    fortios_scoped_actions.check_plan(plan)


def check_adc_actions(plan) -> None:
    if plan["platform"] in PLATFORMS:
        checks.check_adc_actions(plan, maintenance_commands={
            maintenance.REBOOT: [maintenance.REBOOT_COMMAND], maintenance.FIRMWARE: []})


def check_station_command(plan) -> None:
    if plan["platform"] in PLATFORMS:
        checks.check_station_command(plan)


def state_schemas(plan) -> dict:
    return checks.SWITCH_SCHEMA if plan["platform"] in PLATFORMS else {}


def check_rest_scope(plan) -> None:
    if plan["platform"] in PLATFORMS:
        checks.check_rest_scope(plan)


def switch_cycle_fields(plan) -> set[str] | None:
    return checks.switch_cycle_fields(plan) if plan["platform"] in PLATFORMS else None


def check_adc_credentials(plan) -> bool:
    """Whether a plan of the family may carry the legacy TLS digest."""
    return plan["platform"] in PLATFORMS and checks.check_adc_credentials(plan)


def read_snapshot_input(plan) -> bool:
    """Check the snapshot form of a plan of the family; False for a plan of another family."""
    if plan["platform"] not in PLATFORMS:
        return False
    checks._read_snapshot_input(plan, errors=current_host(Role.ADMIN).errors)
    return True


def read_secret_fields(plan, *, present, hex64) -> bool:
    """Check the secret operation of a FortiOS plan; False for a plan of another platform."""
    if plan.get("platform") != "fortios":
        return False
    checks._read_secret_fields(plan, present=present, hex64=hex64)
    return True
