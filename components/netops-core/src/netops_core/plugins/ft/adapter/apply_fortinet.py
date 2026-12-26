"""Fortinet part of the Admin apply, its dispatch and the preview (A/execute_apply, A/execute_preview).

The role keeps the order of the steps, the locks, the journal, the preview tickets and the audit. It asks these
functions at the place of each former branch. ``on_fortios`` and ``on_fortiadc`` say which of the two profile adapters
the role selected; ``execution`` is the role's binding of that adapter. The errors raised here leave as the role's own.
"""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan import (
    fortiadc_counter_actions as adc_counters, fortiadc_ha_action as adc_ha, fortiadc_healthcheck,
    fortiadc_plan, fortios,
    fortios_ap, fortios_scoped_actions, fortios_tab_admin, fortios_tab_webfilter, fortios_tab_wifi, fortios_write_scope,
)
from . import (
    actions, fortiadc_admin_session_scope as adc_scope_adapter, fortiadc_maintenance as adc_maintenance, fortios_cfg_save,
    meta,
)
from .actions import fortiadc_counters_clear, fortios_clear
from .prepare_fortinet import change_count, is_transaction

__all__ = [
    "ACTION_KIND", "CLEAR_HELP", "RUNTIME_KIND", "SCOPE_COVERAGE", "SCOPE_PREVIEW", "audit_scope",
    "audited_attributes", "change_count", "clear_takes_impact", "execute_action", "fortiadc_counters_clear",
    "fortios_clear", "is_runtime_action", "is_transaction", "journal_fields", "preview_leases", "preview_warnings",
    "reads_scope", "recovery_kind", "redeems_cycle", "refuse_execute", "require_write_scope", "run_action",
    "scope_gap", "scope_tag", "scope_ticket", "shows_impact", "slot_changes", "transaction_counts", "wireless_client",
    "wireless_details",
]

ACTION_KIND = meta.ADC_ACTION_KIND
RUNTIME_KIND = fortios_scoped_actions.QUARANTINE_KIND
SCOPE_PREVIEW = meta.ADC_ENC_PREVIEW
SCOPE_COVERAGE = meta.ADC_ENC_COVERAGE
# the part of the family in the refusal of an unknown clear
CLEAR_HELP = (" FortiADC waf-block-ip, slb-session and slb-persistence, and FortiOS sessions, ipsec-tunnel and"
              " dhcp-lease (one IPv4 address)")


# --- opt-in and action --------------------------------------------------------------------------------------------

def require_write_scope(device, request) -> None:
    fortios_write_scope.require_request(getattr(device, "vdom", None), request)


def wireless_client(platform, request) -> bool:
    """True for a valid clear of a FortiOS wireless client."""
    if platform == "fortios" and request.table == fortios_ap.CLIENT:
        actions.wireless_client_action(request)
        return True
    return False


def execute_action(device, request) -> None:
    """action execute: a FortiADC HA or maintenance table with a valid target."""
    if device.platform != "fortiadc" or request.table not in adc_ha.TABLES | adc_maintenance.TABLES:
        raise Rejected(["execute is available for FortiADC maintenance and HA operations"],
                       reason_codes=["action_unsupported"])
    if request.table in adc_ha.TABLES:
        actions.fortiadc_execute_ha(request, device)
    else:
        adc_maintenance.target(request, device)


def clear_takes_impact(platform) -> bool:
    """A clear of the platform may name its endpoint_impact."""
    return platform == "fortios"


# --- the preview and the apply before the plan --------------------------------------------------------------------

def refuse_execute(request, *, changeset) -> None:
    if request.op == "execute" and request.table == adc_maintenance.FIRMWARE:
        raise Rejected(["FortiADC firmware upgrade is a manual operation; use its live preview"],
                       reason_codes=["action_unsupported"])
    if changeset and request.op == "execute":
        raise Rejected(["FortiADC execute operations require standalone approval"], reason_codes=["action_unsupported"])


def redeems_cycle(on_fortios, action) -> bool:
    """A FortiSwitch PoE cycle takes the ticket of its own preview."""
    return on_fortios and action == "poe-cycle"


def audit_scope(on_fortiadc):
    """The place for the encrypted fields of the FortiADC audit read, None for another adapter."""
    return {} if on_fortiadc else None


def wireless_details(on_fortios, request):
    """The place for the details that the prechecks of an access point profile read for the preview."""
    return {} if on_fortios and request.table == fortios_tab_wifi.WTP_PROFILE else None


# --- the encrypted scope of a FortiADC preview --------------------------------------------------------------------

def reads_scope(adc_scope) -> bool:
    """The audit read of the plan found encrypted fields."""
    return bool(adc_scope)


def scope_tag(tag_key, adc_scope):
    return adc_scope_adapter.encrypted_tag(tag_key, adc_scope)


def scope_ticket(subject, sha256, tag, issued_at):
    return {
        "subject": subject, "sha256": sha256, "encrypted_tag": tag,
        "issued_at": issued_at,
    }


def scope_gap(preview_scope, subject, sha256, adc_scope, *, seconds, now, tag_key):
    """What the coverage of the audit misses against the previewed scope, None when the scope is the same.

    now and tag_key are the role's budget_now and secret_tag_key; each is read only when it decides."""
    if (preview_scope is None or preview_scope["subject"] != subject
            or preview_scope["sha256"] != sha256
            or not 0 <= now() - preview_scope["issued_at"] <= seconds):
        return "preview-unavailable"
    elif not current_host(Role.ADMIN).execute.PLAN_SHA256.fullmatch(preview_scope["encrypted_tag"]):
        return "preview-unavailable"
    elif preview_scope["encrypted_tag"] != adc_scope_adapter.encrypted_tag(
            tag_key(), adc_scope):
        return "preview-changed"
    return None


# --- the journal record and the audit of the apply ----------------------------------------------------------------

def is_runtime_action(platform, table) -> bool:
    return table in (fortios_scoped_actions.TABLES if platform == "fortios" else ())


def recovery_kind(plan):
    return fortios.IPSEC_RECOVERY_KIND if plan["table"] == fortios.IPSEC_TUNNEL else None


def journal_fields(on_fortiadc, text, plan) -> dict:
    """The pools that use a changed FortiADC health check, as they are before the change."""
    if on_fortiadc and plan["table"] == fortiadc_healthcheck.HEALTH:
        snapshot = fortiadc_plan.load(text, plan["firmware"])
        return {"fortiadc_health_check_pools_before": sorted(fortiadc_healthcheck.pools_using(snapshot, plan["key"]))}
    return {}


def audited_attributes(plan, attribute_changes):
    """The attributes of the change without its position in the policy order and the source of a copy."""
    if "policy_order" in plan:
        attribute_changes, _position = fortios.policy_position(plan["op"], attribute_changes)
    if plan["platform"] == "fortios" and plan["table"] == fortios.PHASE2_TABLE:
        attribute_changes = {name: value for name, value in attribute_changes.items() if name != "copy-from"}
    return attribute_changes


def transaction_counts(request) -> dict:
    return {"operation_count": len(request.operations),
            "attribute_count": sum(len(x["changes"]) for x in request.operations)}


def slot_changes(attribute_changes):
    return fortios_tab_admin.slot_changes(attribute_changes)


def run_action(execution, runtime, access, device, record, request, undo_plan, adc_action, *, scoped):
    """The whole run of a FortiOS runtime action (scoped) or of a FortiADC HA or maintenance action."""
    if scoped:
        return execution.run_scoped(runtime, access, device, record, request, undo_plan)
    return execution.run_device_action(runtime, access, record, **adc_action)


# --- the answer of the preview ------------------------------------------------------------------------------------

def preview_leases(on_fortios, execution, access, plan):
    """The current leases of a DHCP address range, read for the preview only (never bound into the plan)."""
    return execution.preview_leases(access, plan) if on_fortios else None


def preview_warnings(plan, text) -> list:
    warnings = fortios_cfg_save.warnings(plan, text)
    if plan["platform"] == "fortios" and plan["table"] == fortios_tab_webfilter.ENTRIES and plan["op"] == "create":
        snapshot = fortios.load(text, plan["firmware"], vdom=plan.get("vdom"),
                                requests=current_host(Role.ADMIN).request)
        warnings += fortios_tab_webfilter.preview_warnings(snapshot, plan["key"], plan["predicted"]["after"])
    return warnings


def shows_impact(plan) -> bool:
    return (plan["table"] in (fortios_tab_wifi.WTP, fortios_tab_wifi.WTP_PROFILE)
            or (plan["platform"] == "fortiadc"
                and plan["table"] in adc_counters.TABLES | adc_ha.TABLES | adc_maintenance.TABLES))
