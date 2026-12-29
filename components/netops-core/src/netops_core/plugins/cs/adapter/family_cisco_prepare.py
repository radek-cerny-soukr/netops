"""What the preparation before a write (execute_prepare) asks about the Cisco adapters (IOS, IOS XE and NX-OS).

The shared step keeps the order, the locks, the journal, the store and the audit; it asks these functions at the place
of each condition. A function whose condition does not apply returns None, the value it was given, or does nothing."""

from __future__ import annotations

from dataclasses import dataclass
import re

from netops_core.api import SNAPSHOT_FIRMWARE_MISMATCH, Rejected
from netops_core.domain import Role
from netops_core.host import current_host

# the plan fields of the family that are bound in plan_sha256 after the prechecks
DIGEST_FIELDS = frozenset(("cisco_link_was_up",))


@dataclass(frozen=True)
class Facts:
    """Which operation of the family a request is; all False for a request of another family."""

    action: bool            # a checkpoint, restore or upgrade
    service_change: bool    # an IOS or IOS XE save or change of a system service
    xe_service: bool        # a change of a system service on IOS XE, also as a step of a batch
    snmp_user: bool
    identity_change: bool   # an account, role, AAA order or key that cisco_accounts manages


def owns(adapter) -> bool:
    from . import exec_ios, exec_nxos

    return adapter in (exec_ios, exec_nxos)


# --- the preflight and the request --------------------------------------------------------------------------------

def _refuse_stale_ios_enrollment(runtime, device, previous):
    from . import exec_ios

    probes = [record for record in previous if record and record.get("kind") == "enrollment"
              and (record.get("safeguard") or {}).get("verified") is True
              and record.get("plan", {}).get("platform") == device.platform]
    if not probes:
        return
    with current_host(Role.ADMIN).access.operation(runtime.access_factory(device)) as access:
        for record in probes:
            try:
                active = exec_ios.enrollment_pending_timer(access, record)
            except (current_host(Role.ADMIN).access.AccessError, Rejected, TimeoutError):
                continue
            if active is not None:
                raise Rejected(["a verified revert timer from an earlier IOS enrollment is still active; "
                                "return the earlier probe before enrolling again"],
                               reason_codes=["enrollment_stale_own_timer"])


def enrolls_ios(adapter, enrolling) -> bool:
    from . import exec_ios

    return enrolling and adapter is exec_ios


def blocking_change(ios_enrolling, blocked):
    """The operation that blocked the device, when an IOS enrollment has to look for its revert timer."""
    return blocked.get("change_id") if ios_enrolling else None


def refuse_running_enrollment(ios_enrolling, runtime, device, running) -> None:
    if ios_enrolling:
        _refuse_stale_ios_enrollment(runtime, device, running)


def capture_target(platform, request):
    from ..plan import cisco_capture_profiles

    if request.table == cisco_capture_profiles.EPC:
        return cisco_capture_profiles.capture_target(platform, request)
    return None


def refresh_target(platform, request):
    from ..plan import cisco_bgp_profiles, cisco_routing

    if request.table == cisco_bgp_profiles.REFRESH and platform in cisco_routing.PLATFORMS:
        return cisco_bgp_profiles.refresh_target(platform, request.key, request.changes)
    return None


def clear_target(platform, request):
    from ..plan import ios
    from . import nxos_clear

    if platform in ios.PLATFORMS:
        return ios.clear_target(request.table, request.key, request.changes)
    if platform == "nxos":
        return nxos_clear.target(request.table, request.key, request.changes)
    return None


def facts(adapter, device, request, *, transaction, batch, saving) -> Facts:
    from ..plan import cisco_port_settings, cisco_snmp_profile, ios
    from . import exec_ios

    service_change = adapter is exec_ios and not transaction and (saving or request.table in ios.ios_services.TABLES)
    return Facts(
        action=not transaction and request.op in current_host(Role.ADMIN).profiles.CISCO_EXEC_ACTIONS,
        service_change=service_change,
        xe_service=device.platform == "iosxe" and bool(
            (service_change and not saving)
            or (batch and any(step.table in ios.ios_services.TABLES for step in request.changes))),
        snmp_user=not (transaction or batch) and device.platform in cisco_port_settings.PLATFORMS
        and request.table == cisco_snmp_profile.USER,
        identity_change=not (transaction or batch)
        and current_host(Role.ADMIN).admin_accounts.supports(device.platform, request.table))


def clears_ios(adapter, clear_target) -> bool:
    from . import exec_ios

    return clear_target is not None and adapter is exec_ios


def refuse_changeset(cisco, changeset) -> None:
    if (cisco.snmp_user or cisco.identity_change) and changeset:
        raise Rejected(["Cisco user and identity management requires an individual operation"],
                       reason_codes=["changeset_step_not_returnable"])


# --- the reads before the plan ------------------------------------------------------------------------------------

def leftover_codes(adapter):
    """The reason codes of a safeguard that an earlier operation left on the device."""
    from . import exec_ios

    return ["rollback_timer_pending"] if adapter is exec_ios else None


def clears_runtime(adapter) -> bool:
    """A clear is checked by the device alone: it writes no configuration, so the preconditions of a timed return do
    not apply."""
    from . import exec_nxos

    return adapter is exec_nxos


def precheck_options(cisco, adapter, device, request, action):
    """The options of the adapter prechecks for a one-shot port action, an IOS XE service change or an SNMP user."""
    from . import exec_ios

    if (adapter is exec_ios and action in current_host(Role.ADMIN).execute.CYCLE_KINDS
            and current_host(Role.ADMIN).oneshot.kind(
                current_host(Role.ADMIN).execute.load_profiles().get((device.platform, request.table)), device.platform)):
        return {"port_action": True}
    if cisco.xe_service:
        return {"allow_unsaved": True}
    if cisco.snmp_user and owns(adapter):
        # the SNMP user inventory is changed without the running-config safeguard, and saved like any other change
        return {"untimed": True}
    return None


def refuse_snapshot(cisco, saving, exc) -> None:
    from . import ios_save

    if cisco.service_change and exc.category != SNAPSHOT_FIRMWARE_MISMATCH:
        code = ios_save.UNREADABLE if saving else "ios_service_read_unreadable"
        raise Rejected(["the IOS running configuration is incomplete or unreadable"], reason_codes=[code]) from None


def read_refusal(cisco, adapter, request, exc, *, transaction, saving, clear_target):
    """The refusal of a failed read before any change; None when the family has no reason of its own."""
    from ..plan import ios, nxos
    from . import exec_ios, exec_nxos, ios_save

    if adapter is exec_nxos and isinstance(exc, current_host(Role.ADMIN).access.AccessError) and (
            saving or request.table in nxos.SERVICE_TABLES):
        return exec_nxos.service_read_error(exc, saving=saving)
    if adapter is exec_ios and not transaction and request.table in ios.DHCP_TABLES and isinstance(
            exc, (current_host(Role.ADMIN).access.AccessError, TimeoutError)):
        return exec_ios.dhcp_read_failure(exc)
    if cisco.service_change and isinstance(exc, current_host(Role.ADMIN).access.AccessError):
        timed_out = re.search(r"timeout|timed out|within", str(exc), re.I)
        code = (ios_save.TIMEOUT if timed_out else ios_save.UNREADABLE) if saving else (
            "ios_service_read_timeout" if timed_out else "ios_service_read_unreadable")
        return Rejected(["the IOS device read failed before any change"], reason_codes=[code])
    if clears_ios(adapter, clear_target) and isinstance(exc, current_host(Role.ADMIN).access.AccessError):
        return exec_ios.clear_access_error(exc, clear_target)
    return None


def clear_system(ios_clear):
    """The system named by the refusal of a clear whose configuration could not be read."""
    return "IOS" if ios_clear else None


# --- the plan -----------------------------------------------------------------------------------------------------

def action_plan(access, device, request, before_text):
    """(plan, predicted configuration or None) of a checkpoint, restore or upgrade."""
    from ..plan import nxos
    from . import cisco_maintenance, cisco_restore, family_cisco_operations

    cisco_prediction = None
    firmware = device.firmware or nxos.firmware_of(before_text)
    recovery = None
    if request.op == cisco_restore.OP:
        selected = cisco_restore.target(device.platform, request)
        before, after, notes, cisco_prediction = cisco_restore.prepare(access, device, selected, before_text, firmware)
        commands = [selected.command]
        if selected.recovery is not None:
            recovery = selected.recovery.command
    else:
        before, after, notes, commands = cisco_maintenance.upgrade_plan(access, device, request, before_text, firmware)
    plan = family_cisco_operations.build_cisco_action_plan(
        device, firmware, request, before, after, notes, commands,
        cisco_restore.configuration_digest(device.platform, firmware, before_text), recovery=recovery)
    return plan, cisco_prediction or None


def plans_target(clear_target) -> bool:
    """A packet capture or a BGP refresh, which have their own prechecks."""
    from ..plan import cisco_bgp_profiles, cisco_capture_profiles

    return isinstance(clear_target, (cisco_capture_profiles.CaptureTarget, cisco_bgp_profiles.RefreshTarget))


def target_plan(access, device, request, clear_target, before_text, clear_firmware):
    from ..plan import cisco_capture_profiles

    if isinstance(clear_target, cisco_capture_profiles.CaptureTarget):
        observed = cisco_capture_profiles.capture_prechecks(access, device, clear_target, before_text)
        return current_host(Role.ADMIN).engine.build_clear_plan(device, before_text, request, clear_target, observed)
    observed = _cisco_bgp_prechecks(access, device, clear_target, request, before_text)
    return current_host(Role.ADMIN).engine.build_clear_plan(
        device, before_text, request, clear_target, observed, firmware=clear_firmware)


def _cisco_bgp_prechecks(access, device, target, request, text):
    from ..plan import cisco_bgp_profiles, cisco_routing
    from . import exec_ios, exec_nxos

    platform = device.platform
    snapshot = current_host(Role.ADMIN).engine.adapter_for(platform).load(text, device.firmware)
    protected = device.protected or {}
    interface = cisco_bgp_profiles.refresh_before(platform, snapshot, target, request.endpoint_impact, protected)
    cisco_routing.protected_interfaces(
        snapshot, protected, {interface}, current_host(Role.ADMIN).engine.adapter_for(platform).short_name)
    if platform == "nxos":
        exec_nxos.routing_management(access, snapshot)
    else:
        exec_ios.routing_management(access, device, snapshot, {interface})
    observed = cisco_bgp_profiles.refresh_read(access, target)
    if observed["state"] != "established" or not observed["refresh-capable"] or not observed["queues-empty"]:
        raise cisco_routing.refuse("the BGP session must be established, idle and support route refresh")
    return observed


def clear_plan(access, device, request, clear_target, before_text):
    """The plan of an IOS or IOS XE clear."""
    from . import exec_ios

    observed = exec_ios.clear_prechecks(access, device, clear_target, before_text)
    return current_host(Role.ADMIN).engine.build_clear_plan(device, before_text, request, clear_target, observed)


def read_save_diff(adapter, access, device, before_text):
    """The difference that a save writes."""
    from . import exec_ios, exec_nxos, ios_save

    if adapter is exec_ios:
        return ios_save.read(access, device.firmware, before_text)
    return exec_nxos.read_save_diff(access)


def snmp_user_plan(access, device, request, before_text, tag_key):
    from ..plan import cisco_snmp_profile

    return cisco_snmp_profile.user_plan(device.platform, before_text, device, access, request, tag_key)


def identity_plan(runtime, access, device, request, before_text, undo_plan):
    return current_host(Role.ADMIN).admin_accounts.plan_change(
        runtime, access, device, request, before_text, undo=undo_plan is not None)


def undoes_account(undo_plan) -> bool:
    """An undo that has to find the account of the original operation."""
    from ..plan import cisco_accounts

    if not undo_plan:
        return False
    table = undo_plan["table"]
    return (table == cisco_accounts.USER
            or current_host(Role.ADMIN).admin_accounts.family_cisco_prepare__undoes_account(table))


def require_same_account(runtime, original, undo_plan, before_text) -> None:
    if (not original or (original.get("cisco_after") or {}).get("target")
            != current_host(Role.ADMIN).admin_accounts.target_tag(runtime, undo_plan, before_text)):
        raise Rejected(["the original Cisco account identity changed"], reason_codes=["undo_identity_mismatch"])


def note_batch(cisco, plan) -> None:
    if cisco.xe_service:
        plan["prechecks"].append("The IOS XE service batch changes running configuration only")


def snmp_notify(access, device, request):
    """The notify view that IOS XE generated for an SNMP group; None for any other table."""
    from ..plan import cisco_snmp_vacm

    vacm = cisco_snmp_vacm
    if (device.platform, request.table) == ("iosxe", vacm.GROUP):
        rows = vacm.groups(vacm.read(access, "show snmp group", check=False))
        return vacm.generated_notify(rows, request.key)
    return None


# --- the checks after the plan ------------------------------------------------------------------------------------

def require_switch_margin(adapter, device) -> None:
    """The revert timer of NX-OS outlasts the bounce of a port that leads to a switch."""
    from . import exec_nxos

    if adapter is exec_nxos and exec_nxos.timer_seconds(device) < exec_nxos.switch_bounce_budget(device):
        raise Rejected([exec_nxos.SWITCH_MARGIN_REASON], reason_codes=[exec_nxos.SWITCH_MARGIN_CODE])


def preview_reason(platform, table):
    """The reason code of an apply without the approved preview; None for the common one."""
    from ..plan import cisco_snmp_profile

    if cisco_snmp_profile.vacm.manages(platform, table):
        return "snmp_vacm_preview_required"
    return None
