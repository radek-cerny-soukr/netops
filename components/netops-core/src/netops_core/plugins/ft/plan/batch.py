"""Fortinet batch rules and action plans. Admin binds the final plan digest."""

from netops_core import tested
from netops_core.api import OUTSIDE_PROFILE, Rejected
from netops_core.host import AdminRequests
from netops_core.profile_request import inverse_profile_changes

from . import fortiadc, fortios, fortios_ap, fortios_lease, fortios_scoped_actions
from . import fortiadc_counter_actions as adc_counters
from . import fortiadc_ha_action as adc_ha

BATCH_ROLLBACK = "FortiOS automation stitch with the inverse of every step in reverse order"
FORTIOS_BATCH_TABLES = (*fortios.ADDRESS_TABLES, fortios.POLICY_TABLE)
CLEAR_TABLES = {
    "fortiadc": fortiadc.CLEAR_TABLES | adc_counters.TABLES,
    "fortios": (fortios.SESSION_TABLE, fortios.IPSEC_TUNNEL, fortios_lease.TABLE, fortios_ap.CLIENT,
                *fortios_scoped_actions.CLEAR_TABLES),
}


def undo_arguments(plan):
    """Arguments for the profile undo request, before Admin previews it."""
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    op, changes = inverse_profile_changes(plan["op"], before, after)
    return dict(op=op, key=plan["key"], changes=changes, device=plan["device"], before=before,
                impact=plan.get("endpoint_impact"), change_id="0" * 32, reason="Validate inverse request")


def undo_refusal(exc: Rejected) -> Rejected:
    return Rejected(["undo cannot be planned: " + reason for reason in exc.reasons],
                    reason_codes=exc.reason_codes, reason_details=exc.reason_details)


def validate_fortios_undo(plan, inverse):
    if inverse["predicted"]["after"] != plan["predicted"]["before"]:
        raise Rejected(["undo would not restore the original object state"], reason_codes=[OUTSIDE_PROFILE])


def batch_firmware(text, firmware, *, requests: AdminRequests):
    return firmware or fortios.load(text, None, requests=requests).firmware


def fortios_batch_allowed(request, firmware):
    if fortios.webhook_firmware(firmware):
        # the safeguard of FortiOS 8.0.1 and later is one REST request for one object; it cannot return a batch
        raise Rejected(["a FortiOS profile batch needs the cli-script safeguard; firmware %s keeps the webhook"
                        " safeguard of one object" % firmware], reason_codes=["action_unsupported"])
    if sum(change.table == fortios.POLICY_TABLE for change in request.changes) > 1:
        # the check account cannot see the first policy before it is written, so the second one has no verifiable order
        raise Rejected(["a FortiOS batch holds at most one firewall policy"], reason_codes=["action_unsupported"])
    for index, change in enumerate(request.changes, 1):
        if change.table not in FORTIOS_BATCH_TABLES or change.op not in ("create", "update", "delete"):
            raise Rejected(["batch step %d: a FortiOS batch holds %s changes" % (index, ", ".join(FORTIOS_BATCH_TABLES))],
                           reason_codes=["action_unsupported"])


def batch_volatile(request, index):
    """Ignore device-assigned identities of earlier creates and later deletes."""
    return ([[item.table, item.key] for item in request.changes[:index] if item.op == "create"]
            + [[item.table, item.key] for item in request.changes[index + 1:] if item.op == "delete"])


def batch_step_fields(snapshot_raw, volatile):
    return {"batch_volatile": volatile, "secret_digest": getattr(snapshot_raw, "secret_digest", None)}


def batch_step_restored(step, result):
    """Compare the public verification result, allowing only regenerated policy UUIDs."""
    if "policy_uuid_generated" in step and result["result"] != "match":
        return all(item.startswith(("a FortiOS-assigned firewall policy UUID", "uuid: expected"))
                   for item in result["differences"])
    return result["result"] == "match"


def build_fortios_runtime_plan(device, request, prepared, *, plan_format, admin_version, firmware, model, checksum):
    target, before, after, inverse = prepared
    actions = fortios_scoped_actions
    versions = actions.FIRMWARE.get(request.table)
    support = (tested.support("fortios", firmware, versions, model=model) if versions else
               {"status": tested.UNTESTED, "platform": "fortios", "device_version": firmware,
                "model": model, "tested_versions": [], "message": None})
    rollback = "This FortiOS runtime action has no undo."
    if request.table == actions.QUARANTINE:
        if request.op == "delete":
            rollback = ("Admin undo restores the ban while its original expiry is valid and refuses to restore "
                        "a ban on a protected management address.")
        else:
            rollback = "Admin undo removes the exact ban created by this operation."
    plan = {
        "format": plan_format, "admin_version": admin_version, "platform": "fortios", "firmware": firmware,
        "firmware_support": support,
        "table": request.table, "op": request.op, "key": request.key, "device": device.name,
        "request_id": request.request_id, "request_sha256": request.fingerprint(),
        "reason_characters": len(request.reason), "user_request_characters": len(request.user_request),
        "snapshot_sha256": checksum, "rest_sha256": checksum,
        "prechecks": ["The write and check accounts verified the FortiOS runtime scope and configuration checksum"],
        "commands": [target.write], "inverse": inverse, "predicted": {"before": before, "after": after},
        "ignored_attributes": [], "inverse_identity_changes": [], "safeguard_id": None,
        "rollback_evidence": rollback,
    }
    if request.endpoint_impact is not None:
        plan["endpoint_impact"] = request.endpoint_impact
    return plan


def build_clear_plan(device, snapshot_text, request, target, before, *, requests: AdminRequests,
                     firmware=None, model=None, checksum=None, maintenance_after=None):
    """Return Fortinet fields for the shared clear plan. For reboot and firmware upgrade Admin must pass maintenance_after."""
    if device.platform == "fortios" and request.table == fortios.SESSION_TABLE:
        if request.endpoint_impact != target.key:
            raise Rejected(["session clear requires endpoint_impact naming the request key"],
                           reason_codes=["endpoint_impact_required"])
        if not before["entries"]:
            raise Rejected(["the FortiOS filter matches no active forwarded session"], reason_codes=["clear_no_entry"])
        after = dict(before, entries=[])
        commands = [*target.commands(firmware), fortios.SESSION_CLEAR, fortios.SESSION_FILTER + " clear"]
        snapshot_hash = checksum
        support = tested.support("fortios", firmware, fortios.SESSION_FIRMWARE, model=model,
                                 function="this session clear")
        checks = ["The check account verified the positive filter, forwarded sessions and an empty expectation table",
                  "The write session must verify the same filter and session identifiers immediately before clear"]
        scope = [f"{len(before['entries'])} forwarded session(s) matched by {target.key} will be interrupted"]
        rollback = "Cleared FortiOS sessions cannot be restored by Admin. Clients can open new sessions."
    elif device.platform == "fortios" and request.table == fortios.IPSEC_TUNNEL:
        snapshot = fortios.load(snapshot_text, device.firmware, requests=requests)
        firmware = snapshot.firmware
        after = dict(before, up=True)
        commands = fortios.ipsec_recovery_commands(before)
        snapshot_hash = snapshot.rest_digest(fortios.PHASE2_TABLE, "")
        support = tested.support("fortios", firmware, fortios.IPSEC_FIRMWARE, function="IPsec selector recovery")
        checks = ["the protected management interface and targeted static Phase 2 were checked"]
        scope = ["Phase 2 %s on %s: %s" % (target[0], target[1],
                 "interrupt and restore this selector" if before["up"] else "bring up this selector")]
        rollback = "IPsec selector recovery changes runtime state and has no Admin undo."
    elif isinstance(target, adc_ha.HAAction) or maintenance_after is not None:
        ha = isinstance(target, adc_ha.HAAction)
        firmware = before["local"]["firmware"] if ha else before["firmware"]
        after = adc_ha.prediction(target, before) if ha else maintenance_after
        commands = target.commands
        snapshot_hash = fortiadc.clear_snapshot_digest(snapshot_text)
        measured = fortiadc.CLEAR_FIRMWARE if target.table == "reboot" else ()
        support = (tested.support("fortiadc", firmware, measured, function="this maintenance operation") if measured else
                   {"status": tested.UNTESTED, "platform": "fortiadc", "device_version": firmware,
                    "model": None, "tested_versions": [], "message": None})
        checks = (["Both pinned FortiADC members report synchronized configuration and agree on roles"] if ha else
                  ["FortiADC reported valid licensing, firmware and free system disk space",
                   "Admin read a nonempty backup file and computed its SHA-256",
                   "The operator attested to independent console access and backup recoverability",
                   "Admin checked the receipt's device, backup SHA-256 and timestamp"])
        scope = ([f"Change the forced standby state on {target.key}; enrolled peer {target.peer}"] if ha else
                 [f"Restart device {target.key}"] if target.table == "reboot" else
                 [f"Manual upgrade on {target.key} to {target.image['target-version']}"])
        if target.table == adc_ha.RETURN:
            scope = [f"Remove forced standby on {target.key}; enrolled peer {target.peer}",
                     "FortiADC elects the roles; Admin reports the observed role of each node separately"]
        rollback = ("Run a separately approved ha-return to remove forced standby on that node." if target.table == adc_ha.FAILOVER
                    else "Recovery uses the console and backup identified in the operator receipt." if not ha
                    else "A new HA role operation requires a separate approved preview.")
    elif isinstance(target, adc_counters.CounterAction):
        after = adc_counters.prediction(target, before)
        commands = target.commands(before, firmware)
        if target.table in adc_counters.TLS:
            scope = [f"Reset TLS statistics for virtual server {target.key}"]
        elif firmware in adc_counters.ARP_DELETE_FIRMWARE:
            scope = [f"Delete {len(commands)} approved IPv4 neighbor entries on {target.key}"]
        else:
            scope = [f"Flush IPv4 neighbor entries on {target.key}"]
        snapshot_hash = fortiadc.clear_snapshot_digest(snapshot_text)
        support = tested.support("fortiadc", firmware, fortiadc.CLEAR_FIRMWARE, function="this clear operation")
        checks = ["FortiADC reported an effect that can be checked against the pre-action read"]
        rollback = "Cleared FortiADC counters and ARP entries cannot be restored by Admin."
    elif device.platform == "fortiadc":
        if not before["entries"]:
            raise Rejected(["the selected FortiADC scope has no active entry to clear"], reason_codes=["clear_no_entry"])
        after = dict(before, entries=[])
        scope = ["virtual server %s%s: %d active entries will be cleared" %
                 (target.key, " from " + target.source_ip if target.source_ip else "", len(before["entries"]))]
        commands = target.commands
        snapshot_hash = fortiadc.clear_snapshot_digest(snapshot_text)
        support = tested.support("fortiadc", firmware, fortiadc.CLEAR_FIRMWARE, function="this clear operation")
        checks = ["operational scope verified from an unfiltered FortiADC listing"]
        rollback = "Released WAF blocks and cleared SLB entries cannot be restored by Admin."
    elif (device.platform, request.table) == ("fortios", fortios_ap.CLIENT):
        if not before["entries"]:
            raise Rejected(["the selected wireless client is absent"], reason_codes=["clear_no_entry"])
        snapshot = fortios.load(snapshot_text, device.firmware, requests=requests)
        firmware = snapshot.firmware
        after = {"entries": []}
        commands = [target.write]
        snapshot_hash = fortios_lease.config_digest(snapshot)
        support = tested.support("fortios", firmware, (("FortiGate-80F", "8.0.2 build0251"),),
                                 model=snapshot.model, function="wireless client deauthentication")
        checks = ["The check account identified one active wireless association"]
        scope = [f"Disconnect only wireless client {target.key}"]
        rollback = "A client can reconnect. Admin cannot restore its previous association."
    elif device.platform == "fortios":
        if request.endpoint_impact != target.key:
            raise Rejected(["lease release requires endpoint_impact naming the request key"],
                           reason_codes=["endpoint_impact_required"])
        snapshot = fortios.Snapshot(snapshot_text, requests=requests)
        guarded = fortios.protected_interfaces(snapshot, device.protected)
        before = fortios_lease.state(before, target)
        after, scope = fortios_lease.prediction(target, before, guarded)
        commands = [target.write]
        firmware = snapshot.firmware
        snapshot_hash = fortios_lease.config_digest(snapshot)
        support = tested.support("fortios", firmware, fortios_lease.FIRMWARE, function="this clear operation")
        checks = ["lease read with the check account from the unfiltered lease list of every interface"]
        rollback = "A released DHCP lease cannot be restored by Admin; the client asks for a new lease."
    else:
        raise ValueError("expected a Fortinet clear target")
    fields = {
        "firmware": firmware, "firmware_support": support,
        "key": request.key if device.platform == "fortios" else target.key,
        "snapshot_sha256": snapshot_hash, "rest_sha256": snapshot_hash,
        "prechecks": [*checks, *scope], "commands": commands,
        "predicted": {"before": before, "after": after}, "rollback_evidence": rollback,
    }
    if (device.platform == "fortios" or isinstance(target, (adc_counters.CounterAction, adc_ha.HAAction))
            or maintenance_after is not None):
        fields["endpoint_impact"] = request.endpoint_impact
    return fields
