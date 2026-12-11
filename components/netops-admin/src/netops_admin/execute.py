from __future__ import annotations

import datetime
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, replace
import hashlib
import json
import re
import secrets
import time

from netops_core import fabric_engine, firmware_warnings, tested
from netops_core.session import SessionError
from netops_core.target_lock import target_lock, TargetBusy, TargetLockError


from netops_admin import fortiadc_counter_actions as adc_counters
from netops_admin import fortiadc_ha_action as adc_ha, fortiadc_maintenance as adc_maintenance
from netops_admin import (
    cisco_bgp_profiles, cisco_capture_profiles, cisco_maintenance, cisco_restore, cisco_routing, cisco_tracking_profiles, iosxe_wlc_profiles,
)
from netops_admin import endpoint_neighbors
from netops_admin import (
    audit, audit_gate, engine, enrollment, eos_l2, eos_save, eos_services,
    exec_eos, exec_exos, exec_exos_acl, exec_fortiadc, exec_fortios, exec_ios, exos_save, exos_services,
    exec_junos, exec_junos_srx, exec_nxos, exec_ruckus, exec_schema_fortios, fortiadc, fortiadc_certificate_import,
    fortios, ios, ios_save, junos_aaa, junos_clear, junos_maintenance, prediction, schema_runtime,
)
from netops_admin import exos_aaa, exos_secrets
from netops_admin import admin_accounts, eos_clear, eos_identity, eos_maintenance, eos_snmp_user, fortios_ap, fortios_lease, fortios_ntp, fortios_redact, fortios_scoped_actions, fortios_tab_admin, fortios_tab_webfilter, fortios_tab_wifi, fortios_tables, nxos_clear, oneshot, port_guard, secret_object
from netops_admin import fortios_write_scope, gate, public_output
from netops_admin import exec_fabric_engine, fabric_engine_accounts, fabric_engine_enrollment
from netops_admin import fabric_engine_execution, fabric_engine_save
from netops_admin.slots import RESULT_REMOVED, SECRET_CREATE, SECRET_KINDS, SECRET_REMOVE
from netops_admin import cisco_accounts
from netops_admin.schema_request import Transaction
from netops_admin.blocking import (BLOCKING_REASONS, BLOCKING_RESULTS, MCP_UNBLOCK_RESULTS, MCP_UNBLOCK_SIDE, blocks,
                                   unblock_digest)
from netops_admin import fortiadc_admin_session_scope, fortiadc_healthcheck, fortiadc_plan, fortiadc_snmp, fortios_secrets
from netops_admin.access import (
    AccessError, AuditSessionLost, SSHConnectionRefused, fortiadc_audit_rejected, fresh_ssh_readback, observed_model,
    operation,
)
from netops_admin.config import SAFEGUARD_MAX_SECONDS, lab_device_enabled
from netops_admin.errors import (SNAPSHOT_FIRMWARE_MISMATCH, SNAPSHOT_INCOMPLETE, BudgetExhausted, DeviceBusy, Rejected,
                                 SnapshotRejected, StateUnreadable, shown)
from netops_admin.profiles import RUNTIME_TABLES, find_profile, firmware_support, load_profiles
from netops_admin.request import BATCH, Request, ProfileBatch, inverse_profile_changes, parse_request, profile_undo_request
from netops_admin.state import Store

EXPIRY_GRACE_SECONDS = 20
EXPIRY_POLL_SECONDS = 10
EXPIRY_WAIT_SLACK_SECONDS = 60
EXPIRY_WAIT_LIMIT_SECONDS = SAFEGUARD_MAX_SECONDS + EXPIRY_GRACE_SECONDS + EXPIRY_WAIT_SLACK_SECONDS
READ_FLOOR_SECONDS = 1.0
# IOL-L2 XE enrollment took 219.3 s with a 180 s timer. Allow a full minute for completion and polling,
# including a five-second window for the last SSH read.
IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS = 60
# IOSv 15.9(3)M12 can return the probe before Admin has time for both the snapshot and final timer read.
IOS_ENROLLMENT_RESERVE_BY_FIRMWARE = {"15.9(3)M12": 90}
IOS_ENROLLMENT_FINAL_READ_SECONDS = 5
# The device ends the enrollment timer on its own clock, which may run slower than nominal (an IOSvL2 node on a loaded
# GNS3 VM ran 7.5-9 % slow, its timer starting after the installation). Admin therefore follows the state the device
# reports (show archive config rollback timer) for up to one more full timer past the nominal end (with the reserve
# that is about twice the timer plus a minute from the request); a timer still pending then stays a failure.
IOS_ENROLLMENT_TIMER_WAITS = 2
IOS_ENROLLMENT_FORCED = "revert_timer_forced"
UNDELIVERED = ("pending", "failed", "sending")
ADAPTERS = {"fortios": exec_fortios, "exos": exec_exos, "eos": exec_eos, "ios": exec_ios, "iosxe": exec_ios, "fortiadc": exec_fortiadc, "nxos": exec_nxos,
            "junos": exec_junos, "ruckus": exec_ruckus}
FIRE_AT_FORMAT = "%Y-%m-%d %H:%M:%S"
HOUR = 3600
ANY_STATE = object()


class BatchUndoIdentity(dict):
    """The expected state of the undo of a profile batch: each step of the original batch whose created object is
    bound to the UUID both accounts read back (engine.tracks_registered_fortios_uuid), by its index, mapped to the
    UUID its step result journaled (None when the journal holds none). The rest is checked step by step (ANY_STATE)."""
DAY = 86400
REUSED_REQUEST = "request_id was already used for a different request"
UNDO_DONE = ("undo of this change has already been performed; "
             "after a reverted change remove the object with regular administration")
PLAN_SHA256 = re.compile(r"^[0-9a-f]{64}$")
PLAN_CHANGED = ("the fresh plan differs from the previewed plan (another device or firmware, or the object"
                " changed since the preview); run a new preview and approve its plan_sha256")
NO_UNDO = "a PoE cycle returns the configuration to its state before the operation; it has no undo"
NO_UNDO_BOUNCE = "a port bounce returns the configuration to its state before the operation; it has no undo"
# operations that end on the configuration before them (the EOS port bounce too)
CYCLE_KINDS = ("poe-cycle", "port-bounce")
FORTIOS_SYSLOG = "log syslogd setting"  # fortios_tab_services.SYSLOG, registered when the registry loads
CLEAR_KIND = "exos-clear"
CLEAR_KINDS = {"exos": CLEAR_KIND, "fortiadc": "fortiadc-clear", "junos": junos_clear.KIND, "nxos": nxos_clear.KIND,
               "eos": eos_clear.KIND, "fortios": fortios_lease.KIND, **dict.fromkeys(ios.PLATFORMS, "ios-clear")}
CLEAR_RETURN = "irreversible"
ADC_ACTION_KIND = "fortiadc-action"
BGP_REFRESH_SENT = "BGP refresh request sent"
SAVE_KINDS = {"eos": eos_save.KIND, "exos": exos_save.KIND, "nxos": engine.nxos.SAVE_KIND,
              **dict.fromkeys(ios.PLATFORMS, ios_save.KIND)}
# secret-remove is here only for undo_not_applicable; its execution and recover are secret_object's
JUNOS_FAILOVER_KIND = "junos-cluster-failover"
EOS_INDIVIDUAL_KINDS = {**eos_maintenance.KINDS, eos_snmp_user.TABLE: eos_snmp_user.KIND}
IRREVERSIBLE_KINDS = (*CLEAR_KINDS.values(), ADC_ACTION_KIND, fortios.IPSEC_RECOVERY_KIND, *SAVE_KINDS.values(),
                      SECRET_REMOVE, JUNOS_FAILOVER_KIND, cisco_restore.TABLE, junos_maintenance.KIND)
UNBLOCK_CHANGED = ("the block, its operation or the state read on the device differs from the approved"
                   " admin_unblock_preview; run a new preview and approve its unblock_sha256")
MAX_UNBLOCK_REASON = 500
# A preview ticket authorizes its hash once, within this time and while the device's journal is unchanged.
PREVIEW_TICKET_SECONDS = 600
ADC_ENC_PREVIEW = "fortiadc-enc"
ADC_ENC_COVERAGE = "fortiadc.configuration-scope.enc/"
PREVIEW_NOT_ISSUED = ("the hash is not the one of the last %s this server issued for the device, or"
                      " that preview was already presented, is older than %d seconds, or an operation or block of the"
                      " device changed since; run a new preview, show it to the person and use its hash")


def _generation(runtime, device_name: str) -> str:
    """The journal state of a device an issued preview is bound to: its operations with their status and result,
    and its block. Any operation, result or block (also one that ends where it began) makes another value."""
    operations = sorted([record["change_id"], record.get("status"), record.get("result")]
                        for record in runtime.store.records()
                        if record.get("device") == device_name or device_name in record.get("pair_devices", ()))
    document = {"operations": operations, "block": runtime.store.blocked(device_name)}
    data = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def _issue_preview(runtime, device_name: str, kind: str, subject: str, sha256: str) -> None:
    runtime.store.issue_preview(device_name, kind, {"subject": subject, "sha256": sha256,
                                                    "generation": _generation(runtime, device_name),
                                                    "issued_at": runtime.store.budget_now()})


def _redeem_preview(runtime, device_name: str, kind: str, subject: str, sha256: str, code: str, *, minimum_age=0) -> float:
    """Take the latest matching preview unless its reconnect delay has not elapsed."""
    now = runtime.store.budget_now()
    early = False

    def keep_early(ticket):
        nonlocal early
        early = (ticket["subject"] == subject and ticket["sha256"] == sha256
                 and 0 <= now - ticket["issued_at"] < minimum_age
                 and ticket["generation"] == _generation(runtime, device_name))
        return early

    if minimum_age:
        ticket = runtime.store.take_preview(device_name, kind, keep=keep_early)
        if early:
            raise Rejected(["Retry this approved preview at least %d seconds after preview to space SSH logins"
                            % minimum_age], reason_codes=[code])
    else:
        ticket = runtime.store.take_preview(device_name, kind)
    if (ticket is None or ticket["subject"] != subject or ticket["sha256"] != sha256
            or not minimum_age <= now - ticket["issued_at"] <= PREVIEW_TICKET_SECONDS
            or ticket["generation"] != _generation(runtime, device_name)):
        preview_name = "PoE cycle preview" if kind == "poe-cycle" else f"admin_{kind}_preview"
        raise Rejected([PREVIEW_NOT_ISSUED % (preview_name, PREVIEW_TICKET_SECONDS)], reason_codes=[code],
                       reason_details=[{"code": code, "expected": sha256}])
    return ticket["issued_at"]


class Runtime:
    def __init__(self, config, access_factory, notifier=None, sleep=time.sleep, monotonic=time.monotonic, *, require_export=True,
                 simulate_unmeasured_profiles=False, simulate_trust_check_login_failure=False):
        if type(require_export) is not bool:
            raise ValueError("require_export must be a boolean")
        if type(simulate_unmeasured_profiles) is not bool:
            raise ValueError("simulate_unmeasured_profiles must be a boolean")
        if type(simulate_trust_check_login_failure) is not bool:
            raise ValueError("simulate_trust_check_login_failure must be a boolean")
        self.require_export = require_export
        # Only tests against simulated devices set this; the CLI and the MCP server never pass it.
        self.simulate_unmeasured_profiles = simulate_unmeasured_profiles
        # Acceptance test hook: the new login of the check account after a trusthost write fails without
        # contacting the device, so the timed return of the safeguard is proved; the login before the change and the
        # verification after the return are not affected. Like the switch above it is set only by a Python harness;
        # the CLI and the MCP server never pass it.
        self.simulate_trust_check_login_failure = simulate_trust_check_login_failure
        self.config = config
        self.submitted_request_id = None
        self.access_factory = access_factory
        self.notifier = notifier
        self.sleep = sleep
        self.monotonic = monotonic
        self.store = Store(config.state_dir)
        self.audit = audit.AuditLog(config.audit_file)
        # every FortiOS access of this runtime tags secrets with the key of its state
        self.access_factory = _keyed(access_factory, self.store)


def _keyed(factory, store):
    """The key is opened for a FortiOS and a Ruckus access only (Ruckus: the HMAC tag of the SNMPv2 communities, E23):
    a lost or damaged key stops those operations with state_unreadable and leaves the other adapters alone."""
    if factory is None:
        return None

    def opened(device):
        access = factory(device)
        if hasattr(type(access), "secret_tag_key") and getattr(device, "platform", None) in ("fortios", "ruckus"):
            access.secret_tag_key = store.secret_tag_key()
        return access
    return opened


@contextmanager
def _target_lock(device):
    try:
        with target_lock(device.host_key_fingerprint):
            yield
    except (TargetBusy, TargetLockError) as error:
        raise Rejected([str(error)]) from None


def _adapter(platform: str, schema=False, table=None):
    if platform == "exos" and table == engine.exos_acl.POLICY:
        return exec_exos_acl
    if platform in ("ios", "iosxe") and table == "vlan":
        from netops_admin import exec_ios_vlan
        return exec_ios_vlan
    if platform not in ADAPTERS:
        raise Rejected(["platform %s has no plan and apply adapter" % shown(platform)])
    return exec_schema_fortios if schema and platform == "fortios" else ADAPTERS[platform]


def _snapshot(access, adapter, table):
    text = access.snapshot()
    if adapter is exec_ruckus:
        return adapter.with_table(access, text, table)
    if adapter is exec_fortiadc and table in (fortiadc.CERT_TABLE, fortiadc.CERT_GROUP, fortiadc.CERT_MEMBER):
        return adapter.with_certificates(access, text, table)
    if adapter is exec_fortiadc:
        return adapter.with_profiles(access, text, table)
    return text


def _spec(record, *, compensation=False):
    adapter = _adapter(record["plan"]["platform"], schema_runtime.is_plan(record["plan"]), record["plan"]["table"])
    if adapter is exec_ruckus and record["plan"]["table"] == engine.ruckus.ruckus_users.TABLE:
        operation = record["plan"]["op"]
        create = (operation == "create" and not compensation) or (operation == "delete" and compensation)
        return adapter.prompt_spec(record["hostname"], user_context="created" if create else "loaded",
                                   user_key=record["plan"]["key"] if create else None,
                                   user_tag=record["plan"].get("ruckus_user_password_tag"))
    if adapter is exec_ruckus and record["plan"]["table"] == engine.ruckus.management.TRAP_TABLE:
        return adapter.prompt_spec(record["hostname"], trap_tag=record["plan"].get("ruckus_community_tag"))
    others = getattr(adapter, "plan_hostnames", None)
    if others is not None:
        # a Junos host-name change shows the new name in the prompt right after its commit
        return adapter.prompt_spec(record["hostname"], others(record["plan"], record["hostname"]))
    return adapter.prompt_spec(record["hostname"])


def _compensating_spec(record, access, *, compensation=False):
    base = _spec(record, compensation=compensation)
    if record["plan"].get("fortiadc_snmp"):
        return fortios_secrets.SecretSpec(base, access.secret_bundle)
    return base


def _fire_at(record) -> datetime.datetime:
    return datetime.datetime.strptime(record["safeguard"]["fire_at"], FIRE_AT_FORMAT)


# A change_failed step detail is also an audit text (audit.SAFE_TEXT: printable ASCII, at most 200 characters).
FAILURE_DETAIL_LIMIT = 200


def _change_failure(plan, exc) -> str:
    """The detail of a change_failed step: the error type and the lines the device accepted; on ExtremeXOS also the
    answer of the switch that the error names (for example "IP address ... is not configured in virtual router ...",
    4220 live test), on one line, with the vault values already removed by the transport and every secret value
    masked by the ExtremeXOS dialect rules (exos_secrets.redact, the masker of the save preview)."""
    detail = "%s after %d lines" % (type(exc).__name__, getattr(exc, "accepted_lines", 0))
    if (plan or {}).get("platform") != "exos":
        return detail
    return _error_detail(plan, exc, detail)


def _error_detail(plan, exc, detail) -> str:
    """``detail`` followed by the text of an AccessError (the transport or device answer Admin names in it) on one
    line: ExtremeXOS through its dialect rules (exos_secrets.redact), every platform through the core redaction
    of the secret classes, control characters as "?", cut to FAILURE_DETAIL_LIMIT like a change_failed detail.
    Another exception keeps only ``detail`` (its text was not written for the journal)."""
    from netops.redaction import redact as core_redact

    if not isinstance(exc, AccessError):
        return detail
    answer = re.sub(r"^line (\d+) was refused by the device: ", r"line \1 refused: ", " ".join(str(exc).split()))
    if (plan or {}).get("platform") == "exos":
        answer = exos_secrets.redact(answer)
    answer = re.sub(r"[^\x20-\x7e]", "?", " ".join(str(core_redact(answer)[0]).split()))
    if not answer:
        return detail
    text = "%s: %s" % (detail, answer)
    return text if len(text) <= FAILURE_DETAIL_LIMIT else text[:FAILURE_DETAIL_LIMIT - 3] + "..."


def _step(runtime, record, name, detail=None):
    record.setdefault("steps", []).append({"step": name, "at": audit.now_utc(), "detail": detail})
    runtime.store.save(record)
    runtime.audit.event("step", change_id=record["change_id"], device=record["device"], step=name, detail=detail)


LOG_ACCESS_VERIFIED = ("no log export enabled, globally or in a VDOM; only super_admin administrators read the event"
                       " log and the automation action")
TOKEN_REVOKED = "API user and access profile of the safeguard deleted and read back absent"


def _token_revocation(runtime, adapter, record, plan, removed):
    """The evidence of a log-guarded webhook safeguard (exec_fortios.log_guarded): the token is revoked only when the
    removal of the whole safeguard, its API user and access profile included, was proven by readback."""
    if adapter is exec_fortios and exec_fortios.log_guarded(plan):
        _step(runtime, record, "safeguard_token_revoked" if removed else "safeguard_token_revoke_unverified",
              TOKEN_REVOKED if removed else None)


def _started_batch_steps(record):
    return {event["detail"] for event in record["steps"] if event["step"] == "batch_step_start"}


def _start_batch_step(runtime, record, index):
    record["batch_results"][index - 1]["result"] = "started"
    _step(runtime, record, "batch_step_start", str(index))


def export_state(config) -> tuple:
    return audit.export_state(config.export_status_file, config.limits, audit_file=config.audit_file,
                              require_audit_file=config.export_status_require_audit_file)


def _audit_start(runtime, record, **fields):
    identity = {key: record[key] for key in ("change_id", "request_id", "device")}
    runtime.audit.event("start", **identity, **fields,
                        **({"lab_measurement": True} if record.get("profile_measurement") else {}))
    if record.get("profile_measurement"):
        runtime.audit.event("change", **identity, plan_sha256=fields["plan_sha256"], lab_measurement=True)


def _keep_model(runtime, record) -> None:
    """The model of an ExtremeXOS device (System Type of show switch) that this operation read, kept in the record:
    admin_status of the change in a later call names it in firmware_support like the reply of the apply or undo (4220
    and 5320 live tests: model null in every status)."""
    device = runtime.config.devices.get(record.get("device"))
    if getattr(device, "platform", None) != "exos" or record.get("device_model"):
        return
    model = observed_model(device.name)
    if isinstance(model, str) and re.fullmatch(r"[\x21-\x7e][\x20-\x7e]{0,63}", model):
        record["device_model"] = model


def _finish(runtime, record, result, reason=None, differences=None, reason_code=None, *, verified_clear_config=False,
            reason_codes=None, reason_details=None, block=False, verified_measurement=False):
    record["status"] = "finished"
    record["finished_at_epoch"] = time.time()
    record["result"] = result
    record["reason"] = reason
    if result == "reverted" and record.get("batch_results"):
        # A failed step may have been refused before its write started.
        started_steps = _started_batch_steps(record)
        for step in record["batch_results"]:
            if str(step["index"]) in started_steps and step["result"] in ("started", "verified", "failed"):
                step.setdefault("rollback", "safeguard-verified")
                if step["result"] != "failed":
                    step["result"] = "reverted"
    if result == "rejected":
        # a refusal recorded here carries the same machine fields as a refusal raised before the operation
        record["reason_codes"] = list(reason_codes) if reason_codes else [reason_code or "unspecified_refusal"]
        record["reason_details"] = list(reason_details or [])
    elif result in ("unknown", "reverted") and reason_code is not None:
        record["reason_codes"] = [reason_code]
        record["reason_details"] = []
    record["differences"] = differences or []
    _keep_model(runtime, record)
    measurement = record.get("profile_measurement")
    if verified_measurement and measurement and result in ("confirmed", RESULT_REMOVED):
        record["measured_evidence"] = [{"platform": measurement["platform"], "version": measurement["version"],
                                        "date": audit.now_utc()[:10], "operations": [measurement["operation"]],
                                        "change_id": record["change_id"], "device": record["device"],
                                        "plan_sha256": record["plan"]["plan_sha256"], "lab": True}]
    state, _why = export_state(runtime.config)
    record["audit_delivery"] = "pending" if state in ("acknowledged", "pending") else state
    # without a configured notification channel no delivery is owed (1.0.20 wrote not-configured)
    record["notification"] = "pending" if runtime.notifier is not None else "not-required"
    if block or (blocks(result, reason) and not verified_clear_config):
        runtime.store.block(record["device"], record["change_id"], reason or result)
        record["device_blocked"] = True
    elif result == "unknown":
        record["device_blocked"] = False
    runtime.store.save(record)
    runtime.audit.event(
        "result", change_id=record["change_id"], request_id=record["request_id"], device=record["device"],
        status="finished", result=result, reason=reason, differences=len(record["differences"]),
        notification=record["notification"], audit_delivery=record["audit_delivery"],
        safeguard=record.get("safeguard", {}).get("fire_at"),
        **({"lab_measurement": True} if measurement else {}),
        **({"measured_evidence": record["measured_evidence"]} if "measured_evidence" in record else {}),
    )
    if result == "confirmed" and admin_accounts.is_plan(record.get("plan", {})):
        admin_accounts.finalize(runtime, record)
    if result == "confirmed" and cisco_accounts.FIELD in record.get("plan", {}):
        cisco_accounts.finalize(runtime, runtime.config.devices[record["device"]], record["cisco_after"])
    if runtime.notifier is not None:
        _deliver_notification(runtime, record)
    return record


def _note_notification(runtime, record, value) -> None:
    def change(current):
        current["notification"] = value
        return True

    runtime.store.update(record["change_id"], change)
    record["notification"] = value


def _deliver_notification(runtime, record) -> None:
    previous = record.get("notification")
    if previous in UNDELIVERED:
        _note_notification(runtime, record, "sending")
    try:
        # A retry can outlive the original block or use a journal written before the flag existed.
        blocked = runtime.store.blocked(record["device"]) is not None
        result = runtime.notifier(public_output.public_record(dict(record, device_blocked=blocked)))
    except Exception:
        result = "failed"
    outcome = result if result in ("sent", "failed") else "failed"
    _note_notification(runtime, record, "waived" if outcome == "failed" and previous == "waived" else outcome)
    runtime.audit.event("delivery", change_id=record["change_id"], device=record["device"],
                        notification=outcome, audit_delivery=record.get("audit_delivery"))


def notify_retry(runtime, change_id: str) -> dict:
    runtime.audit.check_writable()
    record = runtime.store.operation(change_id)
    if record is None or record.get("status") != "finished":
        raise Rejected(["no finished operation matches"])
    if runtime.notifier is None:
        raise Rejected(["notification is not configured"])
    with runtime.store.lock(record["device"]):
        record = runtime.store.operation(change_id)
        if record.get("notification") != "sent":
            _deliver_notification(runtime, record)
    return record


def status_record(runtime, record) -> dict:
    reboot = record.get("kind") == junos_maintenance.KIND and record.get("status") == "running"
    if not reboot and (record.get("status") != "finished" or record.get("audit_delivery") != "pending"):
        return record
    with ExitStack() as stack:
        try:
            stack.enter_context(runtime.store.lock(record["device"]))
        except DeviceBusy:
            # A writer may have marked the operation finished while it still holds the device lock.
            return record
        current = runtime.store.operation(record["change_id"])
        if current is None:
            return record
        if current.get("status") == "running" and reboot:
            device = runtime.config.devices.get(record["device"])
            if device is None or runtime.access_factory is None:
                return current
            try:
                stack.enter_context(_target_lock(device))
            except Rejected:
                return current
            return _verify_junos_reboot(runtime, device, current)
        return refresh_delivery(runtime, current)


def refresh_delivery(runtime, record) -> dict:
    if record.get("status") != "finished" or record.get("audit_delivery") != "pending":
        return record
    state, _why = export_state(runtime.config)
    status_time = audit.export_updated_at(runtime.config.export_status_file)
    finished_at = record.get("finished_at_epoch")
    if not (state == "acknowledged" and status_time is not None and finished_at is not None and status_time > finished_at):
        return record
    acknowledged = []

    def acknowledge(current):
        if (current.get("status") != "finished" or current.get("audit_delivery") != "pending"
                or current.get("finished_at_epoch") != finished_at):
            return False
        current["audit_delivery"] = "acknowledged"
        acknowledged.append(True)
        return True

    try:
        saved = runtime.store.update(record["change_id"], acknowledge)
    except StateUnreadable:
        raise
    except Rejected:
        return record
    if acknowledged:
        runtime.audit.event("delivery", change_id=saved["change_id"], device=saved["device"],
                            notification=saved.get("notification"), audit_delivery="acknowledged")
    return saved


class _Deadline:
    def __init__(self, runtime, seconds, expired):
        self.runtime, self.expired = runtime, expired
        self.end, self.unslept = runtime.monotonic() + seconds, seconds

    def left(self) -> float:
        return min(self.end - self.runtime.monotonic(), self.unslept)

    def tighten(self, end, expired) -> None:
        self.end, self.expired = min(self.end, end), expired

    def read(self, access, query, *arguments, floor=READ_FLOOR_SECONDS):
        left = self.left()
        if left < 0 or (floor == 0 and left == 0):
            raise Rejected([self.expired])
        answer = self.query(access, query, *arguments, floor=floor)
        if self.left() < 0:
            raise Rejected([self.expired])
        return answer

    def query(self, access, query, *arguments, floor=READ_FLOOR_SECONDS):
        limited = hasattr(access, "read_seconds")
        strict = floor == 0 and hasattr(access, "read_time_left")
        if limited:
            previous, access.read_seconds = access.read_seconds, max(self.left(), floor)
        if strict:
            previous_clock, access.read_time_left = access.read_time_left, self.left
        try:
            return query(access, *arguments)
        finally:
            if strict:
                access.read_time_left = previous_clock
            if limited:
                access.read_seconds = previous

    def pause(self, wanted) -> None:
        if not self.poll(wanted):
            raise Rejected([self.expired])

    def poll(self, wanted, *, reserve=0) -> bool:
        left = self.left() - reserve
        if left <= 0:
            return False
        pause = min(max(wanted, 1), left, EXPIRY_POLL_SECONDS)
        self.runtime.sleep(pause)
        self.unslept -= pause
        return True


def _firing_slack(adapter) -> int:
    # a platform whose return takes longer than the default slack names its own (Junos: minute granularity of the
    # timer and the automatic rollback commit, exec_junos.FIRING_SLACK_SECONDS)
    return getattr(adapter, "FIRING_SLACK_SECONDS", EXPIRY_WAIT_SLACK_SECONDS)


# Adapter hook contract (module attributes; absent means the default below).
# Readers are functions in this module unless qualified; callables run only on their named path.
# Flags must be bool, seconds int/float (not bool), and functions callable.
#
# Attribute                         Type       Default / meaning and reader
# TIMER_WATCH                       bool       False: _watched selects a monotonic timer instead of the device clock.
# FIRING_SLACK_SECONDS              seconds    EXPIRY_WAIT_SLACK_SECONDS (60): extra return time, _firing_slack.
# COMPENSATING                      bool       False: _compensating selects an inverse write without a device timer.
# AUDIT_RULES                       bool       True: _audited_rules enables the auditor rules; readiness._doctor
#                                             checks audit policy (False reports AUDIT_NOT_RUN[2] as unverified).
#                                             FortiADC (True) reads its export before and after (_fortiadc_post_audit).
# REVERT_NOW_KEEPS_SAFEGUARD          bool       False: _keeps_safeguard requires cleanup after an immediate return.
# REVERT_AFTER_EXPIRY                bool       False: _settle_after_expiry may return a mismatching object again.
# INSTALL_JOURNAL                   bool       False: _execute supplies install_safeguard with a journal save callback.
# REFUSED_REASON_CODE               str        "rollback_timer_pending": _execute reports a refused installation.
# REVERT_NOW_SECONDS                seconds    None (no budget check): _settle_after_expiry reserves return time.
# revert_now(access, record, spec)   callable   None (wait for expiry): _revert_now returns the change; bool result.
# adopt_change_head(access, record)  callable   None (skip): _adopt_change_head records the timer head; bool result;
#                                             _settle_after_expiry calls it only with REVERT_NOW_SECONDS available.
# revoke_token(access, record, spec) callable   None (skip): _settle_after_expiry revokes an unproven safeguard's
#                                             token; bool result (None means no revocation to report).
# cleanup_pending(record)            callable   None (no instruction): _execute names in step safeguard_cleanup_pending
#                                             what an unverified installation it could not remove leaves on the device
#                                             and that recover removes it; returns str or None.
# discard_installation(access, record, spec)
#                                  callable   None (normal cleanup): _execute/recover select _discard_installation
#                                             to remove a partial installation; returns (cleaned: bool, detail).
# safeguard_rearmed(access, record)  callable   None (no restart): _execute verifies/records a restarted timer;
#                                             returns a list of problems (empty means verified).
# safeguard_preflight(access, device, snapshot_text, firmware)
#                                  callable   None (skip webhook check): readiness._doctor checks webhook readiness
#                                             when firmware is known; returns str, raises Rejected on refusal.
# request_prechecks(device, request) callable   None (skip): _prepared refuses a request by its target alone, before any
#                                             device contact (Ruckus: WLAN not selected); raises Rejected.
# line_guard_for(steps, left)        callable   None (use line_allowed): _execute builds a per-line callable returning
#                                             bool; left() gives seconds left on Admin's monotonic clock.
#
# TIMER_WATCH=True additionally requires these attributes (no default):
# FIRE_AT_TEXT                      str        _execute records this description as safeguard.fire_at.
# timer_seconds(device) -> seconds: _timer_end/_restarted_end compute the timer duration.
# before_write(access, record, left, device) -> str | None: _execute refuses with a reason or permits the write.
# line_allowed(left) -> bool: _execute's per-line fallback when line_guard_for is absent.
# `line_guard` belongs to access, not the adapter: _execute installs the guard for access.apply and clears it in finally.
# COMPENSATING=True also requires RETURN_MECHANISM (str); AUDIT_NOT_RUN (rule, state, detail), consumed by
# _execute_compensating and _preview/_prepared, is required only with AUDIT_RULES=False (not FortiADC).
# Common mandatory adapter methods are outside this optional contract.

def _watched(adapter) -> bool:
    """The adapter watches its on-device timer on the monotonic clock of Admin and by reading the timer, never by
    the device clock (TIMER_WATCH: IOS, IOS XE, NX-OS and Junos). The other adapters with an on-device safeguard
    (FortiOS, ExtremeXOS, EOS) plan fire_at on the device clock; FortiADC has no on-device timer and returns by
    compensation (_compensating)."""
    return getattr(adapter, "TIMER_WATCH", False) is True


def _timer_end(adapter, device, record, requested) -> float:
    """The end of the own timer on the monotonic clock of Admin (watched adapters), counted from the moment before
    it was requested, so never later than the device ends it. An adapter that observed a shorter lead of its timer
    on the device itself (NX-OS: the schedule time against the creation of the checkpoint, both on the device
    clock) records it in safeguard.lead_seconds; the shorter count applies."""
    seconds = adapter.timer_seconds(device)
    lead = (record.get("safeguard") or {}).get("lead_seconds")
    if isinstance(lead, (int, float)) and not isinstance(lead, bool):
        seconds = min(seconds, lead)
    return requested + seconds


def _restarted_end(adapter, device, record, requested, sent, answered) -> float:
    """The end of the own timer after the change commit restarted it (Junos commit confirmed), on the monotonic clock
    of Admin. The restart happened after the change session was started (sent) and before its answer (answered), so
    the timer ends no earlier than sent plus the timer. An adapter that read both commit rows on the device records
    in safeguard.restart_offset_seconds how much later than the start of the safeguard the restart came (both on the
    device clock, shortened for its drift); counted from the moment before the safeguard was requested and never
    past the answer of the session, it gives the later of the two lower bounds."""
    seconds = adapter.timer_seconds(device)
    start = sent
    offset = (record.get("safeguard") or {}).get("restart_offset_seconds")
    if isinstance(offset, (int, float)) and not isinstance(offset, bool) and offset > 0:
        start = max(sent, min(requested + offset, answered))
    return start + seconds


def _wait_for_expiry(runtime, adapter, access, record, due) -> None:
    if _watched(adapter):
        # the state of the timer decides: it is read again and again until it is no longer the own pending one,
        # limited on the monotonic clock of Admin (the longest timer plus grace and slack)
        # (an adapter whose timed return takes longer names its own slack, Junos: FIRING_SLACK_SECONDS)
        deadline = _Deadline(runtime, EXPIRY_WAIT_LIMIT_SECONDS - EXPIRY_WAIT_SLACK_SECONDS + _firing_slack(adapter),
                             "the safeguard was not seen ended within the wait limit")
        return _wait_for_proof(runtime, adapter, access, record, deadline)
    fire_at = _fire_at(record)
    slack = _firing_slack(adapter)
    deadline = _Deadline(runtime, EXPIRY_WAIT_LIMIT_SECONDS - EXPIRY_WAIT_SLACK_SECONDS + slack,
                         "the safeguard did not expire within the wait limit")
    while True:
        remaining = (fire_at - deadline.read(access, adapter.clock)).total_seconds() + EXPIRY_GRACE_SECONDS
        if remaining <= 0:
            deadline.tighten(max(runtime.monotonic(), due + EXPIRY_GRACE_SECONDS) + slack,
                             "the safeguard was not seen fired within the wait limit")
            return _wait_for_proof(runtime, adapter, access, record, deadline)
        deadline.pause(remaining)


def _wait_for_proof(runtime, adapter, access, record, deadline) -> None:
    fired = getattr(adapter, "safeguard_fired", None)
    if fired is None:
        # an adapter without a readable end of its timer (FortiOS: a one-shot automation stitch stays configured after
        # it ran, FIRING_OBSERVED false) is never asked; the wait ends at the planned fire time plus grace and the
        # settlement decides from the state of the object alone, with no claim that the safeguard fired
        return
    pending = False
    while not deadline.read(access, fired, record):
        deadline.pause(deadline.left())
        pending = True
    if pending:
        runtime.sleep(EXPIRY_GRACE_SECONDS)


def _wait_for_ios_enrollment_expiry(runtime, access, record, due):
    """Return the timer deadline for readback, or report the last timer observation as a refusal."""
    safeguard = record.get("safeguard") or {}
    minutes = safeguard.get("minutes")
    if (safeguard.get("verified") is not True or type(minutes) is not int
            or not exec_ios.MIN_MINUTES <= minutes <= SAFEGUARD_MAX_SECONDS // 60):
        raise Rejected(["the IOS enrollment revert timer has no verified duration within the limit"],
                       reason_codes=["revert_timer_read_failed"])
    final_read = IOS_ENROLLMENT_FINAL_READ_SECONDS
    # _timer_end is shortened for write safety. Restore the allowance for the verified whole-minute timer.
    due += minutes * 60 * exec_ios.DRIFT_FRACTION
    firmware = record["plan"]["firmware"]
    reserve = IOS_ENROLLMENT_RESERVE_BY_FIRMWARE.get(firmware, IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS)
    # The device decides when its timer has ended: while it reports the own timer pending, Admin polls up to the
    # safety cap of one more full timer past the nominal end (IOS_ENROLLMENT_TIMER_WAITS).
    end = due + minutes * 60 * (IOS_ENROLLMENT_TIMER_WAITS - 1) + reserve
    deadline = _Deadline(runtime, end - runtime.monotonic(), "the IOS enrollment revert timer wait limit was reached")
    deadline.tighten(end, deadline.expired)
    waited = False
    while True:
        observed = runtime.monotonic()
        try:
            identity = deadline.read(access, exec_ios.enrollment_pending_timer, record, floor=0)
        except Exception as exc:
            reason_code = "revert_timer_read_failed"
            reason = "could not read the IOS revert timer at the enrollment wait limit (%s)" % type(exc).__name__
        else:
            if identity is None:
                remaining = due - runtime.monotonic()
                if remaining > 0:
                    if not deadline.poll(remaining, reserve=final_read):
                        raise Rejected(["the IOS revert timer duration has not elapsed on the Admin clock"],
                                       reason_codes=["revert_timer_read_failed"])
                    waited = True
                    continue
                # The device reported its timer gone: the return and its verification get the reserve from
                # this observation, also after a timer that ended later than nominal on a slow device clock.
                deadline = _Deadline(runtime, reserve - (runtime.monotonic() - observed),
                                     "the IOS enrollment readback limit after the revert timer was reached")
                if waited:
                    # The final timer poll needs one SSH read. Settlement also needs a full configuration
                    # snapshot and a cleanup check, so preserve the larger readback budget once the timer is gone.
                    grace = min(EXPIRY_GRACE_SECONDS, deadline.left() - exec_ios.READBACK_BUDGET_SECONDS)
                    if grace > 0:
                        runtime.sleep(grace)
                        deadline.unslept -= grace
                return deadline
            reason_code = "revert_timer_still_active"
            reason = "the IOS revert timer is still active at the enrollment wait limit (%s)" % identity
        if not deadline.poll(EXPIRY_POLL_SECONDS, reserve=final_read):
            raise Rejected([reason], reason_codes=[reason_code])
        waited = True


# The save mode of an ExtremeXOS change (review exos-opravy-rb finding 2): a machine field of the plan, bound in its
# plan_sha256 (engine.plan_digest) and returned in the preview, decides whether _persist saves the running
# configuration after the confirmation (startup-config) or leaves it in the running configuration until the explicit
# startup-config save (running-configuration-only, the RUNNING_ONLY tables). Neither the prompt marker nor another
# state read at the apply changes it: an apply plans again and a plan with another mode has another hash. A plan
# without the field (an operation recorded before 1.0.18) keeps the mode of its table.
EXOS_SAVE_MODE = engine.EXOS_SAVE_MODE
EXOS_SAVED, EXOS_RUNNING_ONLY = engine.EXOS_SAVE_MODES


def _exos_save_mode(plan) -> str:
    mode = plan.get(EXOS_SAVE_MODE)
    if mode is None:
        mode = EXOS_RUNNING_ONLY if plan["table"] in exec_exos.RUNNING_ONLY else EXOS_SAVED
    if mode not in (EXOS_SAVED, EXOS_RUNNING_ONLY):
        raise ValueError("unknown Switch Engine save mode")
    return mode


def _persist(runtime, adapter, access, record) -> bool:
    plan = record["plan"]
    if adapter is exec_ios and record.get("kind") in CYCLE_KINDS and plan["platform"] == "iosxe":
        # A cycle restores its saved baseline.
        return True
    xe_service = plan["platform"] == "iosxe" and any(
        step["table"] in ios.ios_services.TABLES for step in plan.get("batch_steps", (plan,)))
    if xe_service or (adapter is exec_exos and _exos_save_mode(plan) == EXOS_RUNNING_ONLY):
        _step(runtime, record, "running_configuration_only")
        return True
    try:
        saved = adapter.persist(access, _spec(record))
    except Exception as exc:
        _step(runtime, record, "persist_failed", type(exc).__name__)
        return False
    if saved:
        _step(runtime, record, "configuration_saved")
        if adapter is exec_exos:
            # the automatic save after a confirmed change wrote the selected file as exos-save does: remember it for the
            # admin gate of a later exos-restore (best effort: a file without this record is gated at its restore)
            from netops_admin import exos_restore

            exos_restore.record_save(runtime, record.get("device"), access)
    return True


def _compensating(adapter) -> bool:
    return getattr(adapter, "COMPENSATING", False) is True


def _audited_rules(adapter) -> bool:
    return getattr(adapter, "AUDIT_RULES", True) is not False


def _adc_write_session_lost(adapter, access):
    return adapter is exec_fortiadc and getattr(access, "write_session_lost", lambda: False)()


# a FortiADC clear changes runtime state only; it reads no full export and Admin compares the
# configuration by the local SHA-256 of its four-section snapshot with ENC values masked, not by a device checksum
AUDIT_CLEAR = ("fortiadc.session-clear", "not-evaluated",
               "runtime-only; configuration compared by local SHA-256 of the 4-section Admin snapshot with ENC values"
               " masked")


def _fortiadc_audit_read(access):
    """The FortiADC export for the auditor rules before a write: a lost write session refuses as an unreadable read."""
    try:
        return access.fortiadc_audit_read()
    except AuditSessionLost as exc:
        raise fortiadc_audit_rejected(exc.failure) from None


def _defer_adc_compensation(runtime, record, reason):
    _step(runtime, record, "compensation_recovery_pending", "FortiADC state must be verified in a new write session")
    return _finish(runtime, record, "unknown", reason)


def _ruckus_relay_update(adapter, plan):
    return adapter is exec_ruckus and plan["table"] == engine.ruckus.RELAY_TABLE and plan["op"] == "update"


def _ruckus_relay_missing(plan, text):
    relays = engine.ruckus.load(text, plan["firmware"]).relays
    return relays is not None and all(name.casefold() != plan["key"].casefold() for name in relays)


def _defer_ruckus_relay_compensation(runtime, record):
    reason = "The DHCP relay profile may be missing. Run recover when its state can be read and restored."
    _step(runtime, record, "relay_recovery_pending", reason)
    return _finish(runtime, record, "unknown", reason)


def _adc_ha_compensation_failure(runtime, access, record, plan):
    try:
        exec_fortiadc.verify_ha_sync(access, runtime.sleep)
    except Rejected as exc:
        _step(runtime, record, "compensation_recovery_pending", exc.reason_codes[0])
        return _finish(runtime, record, "unknown", exc.reasons[0])
    try:
        observed = engine.observed_state(plan, exec_fortiadc.observe(access, plan))
        if observed == engine.check_view(plan, plan["predicted"]["before"]):
            return None
    except Exception:
        pass
    reason = "check account could not verify FortiADC compensation"
    _step(runtime, record, "compensation_recovery_pending", reason)
    return _finish(runtime, record, "unknown", reason)


def _compensate(runtime, adapter, access, record, plan, reason, *, recovering=False, adc_postwrite=None,
                adc_snmp_create_checked=False):
    """Return an unverified change of a platform without an on-device timer: the inverse is written in this run.

    The inverse is written only when the planned object is not in its state before; the result is then judged by a
    fresh snapshot against the side before, as after an on-device return."""
    _step(runtime, record, "compensation_start", reason)
    if adapter is exec_exos_acl:
        try:
            access.recover_stage()
        except Rejected:
            _step(runtime, record, "compensation_stage_unverified")
            return _finish(runtime, record, "unknown", "policy staging cleanup unverified")
    inverse_written = False
    if _adc_write_session_lost(adapter, access):
        return _defer_adc_compensation(runtime, record, reason)
    wlan_plan = adapter is exec_ruckus and plan["table"] == engine.ruckus.TABLE
    if wlan_plan and engine.ruckus.passphrase_only(plan):
        return _finish(runtime, record, "unknown", "%s. %s" % (reason, engine.ruckus.UNVERIFIED_PASSPHRASE))
    relay_update = _ruckus_relay_update(adapter, plan)
    restore_wlan = wlan_plan and plan["op"] == "delete"
    ruckus_reference = adapter is exec_ruckus and plan["table"] in engine.ruckus.management.CREATED_WITH_REFERENCE
    recreate_ruckus = ruckus_reference and plan["op"] == "delete"
    try:
        snapshot_text = _snapshot(access, adapter, plan["table"])
        verdict = engine.verify(plan, snapshot_text.encode("utf-8"), expect="before")
    except Exception as exc:
        _step(runtime, record, "compensation_state_unreadable", type(exc).__name__)
        if relay_update:
            return _defer_ruckus_relay_compensation(runtime, record)
        if recovering or _adc_write_session_lost(adapter, access):
            return _defer_adc_compensation(runtime, record, reason)
        verdict = None
    if adapter is exec_fortiadc and (verdict is None or not verdict["object_matches"]):
        try:
            fortiadc.require_ha_write(access, plan.get("fortiadc_ha_role"))
        except Rejected as exc:
            _step(runtime, record, "compensation_recovery_pending", exc.reason_codes[0])
            return _finish(runtime, record, "unknown", exc.reasons[0], reason_code=exc.reason_codes[0])
        try:
            snapshot_text = _snapshot(access, adapter, plan["table"])
            verdict = engine.verify(plan, snapshot_text.encode("utf-8"), expect="before")
            conflict = None if verdict["object_matches"] else fortiadc_admin_session_scope.compensation_conflict(
                plan, snapshot_text, record.get("fortiadc_health_check_pools_before", ()), adc_postwrite)
            if plan["table"] == "system status" and not verdict["object_matches"]:
                if not engine.verify(plan, snapshot_text.encode("utf-8"), expect="after")["object_matches"]:
                    conflict = "the hostname differs from the planned write"
        except Exception:
            if _adc_write_session_lost(adapter, access):
                return _defer_adc_compensation(runtime, record, reason)
            conflict = "the compensation target or its dependencies could not be read"
        if (conflict is None and not verdict["object_matches"] and plan["table"] == fortiadc_plan.TABLE
                and plan["op"] == "create"):
            inverse_plan = {**plan, "op": "delete", "prechecks": [],
                            "predicted": {"before": plan["predicted"]["after"], "after": None}}
            try:
                adapter.plan_prechecks(access, runtime.config.devices[record["device"]], inverse_plan, snapshot_text,
                                       undo=True)
            except Rejected as exc:
                conflict = exc.reasons[0]
            except Exception:
                if _adc_write_session_lost(adapter, access):
                    return _defer_adc_compensation(runtime, record, reason)
                conflict = "the compensation target's pool use could not be evaluated"
        if conflict:
            _step(runtime, record, "compensation_conflict", conflict)
            return _finish(runtime, record, "unknown", "compensation requires intervention: " + conflict)
    if verdict is None or not verdict["object_matches"]:
        inverse = plan["inverse"]
        if plan.get("fortiadc_snmp"):
            try:
                if plan["op"] == "create" and adc_snmp_create_checked and not recovering:
                    # The held operation already observed absence, a successful write, and both readbacks.
                    # Recheck the full export and the independent account before deleting without a poll.
                    audited = access.fortiadc_audit_read()
                    digest, _ = fortiadc_admin_session_scope.fingerprint(audited, plan, side="after")
                    if (adc_postwrite is None or digest != plan.get("fortiadc_audit_rest_sha256")
                            or not fortiadc_admin_session_scope.target_matches(audited, plan)
                            or adapter.observe(access, plan) != plan["predicted"]["after"]):
                        raise fortiadc_snmp.refusal("the SNMPv3 compensation target or scope changed")
                else:
                    if getattr(access, "secret_bundle", None) is None:
                        fortiadc_snmp.bind_bundle(access, plan, runtime.store.secret_tag_key())
                    if plan["op"] == "create":
                        fortiadc_snmp.prove_credentials(access, plan)
                    else:
                        fortiadc_plan.require_create_absent(access.query, plan)
            except Exception:
                if _adc_write_session_lost(adapter, access):
                    return _defer_adc_compensation(runtime, record, reason)
                _step(runtime, record, "compensation_conflict", "SNMPv3 recovery could not verify the target or vault")
                return _finish(runtime, record, "unknown", "compensation requires intervention",
                               reason_code="secret_readback_unverified")
        if adapter is exec_ruckus and plan["table"] == engine.ruckus.ruckus_users.TABLE and plan["op"] == "update":
            if verdict is None or plan["key"] not in engine.ruckus.load(snapshot_text, plan["firmware"]).management.users:
                return _finish(runtime, record, "unknown", "compensation could not verify that the local user exists")
        if ruckus_reference and plan["op"] == "create":
            # A global trap disable or a local-user delete must never remove an object that appeared independently.
            try:
                matches = verdict is not None and engine.verify(plan, snapshot_text.encode("utf-8"),
                                                               expect="after")["result"] == "match"
            except Rejected:
                matches = False
            if not matches:
                return _finish(runtime, record, "unknown", "compensation could not identify the approved Ruckus state")
            if plan["table"] == engine.ruckus.management.TRAP_TABLE:
                try:
                    adapter.verify_trap(access, plan["commands"],
                                        adapter.read(access.check_query, engine.ruckus.management.CONFIG_QUERY),
                                        plan["predicted"]["after"], tag=plan.get("ruckus_community_tag"))
                except Exception:
                    return _finish(runtime, record, "unknown", "compensation could not identify the approved trap receiver")
        if recreate_ruckus:
            if verdict is None or not engine.verify(plan, snapshot_text.encode("utf-8"), expect="after")["object_matches"]:
                return _finish(runtime, record, "unknown", "compensation could not verify that the Ruckus object is absent")
            if plan["table"] == engine.ruckus.ruckus_users.TABLE:
                try:
                    password = adapter.user_password(access, inverse)
                    adapter.require_user_password_tag(access, plan["key"], password,
                                                      plan.get("ruckus_user_password_tag"))
                except (AccessError, Rejected):
                    return _finish(runtime, record, "unknown",
                                   "compensation has no verified password from before the local user deletion")
            try:
                for command in inverse:
                    adapter.resolve(command, access)
            except AccessError:
                return _finish(runtime, record, "unknown", "compensation could not resolve the original vault reference")
        if relay_update and _ruckus_relay_missing(plan, snapshot_text):
            inverse = engine.ruckus.render_relay_state(plan["key"], plan["predicted"]["before"], replace=False)
        if wlan_plan and plan["op"] == "create":
            # The inverse of a create deletes the WLAN. Preserve memberships added since the create.
            memberships = (adapter.group_memberships(access) if verdict is None
                           else engine.ruckus.load(snapshot_text, plan["firmware"]).group_memberships)
            try:
                engine.ruckus.require_group_membership(memberships, plan["key"], present=True)
            except Rejected as exc:
                if verdict is None:
                    return _finish(runtime, record, "unknown", exc.reasons[0])
                return _finish(runtime, record, "revert-failed", exc.reasons[0], verdict["differences"])
        if restore_wlan:
            if verdict is None:
                return _finish(runtime, record, "unknown", "cannot determine whether the WLAN is absent for recreation")
            if engine.ruckus.load(snapshot_text, plan["firmware"]).in_use(plan["key"]):
                return _finish(runtime, record, "revert-failed", "the WLAN still exists and differs from its previous state",
                               verdict["differences"])
            try:
                engine.ruckus.restoration_security(plan["predicted"]["before"])
            except Rejected as exc:
                return _finish(runtime, record, "revert-failed", exc.reasons[0], verdict["differences"])
        try:
            access.apply(inverse, _compensating_spec(record, access, compensation=True))
            inverse_written = True
            _step(runtime, record, "compensation_applied")
        except Exception as exc:
            _step(runtime, record, "compensation_failed",
                  "%s after %d lines" % (type(exc).__name__, getattr(exc, "accepted_lines", 0)))
        if _adc_write_session_lost(adapter, access):
            return _defer_adc_compensation(runtime, record, reason)
        fresh_ssh_readback(access)
        try:
            snapshot_text = _snapshot(access, adapter, plan["table"])
            verdict = engine.verify(plan, snapshot_text.encode("utf-8"), expect="before")
            if recreate_ruckus and verdict["object_matches"]:
                if plan["table"] == engine.ruckus.ruckus_users.TABLE:
                    adapter.verify_user_password(access, inverse, plan["key"], plan["ruckus_user_password_tag"])
                else:
                    adapter.verify_trap(access, inverse,
                                        adapter.read(access.check_query, engine.ruckus.management.CONFIG_QUERY),
                                        plan["predicted"]["before"], tag=plan.get("ruckus_community_tag"))
        except Exception as exc:
            _step(runtime, record, "revert_unverified", _error_detail(plan, exc, type(exc).__name__))
            if recreate_ruckus:
                return _finish(runtime, record, "unknown", "compensation could not verify the recreated Ruckus object")
            if restore_wlan:
                return _finish(runtime, record, "unknown", "WLAN recreation is unverified. If present, it has a new"
                               " passphrase to set in the Unleashed web interface.")
            if relay_update:
                return _defer_ruckus_relay_compensation(runtime, record)
            if recovering or _adc_write_session_lost(adapter, access):
                return _defer_adc_compensation(runtime, record, reason)
            return _finish(runtime, record, "unknown", reason)
        if restore_wlan and verdict["object_matches"]:
            warning = engine.ruckus.NEW_PASSPHRASE
            _step(runtime, record, "compensation_partial", warning)
            return _finish(runtime, record, "revert-failed", warning, verdict["differences"])
        if recreate_ruckus and not verdict["object_matches"]:
            return _finish(runtime, record, "unknown", "compensation could not verify the recreated Ruckus object")
    else:
        _step(runtime, record, "compensation_not_needed", "the object is in its state before")
    if adapter is exec_fortiadc and plan.get("fortiadc_ha_role") == "primary":
        failure = _adc_ha_compensation_failure(runtime, access, record, plan)
        if failure is not None:
            return failure
    if verdict is None:
        return _finish(runtime, record, "unknown", reason)
    if plan.get("fortiadc_snmp") and verdict["object_matches"]:
        try:
            before = plan["predicted"]["before"]
            if adapter.observe(access, plan) != before:
                raise fortiadc_snmp.refusal("the check account disagrees on the restored SNMPv3 user")
            if before is not None:
                if getattr(access, "secret_bundle", None) is None:
                    fortiadc_snmp.bind_bundle(access, plan, runtime.store.secret_tag_key())
                fortiadc_snmp.prove_credentials(access, plan)
        except Exception:
            _step(runtime, record, "revert_unverified", "SNMPv3 restoration could not be verified")
            return _finish(runtime, record, "unknown", "SNMPv3 restoration is unverified",
                           reason_code="secret_readback_unverified")
    if verdict["result"] == "match":
        _step(runtime, record, "compensation_verified")
        if inverse_written and wlan_plan and plan["op"] == "update" and engine.ruckus.writes_passphrase(plan):
            _step(runtime, record, "compensation_partial", engine.ruckus.CHANGED_PASSPHRASE)
            reason = "%s. %s" % (reason, engine.ruckus.CHANGED_PASSPHRASE)
        return _finish(runtime, record, "reverted", reason)
    if verdict["object_matches"]:
        kept = reason if reason in BLOCKING_REASONS else "foreign change"
        return _finish(runtime, record, "reverted", kept, verdict["differences"])
    if relay_update and _ruckus_relay_missing(plan, snapshot_text):
        return _defer_ruckus_relay_compensation(runtime, record)
    return _finish(runtime, record, "revert-failed", reason, verdict["differences"])


# a failure that is returned by the expiry of the timer although the adapter can return at once: the enrollment
# self-test is left unconfirmed on purpose, and recover decides by the state of the timer
EXPIRY_ONLY_REASONS = ("enrollment self-test", "interrupted", cisco_capture_profiles.SPAN_COMPLETE)
UNVERIFIED_CYCLE = ("interrupted after an unverified confirmation; the port is back on its configuration before, "
                    "the cycle is not confirmed")
UNPROVEN_IDENTITY = ("interrupted; the device shows the change under an identity it assigned (uuid_changed) and the"
                     " journal record of an earlier version holds no identity checked before the confirmation")


def _keeps_safeguard(adapter) -> bool:
    """The on-device safeguard is still installed after the immediate return of the adapter (NX-OS: configure replace
    leaves the scheduler job, the schedule and the checkpoint, which are removed only after the return is proven);
    IOS ends its own timer with configure revert now."""
    return getattr(adapter, "REVERT_NOW_KEEPS_SAFEGUARD", False) is True


def _exec_banner_lost(access, record, plan, text, verdict) -> bool:
    return (plan["platform"] == "ios" and record.get("exec_banner_before") is True
            and verdict["object_matches"] and not verdict["rest_matches"]
            and not exec_ios.has_exec_banner(text, plan["firmware"])
            and record["safeguard"].get("verified") is True
            and exec_ios.safeguard_state(access, record) == "fired")


def _block_exec_banner_loss(runtime, record, verdict):
    record["reason_codes"] = [exec_ios.EXEC_BANNER_LOST]
    return _finish(runtime, record, "unknown", exec_ios.EXEC_BANNER_LOST_REASON, verdict["differences"])


def _snmp_notify_matches(access, plan, side):
    vacm = engine.cisco_snmp_vacm
    if (plan["platform"], plan["table"]) != ("iosxe", vacm.GROUP):
        return True
    expected = plan["predicted"][side]
    if vacm.OPERATIONAL_NOTIFY not in plan and vacm.GENERATED_NOTIFY not in (expected or {}):
        return True
    # IOS XE can return running-config without returning a generated binding.
    return exec_ios.observe(access, plan) == expected


def _revert_now(runtime, adapter, access, record, plan, reason, *, enrollment_forced=False):
    """Return a failed change at once with the own on-device safeguard (IOS: configure revert now, NX-OS: configure
    replace of the own saved file); None when the adapter could not prove it (the safeguard is not the own one or
    is still pending, or the object is not seen in its state before while the safeguard is still armed), then the
    caller waits for the expiry."""
    _step(runtime, record, "revert_now_start", reason)
    keeps = _keeps_safeguard(adapter)
    try:
        reverted = adapter.revert_now(access, record, _spec(record))
    except Exception as exc:
        _step(runtime, record, "revert_now_unverified", "%s; waiting for the expiry of the safeguard"
              % type(exc).__name__)
        return None
    if not reverted:
        _step(runtime, record, "revert_now_unverified", "waiting for the expiry of the safeguard")
        return None
    _step(runtime, record, "revert_now_done")
    try:
        returned = access.snapshot()
        verdict = admin_accounts.verify(runtime, plan, returned.encode("utf-8"), "before")
        if verdict["object_matches"] and not _snmp_notify_matches(access, plan, "before"):
            raise engine.cisco_snmp_vacm.refuse("the original notification binding could not be verified")
        banner_lost = _exec_banner_lost(access, record, plan, returned, verdict)
    except Exception as exc:
        _step(runtime, record, "revert_unverified", _error_detail(plan, exc, type(exc).__name__))
        if keeps:
            # the safeguard is still armed and returns the change at its time
            return None
        return _finish(runtime, record, "unknown", reason)
    if banner_lost:
        return _block_exec_banner_loss(runtime, record, verdict)
    if keeps:
        if not verdict["object_matches"]:
            _step(runtime, record, "revert_unverified", "the object is not in its state before")
            return None
        cleaned = adapter.remove_safeguard(access, record, _spec(record))
        _step(runtime, record, "safeguard_removed" if cleaned else "safeguard_removal_unverified")
        _token_revocation(runtime, adapter, record, plan, cleaned)
        if not cleaned:
            return _finish(runtime, record, "unknown", "safeguard cleanup unverified")
    if verdict["result"] == "match":
        if not _persist(runtime, adapter, access, record):
            return _finish(runtime, record, "reverted", "not persisted")
        if enrollment_forced:
            return _finish(runtime, record, "reverted", reason, reason_code=IOS_ENROLLMENT_FORCED, block=True)
        return _finish(runtime, record, "reverted", reason)
    if verdict["object_matches"]:
        if plan["table"] == ios.MEMBER_TABLE:
            return _finish(runtime, record, "unknown", "EtherChannel return unverified", verdict["differences"])
        kept = reason if reason in BLOCKING_REASONS else "foreign change"
        return _finish(runtime, record, "reverted", kept, verdict["differences"])
    return _finish(runtime, record, "revert-failed", reason, verdict["differences"])


def _adopt_change_head(runtime, adapter, access, record, until) -> None:
    """An adapter whose change commit becomes the head of its timer (Junos) records it again before the immediate
    return when the read right after the change failed; the read may use only the time before `until` on the
    monotonic clock of Admin (the end of the timer less the budget of the return), so the budget stays whole."""
    deadline = _Deadline(runtime, until - runtime.monotonic(), "too little of the safeguard left to read its head")
    try:
        adopted = deadline.read(access, adapter.adopt_change_head, record)
    except Exception as exc:
        _step(runtime, record, "change_head_unverified", type(exc).__name__)
        return
    if adopted:
        _step(runtime, record, "change_head_adopted", record["safeguard"].get("device_expiry"))


def _settle_after_expiry(runtime, access, record, plan, reason, due, *, persist_failure="not persisted", failure=None):
    if isinstance(failure, SSHConnectionRefused):
        failure = failure.rejection()
    if isinstance(failure, Rejected) and failure.reason_codes == [SSHConnectionRefused.default_code]:
        record["reason_codes"] = failure.reason_codes
        record["reason_details"] = failure.reason_details
    if fortios_ntp.applies(plan):
        return fortios_ntp.settle(runtime, access, record, plan, runtime.config.devices[record["device"]], reason=reason)
    adapter = _adapter(plan["platform"], schema_runtime.is_plan(plan), plan["table"])
    if _compensating(adapter):
        return _compensate(runtime, adapter, access, record, plan, reason)
    if getattr(adapter, "revert_now", None) is not None and reason not in EXPIRY_ONLY_REASONS:
        # an adapter whose immediate return takes long (NX-OS configure replace) sets its budget: with less of the
        # own timer left (due is its end on the monotonic clock of Admin) the timer is awaited first, so the return
        # never runs together with the timed return of the device
        budget = getattr(adapter, "REVERT_NOW_SECONDS", None)
        if (getattr(adapter, "adopt_change_head", None) is not None and budget is not None
                and due - runtime.monotonic() >= budget):
            _adopt_change_head(runtime, adapter, access, record, due - budget)
        if budget is not None and due - runtime.monotonic() < budget:
            _step(runtime, record, "revert_now_skipped", "too little of the safeguard left; waiting for its expiry")
        else:
            settled = _revert_now(runtime, adapter, access, record, plan, reason)
            if settled is not None:
                return settled
    ios_enrollment = adapter is exec_ios and record.get("kind") == "enrollment" and reason != "interrupted"
    ios_deadline = None
    if ios_enrollment:
        try:
            ios_deadline = _wait_for_ios_enrollment_expiry(runtime, access, record, due)
        except Rejected as exc:
            code, detail = exc.reason_codes[0], exc.reasons[0]
            _step(runtime, record, code, detail)
            if code == "revert_timer_still_active":
                # The adapter rechecks ownership in the same interactive session before sending the return.
                forced = _revert_now(runtime, adapter, access, record, plan,
                                     "the IOS enrollment revert timer did not expire", enrollment_forced=True)
                if forced is not None:
                    return forced
            return _finish(runtime, record, "unknown", detail, reason_code=code)

    def settle_read(query, *args):
        if ios_deadline is not None:
            return ios_deadline.read(access, query, *args, floor=0)
        return query(access, *args)

    try:
        if not ios_enrollment:
            _wait_for_expiry(runtime, adapter, access, record, due)
        fresh_ssh_readback(access)
        after_expiry = settle_read(lambda reader: reader.snapshot())
        verdict = admin_accounts.verify(runtime, plan, after_expiry.encode("utf-8"), "before")
        if verdict["object_matches"] and not _snmp_notify_matches(access, plan, "before"):
            raise engine.cisco_snmp_vacm.refuse("the original notification binding could not be verified")
        if admin_accounts.is_plan(plan) and verdict["object_matches"]:
            device = runtime.config.devices[record["device"]]
            accounts = admin_accounts.observe(runtime, adapter, access, device, after_expiry)
            admin_accounts.validate_record(runtime, device, record, accounts, "before")
            admin_accounts.verify_fresh(access, device, plan, "before", adapter.clock, time.monotonic)
        if adapter is exec_fortios and plan["table"] == fortios_tab_admin.API_TABLE and verdict["object_matches"]:
            if fortios_tab_admin.api_checksum(access) != plan["api_checksum"]:
                raise fortios_tab_admin.refuse("the timed return did not restore the API administrator checksum",
                                              fortios_tab_admin.MANAGEMENT_READBACK)
        if verdict["object_matches"]:
            warnings = _checked_policy_return(access, plan, verdict)
            if warnings:
                record["warnings"] = warnings
        banner_lost = settle_read(_exec_banner_lost, record, plan, after_expiry, verdict)
        if (not banner_lost and verdict["result"] != "match" and not verdict["object_matches"]
                and not adapter.FIRING_OBSERVED and ios_enrollment):
            ios_disarmed = settle_read(adapter.safeguard_disarmed, record)
    except Exception as exc:
        _step(runtime, record, "revert_unverified", _error_detail(plan, exc, type(exc).__name__))
        return _finish(runtime, record, "unknown", reason)
    if banner_lost:
        return _block_exec_banner_loss(runtime, record, verdict)
    if not verdict["object_matches"] and getattr(adapter, "REVERT_AFTER_EXPIRY", False) is True:
        # the timed return ran but the object is not in its state before (a line written late, or a change of
        # someone else after the return): the adapter returns to its own saved state before giving up
        _step(runtime, record, "expiry_not_returned", "%d differences" % len(verdict["differences"]))
        settled = _revert_now(runtime, adapter, access, record, plan, reason)
        if settled is not None:
            return settled
    if (verdict["result"] != "match" and not verdict["object_matches"] and not adapter.FIRING_OBSERVED
            and not (ios_disarmed if ios_enrollment else adapter.safeguard_disarmed(access, record))):
        _step(runtime, record, "safeguard_kept", "firing not proven")
        revoke = getattr(adapter, "revoke_token", None)
        revoked = None if revoke is None else revoke(access, record, _spec(record))
        if revoked is not None:
            _step(runtime, record, "safeguard_token_revoked" if revoked else "safeguard_token_revoke_unverified")
        return _finish(runtime, record, "unknown", reason, verdict["differences"])
    if ios_enrollment:
        # An expiry proof must not send a confirmation if a later read shows a pending timer.
        try:
            cleaned = settle_read(exec_ios.safeguard_absent, record)
        except Rejected:
            cleaned = False
    else:
        cleaned = adapter.remove_safeguard(access, record, _spec(record))
    _step(runtime, record, "safeguard_removed" if cleaned else "safeguard_removal_unverified")
    _token_revocation(runtime, adapter, record, plan, cleaned)
    if verdict["result"] == "match":
        if not cleaned:
            return _finish(runtime, record, "unknown", "safeguard cleanup unverified")
        if not _persist(runtime, adapter, access, record):
            return _finish(runtime, record, "reverted", persist_failure)
        return _finish(runtime, record, "reverted", reason)
    if verdict["object_matches"]:
        if plan["table"] == ios.MEMBER_TABLE:
            return _finish(runtime, record, "unknown", "EtherChannel return unverified", verdict["differences"])
        kept = reason if reason in BLOCKING_REASONS else "foreign change"
        return _finish(runtime, record, "reverted", kept, verdict["differences"])
    return _finish(runtime, record, "revert-failed", reason, verdict["differences"])


def _discard_installation(runtime, adapter, access, record, plan, reason):
    """Remove the safeguard of a change that was never sent (unverified or interrupted installation): only the
    objects whose creation the own session proved; the result is judged by a fresh snapshot against the side before.
    What cannot be removed that way stays (unknown, the device is blocked); the adapter notes the manual procedure in
    the journal record."""
    try:
        cleaned, detail = adapter.discard_installation(access, record, _spec(record))
    except Exception as exc:
        cleaned, detail = False, type(exc).__name__
    if not cleaned:
        _step(runtime, record, "safeguard_removal_unverified", detail)
        return _finish(runtime, record, "unknown", reason if reason == "safeguard not verified"
                       else "interrupted safeguard installation; manual cleanup needed")
    _step(runtime, record, "safeguard_removed", detail)
    try:
        verdict = engine.verify(plan, access.snapshot().encode("utf-8"), expect="before")
    except Exception as exc:
        _step(runtime, record, "revert_unverified", _error_detail(plan, exc, type(exc).__name__))
        return _finish(runtime, record, "unknown", reason)
    if verdict["result"] == "match":
        if not _persist(runtime, adapter, access, record):
            return _finish(runtime, record, "reverted", "not persisted")
        return _finish(runtime, record, "reverted", reason)
    if verdict["object_matches"]:
        return _finish(runtime, record, "reverted", "foreign change", verdict["differences"])
    return _finish(runtime, record, "unknown", reason, verdict["differences"])


def _undelivered(runtime, device_name: str, *, records=None) -> list:
    if records is None:
        records = runtime.store.records()
    return sorted(record["change_id"] for record in records
                  if (record.get("device") == device_name or device_name in record.get("pair_devices", ()))
                  and record.get("status") == "finished"
                  and record.get("notification") in UNDELIVERED)


def _block_accounts(runtime, device) -> None:
    runtime.store.block(device.name, None, "administrator table")
    runtime.audit.event("administrative", device=device.name, action="blocked: administrator table",
                        reason_characters=0, change_id=None)


def _budgets(runtime, device, changes=1, *, records=None, own_changes=None) -> None:
    if type(changes) is not int or not 1 <= changes <= 32:
        raise Rejected(["the transaction change count must be in 1..32"])
    limits, now = runtime.config.limits, runtime.store.budget_now()
    if runtime.store.rejections_since(now - HOUR) >= limits["rejections_per_hour"]:
        raise BudgetExhausted(["the budget of rejected requests for this hour is exhausted"], reason_details=[{"code": "budget_exhausted", "budget": "rejected_hour"}])
    if records is None:
        records = runtime.store.records()
    if len(records) >= limits["journal_records"]:
        raise BudgetExhausted(["the journal holds its maximum number of operations; archive it before new changes"], reason_details=[{"code": "budget_exhausted", "budget": "journal_records"}])
    counted = [record for record in records if "safeguard" in record or record.get("status") == "running"
               or any(record.get("pair_transactions", ())) or record.get("kind") == "linux-guarded"
               # a ZoneFlex change has no on-device safeguard; each started change counts
               or record.get("kind") == ZONEFLEX_KIND
               or (record.get("fabric_engine_transaction") or {}).get("mode") == "account"
               or ((record.get("kind") in (*IRREVERSIBLE_KINDS, fortios_scoped_actions.QUARANTINE_KIND, fortiadc_certificate_import.KIND, *SECRET_KINDS,
                                           *EOS_INDIVIDUAL_KINDS.values())
                    or (record.get("plan") or {}).get("oneshot"))
                   and any(step["step"] == "change_start" for step in record["steps"]))]
    started = [(record.get("budget_at_epoch", record.get("created_at_epoch")) or 0, record.get("budget_changes", 1)) for record in counted]
    mine = [(record.get("budget_at_epoch", record.get("created_at_epoch")) or 0,
             1 if record.get("pair_devices") else record.get("budget_changes", 1)) for record in counted
            if record.get("device") == device.name or device.name in record.get("pair_devices", ())]
    if sum(weight for moment, weight in mine if moment >= now - HOUR) + (
        changes if own_changes is None else own_changes
    ) > limits["changes_per_device_per_hour"]:
        raise BudgetExhausted(["the budget of changes on this device for this hour is exhausted"], reason_details=[{"code": "budget_exhausted", "budget": "device_hour"}])
    if sum(weight for moment, weight in started if moment >= now - DAY) + changes > limits["changes_per_day"]:
        raise BudgetExhausted(["the budget of changes for this day is exhausted"], reason_details=[{"code": "budget_exhausted", "budget": "global_day"}])


def _count_rejection(runtime) -> None:
    try:
        runtime.store.note_rejection(runtime.store.budget_now())
    except (OSError, Rejected):
        pass


def _refuse_stale_ios_enrollment(runtime, device, previous):
    probes = [record for record in previous if record and record.get("kind") == "enrollment"
              and (record.get("safeguard") or {}).get("verified") is True
              and record.get("plan", {}).get("platform") == device.platform]
    if not probes:
        return
    with operation(runtime.access_factory(device)) as access:
        for record in probes:
            try:
                active = exec_ios.enrollment_pending_timer(access, record)
            except (AccessError, Rejected, TimeoutError):
                continue
            if active is not None:
                raise Rejected(["a verified revert timer from an earlier IOS enrollment is still active; "
                                "return the earlier probe before enrolling again"],
                               reason_codes=["enrollment_stale_own_timer"])


def _write_preflight(runtime, device, changes=1, *, ios_enrolling=False):
    records = runtime.store.records()
    _budgets(runtime, device, changes, records=records)
    if device.platform == "fortios":
        from netops_admin import fortios_maintenance, fortios_restore

        fortios_maintenance.check_pending(runtime, device, records=records)
        fortios_restore.check_pending(runtime, device, records=records)
    blocked = runtime.store.blocked(device.name)
    if blocked is not None:
        if ios_enrolling and blocked.get("change_id"):
            _refuse_stale_ios_enrollment(runtime, device, (runtime.store.operation(blocked["change_id"]),))
        raise Rejected(["the device is blocked (%s, operation %s); a person must investigate and unblock it"
                        % (blocked.get("reason"), blocked.get("change_id") or "none")], reason_codes=["device_blocked"])
    undelivered = _undelivered(runtime, device.name, records=records)
    if undelivered:
        raise Rejected(["the notification of operation %s was not delivered; run notify-retry, or a person"
                        " unblocks the device after checking the notification channel" % undelivered[0]], reason_codes=["notification_pending"])
    running = [record for record in records
               if record.get("device") == device.name and record.get("status") == "running"]
    if running:
        if ios_enrolling:
            _refuse_stale_ios_enrollment(runtime, device, running)
        raise Rejected(["an unfinished operation exists on this device; run recover first"], reason_codes=["operation_unfinished"])
    runtime.store.check_writable()
    runtime.audit.check_writable()
    export, why = export_state(runtime.config)
    if export == "blocked":
        raise Rejected(["audit export is blocked: %s" % why])
    return export


def _check_accounts(runtime, adapter, access, device, text, *, preview=False, enrolling=False):
    try:
        accounts = admin_accounts.observe(runtime, adapter, access, device, text)
        admin_accounts.check_baseline(runtime, device, accounts, preview=preview)
    except Rejected as exc:
        # An enrollment whose inventory `accounts` differs from the administrators the write account sees has read only:
        # a configuration error, not a change on the device, so it does not block (live, FortiGate-60F 7.6.9).
        inventory = enrolling and "accounts_inventory_mismatch" in exc.reason_codes
        if not preview and not inventory and not isinstance(exc, (SnapshotRejected, StateUnreadable)):
            _block_accounts(runtime, device)
        raise
    return accounts


def _expected_plan(request, expected_plan_sha256):
    if expected_plan_sha256 is None:
        return None
    if not isinstance(expected_plan_sha256, str) or not PLAN_SHA256.fullmatch(expected_plan_sha256):
        raise Rejected(["expected_plan_sha256 must be 64 lowercase hexadecimal characters"])
    return expected_plan_sha256


FABRIC_ENGINE_KIND = "fabric-engine-guarded"
# Ruckus ZoneFlex standalone: compensating return by Admin (zoneflex_admin.KIND, zoneflex_execution)
ZONEFLEX = "ruckus_zoneflex"
ZONEFLEX_KIND = "zoneflex-compensated"
FABRIC_ENGINE_RESTART_KIND = "fabric-engine-restart-restore"
FABRIC_ENGINE_PAIR_KIND = "fabric-engine-pair"


@contextmanager
def _fabric_engine_session(runtime, device):
    try:
        access = runtime.access_factory(device)
        with access.fabric_engine_shell() as writer, access.fabric_engine_shell(check=True) as checker:
            yield writer, checker
    except (AccessError, SessionError) as error:
        code = ("fabric_engine_read_timeout" if getattr(error, "code", None) in ("timeout", "idle_timeout")
                else "fabric_engine_read_unavailable")
        raise Rejected(["Fabric Engine ACLI session could not be verified"], reason_codes=[code]) from None


def _fabric_engine_status(shell):
    return exec_fabric_engine.countdown(fabric_engine_save.read(shell, fabric_engine.SOFTWARE))


def _fabric_engine_audit_after(device, identity, before, text):
    platform, policy = device.platform, device.audit_policy
    context = audit_gate.fabric_engine_snapshot(text, identity)
    coverage = audit_gate.evaluate(platform, text, policy, None, before, context=context)
    blocking = audit_gate.new_blocking(platform, before, text, device.name, policy, context=context)
    if blocking:
        raise Rejected(["Fabric Engine audit findings: " + ", ".join(blocking)],
                       reason_codes=["fabric_engine_audit_findings"])
    return coverage


def _fabric_engine_audit(device, identity, baseline, predicted):
    context = audit_gate.fabric_engine_snapshot(baseline, identity)
    before = audit_gate.baseline(device.platform, baseline, device.name, device.audit_policy, context=context)
    return before, _fabric_engine_audit_after(device, identity, before, predicted)


def _fabric_engine_prepared(runtime, device, request, writer, checker, *, preview_only, original=None,
                            expected_plan=None):
    if not isinstance(request, Request) or isinstance(request, ProfileBatch):
        raise Rejected(["Fabric Engine requires a single profile request"], reason_codes=["action_unsupported"])
    if device.protected_device:
        raise Rejected(["Fabric Engine target is protected"], reason_codes=["protected_device"])
    proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker)
    if _fabric_engine_status(checker) is not None:
        raise Rejected(["Fabric Engine already has a scheduled reset"], reason_codes=["fabric_engine_foreign_timer"])
    configs = fabric_engine_save.snapshot(writer, allow_unparsed=request.table == fabric_engine_save.TABLE)
    if request.table == fabric_engine_save.TABLE:
        if request.op != "save" or request.key != fabric_engine_save.TABLE or request.changes or request.endpoint_impact:
            raise Rejected(["Fabric Engine startup-config requires save with empty changes"],
                           reason_codes=["action_unsupported"])
        change = None
        preview = (fabric_engine_save.preview(configs, target=proof.binding) if preview_only
                   else fabric_engine_save.verify_plan(configs, proof.binding, expected_plan))
        audit_state = _fabric_engine_audit(device, proof.identity, configs.startup_text, configs.running_text)
    else:
        change = engine.fabric_engine_plan(device, request, proof, configs, writer, checker, original=original)
        recovery_command = getattr(change.domain_plan, "recovery_command", None)
        if len(change.commands) + bool(recovery_command) > runtime.config.limits["plan_commands"]:
            raise Rejected(["Fabric Engine plan command limit exceeded"], reason_codes=["plan_commands"])
        if request.table == "vlan" and request.op == "delete":
            require_empty_fabric_engine_vlan(checker, request.key)
        preview = change.preview()
        if not preview_only:
            change.check_approval(configs, expected_plan)
        if isinstance(change.domain_plan, (fabric_engine_accounts.AccountPlan, fabric_engine_accounts.SnmpUserPlan)):
            preview.update(timer_minutes=None, safeguard="explicit-inverse")
        preview["commands"] = list(change.commands)
        preview["inverse"] = list(change.domain_plan.commands if change.reverse else change.domain_plan.inverse)
        if recovery_command is not None:
            preview["recovery_command"] = recovery_command
        audit_state = _fabric_engine_audit(device, proof.identity, configs.running_text, change.predicted_text)
    return proof, change, dict(preview, platform=device.platform, firmware=proof.identity.version,
                               table=request.table, op=request.op, key=request.key,
                               firmware_support=proof.firmware_support(), audit_coverage=audit_state[1]), audit_state


def _fabric_engine_start(runtime, device, request, plan, *, undo_of=None, kind=FABRIC_ENGINE_KIND,
                         paired=None, fingerprint=None, second=None):
    fingerprint = fingerprint or request.fingerprint()
    record = {
        "kind": kind, "change_id": secrets.token_hex(16),
        "request_id": request.request_id, "request_sha256": fingerprint, "device": device.name,
        "status": "running", "result": None, "plan": plan, "steps": [], "created_at": audit.now_utc(),
        "created_at_epoch": time.time(), "budget_at_epoch": runtime.store.budget_now(),
        **(paired or {}),
        **({"undo_of": undo_of} if undo_of is not None else {}),
    }
    with runtime.store.admission():
        _check_submission_owner(runtime, request.request_id)
        if paired is None:
            known = _known(runtime, device, request)
        else:
            known = runtime.store.operation_for_request(request.request_id)
            if known is not None and (known.get("kind") != kind or known["request_sha256"] != fingerprint):
                raise Rejected([REUSED_REQUEST], reason_codes=["request_id_reused"])
        if known is not None:
            return known, False
        _budgets(runtime, device)
        if second is not None:
            _budgets(runtime, second, changes=2, own_changes=1)
            record["budget_changes"] = 2
        runtime.store.save(record)
        runtime.store.remember_request(request.request_id, record["change_id"], fingerprint, device.name)
    _audit_start(runtime, record, platform=device.platform, firmware=plan["firmware"], table=request.table,
                 op=request.op, key=request.key, request_sha256=fingerprint, plan_sha256=plan["plan_sha256"])
    return record, True


def _fabric_engine_pair_start(runtime, devices, request, fingerprint, plan, paired, *, undo_of):
    return _fabric_engine_start(runtime, devices[0], request, plan, undo_of=undo_of, kind=FABRIC_ENGINE_PAIR_KIND,
                                paired=paired, fingerprint=fingerprint, second=devices[1])


def _fabric_engine_executor(runtime, device, writer, proof, record):
    def journal(transaction):
        record["fabric_engine_transaction"] = asdict(transaction)
        _step(runtime, record, "fabric_engine_" + transaction.phase, getattr(transaction, "reason", None))

    def load():
        value = record.get("fabric_engine_transaction")
        if value is None:
            return None
        if "boot" in value:
            return exec_fabric_engine.Record(**dict(value, boot=tuple(value["boot"])))
        return exec_fabric_engine.SaveRecord(**value)

    # Every caller holds the journal's device lock and the host-key target lock for this scope.
    return exec_fabric_engine.Executor(writer, proof, load=load, journal=journal, exclusive=lambda: True,
                                       confirm_margin_seconds=device.confirm_margin_seconds)


def _fabric_engine_outcome(runtime, record, error=None):
    transaction = record.get("fabric_engine_transaction", {})
    phase = transaction.get("phase")
    if phase in ("confirmed", "saved"):
        if transaction.get("reason"):
            record["reason_codes"] = [transaction["reason"]]
        else:
            record.pop("reason_codes", None)
        return _finish(runtime, record, "confirmed")
    if phase == "recovered":
        record.pop("reason_codes", None)
        return _finish(runtime, record, "reverted", reason_code=transaction.get("reason"))
    code = transaction.get("reason") or (error.reason_codes[0] if error is not None else None)
    if phase == "refused" or phase is None and error is not None:
        reason = error.reasons[0] if error is not None else (code or "Fabric Engine refused the operation")
        return _finish(runtime, record, "rejected", reason, reason_code=code)
    # Leave an ambiguous write in the running journal so recovery can observe it without replaying it.
    record.update(result="unknown", reason_codes=[code or "fabric_engine_recovery_required"])
    runtime.store.save(record)
    return record


def _fabric_engine_run(runtime, device, writer, checker, proof, request, plan, change, audit_state,
                       verify=None, undo_of=None, credentials=None):
    from . import fabric_engine_admin

    record, created = _fabric_engine_start(runtime, device, request, plan, undo_of=undo_of)
    if not created:
        return record
    record["audit_before"], record["audit_coverage"] = audit_state
    if change is not None and change.domain_plan is not None:
        record["fabric_engine_inverse"] = fabric_engine_admin.inverse_data(change)
    runtime.store.save(record)
    if change is not None and request.table in fabric_engine_admin.ACCOUNT_TYPES:
        return _fabric_engine_account_run(runtime, device, writer, checker, proof, record, change, verify, credentials)
    executor = _fabric_engine_executor(runtime, device, writer, proof, record)
    error = None
    try:
        if change is None:
            executor.save(expected_plan_sha256=plan["plan_sha256"])
        else:
            armed = executor.arm(change, expected_plan_sha256=change.plan_sha256)
            if armed.phase == "armed":
                verified = executor.apply(armed, change, credentials=credentials)
                if verified.phase == "verified":
                    with ExitStack() as stack:
                        if getattr(change.domain_plan, "prompt_transition", None) is not None:
                            checker = stack.enter_context(runtime.access_factory(device).fabric_engine_shell(check=True))
                            checker.enable()
                        _fabric_engine_check(runtime, device, checker, proof, record, verified, verify, executor)
                    _step(runtime, record, "fabric_engine_audit_verified")
                    executor.confirm(verified)
    except audit_gate.Incomplete as exc:
        error = Rejected(exc.reasons, reason_codes=["fabric_engine_audit_incomplete"])
    except Rejected as exc:
        error = exc
    except (AccessError, SessionError):
        error = Rejected(["Fabric Engine command completion could not be verified"],
                         reason_codes=["fabric_engine_session_lost"])
    result = _fabric_engine_outcome(runtime, record, error)
    if result["status"] == "running" and "fabric_engine_recovery_failed" in result.get("reason_codes", ()):
        record["warnings"] = ["Fabric Engine could not verify IS-IS re-enablement. Check the independent console."]
        runtime.store.save(record)
        if runtime.notifier is not None:
            _note_notification(runtime, record, "pending")
            _deliver_notification(runtime, record)
    return result


def _fabric_engine_account_baseline(shell, checker, transaction):
    configs = fabric_engine_save.snapshot(shell)
    if (configs.boot != tuple(transaction["boot"])
            or configs.running_sha256 != transaction["baseline"]
            or configs.startup_sha256 != transaction["baseline"]
            or _fabric_engine_status(checker) is not None):
        raise fabric_engine_save.reject("plan_changed", "Fabric Engine account baseline changed")


def _fabric_engine_account_absent(runtime, device, record, reader, account, credentials):
    from . import fabric_engine_admin

    if isinstance(account, fabric_engine_accounts.SnmpUserPlan):
        current, others = fabric_engine_accounts.snmp_user_state(reader.run(account.readback_command), account.key)
        present = current is not None
    else:
        present = fabric_engine_accounts.removal_required(reader, account)
    if present:
        raise fabric_engine_save.reject("fabric_engine_account_still_present",
                                        "Fabric Engine account is still present")
    if isinstance(account, fabric_engine_accounts.SnmpUserPlan):
        return others != account.other_sha256
    password = (credentials or {}).get("password") or fabric_engine_admin.account_removal_password()
    if not password:
        _step(runtime, record, "fabric_engine_account_login_probe_skipped")
    elif not runtime.access_factory(device).fabric_engine_account_login_refused(account.key, password):
        raise fabric_engine_save.reject("fabric_engine_account_login_unverified",
                                        "Fabric Engine SSH authentication refusal was not verified")
    return False


def _recover_fabric_engine_account(runtime, device, record, credentials=None):
    from . import fabric_engine_admin

    transaction = record["fabric_engine_transaction"]
    if transaction["phase"] in ("confirmed", "recovered"):
        return _fabric_engine_outcome(runtime, record)
    account = fabric_engine_admin.stored_plan(record["plan"]["table"], record["fabric_engine_inverse"])
    transaction.update(phase="recovery_pending", reason="fabric_engine_account_recovery_unverified")
    runtime.store.save(record)
    try:
        with _fabric_engine_session(runtime, device) as (writer, checker):
            proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker)
            if proof.binding != transaction["binding"] or _fabric_engine_status(checker) is not None:
                raise fabric_engine_save.reject("plan_changed", "Fabric Engine account recovery target changed")
            configs = fabric_engine_save.snapshot(writer)
            fabric_engine_admin._protection(device, configs.running, writer, checker).require(
                (record["plan"]["table"], account.key))
            reader = fabric_engine_admin.account_reader(writer, checker, account)
            if fabric_engine_accounts.removal_required(reader, account):
                try:
                    fabric_engine_execution.execute_plan(writer, account, undo=True)
                except (fabric_engine_execution.Refused, AccessError, SessionError):
                    # The inverse may have taken effect before its reply was lost.
                    pass
            usm_changed = _fabric_engine_account_absent(runtime, device, record, reader, account, credentials)
            _fabric_engine_account_baseline(writer, checker, transaction)
            running = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
            if fabric_engine_save._parsed(running, "running")[1] != transaction["baseline"]:
                raise fabric_engine_save.reject("plan_changed", "Fabric Engine independent account baseline changed")
    except Rejected as exc:
        transaction["reason"] = exc.reason_codes[0]
        return _fabric_engine_outcome(runtime, record)
    except fabric_engine_execution.Refused as exc:
        transaction["reason"] = exc.code
        return _fabric_engine_outcome(runtime, record)
    except (AccessError, SessionError, OSError):
        return _fabric_engine_outcome(runtime, record)
    if usm_changed:
        record.setdefault("warnings", []).append("Fabric Engine target USM entry is absent and other USM rows changed.")
    transaction.update(phase="confirmed" if record.get("undo_of") else "recovered",
                       reason="fabric_engine_account_usm_changed" if usm_changed else None)
    _step(runtime, record, "fabric_engine_account_inverse_verified")
    return _fabric_engine_outcome(runtime, record)


def _fabric_engine_account_run(runtime, device, writer, checker, proof, record, change, verify, credentials):
    from . import fabric_engine_admin

    account = change.domain_plan
    reader = fabric_engine_admin.account_reader(writer, checker, account)
    transaction = {"mode": "account", "phase": "applying", "binding": change.binding, "boot": change.boot,
                   "baseline": change.baseline, "predicted": change.predicted}
    try:
        _fabric_engine_account_baseline(writer, checker, transaction)
        if isinstance(account, fabric_engine_accounts.SnmpUserPlan):
            ready = fabric_engine_accounts.verify_snmp_user(reader, account, undo=not change.reverse)
        else:
            ready = fabric_engine_accounts.removal_required(reader, account) == change.reverse
        if not ready:
            raise fabric_engine_save.reject("plan_changed", "Fabric Engine account state changed before the write")
    except (Rejected, fabric_engine_execution.Refused, AccessError, SessionError, OSError):
        return _finish(runtime, record, "rejected", "Fabric Engine account prerequisites could not be verified",
                       reason_code="plan_changed")
    record["fabric_engine_transaction"] = transaction
    try:
        _step(runtime, record, "fabric_engine_account_write_started")
        fabric_engine_execution.execute_plan(writer, account, undo=change.reverse, credentials=credentials)
        if change.reverse and _fabric_engine_account_absent(runtime, device, record, reader, account, credentials):
            raise fabric_engine_save.reject("fabric_engine_account_usm_changed",
                                            "Fabric Engine target USM entry is absent and other USM rows changed")
        if fabric_engine_enrollment.identity(checker) != proof.identity:
            raise fabric_engine_save.reject("fabric_engine_check_unverified", "Independent Fabric Engine identity changed")
        running = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
        if not verify(checker, running):
            raise fabric_engine_save.reject("fabric_engine_check_unverified", "Fabric Engine account readback failed")
        _fabric_engine_account_baseline(writer, checker, transaction)
        running = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
        if fabric_engine_save._parsed(running, "running")[1] != change.baseline:
            raise fabric_engine_save.reject("plan_changed", "Fabric Engine independent account baseline changed")
        record["audit_coverage"] = _fabric_engine_audit_after(device, proof.identity, record["audit_before"], running)
        _step(runtime, record, "fabric_engine_audit_verified")
    except Exception:
        # A command may have taken effect before an exception reached the caller.
        transaction.update(phase="recovery_pending", reason="fabric_engine_account_recovery_unverified")
        return _fabric_engine_outcome(runtime, record)
    transaction["phase"] = "confirmed"
    runtime.store.save(record)
    return _fabric_engine_outcome(runtime, record)


def _fabric_engine_check(runtime, device, checker, proof, record, verified, verify, executor):
    if fabric_engine_enrollment.identity(checker) != proof.identity:
        raise Rejected(["Independent Fabric Engine identity changed"], reason_codes=["fabric_engine_check_unverified"])
    running = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
    deadline = runtime.monotonic() + 40
    while True:
        remaining = _fabric_engine_status(checker)
        if remaining is None or remaining <= executor.confirm_margin:
            break
        if verify(checker, running):
            audited = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
            record["audit_coverage"] = _fabric_engine_audit_after(device, proof.identity, record["audit_before"], audited)
            if fabric_engine_save._parsed(audited, "running")[1] == verified.predicted:
                return
            break
        if (record["plan"]["table"] not in ("isis", "spbm") or runtime.monotonic() + 1 >= deadline
                or remaining <= executor.confirm_margin + 2):
            break
        runtime.sleep(1)
    raise Rejected(["Independent Fabric Engine readback could not verify the active change"],
                   reason_codes=["fabric_engine_check_unverified"])


def _check_known_plan(known, expected_plan):
    """A repeated request returns its operation without running again. A different approved hash refuses it; a record
    without a recorded plan hash (an older or foreign record) has nothing to compare and is returned as it is."""
    plan = known.get("plan")
    recorded = plan.get("plan_sha256") if isinstance(plan, dict) else None
    if recorded is not None and recorded != expected_plan:
        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])


def _require_fabric_engine_approval(expected_plan):
    """Every Fabric Engine write input (apply, save, undo, restore, pair) carries the approved plan hash. A missing,
    empty, non-string or malformed hash is refused before the journal is consulted or anything is written."""
    if not isinstance(expected_plan, str) or not PLAN_SHA256.fullmatch(expected_plan):
        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    return expected_plan


def _fabric_engine_apply(runtime, device, request, expected_plan, *, original=None):
    from . import fabric_engine_admin

    _require_fabric_engine_approval(expected_plan)
    with runtime.store.lock(device.name), _target_lock(device):
        if original is not None:
            request = _fabric_engine_undo_attempt(runtime, original, request)
        _check_submission_owner(runtime, request.request_id)
        known = _known(runtime, device, request)
        if known is not None:
            _check_known_plan(known, expected_plan)
            return known
        _fabric_engine_write_preflight(runtime, device)
        with _fabric_engine_session(runtime, device) as (writer, checker):
            proof, change, plan, audit_state = _fabric_engine_prepared(
                runtime, device, request, writer, checker, preview_only=False, original=original,
                expected_plan=expected_plan)
            verify = None
            credentials = None
            if change is not None:
                try:
                    credentials = fabric_engine_admin.credentials(change.domain_plan, change.reverse)
                except fabric_engine_admin.l2.Refused as exc:
                    raise Rejected(["Fabric Engine credentials are unavailable"], reason_codes=[exc.code]) from None
                access = runtime.access_factory(device)
                verify = lambda shell, running: fabric_engine_admin.admin_verify(shell, running, change,
                                                                                 access=access, secrets=credentials,
                                                                                 writer=writer)
            if original is not None:
                _redeem_preview(runtime, device.name, "undo", original["change_id"], expected_plan, "plan_changed")
            result = _fabric_engine_run(runtime, device, writer, checker, proof, request, plan, change,
                                        audit_state, verify, undo_of=None if original is None else original["change_id"],
                                        credentials=credentials)
        if result["status"] == "running" and result.get("fabric_engine_transaction", {}).get("mode") == "account":
            result = _recover_fabric_engine_account(runtime, device, result, credentials)
            if result["status"] == "running" and runtime.notifier is not None:
                _note_notification(runtime, result, "pending")
                _deliver_notification(runtime, result)
        return result


def _fabric_engine_write_preflight(runtime, device):
    same_target = (item.name for item in runtime.config.devices.values()
                   if item.host_key_fingerprint == device.host_key_fingerprint)
    if (any(record.get("kind") in (FABRIC_ENGINE_KIND, FABRIC_ENGINE_RESTART_KIND)
            for name in same_target for record in runtime.store.running(name))
            or any(record.get("kind") == FABRIC_ENGINE_PAIR_KIND and record.get("status") == "running"
                   and device.host_key_fingerprint in record.get("pair_targets", ())
                   for record in runtime.store.records())):
        raise Rejected(["Fabric Engine has an unresolved change, save or restore"],
                       reason_codes=["fabric_engine_recovery_required"])
    _write_preflight(runtime, device)


def _fabric_engine_undo_request(runtime, original, reason, endpoint_impact):
    if (original["status"] != "finished" or original["result"] != "confirmed"
            or "fabric_engine_inverse" not in original or original.get("undo_of")):
        raise Rejected(["Fabric Engine change has no approved inverse"], reason_codes=["undo_not_applicable"])
    device = runtime.config.devices.get(original["device"])
    if device is None or device.platform != "fabric_engine":
        raise Rejected(["Fabric Engine enrollment changed"], reason_codes=["plan_changed"])
    plan = original["plan"]
    impact_tables = {"isis", "spbm", "bgp-neighbor", "ospf-interface", "ip-interface",
                     "static-route", "snmp-host", "ntp-server", "syslog-host"}
    if plan["table"] in impact_tables and endpoint_impact != plan["key"]:
        raise Rejected(["Fabric Engine undo requires approval of the affected object"],
                       reason_codes=["endpoint_impact_required"])
    inverse = {"create": "delete", "delete": "create", "update": "update"}[plan["op"]]
    request = parse_request(json.dumps(dict(device=device.name, table=plan["table"], op=inverse, key=plan["key"],
                                           changes={}, reason=reason, user_request="Undo approved Fabric Engine change",
                                           request_id="undo-" + original["change_id"],
                                           endpoint_impact=endpoint_impact)).encode())
    return device, request


def _fabric_engine_undo_attempt(runtime, original, request):
    """Keep the request ID for duplicates and advance it after a settled failed inverse."""
    while True:
        previous = runtime.store.operation_for_request(request.request_id)
        if (previous is None or previous.get("kind") != FABRIC_ENGINE_KIND
                or previous.get("undo_of") != original["change_id"] or previous["device"] != original["device"]
                or previous["status"] != "finished" or previous["result"] not in ("rejected", "reverted")):
            return request
        request = replace(request, request_id="undo-" + previous["change_id"])


def _fabric_engine_console(console_verified_at):
    from . import exos_maintenance

    try:
        return exos_maintenance.console_checked(console_verified_at)
    except Rejected:
        raise Rejected(["Fabric Engine restore requires a recent independent console check in UTC"],
                       reason_codes=["fabric_engine_console_unverified"]) from None


def _fabric_engine_recovery_pending(runtime, record, code):
    record.update(result="unknown", reason_codes=[code])
    runtime.store.save(record)
    return record


def _fabric_engine_restart(runtime, device, request, plan, writer, checker, proof, audit_state):
    from . import fabric_engine_restore as restore, backup_fabric_engine as archive

    fabric_engine_enrollment.require_write_firmware(proof.identity)
    candidate, original = plan["expected_boot"]
    configs = fabric_engine_save.snapshot(writer)
    running = archive.accept_configuration(configs.running_text.encode(), "running")
    if (configs.boot != (original, original) or configs.running_sha256 != configs.startup_sha256
            or restore._running_sha256(running) != plan["running_sha256"]):
        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    access = runtime.access_factory(device)
    if archive.read_startup(device, access.credential, candidate).metadata()["sha256"] != plan["candidate_sha256"]:
        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    boot_before = exec_fabric_engine.boot_time(checker)
    if _fabric_engine_status(writer) is not None or _fabric_engine_status(checker) is not None:
        raise Rejected(["Fabric Engine already has a scheduled reset"], reason_codes=["fabric_engine_foreign_timer"])
    record, created = _fabric_engine_start(runtime, device, request, plan, kind=FABRIC_ENGINE_RESTART_KIND)
    if not created:
        return record
    record["audit_before"], record["audit_coverage"] = audit_state
    record["fabric_engine_boot_before"] = boot_before
    _step(runtime, record, "fabric_engine_selecting_startup")
    try:
        result = writer.select_primary_startup(candidate)
        boot = fabric_engine_save.boot_choice(fabric_engine_save.read(checker, fabric_engine_save.BOOT_CHOICE))
        if result.rc or not result.complete or boot != (candidate, original):
            return _fabric_engine_recovery_pending(runtime, record, "fabric_engine_boot_selection_unverified")
        if _fabric_engine_status(checker) is not None:
            return _fabric_engine_recovery_pending(runtime, record, "fabric_engine_foreign_timer")
        _step(runtime, record, "fabric_engine_restart_requested")
        result = writer.boot_selected_startup()
        if result.rc:
            return _fabric_engine_recovery_pending(runtime, record, "fabric_engine_restart_refused")
    except Rejected as exc:
        return _fabric_engine_recovery_pending(runtime, record, exc.reason_codes[0])
    except (AccessError, SessionError):
        pass  # The connection normally disappears during the reboot.
    return _fabric_engine_recovery_pending(runtime, record, "fabric_engine_restart_readback_pending")


def _recover_fabric_engine_restart(runtime, device, record):
    from . import fabric_engine_restore as restore, backup_fabric_engine as archive

    plan = record["plan"]
    with _fabric_engine_session(runtime, device) as (writer, checker):
        proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker)
        if plan["binding"] != proof.binding:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        boot = fabric_engine_save.boot_choice(fabric_engine_save.read(checker, fabric_engine_save.BOOT_CHOICE))
        candidate, original = plan["expected_boot"]
        if boot not in ((candidate, original), (original, original)) or _fabric_engine_status(checker) is not None:
            return _fabric_engine_recovery_pending(runtime, record, "fabric_engine_restart_boot_mismatch")
        requested = any(step["step"] == "fabric_engine_restart_requested" for step in record["steps"])
        if boot[0] == candidate and (not requested or
                exec_fabric_engine.boot_time(checker) <= record["fabric_engine_boot_before"] + 4):
            return _fabric_engine_recovery_pending(runtime, record, "fabric_engine_restart_readback_pending")
        text = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
        running = archive.accept_configuration(text.encode(), "running")
        access = runtime.access_factory(device)
        startup = archive.read_startup(device, access.credential, boot[0])
        if (not restore._matches(running, startup)
                or fabric_engine_save.boot_choice(fabric_engine_save.read(checker, fabric_engine_save.BOOT_CHOICE)) != boot):
            return _fabric_engine_recovery_pending(runtime, record, "fabric_engine_restart_configuration_mismatch")
        if boot[0] == original:
            if restore._running_sha256(running) != plan["running_sha256"]:
                return _fabric_engine_recovery_pending(runtime, record, "fabric_engine_restart_configuration_mismatch")
            record.pop("reason_codes", None)
            _step(runtime, record, "fabric_engine_original_startup_verified")
            return _finish(runtime, record, "reverted" if requested else "rejected")
        if (startup.metadata()["sha256"] != plan["candidate_sha256"]
                or restore._running_sha256(running) != plan["candidate_running_sha256"]):
            return _fabric_engine_recovery_pending(runtime, record, "fabric_engine_restart_configuration_mismatch")
        record["audit_coverage"] = _fabric_engine_audit_after(device, proof.identity, record["audit_before"], text)
        _step(runtime, record, "fabric_engine_restart_verified")
        record.pop("reason_codes", None)
        return _finish(runtime, record, "confirmed")


def fabric_engine_restore(runtime, device, source, request, *, expected_plan=None, console_verified_at=None,
                          restart=False):
    from . import fabric_engine_restore as restore

    def vlan_absent(shell, vlan):
        answer = shell.run("show vlan basic " + vlan)
        return (answer.refusal == "device_cli_error" and answer.prompt is not None
                and answer.prompt.mode == "privileged_exec"
                and re.search(rb"(?im)^[\x07 \t]*Error:[ \t]+invalid vlan id " + vlan.encode("ascii")
                              + rb"[ \t]*$", answer.stdout) is not None)

    # expected_plan=None is the read-only preview; anything else is a write and must be an approved plan hash.
    if expected_plan is not None:
        _require_fabric_engine_approval(expected_plan)
    with runtime.store.lock(device.name), _target_lock(device):
        if expected_plan is not None:
            _check_submission_owner(runtime, request.request_id)
            known = _known(runtime, device, request)
            if known is not None:
                _check_known_plan(known, expected_plan)
                return known
            _fabric_engine_write_preflight(runtime, device)
        access = runtime.access_factory(device)
        with _fabric_engine_session(runtime, device) as (writer, checker):
            proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker)

            def audit_restore(vlan, current, staged):
                if current.identity != proof.identity:
                    raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
                policy = device.audit_policy or {}
                if vlan in policy.get("management_vlans", ()):
                    raise Rejected(["The Fabric Engine restore would affect a protected management VLAN"],
                                   reason_codes=["protected_object"])
                return _fabric_engine_audit(device, proof.identity,
                                            current.running.data.decode("utf-8"), staged.data.decode("utf-8"))

            def activate(details, approved_hash, vlan, current, staged):
                _fabric_engine_console(console_verified_at)
                protected = device.protected
                if (device.protected_device or vlan in protected.get("vlan", ())
                        or any(name.casefold() in {vlan, "vlan" + vlan, "vlan " + vlan}
                               for name in protected.get("interface", ()))):
                    raise Rejected(["The Fabric Engine restore would affect a protected object"],
                                   reason_codes=["protected_object"])
                if _fabric_engine_status(checker) is not None:
                    raise Rejected(["Fabric Engine already has a scheduled reset"],
                                   reason_codes=["fabric_engine_foreign_timer"])
                configs = fabric_engine_save.snapshot(writer)
                if (configs.boot != (current.startup_path, current.startup_path)
                        or configs.running.comparison_key() != current.running.parsed.comparison_key()):
                    raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
                require_empty_fabric_engine_vlan(checker, vlan)
                change = exec_fabric_engine.plan_change(proof, configs, staged.data, ("vlan delete " + vlan,),
                                                       timer_minutes=device.safeguard_seconds // 60)
                public = dict(details, **change.preview(), table=request.table, key=request.key, op="restore",
                              firmware=proof.identity.version, firmware_support=proof.firmware_support(),
                              save_required=True, console_verified_at=console_verified_at)
                public["plan_sha256"] = approved_hash
                return _fabric_engine_run(runtime, device, writer, checker, proof, request, public, change,
                                          audit_restore(vlan, current, staged),
                                          verify=lambda shell, _running: vlan_absent(shell, vlan))

            guarded = restore.GuardedVlanRestore(proof.binding, device.safeguard_seconds // 60,
                                                 max(exec_fabric_engine._CANCEL_MARGIN, device.confirm_margin_seconds),
                                                 activate, audit_restore)
            maintenance = None
            if restart:
                def audit_restart(current, staged):
                    if current.identity != proof.identity:
                        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
                    policy = device.audit_policy or {}
                    if (device.protected_device or any(device.protected.values())
                            or ((policy.get("protected_ports") or policy.get("management_vlans"))
                                and not restore._matches(current.running, staged))):
                        raise Rejected(["A full Fabric Engine restore cannot establish the impact on protected objects"],
                                       reason_codes=["protected_object"])
                    return _fabric_engine_audit(device, proof.identity, current.running.data.decode("utf-8"),
                                                staged.data.decode("utf-8"))

                def activate_restart(details, approved_hash, current, staged):
                    _fabric_engine_console(console_verified_at)
                    plan = dict(details, plan_sha256=approved_hash, table=request.table, key=request.key,
                                op="restore", firmware=proof.identity.version, console_verified_at=console_verified_at)
                    return _fabric_engine_restart(runtime, device, request, plan, writer, checker, proof,
                                                  audit_restart(current, staged))

                maintenance = restore.RestartRestore(proof.binding, activate_restart, audit_restart)
            return restore.run(device, access.credential, source, request.key, expected_plan_sha256=expected_plan,
                               guarded=guarded, restart=maintenance)


def require_empty_fabric_engine_vlan(shell, vlan):
    result = shell.run("show vlan members " + vlan)
    if result.rc or not result.complete or result.prompt is None or result.prompt.mode != "privileged_exec":
        raise Rejected(["Fabric Engine VLAN membership could not be verified"],
                       reason_codes=["fabric_engine_vlan_members_unverified"])
    rows = fabric_engine_save.command_output_lines(result.stdout.decode("utf-8", errors="replace"))
    if rows and re.fullmatch(r"Command Execution Time: [A-Za-z0-9 :]+", rows[0]):
        rows.pop(0)
    rows = [line for line in rows if not re.fullmatch(r"={3,}|-{3,}", line)]
    shape = (r"Vlan Port", r"VLAN +PORT +ACTIVE +STATIC +NOT_ALLOW",
             r"ID +MEMBER +MEMBER +MEMBER +MEMBER", re.escape(vlan))
    if len(rows) != len(shape) or not all(re.fullmatch(pattern, line) for pattern, line in zip(shape, rows)):
        raise Rejected(["Fabric Engine restore requires a VLAN with verified empty membership"],
                       reason_codes=["fabric_engine_vlan_members_unverified"])


def apply(runtime, device_name: str, request, expected_before=ANY_STATE, expected_plan_sha256=None, *,
          changeset_owner=None, allow_lab=False) -> dict:
    # expected_plan_sha256 binds the apply to an approved preview; like expected_before it stays outside
    # Request.fingerprint so retries can locate their original operation.
    try:
        device = runtime.config.devices.get(device_name)
        if (getattr(request, "op", None) == "clear" and request.table == adc_counters.DOS
                and device is not None and device.platform == "fortiadc"):
            adc_counters.target(request)
        if device is not None and device.platform == "fabric_engine":
            _target(runtime, device_name, request)
            if changeset_owner is not None or expected_before is not ANY_STATE:
                raise Rejected(["Fabric Engine operations need standalone approval"], reason_codes=["action_unsupported"])
            return _fabric_engine_apply(runtime, device, request, expected_plan_sha256)
        expected_plan = _expected_plan(request, expected_plan_sha256)
        if device is not None and device.platform == "linux":
            from netops_admin import linux_admin

            _target(runtime, device_name, request)
            if (changeset_owner is not None or expected_before is not ANY_STATE or not isinstance(request, Request)
                    or isinstance(request, ProfileBatch)):
                raise Rejected(["Linux operations need standalone approval"], reason_codes=["action_unsupported"])
            return linux_admin.apply(runtime, device, request, expected_plan)
        if device is not None and device.platform == ZONEFLEX:
            from . import zoneflex_execution

            _target(runtime, device_name, request)
            if (changeset_owner is not None or expected_before is not ANY_STATE
                    or isinstance(request, (Transaction, ProfileBatch))):
                raise Rejected(["ZoneFlex operations need standalone approval"], reason_codes=["action_unsupported"])
            return zoneflex_execution.apply(runtime, device, request, expected_plan)
        if not isinstance(request, Transaction) and getattr(request, "op", None) == "save" and expected_plan is None:
            device = runtime.config.devices.get(device_name)
            if device is not None and device.platform == "exos":
                raise Rejected(["save requires the approved preview's plan_sha256"],
                               reason_codes=["exos_save_preview_required"])
        if not isinstance(request, Transaction) and getattr(request, "op", None) == "clear" and expected_plan is None:
            raise Rejected(["clear requires the approved preview's plan_sha256"], reason_codes=["clear_preview_required"])
        if getattr(request, "table", None) in engine.cisco_port_settings.TABLES and expected_plan is None:
            device = runtime.config.devices.get(device_name)
            if device is not None and device.platform in engine.cisco_port_settings.PLATFORMS:
                raise Rejected(["a Cisco port or VLAN setting requires the approved preview's plan_sha256"],
                               reason_codes=["cisco_port_preview_required"])
        device = runtime.config.devices.get(device_name)
        if device is not None and not isinstance(request, (Transaction, ProfileBatch)):
            engine.cisco_snmp_profile.reject_user_update(device.platform, request)
        if getattr(request, "table", None) == fortiadc.CERT_MEMBER and expected_plan is None:
            raise Rejected(["certificate replacement requires the approved preview's plan_sha256"],
                           reason_codes=["fortiadc_certificate_preview_required"])
        if getattr(request, "table", None) == fortios.POLICY_TABLE and expected_plan is None:
            raise Rejected(["a firewall policy change requires the approved preview's plan_sha256"],
                           reason_codes=["fortios_policy_preview_required"])
        if getattr(request, "table", None) in fortios.NAT_TABLES and expected_plan is None:
            raise Rejected(["a NAT object change requires the approved preview's plan_sha256"],
                           reason_codes=["fortios_nat_preview_required"])
    except BudgetExhausted:
        raise
    except Rejected:
        # a malformed or unsupported hash is a rejected apply like any other: zero device writes and
        # zero operation records, but the hourly budget of rejected requests counts it
        _count_rejection(runtime)
        raise
    ticket = (("save", request.fingerprint()) if getattr(request, "op", None) == "save" else None)
    return _apply_counted(runtime, device_name, request, expected_before, expected_plan=expected_plan, ticket=ticket,
                          changeset_owner=changeset_owner, allow_lab=allow_lab)


def _apply_counted(runtime, device_name: str, request, expected_before=ANY_STATE, undo=False, expected_plan=None,
                   action=None, undo_plan=None, ticket=None, changeset_owner=None, *, allow_lab=False) -> dict:
    try:
        return _apply(runtime, device_name, request, expected_before, undo=undo, expected_plan=expected_plan,
                      action=action, undo_plan=undo_plan, ticket=ticket, changeset_owner=changeset_owner,
                      allow_lab=allow_lab)
    except BudgetExhausted:
        raise
    except Rejected:
        _count_rejection(runtime)
        raise


def _opt_in(device, request, undo=False) -> None:
    from netops_admin.config import OPT_IN_TABLES
    fortios_write_scope.require_request(getattr(device, "vdom", None), request)
    if isinstance(request, ProfileBatch):
        for change in request.changes:
            _opt_in(device, change, undo)
        return
    if isinstance(request, Transaction):
        for operation in request.operations:
            path = " ".join(operation["path"].replace("/", " ").split())
            for table in OPT_IN_TABLES:
                if path == table or path.startswith(table + " "):
                    raise Rejected(["schema transaction path %r is not supported: %s changes need the %s profile"
                                    % (operation["path"], table, table)])
        return
    if (device.platform == "fortiadc" and request.table == fortiadc.CERT_MEMBER
            and not getattr(device, "fortiadc_https_sha256", None)):
        raise Rejected(["configure the FortiADC HTTPS pin to enable certificate replacement"],
                       reason_codes=["fortiadc_certificate_input_invalid"])
    if undo and not (device.platform == "junos" and request.table in junos_aaa.TABLES):
        return
    if request.table in OPT_IN_TABLES and request.table not in device.opt_in:
        raise Rejected(["table %r is not enabled for device %s (opt_in)" % (request.table, device.name)],
                       reason_codes=["opt_in_required"])


def _action(device, request, action) -> None:
    """A table with an own operation (profile action) is changed only by that operation, never by apply."""
    if isinstance(request, Transaction):
        if action is not None:
            raise Rejected(["operation %s takes no schema transaction" % action])
        for operation in request.operations:
            raw_path = operation.get("path")
            if not isinstance(raw_path, str) or not raw_path:
                raise Rejected(["schema transaction path is invalid"])
            path = " ".join(raw_path.replace("/", " ").split())
            if any(path == table or path.startswith(table + " ") for table in RUNTIME_TABLES.get(device.platform, ())):
                raise Rejected(["FortiOS runtime actions require individual approval"], reason_codes=["action_unsupported"])
        return
    if isinstance(request, ProfileBatch):
        if device.platform not in engine.BATCH_PLATFORMS or action is not None:
            raise Rejected([engine.BATCH_UNSUPPORTED], reason_codes=["action_unsupported"])
        for change in request.changes:
            if change.table in RUNTIME_TABLES.get(device.platform, ()):
                raise Rejected(["FortiOS runtime actions require individual approval"], reason_codes=["action_unsupported"])
            if change.op == "reboot" or change.table == junos_maintenance.TABLE:
                raise Rejected(["Junos reboot requires an individual operation"], reason_codes=["action_unsupported"])
            if device.platform == "eos" and change.table in EOS_INDIVIDUAL_KINDS:
                raise Rejected(["EOS maintenance requires an individual operation"], reason_codes=["action_unsupported"])
            _action(device, change, None)
        return
    if request.op in engine.CISCO_EXEC_ACTIONS or request.table in engine.CISCO_EXEC_ACTIONS.values():
        if (action is not None or device.platform not in cisco_routing.PLATFORMS
                or engine.CISCO_EXEC_ACTIONS.get(request.op) != request.table):
            raise Rejected(["the request does not match a Cisco maintenance action"],
                           reason_codes=["action_unsupported"])
        if request.op == cisco_restore.OP:
            cisco_restore.target(device.platform, request)
        else:
            cisco_maintenance.upgrade_request(device.platform, request)
        return
    if device.platform == "eos" and request.table == eos_snmp_user.TABLE:
        if request.op not in ("create", "update", "delete") or action is not None:
            raise Rejected(["EOS SNMPv3 users accept create, update and delete"], reason_codes=["action_unsupported"])
        return
    if device.platform == "eos" and request.table in eos_maintenance.TABLES:
        if request.op != "update" or action is not None:
            raise Rejected(["EOS maintenance tables accept only an EOS update"], reason_codes=["action_unsupported"])
        return
    if getattr(request, "op", None) == "save" and device.platform == "exos":
        exos_save.validate(device.platform, request)
        return
    if device.platform == "exos" and request.table == exos_save.TABLE:
        raise Rejected(["startup-config accepts only save"], reason_codes=["action_unsupported"])
    if device.platform == "fortios" and request.table == fortios_ap.CLIENT:
        if request.op != "clear":
            raise Rejected(["wireless-client accepts only clear on FortiOS"], reason_codes=["action_unsupported"])
        fortios_ap.station_target(request.key, request.changes)
        if request.endpoint_impact != request.key:
            raise Rejected(["endpoint_impact must explicitly name the client MAC"],
                           reason_codes=["endpoint_impact_required"])
        return
    if request.table == ios.WIRELESS_CLIENT:
        if device.platform != "iosxe" or request.op != "clear":
            raise Rejected(["wireless-client accepts clear on Catalyst 9800 IOS XE"],
                           reason_codes=["action_unsupported"])
        target = ios.clear_target(request.table, request.key, request.changes)
        if request.endpoint_impact is None or ios.clear_mac_address(request.endpoint_impact) != target.key:
            raise Rejected(["endpoint_impact must explicitly name the client MAC"],
                           reason_codes=["endpoint_impact_required"])
        return
    if getattr(request, "op", None) == "reboot" or getattr(request, "table", None) == junos_maintenance.TABLE:
        junos_maintenance.target(device.platform, request)
        if junos_maintenance.TABLE in device.protected.get(junos_maintenance.TABLE, ()):
            raise Rejected(["reboot is protected on this device"], reason_codes=["junos_reboot_scope"])
        return
    if getattr(request, "op", None) == "failover":
        if device.platform != "junos" or request.table != engine.junos.srx.FAILOVER:
            raise Rejected(["failover requires the Junos chassis-cluster-failover table"], reason_codes=["action_unsupported"])
        if request.endpoint_impact != request.key:
            raise Rejected(["failover requires endpoint_impact naming the redundancy group"],
                           reason_codes=["endpoint_impact_required"])
        return
    if request.table in RUNTIME_TABLES.get(device.platform, ()) and action is None:
        fortios_scoped_actions.target(request)
        return
    if request.op == "execute":
        if device.platform != "fortiadc" or request.table not in engine.ADC_EXECUTE_TABLES:
            raise Rejected(["execute is available for FortiADC maintenance and HA operations"],
                           reason_codes=["action_unsupported"])
        if request.table in adc_ha.TABLES:
            adc_ha.target(request, device)
        else:
            adc_maintenance.target(request, device)
        return
    if request.op == "clear":
        if device.platform == "fortiadc" and request.table in adc_counters.TABLES:
            adc_counters.target(request)
            return
        if request.table == cisco_capture_profiles.EPC:
            target = cisco_capture_profiles.capture_target(device.platform, request)
            if target.key not in device.isolated_diagnostic_ports:
                raise Rejected(["packet-capture requires a port designated as isolated in device inventory"],
                               reason_codes=["capture_scope"])
            return
        if request.table == cisco_bgp_profiles.REFRESH and device.platform in cisco_routing.PLATFORMS:
            cisco_bgp_profiles.refresh_target(device.platform, request.key, request.changes)
            if request.endpoint_impact != request.key:
                raise cisco_routing.refuse("soft refresh requires endpoint_impact naming the peer",
                                           "endpoint_impact_required")
            return
        if device.platform == "fortios" and request.table == fortios_lease.TABLE:
            # a lease release moves a client off its address: the request names the address
            if request.endpoint_impact is None:
                raise Rejected(["releasing a DHCP lease affects its client; endpoint_impact naming the request key is"
                                " required"], reason_codes=["endpoint_impact_required"])
            return
        if device.platform == "fortios" and request.table == fortios.SESSION_TABLE:
            if request.endpoint_impact is None or request.endpoint_impact != request.key:
                raise Rejected(["session clear requires endpoint_impact naming the request key"],
                               reason_codes=["endpoint_impact_required"])
            return
        if request.table in engine.CLEAR_TABLES.get(device.platform, ()) and (
                request.endpoint_impact is None or device.platform in (*ios.PLATFORMS, "fortios")):
            return
        raise Rejected(["clear is available for Extreme Switch Engine (EXOS) and Cisco IOS/IOS XE port-counters, fdb, iparp and neighbor-discovery,"
                        " NX-OS port-counters, mac-address-table, ip-arp and ipv6-neighbor,"
                        " Junos port-counters, fdb, arp, neighbor-discovery and bgp-neighbor-refresh,"
                        " EOS port-counters, mac-address-table, ip-arp, ipv6-neighbor and bgp-refresh,"
                        " FortiADC waf-block-ip, slb-session and slb-persistence, and FortiOS sessions, ipsec-tunnel and dhcp-lease (one IPv4 address)"],
                       reason_codes=["action_unsupported"])
    if getattr(request, "op", None) == "save":
        if device.platform in SAVE_KINDS and request.table == request.key == eos_save.TABLE \
                and not request.changes and request.endpoint_impact is None:
            return
        raise Rejected(["save takes the startup-config key and table with empty changes"],
                       reason_codes=["action_unsupported"])
    profile = load_profiles().get((device.platform, request.table))
    owner = None if profile is None else profile.action
    if device.platform == "exos" and (request.table, action) in (
            ("inline-power", "poe-cycle"), (engine.exos.BOUNCE_TABLE, "port-bounce")):
        if request.op != "update" or request.changes != {"admin-state": "disabled"}:
            raise Rejected(["Switch Engine cycles require update with admin-state=disabled"],
                           reason_codes=["action_unsupported"])
        return
    if owner == action and device.platform in ios.PLATFORMS and action is not None:
        # the IOS cycles take the one change admin-state=disabled
        if request.op != "update" or request.changes != {"admin-state": "disabled"}:
            raise Rejected(["IOS cycles require update with admin-state=disabled"], reason_codes=["action_unsupported"])
        return
    if device.platform == "fortios" and action == owner and action in exec_fortios.ACTION_CHANGES:
        if request.op != "update" or request.changes != exec_fortios.ACTION_CHANGES[action]:
            required, = exec_fortios.ACTION_CHANGES[action].items()
            raise Rejected(["a FortiSwitch %s requires update with %s=%s" % (action, *required)],
                           reason_codes=["action_unsupported"])
    if owner == action:
        return
    if owner is not None:
        raise Rejected(["table %r is changed only by the %s operation" % (request.table, owner)],
                       reason_codes=["action_only_table"])
    raise Rejected(["operation %s does not apply to table %r on platform %s"
                    % (action, request.table, device.platform)], reason_codes=["action_unsupported"])


def _measured(runtime, device, request, *, allow_lab=False) -> bool:
    """Report whether this is a lab measurement; a profile without live verification is never refused."""
    if isinstance(request, (Transaction, ProfileBatch)) or runtime.simulate_unmeasured_profiles:
        return False
    return _profile_measurement(runtime, device, request.table, allow_lab=allow_lab)


def _profile_measurement(runtime, device, table, *, allow_lab=False) -> bool:
    profile = load_profiles().get((device.platform, table))
    return bool(allow_lab and profile is not None and not profile.measured and not profile.action
                and not oneshot.kind(profile, device.platform)
                and lab_device_enabled(runtime.config.lab_measurement, device))


def _measurement_target(text, operation) -> dict:
    match = fortios.HEADER.match(text.lstrip("\ufeff").split("\n", 1)[0].strip())
    if match is None or len(match["model"]) > 64:
        raise SnapshotRejected(["the FortiOS snapshot does not identify the measurement target"], SNAPSHOT_INCOMPLETE)
    model = match["model"]
    if model.startswith("FWF"):
        model = "FortiWiFi-" + model[3:]
    elif model.startswith("FGR"):
        model = "FortiGate-Rugged-" + model[3:]
    elif model.startswith("FGT"):
        model = "FortiGate-" + model[3:]
    elif re.match(r"FG(?:VM|[0-9])", model):
        model = "FortiGate-" + model[2:]
    return {"platform": model,
            "version": "%s build%s" % (match["version"], match["build"]), "operation": operation}


def read_fortios_poe(runtime, device_name, key):
    device = runtime.config.devices.get(device_name)
    if device is None or device.platform != "fortios":
        raise Rejected(["PoE status requires a configured FortiOS device"], reason_codes=["action_unsupported"])
    profile = find_profile("fortios", fortios.SWITCH_POE_CYCLE, device.firmware)
    if not profile.key_pattern.fullmatch(key):
        raise Rejected(["PoE status requires the FortiSwitch serial and port key"], reason_codes=["clear_invalid_target"])
    with runtime.store.lock(device.name), _target_lock(device):
        runtime.audit.check_writable()
        try:
            scoped = runtime.store.enrollment(device.name, oneshot=True)
            if not (runtime.store.enrollment(device.name) or scoped):
                raise Rejected(["PoE status requires an enrolled device"], reason_codes=["enrollment_required"])
            with operation(runtime.access_factory(device)) as access:
                text, _ = exec_fortios.snapshot_for_audit(access)
                firmware = fortios.load(text, device.firmware).firmware
                accounts = _check_accounts(runtime, exec_fortios, access, device, text, preview=True)
                enrollment.require(runtime, device, accounts, firmware, oneshot_proof=(
                    lambda: enrollment.verify_oneshot(runtime, device, access, text, accounts, firmware)[0]
                ) if scoped else None)
                sample = exec_fortios.switch_poe_status(access, key)
        except (AccessError, OSError):
            runtime.audit.event("poe-status", device=device.name, key=key, result="rejected",
                                reason_code="state_unreadable")
            raise StateUnreadable(["the pinned FortiOS device could not be read"]) from None
        except Rejected as exc:
            runtime.audit.event("poe-status", device=device.name, key=key, result="rejected",
                                reason_code=exc.reason_codes[0])
            raise
        runtime.audit.event("poe-status", device=device.name, key=key, result="ok")
    return {"result": "ok", "device": device.name, "key": key, **sample.readback()}


def _target(runtime, device_name: str, request):
    device = runtime.config.devices.get(device_name)
    if device is None:
        raise Rejected(["device %s is not configured" % shown(device_name)])
    if request.device is not None and request.device != device.name:
        raise Rejected(["the request names device %r, but it was sent to device %r" % (request.device, device.name)])
    return device


def _known(runtime, device, request, action=None):
    known = runtime.store.request(request.request_id)
    if known is None:
        record = runtime.store.operation_for_request(request.request_id)
        if record is not None and (record.get("request_sha256") != request.fingerprint()
                                   or record["device"] != device.name):
            raise Rejected([REUSED_REQUEST], reason_codes=["request_id_reused"])
    else:
        if known["request_sha256"] != request.fingerprint() or known["device"] != device.name:
            raise Rejected([REUSED_REQUEST], reason_codes=["request_id_reused"])
        record = runtime.store.operation(known["change_id"])
        if record is None:
            raise runtime.store.unreadable(runtime.store.operations / ("%s.json" % known["change_id"]))
    if (record is not None and device.platform == "exos" and getattr(request, "table", None) == "inline-power"
            and (record.get("kind") == "poe-cycle") != (action == "poe-cycle")):
        raise Rejected([REUSED_REQUEST], reason_codes=["request_id_reused"])
    return record


def _check_submission_owner(runtime, request_id):
    if runtime.submitted_request_id != request_id and runtime.store.submission(request_id) is not None:
        raise Rejected(["This request_id belongs to admin_submit. Check admin_status."],
                       reason_codes=["request_id_reused"])



def _support_model(plan, device):
    """firmware_support of the reply; on ExtremeXOS the plan has no model (show version names none), so the reply takes
    the System Type that this operation read from show switch. The plan and its digest stay unchanged."""
    support = plan.get("firmware_support")
    if plan["platform"] == "exos" and isinstance(support, dict) and support.get("model") is None:
        model = observed_model(device.name)
        if model is not None:
            return dict(support, model=model)
    return support

def _refused_support(device, request) -> dict:
    """firmware_support of a refused ExtremeXOS preview: the support of the table's profile with the System Type that
    this preview read from show switch, like a ready preview (_support_model), when the preview read the model before
    the refusal; nothing when it did not. The refusal itself has no plan whose firmware_support it could name."""
    table = getattr(request, "table", None)
    if getattr(device, "platform", None) != "exos" or not isinstance(table, str):
        return {}
    model = observed_model(device.name)
    if model is None:
        return {}
    if getattr(request, "op", None) == "clear" and table in engine.exos.CLEAR_TABLES:
        # as engine.build_plan for a clear: the configured firmware against the measured clear builds
        support = tested.support("exos", device.firmware, engine.exos.CLEAR_FIRMWARE, function="this clear operation")
    else:
        profile = load_profiles().get(("exos", table))
        if profile is None:
            return {}
        version = firmware_warnings.observed_version(device.name)
        if profile.action and version and device.firmware == version.partition("-patch")[0]:
            # A ready port action uses the configured release after checking it against show version.
            version = device.firmware
        support = firmware_support(profile, version, model=model)
    return {"firmware_support": dict(support, model=support.get("model") or model)}


def preview(runtime, device_name: str, request, *, allow_lab=False) -> dict:
    ticket = (("save", request.fingerprint()) if getattr(request, "op", None) == "save" else None)
    try:
        device = runtime.config.devices.get(device_name)
        if device is not None and device.platform == "fabric_engine":
            _target(runtime, device_name, request)
            with runtime.store.lock(device.name), _target_lock(device):
                _budgets(runtime, device)
                with _fabric_engine_session(runtime, device) as (writer, checker):
                    _, _, plan, _ = _fabric_engine_prepared(runtime, device, request, writer, checker, preview_only=True)
            return {"result": "ready", "plan": plan, "plan_sha256": plan["plan_sha256"]}
        if device is not None and device.platform == "linux":
            from netops_admin import linux_admin

            _target(runtime, device_name, request)
            if not isinstance(request, Request) or isinstance(request, ProfileBatch):
                raise Rejected(["Linux operations need standalone approval"], reason_codes=["action_unsupported"])
            return linux_admin.preview(runtime, device, request)
        if device is not None and device.platform == ZONEFLEX:
            from . import zoneflex_execution

            if isinstance(request, (Transaction, ProfileBatch)):
                raise Rejected(["ZoneFlex operations need standalone approval"], reason_codes=["action_unsupported"])
            return zoneflex_execution.preview(runtime, device, request)
        result, refused = _preview(runtime, device_name, request, ticket=ticket, allow_lab=allow_lab)
    except BudgetExhausted:
        raise
    except Rejected:
        _count_rejection(runtime)
        raise
    if refused:
        _count_rejection(runtime)
    return result


def _preview(runtime, device_name: str, request, expected_before=ANY_STATE, undo=False, action=None,
             undo_plan=None, ticket=None, plan_out=None, *, changeset=False, allow_lab=False):
    # ticket (kind, subject): the preview is issued for the bound MCP action; every such preview first
    # withdraws the earlier one of the device, and only a ready preview is issued
    device = _target(runtime, device_name, request)
    _action(device, request, action)
    _opt_in(device, request, undo)
    measurement = _measured(runtime, device, request, allow_lab=allow_lab and not changeset)
    adapter = _adapter(device.platform, isinstance(request, Transaction), request.table)
    if adapter is exec_fortios and action == "poe-cycle":
        ticket = (action, request.fingerprint())
    with runtime.store.lock(device.name), _target_lock(device), ExitStack() as stack:
        if ticket is not None:
            runtime.store.withdraw_preview(device.name, ticket[0])
        missing = []
        adc_scope = {} if adapter is exec_fortiadc else None
        wireless_details = {} if adapter is exec_fortios and request.table == fortios_tab_wifi.WTP_PROFILE else None
        try:
            known = _known(runtime, device, request, action)
            if known is not None:
                return {"result": "known-request", "device": device.name, "change_id": known["change_id"],
                        "reasons": ["request_id already started an operation; apply returns it without running again"]}, False
            prepared = _prepared(runtime, device, adapter, request, expected_before, False, stack, missing,
                                 undo=undo, undo_plan=undo_plan, action=action, changeset=changeset,
                                 measurement=measurement, adc_scope=adc_scope, wireless_details=wireless_details)
            if measurement:
                _measurement_target(prepared[1], "undo" if undo else "apply")
            # the current leases of a DHCP address range, read for the preview only (never bound into the plan)
            leases = exec_fortios.preview_leases(prepared[0], prepared[4]) if adapter is exec_fortios else None
        except gate.Refused as exc:
            return gate_refused(device, exc), True
        except Rejected as exc:
            if isinstance(exc, secret_object.VaultValueInPlan):
                runtime.audit.event("preview-rejected", device=device.name, platform=device.platform,
                                    table=request.table, op=request.op, reason_code=exc.default_code)
            return ({"result": "rejected", "device": device.name, "reasons": list(exc.reasons), "reason_codes": list(exc.reason_codes), "reason_details": list(exc.reason_details),
                     **_refused_support(device, request)},
                    not isinstance(exc, BudgetExhausted))
        if ticket is not None and not missing:
            _issue_preview(runtime, device.name, ticket[0], ticket[1], prepared[4]["plan_sha256"])
        if adc_scope and not missing:
            try:
                tag = fortiadc_admin_session_scope.encrypted_tag(runtime.store.secret_tag_key(), adc_scope)
                runtime.store.issue_preview(device.name, ADC_ENC_PREVIEW, {
                    "subject": request.fingerprint(), "sha256": prepared[4]["plan_sha256"], "encrypted_tag": tag,
                    "issued_at": runtime.store.budget_now(),
                })
            except (OSError, StateUnreadable):
                prepared[7][ADC_ENC_COVERAGE + "preview-unavailable"] = audit_gate.NOT_EVALUATED
        if plan_out is not None and not missing:
            if callable(plan_out):
                plan_out(prepared[4], prepared[1])
            else:
                plan_out.append(prepared[4])
    plan, audit_before, coverage = prepared[4], prepared[5], prepared[7]
    irreversible = plan["op"] in ("clear", "save", "failover", "reboot", "execute", *engine.CISCO_EXEC_ACTIONS)
    scoped = plan["table"] in RUNTIME_TABLES.get(plan["platform"], ())
    maintenance = plan["platform"] == "eos" and plan["table"] in EOS_INDIVIDUAL_KINDS
    action = plan.get("oneshot")
    warnings = []
    if plan["platform"] == "fortios" and plan["table"] == fortios_tab_webfilter.ENTRIES and plan["op"] == "create":
        snapshot = fortios.load(prepared[1], plan["firmware"], vdom=plan.get("vdom"))
        warnings = fortios_tab_webfilter.preview_warnings(snapshot, plan["key"], plan["predicted"]["after"])
    return {
        "result": "rejected" if missing else ("preflight-only" if plan["op"] == cisco_maintenance.OP else "ready"),
        "reasons": [reason for exc in missing for reason in exc.reasons],
        "reason_codes": [code for exc in missing for code in exc.reason_codes],
        "reason_details": [detail for exc in missing for detail in exc.reason_details],
        "device": device.name,
        "platform": plan["platform"],
        **({"vdom": plan["vdom"]} if "vdom" in plan else {}),
        "firmware": plan["firmware"],
        "firmware_support": _support_model(plan, device),
        "table": plan["table"],
        "op": plan["op"],
        "key": plan["key"],
        "predicted": plan["predicted"],
        "commands": list(plan["commands"]),
        "inverse_commands": len(plan["inverse"]),
        "prechecks": list(plan["prechecks"]),
        "rollback_evidence": plan["rollback_evidence"],
        **({"warnings": warnings} if warnings else {}),
        **({"lab_measurement": True} if measurement else {}),
        **({"oneshot": action} if action else {}),
        **({"cycle_state": plan["cycle_state"]} if "cycle_state" in plan else {}),
        **({EXOS_SAVE_MODE: plan[EXOS_SAVE_MODE]} if EXOS_SAVE_MODE in plan else {}),
        **({"port_impact": plan["port_impact"]} if "port_impact" in plan else {}),
        **({"wireless_impact": {**plan["wireless_impact"], **(wireless_details or {})}}
           if "wireless_impact" in plan else {}),
        **({"endpoint_impact": plan["endpoint_impact"]} if "endpoint_impact" in plan
           and (action or scoped or plan["table"] in (ios.WIRELESS_CLIENT, engine.junos.admin_access.DHCP,
                                                      fortios_tab_wifi.WTP, fortios_tab_wifi.WTP_PROFILE)
                or (plan["platform"] == "ruckus" and plan["table"] in engine.ruckus.radio.TABLES)
                or plan["op"] in engine.CISCO_EXEC_ACTIONS or (plan["platform"] == "fortiadc"
                    and plan["table"] in adc_counters.TABLES | engine.ADC_EXECUTE_TABLES)) else {}),
        **({"operations": [
            {field: step[field] for field in ("table", "op", "key", "predicted", "commands", "inverse",
                                            "prechecks", "firmware_support", "endpoint_impact", "port_impact")
             if field in step} for step in plan["batch_steps"]
        ]} if "batch_steps" in plan else {}),
        **({"policy_order": plan["policy_order"], "inverse_identity_changes": plan["inverse_identity_changes"]}
           if "policy_order" in plan else {}),
        **({"snapshot_input": plan["snapshot_input"]} if plan["platform"] == "ruckus" else {}),
        "plan_sha256": plan["plan_sha256"],
        "audit_findings_before": audit_gate.finding_count(audit_before),
        "audit_unevaluated": audit_gate.unevaluated(audit_before),
        "audit_coverage": coverage,
        "safeguard_seconds": None if irreversible or maintenance or action or scoped or plan.get("secret_operation") else device.safeguard_seconds,
        **({"return_mechanism": "manual"} if plan["op"] in engine.CISCO_EXEC_ACTIONS else
           {"return_mechanism": plan["rollback_evidence"]} if maintenance else
           {"return_mechanism": exec_fortiadc.action_return(plan["table"])} if plan["op"] == "execute" else
           {"return_mechanism": CLEAR_RETURN} if irreversible else
           {"return_mechanism": "undo"} if scoped else
           {"return_mechanism": adapter.RETURN_MECHANISM} if _compensating(adapter) else {}),
        # the FortiADC virtual servers whose service the change stops (maintain or disable)
        **({"service_outage": list(plan["service_outage"])} if "service_outage" in plan else {}),
        **({"dhcp_leases": leases} if leases is not None else {}),
    }, bool(missing)


def _clear_target(platform, request):
    if request.table == cisco_capture_profiles.EPC:
        return cisco_capture_profiles.capture_target(platform, request)
    if platform == "fortiadc" and request.table in adc_counters.TABLES:
        return adc_counters.target(request)
    if request.table == cisco_bgp_profiles.REFRESH and platform in cisco_routing.PLATFORMS:
        return cisco_bgp_profiles.refresh_target(platform, request.key, request.changes)
    if request.op == "reboot":
        return junos_maintenance.target(platform, request)
    if platform == "junos" and request.op == "failover":
        return engine.junos.srx.failover_target(request.key, request.changes)
    if platform in ios.PLATFORMS:
        return ios.clear_target(request.table, request.key, request.changes)
    if platform == "nxos":
        return nxos_clear.target(request.table, request.key, request.changes)
    if platform == "eos":
        return eos_clear.target(request.table, request.key, request.changes)
    if platform == "fortios":
        if request.table == fortios.SESSION_TABLE:
            return fortios.clear_target(request.key, request.changes)
        if request.table == fortios_lease.TABLE:
            return fortios_lease.target(request.table, request.key, request.changes)
        if request.table == fortios_ap.CLIENT:
            return fortios_ap.station_target(request.key, request.changes)
        return fortios.ipsec_target(request)
    module = {"fortiadc": fortiadc, "junos": junos_clear, "exos": engine.exos}[platform]
    return module.clear_target(request.table, request.key, request.changes)


def _prepared(runtime, device, adapter, request, expected_before, enrolling, stack, missing=None, undo=False,
              expected_plan=None, undo_plan=None, ticket=None, action=None, *, changeset=False, measurement=False,
              adc_scope=None, adc_action=None, wireless_details=None):
    if undo_plan is not None:
        admin_accounts.require_device(device, undo_plan)
    config = runtime.config
    transaction = isinstance(request, Transaction)
    batch = isinstance(request, ProfileBatch)
    clear_target = clear_firmware = None
    ha_role = None
    # the plan_sha256 an ExtremeXOS save plan had in the earlier public form (exos_save.earlier_plan_sha256)
    earlier_save_sha256 = None
    saving = not transaction and request.op == "save"
    cisco_action = not transaction and request.op in engine.CISCO_EXEC_ACTIONS
    eos_operation = not transaction and device.platform == "eos" and request.table in EOS_INDIVIDUAL_KINDS
    eos_restore_text = None
    if eos_operation and changeset:
        raise Rejected(["EOS maintenance requires an individual operation"], reason_codes=["changeset_step_not_returnable"])
    ios_service_change = adapter is exec_ios and not transaction and (saving or request.table in ios.ios_services.TABLES)
    xe_service = device.platform == "iosxe" and (
        (ios_service_change and not saving) or (batch and any(step.table in ios.ios_services.TABLES for step in request.changes)))
    if not (transaction or batch):
        engine.cisco_snmp_profile.reject_user_update(device.platform, request)
    guard = getattr(adapter, "request_prechecks", None)
    if guard is not None and not transaction:
        # a request the platform refuses by its target alone (Ruckus: a WLAN Admin may not write) is
        # refused before the device is contacted
        guard(device, request)
    scoped = not transaction and not batch and request.table in RUNTIME_TABLES.get(device.platform, ())
    if scoped and (changeset or enrolling):
        raise Rejected(["FortiOS runtime actions require a separate request on an enrolled target"],
                       reason_codes=["action_unsupported"])
    if not transaction and not scoped:
        if request.op in ("clear", "failover", "reboot"):
            clear_target = _clear_target(device.platform, request)
        elif request.op == "execute":
            module = adc_ha if request.table in adc_ha.TABLES else adc_maintenance
            clear_target = module.target(request, device)
    adc_role_action = isinstance(clear_target, adc_ha.HAAction)
    fos_clear = scoped or (clear_target is not None and adapter is exec_fortios and request.table == fortios.SESSION_TABLE)
    ios_clear = clear_target is not None and adapter is exec_ios
    cisco_snmp = not (transaction or batch) and device.platform in engine.cisco_port_settings.PLATFORMS \
        and request.table == engine.cisco_snmp_profile.USER
    cisco_identity_change = not (transaction or batch) and cisco_accounts.supports(device.platform, request.table)
    if changeset and not transaction and device.platform == "junos" and getattr(request, "table", None) in junos_aaa.TABLES:
        raise Rejected(["Junos AAA changes require an individual operation"],
                       reason_codes=["changeset_step_not_returnable"])
    if (cisco_snmp or cisco_identity_change) and changeset:
        raise Rejected(["Cisco user and identity management requires an individual operation"],
                       reason_codes=["changeset_step_not_returnable"])
    count = len(request.operations) if transaction else len(request.changes) if batch else 1
    export = _write_preflight(runtime, device, count, ios_enrolling=enrolling and adapter is exec_ios)
    audit_input = None
    try:
        access = stack.enter_context(operation(runtime.access_factory(device)))
        if transaction:
            access = schema_runtime.Access(access, device)
        else:
            access = iosxe_wlc_profiles.channel_access(access, device, request.table, request.key)
        if adapter is exec_exos_acl:
            access = exec_exos_acl.wrap_access(access, request.key)
        if fos_clear:
            model, clear_firmware, hostname = adapter.clear_identity(access)
            if adapter.clear_identity(access, check=True) != (model, clear_firmware, hostname):
                raise Rejected(["the FortiOS check account sees another device or scope"],
                               reason_codes=["clear_scope_unverified"])
            checksum = adapter.clear_checksum(access)
            if adapter.clear_checksum(access, check=True) != checksum:
                raise Rejected(["the FortiOS accounts see different configuration checksums"],
                               reason_codes=["clear_scope_unverified"])
            profiles = adapter.clear_query(access, "show system accprofile")
            accounts = _check_accounts(runtime, adapter, access, device, profiles, preview=missing is not None,
                                       enrolling=enrolling)
            before_text = ""
            if device.audit_policy:
                before_text, audit_input = exec_fortios.snapshot_for_audit(access)
        else:
            if device.platform == "fortios" and not saving:
                before_text, audit_input = exec_fortios.snapshot_for_audit(access)
            else:
                before_text = _snapshot(access, adapter, request.table)
            if adapter is exec_fortiadc and not adc_role_action:
                ha_role = fortiadc.require_ha_write(access, preview=missing is not None)
                if ha_role == "primary" and expected_plan is None and missing is None and not enrolling and not undo:
                    raise Rejected(["FortiADC HA apply requires the approved preview's plan_sha256"],
                                   reason_codes=["fortiadc_ha_preview_required"])
            accounts = _check_accounts(runtime, adapter, access, device, before_text, preview=missing is not None,
                                       enrolling=enrolling)
            # a clear installs no safeguard, so the safeguard of someone else's operation does not concern it
            lease_clear = clear_target is not None and adapter is exec_fortios and request.table == fortios_lease.TABLE
            leftovers = ([] if ios_service_change or lease_clear or (clear_target is not None and adapter in (exec_ios, exec_nxos, exec_junos, exec_eos))
                         else adapter.leftovers(access))
            if leftovers:
                codes = ["rollback_timer_pending"] if adapter is exec_ios else (
                    ["eos_config_session_pending"] if adapter is exec_eos else None)
                raise Rejected(["a safeguard of an earlier operation is still installed: %s" % ", ".join(leftovers)],
                               reason_codes=codes)
            hostname = adapter.hostname(access, before_text)
            spec = adapter.prompt_spec(hostname)
        if not (ios_clear or fos_clear):
            if clear_target is not None and adapter in (exec_nxos, exec_eos):
                # a clear writes no configuration: the preconditions of a timed return do not apply
                clear_firmware, reasons = adapter.clear_device_prechecks(access, device, before_text), []
            elif isinstance(clear_target, junos_maintenance.Target):
                reasons = []
            elif clear_target is not None and adapter is exec_junos:
                reasons = adapter.prechecks(access, device, before_text, spec, clearing=True)
            elif adapter is exec_exos and (saving or request.table in exec_exos.RUNNING_ONLY):
                reasons = adapter.prechecks(access, device, before_text, spec, allow_unsaved=True)
            elif adapter is exec_ios and action in CYCLE_KINDS and oneshot.kind(
                    load_profiles().get((device.platform, request.table)), device.platform):
                reasons = adapter.prechecks(access, device, before_text, spec, port_action=True)
            elif xe_service:
                reasons = adapter.prechecks(access, device, before_text, spec, allow_unsaved=True)
            elif saving or cisco_action or eos_operation or cisco_snmp and adapter in (exec_ios, exec_nxos):
                # The SNMP user inventory is changed without the running-config safeguard.
                reasons = adapter.prechecks(access, device, before_text, spec, saving=True)
            else:
                reasons = adapter.prechecks(access, device, before_text, spec)
            if reasons:
                raise Rejected(reasons)
            ports = (adapter.ports(access, request.table, request.changes) if adapter is exec_exos
                     else adapter.ports(access, request.table))
    except SSHConnectionRefused as exc:
        raise exc.rejection() from None
    except AuditSessionLost as exc:
        if adapter is exec_fortiadc and clear_target is not None:
            raise Rejected(["the FortiADC configuration could not be read before the clear"],
                           reason_codes=["clear_readback_unreadable"]) from None
        raise fortiadc_audit_rejected(exc.failure) from None
    except SnapshotRejected as exc:
        if ios_service_change and exc.category != SNAPSHOT_FIRMWARE_MISMATCH:
            code = ios_save.UNREADABLE if saving else "ios_service_read_unreadable"
            raise Rejected(["the IOS running configuration is incomplete or unreadable"], reason_codes=[code]) from None
        raise
    except Rejected:
        raise
    except Exception as exc:
        if batch and isinstance(exc, AccessError):
            raise adapter.batch_read_error(exc) from None
        if adapter is exec_junos and request.table in engine.junos.ADMIN_PROFILES and isinstance(
                exc, (AccessError, TimeoutError)):
            exec_junos.admin_profile_read_failure(exc)
        if adapter is exec_exos and request.table == "vlan" and isinstance(exc, (AccessError, OSError, EOFError)):
            raise StateUnreadable(["the Switch Engine VLAN preflight could not read the device"]) from None
        if adapter is exec_nxos and isinstance(exc, AccessError) and (
                saving or request.table in engine.nxos.SERVICE_TABLES):
            raise exec_nxos.service_read_error(exc, saving=saving) from None
        if adapter is exec_ios and not transaction and request.table in ios.DHCP_TABLES and isinstance(
                exc, (AccessError, TimeoutError)):
            raise exec_ios.dhcp_read_failure(exc) from None
        if ios_service_change and isinstance(exc, AccessError):
            timed_out = re.search(r"timeout|timed out|within", str(exc), re.I)
            code = (ios_save.TIMEOUT if timed_out else ios_save.UNREADABLE) if saving else (
                "ios_service_read_timeout" if timed_out else "ios_service_read_unreadable")
            raise Rejected(["the IOS device read failed before any change"], reason_codes=[code]) from None
        if ios_clear and isinstance(exc, AccessError):
            raise exec_ios.clear_access_error(exc, clear_target) from None
        if ios_clear or (clear_target is not None and adapter is exec_fortiadc):
            platform = "IOS" if ios_clear else "FortiADC"
            raise Rejected(["the %s configuration could not be read before the clear" % platform],
                           reason_codes=["clear_readback_unreadable"]) from None
        if fos_clear:
            raise Rejected(["the FortiOS configuration could not be read before the clear"],
                           reason_codes=["clear_readback_unreadable"]) from None
        raise Rejected(["the device could not be read before any change: %s" % exc]) from None
    cisco_prediction = None
    if scoped:
        prepared = exec_fortios.prepare_scoped(access, device, request, undo_plan)
        plan = engine.build_fortios_runtime_plan(device, request, prepared, firmware=clear_firmware,
                                                 model=model, checksum=checksum)
    elif cisco_action:
        firmware = device.firmware or engine.nxos.firmware_of(before_text)
        recovery = None
        if request.op == cisco_restore.OP:
            selected = cisco_restore.target(device.platform, request)
            before, after, notes, cisco_prediction = cisco_restore.prepare(access, device, selected, before_text, firmware)
            commands = [selected.command]
            if selected.recovery is not None:
                recovery = selected.recovery.command
        else:
            before, after, notes, commands = cisco_maintenance.upgrade_plan(access, device, request, before_text, firmware)
        plan = engine.build_cisco_action_plan(
            device, firmware, request, before, after, notes, commands,
            cisco_restore.configuration_digest(device.platform, firmware, before_text), recovery=recovery)
    elif isinstance(clear_target, junos_maintenance.Target):
        observed, _ = junos_maintenance.observe(access)
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed)
        plan["prechecks"].extend(junos_maintenance.prechecks(access, before_text, spec))
    elif isinstance(clear_target, cisco_capture_profiles.CaptureTarget):
        observed = cisco_capture_profiles.capture_prechecks(access, device, clear_target, before_text)
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed)
    elif isinstance(clear_target, cisco_bgp_profiles.RefreshTarget):
        observed = _cisco_bgp_prechecks(access, device, clear_target, request, before_text)
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed, firmware=clear_firmware)
    elif clear_target is not None and adapter is exec_fortios and request.table == fortios.IPSEC_TUNNEL:
        observed = exec_fortios.prepare_ipsec(access, device, before_text, clear_target)
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed)
    elif saving and adapter is exec_exos:
        plan, denied, earlier_save_sha256 = exos_save.prepare(access, device, request, before_text, spec)
        if denied is not None:
            if missing is None:
                raise denied
            missing.append(denied)
    elif fos_clear:
        observed = adapter.clear_checked_observation(access, clear_target, clear_firmware,
                                                     protected=device.protected)
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed, firmware=clear_firmware,
                                       model=model, checksum=checksum)
    elif isinstance(clear_target, (adc_ha.HAAction, adc_maintenance.MaintenanceAction)):
        peer_access = None
        if adc_role_action:
            peer = config.devices.get(clear_target.peer)
            adc_ha.require_peer(device, peer)
            stack.enter_context(runtime.store.lock(peer.name))
            stack.enter_context(_target_lock(peer))
            _write_preflight(runtime, peer)
            peer_access = stack.enter_context(operation(runtime.access_factory(peer)))
        observed = exec_fortiadc.action_state(access, device, clear_target, peer_access)
        plan = engine.build_clear_plan(device, exec_fortiadc.action_snapshot(access), request, clear_target, observed)
        if adc_action is not None:
            adc_action.update(target=clear_target, peer=peer_access)
    elif clear_target is not None and adapter is exec_fortiadc:
        firmware, observed = adapter.clear_prechecks(access, device, adapter.prompt_spec(hostname),
                                                     clear_target, before_text)
        config_text = (exec_fortiadc.action_snapshot(access)
                       if isinstance(clear_target, adc_counters.CounterAction) else before_text)
        plan = engine.build_clear_plan(device, config_text, request, clear_target, observed, firmware=firmware)
    elif ios_clear:
        observed = exec_ios.clear_prechecks(access, device, clear_target, before_text)
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed)
    elif clear_target is not None and adapter is exec_fortios:
        try:
            observed = (exec_fortios.wireless_station(access, clear_target, device.protected, check=True)
                        if request.table == fortios_ap.CLIENT else exec_fortios.observe_clear(access, clear_target))
        except Rejected:
            raise
        except Exception as exc:
            raise Rejected(["the device could not be read before any change: %s" % exc]) from None
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed)
    elif clear_target is not None:
        observed = adapter.observe_clear(access, request.table, clear_target)
        try:
            checked = adapter.clear_prechecks(access, device, request.table, clear_target, observed, before_text)
        except Rejected:
            raise
        except Exception as exc:
            raise Rejected(["the device could not be read before any change: %s" % exc]) from None
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed, firmware=clear_firmware)
        plan["prechecks"].extend(checked)
    elif saving and adapter is exec_ios:
        plan = engine.build_save_plan(device, before_text, request, ios_save.read(access, device.firmware, before_text))
    elif saving:
        diff = (exec_nxos.read_save_diff(access) if adapter is exec_nxos else eos_save.read_diff(access))
        plan = engine.build_save_plan(device, before_text, request, diff)
        if adapter is exec_eos:
            try:
                eos_save.compare_check(access, diff)
            except Rejected as exc:
                if missing is None:
                    raise
                missing.append(exc)
    elif eos_operation:
        if request.table == eos_maintenance.BOOT_TABLE:
            plan = eos_maintenance.prepare_boot(access, device, request, before_text)
        elif request.table == eos_maintenance.RESTORE_TABLE:
            enrolled = cisco_accounts.inventory(device, runtime.store.baseline_document(device.name))
            plan, eos_restore_text = eos_maintenance.prepare_restore(access, device, request, before_text, enrolled)
        else:
            plan = eos_snmp_user.prepare(runtime, access, device, request, before_text)
    elif cisco_snmp:
        plan = engine.cisco_snmp_profile.user_plan(device.platform, before_text, device, access, request,
                                                  runtime.store.secret_tag_key())
    elif cisco_identity_change:
        plan = cisco_accounts.plan_change(runtime, access, device, request, before_text, undo=undo_plan is not None)
        if undo_plan and undo_plan["table"] in (cisco_accounts.USER, eos_identity.KEY):
            original = runtime.store.operation(request.request_id.removeprefix("undo-"))
            if (not original or (original.get("cisco_after") or {}).get("target")
                    != cisco_accounts.target_tag(runtime, undo_plan, before_text)):
                raise Rejected(["the original Cisco account identity changed"], reason_codes=["undo_identity_mismatch"])
    elif transaction:
        plan = schema_runtime.build(device, request, before_text, enrolling=enrolling)
    elif batch:
        batch_options = {"baseline_text": before_text} if adapter is exec_junos else {}
        # a firewall policy a batch recreates keeps its UUID only when the device lets a user set it
        policy_restore = adapter is exec_fortios and any(
            change.table == fortios.POLICY_TABLE and (change.op == "delete" or undo_plan is not None)
            for change in request.changes)
        manual_uuid = policy_restore and exec_fortios.manual_policy_uuid(access)
        plan, batch_prediction = engine.build_batch(
            device.platform, before_text.encode("utf-8"), request, device.firmware, device.protected,
            device=device.name, undo_plan=undo_plan, manual_policy_uuid=manual_uuid,
            check=lambda step, text, earlier: adapter.batch_prechecks(
                access, device, step, text, earlier, undo=undo, **batch_options))
        if xe_service:
            plan["prechecks"].append("The IOS XE service batch changes running configuration only")
    else:
        policy_restore = adapter is exec_fortios and request.table == fortios.POLICY_TABLE and (
            request.op == "delete" or (undo_plan is not None and undo_plan["op"] == "delete"))
        manual_uuid = policy_restore and exec_fortios.manual_policy_uuid(access)
        vacm = engine.cisco_snmp_vacm
        snmp_notify = None
        if (device.platform, request.table) == ("iosxe", vacm.GROUP):
            rows = vacm.groups(vacm.read(access, "show snmp group", check=False))
            snmp_notify = vacm.generated_notify(rows, request.key)
        plan = engine.build_plan(device.platform, before_text.encode("utf-8"), request,
                                 firmware=device.firmware, protected=device.protected, enrollment_probe=enrolling,
                                 ports=ports, undo=undo, device=device.name, undo_plan=undo_plan,
                                 manual_policy_uuid=manual_uuid, live_fortiadc_snmp=adapter is exec_fortiadc,
                                 vdom=getattr(device, "vdom", None), snmp_notify=snmp_notify,
                                 defer_fortios_tagged_check=(adapter is exec_fortios and action is not None
                                     and (not device.check_address or device.check_address == device.address)
                                     and gate.modes(device.name)[gate.AXIS] == gate.ENFORCE),
                                 # the SysName of show switch: the name in effect on a switch with its factory name
                                 **({"exos_sysname": hostname}
                                    if adapter is exec_exos and request.table == exos_services.NAME else {}),
                                 # the System Type of show switch when a port link configuration has no vsm module
                                 **({"exos_model": exec_exos.link_model(access, before_text)}
                                    if adapter is exec_exos and request.table in exec_exos.exos_g44.TABLES else {}),
                                 # the System Type of show switch for a virtual router (create option by model)
                                 **({"exos_model": exec_exos.vr_model(access)}
                                    if adapter is exec_exos and request.table == exec_exos.exos.exos_vlan_vr.VR
                                    else {}),
                                 **({"trusthost_key": runtime.store.secret_tag_key()}
                                    if adapter is exec_fortios and request.table == fortios_tab_admin.TABLE else {}))
        if device.platform == "junos" and request.table in junos_aaa.TARGETS:
            junos_aaa.bind(access, runtime.store.secret_tag_key(), plan, request, before_text, undo_plan,
                           applying=missing is None)
            plan["plan_sha256"] = engine.plan_digest(plan)
        if plan.get("secret_operation") == SECRET_CREATE:
            # the vault values are read once for the operation; the plan binds their tags
            secret_object.bind_create(runtime, device, access, plan)
        elif adapter is exec_fortios and plan["op"] == "update" and fortios_tables.secret_attrs(plan["table"]):
            secret_object.check_update(runtime, access, plan)
        elif plan.get("exos_secret"):
            # the vault values and the encrypted device values of the write are read once; the plan binds their tags
            exos_secrets.bind(runtime, access, plan, before_text, find_profile("exos", plan["table"], plan["firmware"]))
        if adapter is exec_fortios and plan["table"] == fortios_tab_admin.API_TABLE and undo_plan is not None:
            if undo_plan.get("api_checksum") is None:
                raise Rejected(["the original API administrator operation has no starting checksum"],
                               reason_codes=["undo_not_applicable"])
            plan["api_return_checksum"] = undo_plan["api_checksum"]
    # admin_gate: right after firmware_support is known from the fresh identity read, before the approvable plan of a
    # preview and before the first write of an apply
    _gate(device, plan, _gate_kind(plan, undo=undo, enrolling=enrolling, transaction=transaction, batch=batch,
                                   scoped=scoped, action=action), preview=missing is not None)
    if adapter is exec_fortiadc and clear_target is None:
        audited = _fortiadc_audit_read(access)
        fortiadc_healthcheck.check_audit_references(audited, plan)
        plan["fortiadc_audit_rest_sha256"], encrypted = fortiadc_admin_session_scope.fingerprint(audited, plan)
        if plan.get("fortiadc_snmp"):
            if not fortiadc_admin_session_scope.target_matches(audited, plan, side="before"):
                raise fortiadc_snmp.refusal("the FortiADC export disagrees on the SNMPv3 user")
            fortiadc_snmp.bind_bundle(access, plan, runtime.store.secret_tag_key(), previous=undo_plan)
        if adc_scope is not None:
            adc_scope.update(encrypted)
        plan["plan_sha256"] = engine.plan_digest(plan)
    if adapter is exec_fortiadc and expected_plan is not None and ticket is None and not (saving or clear_target or batch):
        # FortiADC: HA role, then the approved hash, then the prechecks that read the member health (as the direct
        # pool member commands); the hash binds nothing the prechecks add
        early = {**plan, "fortiadc_ha_role": ha_role} if ha_role == "primary" else plan
        if engine.plan_digest(early) != expected_plan:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"],
                           reason_details=[{"code": "plan_changed", "expected": expected_plan,
                                            "actual": engine.plan_digest(early)}])
    try:
        # admin_gate enforce: the port check of a one-shot action decides on the facts these prechecks read
        with port_guard.observing() as port_facts:
            try:
                reasons = [] if saving or clear_target or batch or cisco_snmp or cisco_action or eos_operation else adapter.plan_prechecks(
                    access, device, plan, before_text,
                    **({"preview_details": wireless_details} if wireless_details is not None else {}),
                    **({"undo": True} if undo and adapter in (exec_ios, exec_eos, exec_fortiadc, exec_exos, exec_nxos) else {}))
            except Rejected as exc:
                port_guard.before_consent(plan, port_facts, exc)
                raise
        if "api_return_checksum" in plan:
            original = runtime.store.operation(undo_plan.get("safeguard_id"))
            checksum = (original or {}).get("api_after_checksum")
            if checksum is None:
                raise Rejected(["the original API administrator operation has no verified post-write checksum"],
                               reason_codes=["undo_not_applicable"])
            if checksum != plan["api_checksum"]:
                raise Rejected(["the current API administrator checksum differs from the verified original result"],
                               reason_codes=["plan_changed"])
        if not reasons:
            port_guard.enforce(plan, port_facts)
        if plan.get("oneshot"):
            plan["oneshot"] = oneshot.with_neighbor_return(plan["oneshot"], plan)
        if endpoint_neighbors.approved_switch(plan):
            if adapter is exec_nxos and exec_nxos.timer_seconds(device) < exec_nxos.switch_bounce_budget(device):
                raise Rejected([exec_nxos.SWITCH_MARGIN_REASON], reason_codes=[exec_nxos.SWITCH_MARGIN_CODE])
        if changeset and adapter is exec_exos and plan["table"] == "vlan" and plan["op"] == "create" and not undo:
            exec_exos.changeset_vlan_ports(access, plan, before_text)
        if admin_accounts.is_plan(plan):
            other_admins = admin_accounts.bind_plan(access, device, plan, accounts, adapter.clock, time.monotonic)
            if missing is not None and other_admins:
                plan["prechecks"].append("Other visible administrators: " + json.dumps(other_admins))
    except Rejected:
        raise
    except Exception as exc:
        raise Rejected(["the device could not be read before any change: %s" % exc]) from None
    if reasons:
        raise Rejected(reasons)
    if adapter is exec_ruckus and plan["table"] == engine.ruckus.management.TRAP_TABLE and undo_plan:
        original_tag = undo_plan.get("ruckus_community_tag")
        if original_tag != plan["ruckus_community_tag"]:
            raise Rejected(["the sole SNMPv2 receiver community differs from its approved tag"],
                           reason_codes=["ruckus_trap_readback_mismatch"])
    scoped_proof = None
    if adapter is exec_fortios and plan.get("oneshot"):
        def scoped_proof():
            return enrollment.verify_oneshot(runtime, device, access, before_text, accounts, plan["firmware"])[0]
    if missing is not None:
        try:
            enrollment.require(runtime, device, accounts, plan["firmware"], oneshot_proof=scoped_proof)
        except Rejected as exc:
            missing.append(exc)
    elif not enrolling:
        enrollment.require(runtime, device, accounts, plan["firmware"], migrate=True, oneshot_proof=scoped_proof)
    elif export not in ("acknowledged", "pending") and (runtime.require_export or export != "not-configured"):
        requirement = "a healthy configured audit export" if runtime.require_export else "an available operation audit"
        raise Rejected(["enrollment requires " + requirement])
    # a FortiOS batch is written step by step, so the limit applies to each step (the safeguard script limit to all)
    sized = ([step for step in plan["batch_steps"]] if batch and plan["platform"] == "fortios" else [plan])
    if plan.get("oneshot"):
        sized = [dict(step, inverse=[]) for step in plan["oneshot"]["steps"]]
    if any(len(step[field]) > config.limits["plan_commands"] for step in sized for field in ("commands", "inverse")):
        raise Rejected(["the plan holds more than %d commands" % config.limits["plan_commands"]])
    if undo_plan is not None and engine.legacy_fortios(undo_plan):
        _require_legacy_after(access, undo_plan)
    if isinstance(expected_before, BatchUndoIdentity):
        _require_batch_identity(undo_plan, expected_before, before_text)
        expected_before = ANY_STATE
    if undo_plan and engine.tracks_registered_fortios_uuid(undo_plan):
        uuid = fortios.object_uuid(expected_before.get("uuid"))
        if uuid is None:
            # an operation journaled without the UUID read back after its create (before the identity binding, or a
            # record edited by hand) cannot prove that the current object is the one it created
            raise Rejected(["the original operation has no verified object identity"],
                           reason_codes=["undo_identity_mismatch"])
        snapshot = fortios.load(before_text, plan["firmware"], vdom=plan.get("vdom"))
        entry = (snapshot.entries(plan["table"]) or {}).get(plan["key"])
        if entry is None or fortios.object_uuid(entry.value("uuid")) != uuid:
            raise Rejected(["the object identity differs from the original creation"],
                           reason_codes=["undo_identity_mismatch"])
        expected_before = undo_plan["predicted"]["after"]
    if expected_before is not ANY_STATE:
        observed = plan["predicted"]["before"]
        if undo_plan and plan["platform"] == "fortios" and plan["table"] == fortios.SWITCH_PORT:
            observed = engine.check_view(undo_plan, observed)
        if undo_plan and plan["platform"] == "eos" and plan["table"] == "interface" and "state_schema" not in undo_plan:
            observed = engine.eos.legacy_interface_state(observed)
            expected_before = engine.eos.legacy_interface_state(expected_before)
        if undo_plan and plan["platform"] == "exos" and plan["table"] == "ports" and "state_schema" not in undo_plan:
            observed = {name: value for name, value in observed.items() if name != "description-string"}
        if undo_plan and plan["platform"] == "junos" and plan["table"] == "interface" and "state_schema" not in undo_plan:
            # Before junos port maintenance, link parameters were outside the object state and stayed untouched by an undo.
            link = set(engine.junos.LINK_PARAMETERS)
            if all(link.isdisjoint(state or {}) for state in undo_plan["predicted"].values()):
                observed = {name: value for name, value in observed.items() if name not in link}
        if (undo_plan and plan["platform"] == "ruckus" and plan["table"] == engine.ruckus.TABLE
                and expected_before is not None and observed is not None
                and engine.ruckus.SECURITY_FIELDS.keys().isdisjoint(expected_before)):
            observed = {name: value for name, value in observed.items() if name not in engine.ruckus.SECURITY_FIELDS}
        if (undo_plan and plan["platform"] == "fortios" and plan["table"] == fortios.POLICY_TABLE
                and undo_plan["op"] == "create" and expected_before is not None and "uuid" not in expected_before):
            # the identity of the created policy was checked against the journaled UUID above
            observed = {name: value for name, value in observed.items() if name != "uuid"}
        if scoped and plan["table"] == fortios_scoped_actions.QUARANTINE and observed is not None:
            observed = {name: observed[name] for name in ("created", "expires", "cause")}
        if observed != expected_before:
            raise Rejected(["the object differs from the state the undo was planned against"],
                           **({"reason_codes": ["undo_identity_mismatch"]} if scoped else {}))
    if undo_plan and "exos_acl_file_sha256" in plan:
        if plan["exos_acl_file_sha256"] != undo_plan.get("exos_acl_file_sha256"):
            engine.exos_acl.unsafe("Switch Engine policy file changed since the original attachment operation")
    if device.platform == "exos" and action in CYCLE_KINDS and not plan.get("oneshot"):
        plan["cycle_action"] = action
    if device.platform == "exos" and plan["op"] != "save" and "batch_steps" not in plan:
        plan[EXOS_SAVE_MODE] = EXOS_RUNNING_ONLY if plan["table"] in exec_exos.RUNNING_ONLY else EXOS_SAVED
    if ha_role == "primary":
        plan["fortiadc_ha_role"] = ha_role
        plan["prechecks"].append("FortiADC primary with a synchronized secondary")
    if measurement:
        plan["lab_measurement_pin"] = device.host_key_fingerprint
    if {"cycle_state", "port_impact", "cycle_action", "acl_attachment_links", "link_before",
        "exos_acl_file_sha256", "fortiadc_ha_role", "accounts_fp", "lab_measurement_pin", "api_checksum",
        "fortiadc_audit_rest_sha256", "cisco_link_was_up", junos_aaa.AUTHORIZATION, "wireless_impact",
        "ruckus_community_tag", EXOS_SAVE_MODE}.intersection(plan):
        plan["plan_sha256"] = engine.plan_digest(plan)
    if engine.matches_legacy_ruckus_approval(plan, before_text, expected_plan):
        raise Rejected(["the approved Ruckus preview used an earlier redaction form; run a new preview"],
                       reason_codes=["redaction_version_changed"])
    if earlier_save_sha256 is not None and expected_plan == earlier_save_sha256:
        # an ExtremeXOS save approved in the public form before redacted-v2 (exos_save.earlier_plan_sha256): the same
        # state previewed again gives another plan_sha256, so the advice is a new preview, not a changed device
        raise exos_save.redaction_changed()
    if expected_plan is not None and ticket is not None:
        # MCP undo - the hash must be the one of the issued undo preview (used up here), and the
        # refusal never names the current plan_sha256, which the action would accept
        _redeem_preview(runtime, device.name, ticket[0], ticket[1], expected_plan, "plan_changed")
        if plan["plan_sha256"] != expected_plan:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"],
                           reason_details=[{"code": "plan_changed", "expected": expected_plan}])
    elif expected_plan is not None and plan["plan_sha256"] != expected_plan:
        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"],
                       reason_details=[{"code": "plan_changed", "expected": expected_plan,
                                        "actual": plan["plan_sha256"]}])
    raw_text = None
    try:
        policy = device.audit_policy
        plan["device"] = device.name
        # FortiOS planning and auditing use the two forms of the same read.
        raw_text = (exec_fortios.audit_source(access, before_text, audit_input)
                    if device.platform == "fortios" and not saving and before_text else None)
        audit_text = raw_text or before_text
        if cisco_action:
            predicted_text = cisco_prediction or audit_text
        elif eos_restore_text is not None:
            predicted_text = eos_restore_text
        elif scoped or clear_target is not None or saving or cisco_snmp or eos_operation or plan.get("oneshot"):
            predicted_text = audit_text
        elif batch:
            # the raw prediction of a FortiOS batch applies its steps to the raw text, as build_batch did to the
            # public one (no step writes a secret, rule 7)
            predicted_text = (_raw_batch_prediction(raw_text, plan) if raw_text is not None and device.platform == "fortios"
                              else batch_prediction)
        elif adapter is exec_fortiadc:
            # no predicted FortiADC text; the rules read the device export before and after
            predicted_text = None
        else:
            predicted_text = (prediction.audited(prediction.snapshot_after(audit_text, plan), plan)
                              if transaction or _audited_rules(adapter) else None)
        if fos_clear and not policy:
            rule = "fortios.runtime-action" if scoped else "fortios.session-clear"
            why = "runtime-only, configuration verified by device checksum"
            audit_before = {audit_gate.UNEVALUATED + rule: (rule, audit_gate.NOT_EVALUATED, why)}
            coverage, predicted_findings = {rule: audit_gate.NOT_EVALUATED}, []
        elif adapter is exec_fortiadc and clear_target is not None:
            rule, state, why = AUDIT_CLEAR
            if plan["table"] in (adc_counters.TABLES | engine.ADC_EXECUTE_TABLES):
                rule, why = "fortiadc.operational-action", "full configuration export compared by SHA-256 with ENC values masked"
            audit_before = {audit_gate.UNEVALUATED + rule: (rule, state, why)}
            coverage, predicted_findings = {rule: state}, []
        elif adapter is exec_fortiadc:
            audit_before = audit_gate.baseline(device.platform, audited.text, device.name, None, context=audited.context)
            coverage = audit_gate.evaluate(device.platform, audited.text, None, audit_gate.plan_tables(plan),
                                           audit_before, context=audited.context)
            predicted_findings = []
        elif not transaction and not _audited_rules(adapter):
            rule, state, why = adapter.AUDIT_NOT_RUN
            audit_before, coverage = {audit_gate.UNEVALUATED + rule: (rule, state, why)}, {rule: state}
            predicted_findings = []
        elif transaction:
            audit_before, _before_coverage = schema_runtime.audit_snapshot(plan, audit_text, policy, None,
                                                                           audit_gate.BASELINE)
            predicted_findings, coverage = schema_runtime.after_audit(plan, audit_before, predicted_text, policy)
        else:
            audit_before = audit_gate.baseline(device.platform, prediction.audited(audit_text, plan), device.name, policy)
            if undo_plan and admin_accounts.exact_undo(plan, undo_plan):
                # The original trusthost state may carry the finding its change removed.
                original = runtime.store.operation(undo_plan.get("safeguard_id"))
                historical = (original or {}).get("audit_before") or {}
                restored = audit_gate.baseline(device.platform, predicted_text, device.name, policy)
                audit_before.update({key: item for key, item in restored.items()
                                     if item[0] == "fortios.mgmt.admin-no-trusthost"
                                     and tuple(item) == tuple(historical.get(key, ()))})
            if (undo_plan and adapter is exec_exos and plan["table"] == exos_services.SYSLOG
                    and undo_plan["op"] == "create" and plan["op"] == "delete"
                    and plan["rest_sha256"] == undo_plan["rest_sha256"]):
                # An exact return to the approved pre-create state may restore the finding that the creation removed.
                restored = audit_gate.baseline(device.platform, predicted_text, device.name, policy)
                audit_before.update({key: item for key, item in restored.items()
                                     if item[0] == "exos.logging.no-syslog-target"})
            if (undo_plan and adapter is exec_fortios and plan["table"] == FORTIOS_SYSLOG
                    and plan["predicted"]["after"] == undo_plan["predicted"]["before"]
                    and plan.get("rest_sha256") is not None and plan["rest_sha256"] == undo_plan.get("rest_sha256")):
                # the undo of a syslog enabled from its defaults returns exactly the approved state before it, which
                # had no syslog target: that return may restore the finding the change removed
                restored = audit_gate.baseline(device.platform, predicted_text, device.name, policy)
                audit_before.update({key: item for key, item in restored.items()
                                     if item[0] == "fortios.logging.no-syslog-target"})
            if (undo_plan and plan["platform"] == "fortios" and plan["table"] == secret_object.COMMUNITY
                    and plan["predicted"]["after"] == undo_plan["predicted"]["before"]
                    and plan["rest_sha256"] == undo_plan["rest_sha256"]
                    and plan.get("secret_digest") is not None and plan["secret_digest"] == undo_plan.get("secret_digest")):
                # Restore only the exact finding that was present before disabling this community.
                original = runtime.store.operation(undo_plan.get("safeguard_id"))
                historical = (original or {}).get("audit_before", {})
                restored = audit_gate.baseline(device.platform, predicted_text, device.name, policy)
                audit_before.update({key: item for key, item in restored.items()
                                     if item[0] == "fortios.snmp.v1v2c-community"
                                     and tuple(item) == tuple(historical.get(key, ()))})
            coverage = audit_gate.evaluate(device.platform, predicted_text, policy, audit_gate.plan_tables(plan),
                                           audit_before)
            audit_gate.check_policy(plan, policy, predicted_text, audit_before)
            predicted_findings = audit_gate.new_blocking(device.platform, audit_before, predicted_text, device.name, policy,
                                                         None, admin_accounts.audit_tolerance(plan))
        if predicted_findings:
            # ExtremeXOS names its refusal like the Fabric Engine gate (for example the deletion of the last syslog
            # target, exos.logging.no-syslog-target); other platforms keep the generic refusal
            raise Rejected(["predicted audit findings: " + ", ".join(predicted_findings)],
                           reason_codes=["exos_audit_findings"] if device.platform == "exos" else None)
    except Rejected as exc:
        if raw_text is not None:
            # a message of the gate over the raw text names no value the boundary hides
            forbidden = getattr(access, "fortios_redaction_values", ())
            exc.reasons = [fortios_redact.scrub(reason, raw_text, forbidden=forbidden) for reason in exc.reasons]
        raise
    except Exception as exc:
        raise Rejected(["the auditor could not evaluate the snapshot before the change (%s)"
                        % type(exc).__name__]) from None
    if scoped or clear_target is not None or saving or batch or cisco_snmp or cisco_action or eos_operation:
        return access, before_text, accounts, hostname, plan, audit_before, policy, coverage
    secret_edit = adapter is exec_fortios and plan["op"] == "update" and fortios_tables.secret_attrs(plan["table"])
    role = "write" if adapter is exec_fortios and plan["table"] == fortios_tab_admin.API_TABLE else "check"
    try:
        if secret_edit:
            observed, targeted = secret_object.read_target(access.check_query_status, plan)
            if plan["table"] == secret_object.COMMUNITY:
                secret_object.matching_community_tag(before_text, targeted, plan["key"])
        else:
            observed = (adapter.observe(access, plan, before=True)
                        if "acl_attachment_links" in plan or "policy_order" in plan else adapter.observe(access, plan))
        seen = engine.observed_state(plan, observed)
    except SSHConnectionRefused as exc:
        raise exc.rejection() from None
    except Rejected as exc:
        raise Rejected(["the %s account answer about the object before the change was refused: %s"
                        % (role, "; ".join(exc.reasons))],
                       reason_codes=exc.reason_codes, reason_details=exc.reason_details) from None
    except Exception as exc:
        raise Rejected(["the %s account could not read the object before the change (%s)"
                        % (role, type(exc).__name__)]) from None
    before = engine.check_view(plan, plan["predicted"]["before"])
    if seen != before:
        if adapter is exec_exos and plan["table"] == exec_exos.exos_g44.STP_BINDING:
            exec_exos.exos_g44.binding_refuse("the check account's STPD port membership differs from the configuration")
        raise Rejected(["the %s account sees the object in another state than the snapshot" % role])
    if secret_edit:
        observed, targeted = secret_object.read_target(access.query_status, plan)
        if plan["table"] == secret_object.COMMUNITY:
            secret_object.matching_community_tag(before_text, targeted, plan["key"])
        if engine.observed_state(plan, observed) != before:
            raise Rejected(["the write account sees the object in another state than the snapshot"],
                           reason_codes=[secret_object.CHANGED])
    return access, before_text, accounts, hostname, plan, audit_before, policy, coverage


# a save keeps the reason code it had before every apply required the approved preview
SAVE_PREVIEW_REQUIRED = {"eos": "eos_save_preview_required", "nxos": "nxos_save_preview_required",
                         "ios": "ios_save_preview_required", "iosxe": "ios_save_preview_required",
                         "exos": "exos_save_preview_required"}


def _gate_kind(plan, *, undo, enrolling, transaction, batch, scoped, action):
    """The operation kind of a plan in the closed classification of the gate (gate.PIPELINE)."""
    if undo:
        return gate.UNDO
    if enrolling:
        return gate.ENROLL
    if transaction:
        return gate.SCHEMA
    if batch:
        return gate.BATCH
    op = plan.get("op")
    kind = gate.OPERATIONS.get(op)
    if kind == gate.SAVE:
        return gate.SAVE
    if action is not None or plan.get("oneshot"):
        return gate.ONESHOT
    if scoped:
        return gate.CLEAR
    # every op has an explicit entry in gate.OPERATIONS; a new op without one stays unclassified
    return kind if kind is not None else "op:%s" % op


def _gate_support(plan, kind):
    """firmware_support that the gate decides on. A schema transaction is calibrated by the operator for the build and
    has no firmware_support of its own: NetOps has not verified it (untested, tested_versions empty)."""
    if kind == gate.SCHEMA:
        return {"status": tested.UNTESTED if plan.get("firmware") else tested.UNKNOWN,
                "device_version": plan.get("firmware"), "tested_versions": []}
    return plan.get("firmware_support")


def gate_plan(device, plan, kind, *, preview, digest, support=None):
    """Decide the gate of a fresh plan; a gated plan binds the mode and the basis of the decision in plan_sha256
    (digest: the plan_sha256 function of the plan format).

    A refused preview raises gate.Refused with the plan (firmware_support and commands for information, no
    plan_sha256); a refused apply raises Rejected before any write."""
    if gate.classification(kind) == gate.NOT_GATED:
        return None
    decision = gate.evaluate(kind, plan.get("firmware_support") if support is None else support,
                             platform=device.platform, device=device.name)
    if decision["gate"] != gate.ALLOWED:
        if preview:
            raise gate.Refused(decision, plan, kind)
        raise gate.refusal(decision, kind)
    plan[engine.SECURITY_MODES] = gate.plan_field(decision)
    plan["plan_sha256"] = digest(plan)
    return decision


def _gate(device, plan, kind, *, preview):
    return gate_plan(device, plan, kind, preview=preview, support=_gate_support(plan, kind),
                     digest=schema_runtime.digest if kind == gate.SCHEMA else engine.plan_digest)


def gate_refused(device, exc) -> dict:
    """The reply of a preview that the gate refused: no plan_sha256, the plan for information only."""
    plan = exc.plan
    return {
        "result": "refused", "device": device.name, "reasons": list(exc.reasons),
        "reason_codes": list(exc.reason_codes), "reason_details": list(exc.reason_details),
        "platform": plan.get("platform"), **({"vdom": plan["vdom"]} if "vdom" in plan else {}),
        "firmware": plan.get("firmware"),
        "firmware_support": _support_model(plan, device) if "firmware_support" in plan
        else _gate_support(plan, gate.SCHEMA),
        "table": plan.get("table"), "op": plan.get("op"), "key": plan.get("key"),
        "commands": list(plan.get("commands") or []),
        **({"operations": [{field: step[field] for field in ("table", "op", "key", "commands", "firmware_support")
                            if field in step} for step in plan["batch_steps"]]} if "batch_steps" in plan else {}),
    }


def _plan_required(device, request, expected_plan, *, undo=False, enrolling=False) -> None:
    """Every apply (profile request, batch, port action or schema Transaction) needs the approved preview's plan_sha256.

    A schema Transaction is planned from the same request (request_id included), snapshot and schema binding in
    preview and apply, so its preview's plan_sha256 is the one apply computes while nothing changed.
    Only undo (it replays a recorded operation) and the operator enrollment self-test are exempt.
    The check runs before the request journal and before any device connection."""
    if expected_plan is not None or undo or enrolling:
        return
    if request.op == "save":
        reason = SAVE_PREVIEW_REQUIRED.get(device.platform, "plan_changed")
    elif engine.cisco_snmp_profile.vacm.manages(device.platform, request.table):
        reason = "snmp_vacm_preview_required"
    elif device.platform == "fortios" and request.table == fortios.PHASE2_TABLE:
        reason = "fortios_ipsec_preview_required"
    elif (device.platform == "fortios" and not isinstance(request, (Transaction, ProfileBatch))
          and fortios_tables.hooks(request.table) is not None):
        # every table of the FortiOS registry keeps the preview code of its registration
        reason = fortios_tables.hooks(request.table).preview_code
    else:
        reason = "plan_changed"
    what = ("a profile batch" if isinstance(request, ProfileBatch) else "a schema transaction"
            if isinstance(request, Transaction) else "the %s %s change" % (device.platform, request.table))
    raise Rejected(["%s requires the approved preview's plan_sha256" % what], reason_codes=[reason])


def _apply(runtime, device_name: str, request, expected_before, enrolling=False, undo=False, expected_plan=None,
           action=None, undo_plan=None, ticket=None, changeset_owner=None, *, allow_lab=False) -> dict:
    if changeset_owner is not None and expected_plan is None:
        raise Rejected(["A changeset operation requires its approved plan_sha256"], reason_codes=["plan_changed"])
    device = _target(runtime, device_name, request)
    _action(device, request, action)
    _opt_in(device, request, undo)
    if request.op == cisco_maintenance.OP:
        raise Rejected(["Cisco upgrade supports preview only"], reason_codes=["cisco_upgrade_preview_only"])
    if request.op == "execute" and request.table == adc_maintenance.FIRMWARE:
        raise Rejected(["FortiADC firmware upgrade is a manual operation; use its live preview"],
                       reason_codes=["action_unsupported"])
    if changeset_owner is not None and request.op == "execute":
        raise Rejected(["FortiADC execute operations require standalone approval"], reason_codes=["action_unsupported"])
    measurement = _measured(runtime, device, request, allow_lab=allow_lab and changeset_owner is None and not enrolling)
    adapter = _adapter(device.platform, isinstance(request, Transaction), request.table)
    fingerprint = request.fingerprint()
    with runtime.store.lock(device.name), _target_lock(device), ExitStack() as stack:
        batch = isinstance(request, ProfileBatch)
        _plan_required(device, request, expected_plan, undo=undo and not measurement, enrolling=enrolling)
        _check_submission_owner(runtime, request.request_id)
        known = _known(runtime, device, request, action)
        if known is not None:
            if changeset_owner is not None:
                raise Rejected([REUSED_REQUEST], reason_codes=["request_id_reused"],
                               reason_details=[{"code": "request_id_reused", "change_id": known["change_id"]}])
            return known
        approval_issued_at = None
        if adapter is exec_fortios and action == "poe-cycle":
            approval_issued_at = _redeem_preview(runtime, device.name, action, fingerprint, expected_plan, "plan_changed")
        adc_scope = {} if adapter is exec_fortiadc else None
        adc_action = {}
        access, before_text, accounts, hostname, plan, audit_before, policy, coverage = _prepared(
            runtime, device, adapter, request, expected_before, enrolling, stack, undo=undo, expected_plan=expected_plan,
            undo_plan=undo_plan, ticket=ticket, action=action, changeset=changeset_owner is not None,
            measurement=measurement, adc_scope=adc_scope, adc_action=adc_action)
        if adc_scope:
            try:
                preview_scope = runtime.store.take_preview(device.name, ADC_ENC_PREVIEW)
                if (preview_scope is None or preview_scope["subject"] != fingerprint
                        or preview_scope["sha256"] != plan["plan_sha256"]
                        or not 0 <= runtime.store.budget_now() - preview_scope["issued_at"] <= PREVIEW_TICKET_SECONDS):
                    coverage[ADC_ENC_COVERAGE + "preview-unavailable"] = audit_gate.NOT_EVALUATED
                elif not PLAN_SHA256.fullmatch(preview_scope["encrypted_tag"]):
                    coverage[ADC_ENC_COVERAGE + "preview-unavailable"] = audit_gate.NOT_EVALUATED
                elif preview_scope["encrypted_tag"] != fortiadc_admin_session_scope.encrypted_tag(
                        runtime.store.secret_tag_key(), adc_scope):
                    coverage[ADC_ENC_COVERAGE + "preview-changed"] = audit_gate.NOT_EVALUATED
            except (OSError, StateUnreadable):
                coverage[ADC_ENC_COVERAGE + "preview-unavailable"] = audit_gate.NOT_EVALUATED
        clear = plan["op"] in ("clear", "failover", "reboot")
        saving = plan["op"] == "save"
        checkpoint = plan["op"] == cisco_restore.OP
        executing = plan["op"] == "execute"
        irreversible = clear or saving or checkpoint or executing
        scoped = plan["table"] in RUNTIME_TABLES.get(plan["platform"], ())
        profile = (None if isinstance(request, Transaction) or irreversible or batch or scoped
                   else find_profile(plan["platform"], plan["table"], plan["firmware"]))
        change_id = secrets.token_hex(16)
        secret_create = plan.get("secret_operation") == SECRET_CREATE
        cisco_snmp = plan["table"] == engine.cisco_snmp_profile.USER and device.platform in engine.cisco_port_settings.PLATFORMS
        eos_kind = EOS_INDIVIDUAL_KINDS.get(plan["table"]) if device.platform == "eos" else None
        safeguarded = not irreversible and not scoped and not plan.get("oneshot") and not (secret_create or cisco_snmp or eos_kind)
        if safeguarded:
            plan["safeguard_id"] = change_id
        if adapter is exec_exos_acl:
            access.bind_plan(plan)
        clear_kind = (fortios.IPSEC_RECOVERY_KIND if plan["table"] == fortios.IPSEC_TUNNEL
                      else JUNOS_FAILOVER_KIND if plan["op"] == "failover"
                      else junos_maintenance.KIND if plan["op"] == "reboot" else CLEAR_KINDS.get(device.platform))
        record = {
            "change_id": change_id, "request_id": request.request_id, "request_sha256": fingerprint,
            "device": device.name, "status": "running", "result": None, "hostname": hostname,
            "plan": plan, "steps": [], "created_at": audit.now_utc(), "created_at_epoch": time.time(), "budget_at_epoch": runtime.store.budget_now(),
            "kind": (clear_kind if clear else ADC_ACTION_KIND if executing else SAVE_KINDS[device.platform] if saving else cisco_restore.TABLE if checkpoint
                     else plan["secret_operation"]
                     if secret_create or cisco_snmp
                     else fortios_scoped_actions.QUARANTINE_KIND if scoped
                     else eos_kind or ("enrollment" if enrolling else (action or "change"))),
            "budget_changes": len(request.operations) if isinstance(request, Transaction) else len(request.changes) if batch else 1,
            "audit_before": audit_before, "audit_policy": policy, "audit_coverage": coverage,
            **admin_accounts.journal_fields(accounts),
        }
        if adapter is exec_fortiadc and plan["table"] == fortiadc_healthcheck.HEALTH:
            snapshot = fortiadc_plan.load(before_text, plan["firmware"])
            record["fortiadc_health_check_pools_before"] = sorted(fortiadc_healthcheck.pools_using(snapshot, plan["key"]))
        if changeset_owner is not None:
            record["changeset_owner"] = changeset_owner
        if measurement:
            record["profile_measurement"] = _measurement_target(before_text, "undo" if undo else "apply")
        if device.platform == "ios" and not irreversible:
            record["exec_banner_before"] = exec_ios.has_exec_banner(before_text, plan["firmware"])
        if batch:
            record["batch_results"] = [
                dict(index=index, table=step["table"], op=step["op"], key=step["key"], result="not-run")
                for index, step in enumerate(plan["batch_steps"], 1)]
        attribute_changes = request.changes if not isinstance(request, Transaction) else {}
        if "policy_order" in plan:
            attribute_changes, _position = fortios.policy_position(plan["op"], attribute_changes)
        if plan["platform"] == "fortios" and plan["table"] == fortios.PHASE2_TABLE:
            attribute_changes = {name: value for name, value in attribute_changes.items() if name != "copy-from"}
        if isinstance(request, Transaction):
            audit_changes = {"operation_count": len(request.operations),
                             "attribute_count": sum(len(x["changes"]) for x in request.operations)}
        elif batch:
            audit_changes = {"operation_count": len(request.changes),
                             "attribute_count": sum(len(x.changes) for x in request.changes)}
        elif scoped or irreversible:
            audit_changes = {}
        else:
            if admin_accounts.is_plan(plan) and not undo:
                attribute_changes = fortios_tab_admin.slot_changes(attribute_changes)
            restore_defaults = engine.default_restorations(profile, attribute_changes, op=plan["op"], undo=undo)
            canonical = engine.canonical_changes(profile, attribute_changes, restore_defaults, undo=undo)
            audit_changes = audit.summarized_changes(profile, canonical, restore_defaults)
        with runtime.store.admission():
            _check_submission_owner(runtime, request.request_id)
            known = _known(runtime, device, request, action)
            if known is not None:
                if changeset_owner is not None:
                    raise Rejected([REUSED_REQUEST], reason_codes=["request_id_reused"],
                                   reason_details=[{"code": "request_id_reused", "change_id": known["change_id"]}])
                return known
            _budgets(runtime, device, record["budget_changes"])
            runtime.store.save(record)
            # enrollment.complete updates a baseline migrated by 1.0.16 after the verified self-test.
            if not (enrolling and device.platform == "eos"
                    and enrollment.eos_1_0_15_baseline(device, runtime.store.baseline_document(device.name))):
                admin_accounts.save_baseline(runtime, device.name, accounts,
                                             pending=change_id if admin_accounts.is_plan(plan) else None)
            runtime.store.remember_request(request.request_id, change_id, fingerprint, device.name)
        _audit_start(
            runtime, record,
            platform=plan["platform"], firmware=plan["firmware"], table=plan["table"], op=plan["op"],
            key=plan["key"], request_sha256=fingerprint, plan_sha256=plan["plan_sha256"],
            snapshot_sha256=plan["snapshot_sha256"], reason_characters=plan["reason_characters"],
            user_request_characters=plan["user_request_characters"],
            changes=audit_changes,
            commands=len(plan["commands"]), inverse_commands=len(plan["inverse"]),
            safeguard=adapter.safeguard_label(change_id) if safeguarded else None,
            **({"firmware_tested": tested.is_tested(plan["firmware_support"])} if "firmware_support" in plan else {}),
        )
        try:
            record["foreign_sessions"] = adapter.foreign_sessions(access, device)
        except Exception as exc:
            record["foreign_sessions"] = None
            _step(runtime, record, "foreign_sessions_unreadable", type(exc).__name__)
        else:
            _step(runtime, record, "foreign_sessions", "%d other sessions" % record["foreign_sessions"])
        if scoped:
            return exec_fortios.run_scoped(runtime, access, device, record, request, undo_plan)
        if executing:
            return exec_fortiadc.run_device_action(runtime, access, record, **adc_action)
        if clear:
            return _execute_clear(runtime, access, record, request)
        if checkpoint:
            return _execute_cisco_checkpoint(runtime, access, record, device, request, adapter)
        if saving:
            if adapter is exec_ios:
                return _execute_ios_save(runtime, access, record)
            save_operation = _execute_exos_save if adapter is exec_exos else _execute_save
            return save_operation(runtime, access, record)
        if eos_kind == eos_maintenance.BOOT_KIND:
            return eos_maintenance.execute_boot(runtime, access, record)
        if eos_kind == eos_maintenance.RESTORE_KIND:
            return eos_maintenance.execute_restore(runtime, access, record, device, request)
        if eos_kind == eos_snmp_user.KIND:
            return eos_snmp_user.apply(runtime, access, record)
        if enrolling:
            # a configured notification channel must deliver before the probe; without one nothing is sent
            if runtime.notifier is None:
                _step(runtime, record, "enrollment_notification_not_required")
            else:
                try:
                    delivered = runtime.notifier(dict(record, result="enrollment-preflight"))
                except Exception:
                    delivered = "failed"
                if delivered != "sent":
                    return _finish(runtime, record, "rejected", "enrollment notification unavailable",
                                   reason_code="notification_unavailable")
                _step(runtime, record, "enrollment_notification_verified")
            runtime.store.clear_enrollment(device.name)
        if cisco_snmp:
            return engine.cisco_snmp_profile.execute_user(runtime, adapter, access, record, plan, device)
        if secret_create:
            # no safeguard, no inverse; the object is removed only by its undo (secret-remove)
            return secret_object.execute_create(runtime, adapter, access, record, plan, device)
        result = _execute(runtime, adapter, access, record, plan, device, undo=undo, adc_scope=adc_scope,
                          approval_issued_at=approval_issued_at)
        # A confirmed update of an object with a secret writes the new version of its identity
        secret_object.note_update(runtime, result)
        return enrollment.complete(runtime, device, access, result) if enrolling else result


def _execute_cisco_checkpoint(runtime, access, record, device, request, adapter):
    plan = record["plan"]
    selected = cisco_restore.target(device.platform, request)
    spec = _spec(record)
    try:
        running = _snapshot(access, adapter, request.table)
        reasons = adapter.prechecks(access, device, running, spec, saving=True)
        if reasons:
            raise Rejected(reasons, reason_codes=["cisco_checkpoint_preflight"])
        before, _, _, _ = cisco_restore.prepare(access, device, selected, running, plan["firmware"])
        if before != plan["predicted"]["before"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        if selected.operation == "restore":
            latest = _snapshot(access, adapter, request.table)
            if cisco_restore.configuration_digest(device.platform, plan["firmware"], latest) != before["running_sha256"]:
                raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    except Rejected as exc:
        return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return _finish(runtime, record, "rejected", "checkpoint recheck is unreadable", reason_code="cisco_read_unreadable")
    _step(runtime, record, "change_start")
    try:
        cisco_restore.dispatch(access, selected, running, spec)
        _step(runtime, record, "change_applied")
        observed, _ = cisco_restore.observe(access, selected, _snapshot(access, adapter, request.table), plan["firmware"])
        if cisco_restore.verified(plan, observed):
            _step(runtime, record, "postcheck_passed")
            return _finish(runtime, record, "confirmed")
    except Exception as exc:
        _step(runtime, record, "postcheck_failed", _error_detail(record.get("plan"), exc, type(exc).__name__))
    return _finish(runtime, record, "unknown", "checkpoint outcome could not be verified")


def _execute_ios_save(runtime, access, record):
    plan = record["plan"]
    try:
        if exec_ios.pending(access) is not None:
            raise Rejected(["an IOS revert timer is pending"], reason_codes=["rollback_timer_pending"])
        if ios_save.read(access, plan["firmware"]) != plan["predicted"]["before"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    except Rejected as exc:
        return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return _finish(runtime, record, "rejected", "IOS save preflight is unreadable",
                       reason_code="ios_save_diff_unreadable")
    _step(runtime, record, "change_start")
    try:
        if not exec_ios.persist(access, _spec(record)):
            return _finish(runtime, record, "unknown", "save command acceptance unverified")
        _step(runtime, record, "change_applied")
        fresh_ssh_readback(access)
        if ios_save.read(access, plan["firmware"]) != plan["predicted"]["after"]:
            return _finish(runtime, record, "unknown", "saved configuration does not match the approved running configuration")
        engine.ios.privilege(access.check_query(exec_ios.QUERY_PRIVILEGE))
    except Exception:
        return _finish(runtime, record, "unknown", "save outcome unverified")
    _step(runtime, record, "postcheck_passed")
    return _finish(runtime, record, "confirmed")


def _execute_save(runtime, access, record):
    plan = record["plan"]
    approved = plan["predicted"]["before"]
    nx_save = plan["platform"] == "nxos"
    snapshot_digest = (engine.nxos.save_snapshot_digest if nx_save
                       else lambda text: hashlib.sha256(text.encode("utf-8")).hexdigest())
    try:
        if nx_save:
            exec_nxos.save_prechecks(access)
            current = snapshot_digest(access.snapshot())
            diff = exec_nxos.read_save_diff(access)
        else:
            eos_save.compare_check(access, approved)
            diff = eos_save.read_diff(access)
            current = snapshot_digest(access.snapshot())
            sessions = exec_eos.sessions(access)
            if any(item["state"] in ("pending", "timer_active") for item in sessions["sessions"].values()):
                raise Rejected(["a configuration session is active"], reason_codes=["foreign_config_session"])
        if diff != approved or current != plan["snapshot_sha256"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    except Rejected as exc:
        return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        code = "nxos_save_diff_unreadable" if nx_save else "eos_save_diff_unreadable"
        return _finish(runtime, record, "rejected", "save preflight is unreadable", reason_code=code)
    _step(runtime, record, "change_start")
    try:
        if access.apply(plan["commands"], _spec(record)) != 1:
            return _finish(runtime, record, "unknown", "save command acceptance unverified")
        _step(runtime, record, "change_applied")
        fresh_ssh_readback(access)
        if nx_save:
            if exec_nxos.read_save_diff(access) != plan["predicted"]["after"]:
                return _finish(runtime, record, "unknown", "running and startup still differ after save")
        else:
            eos_save.compare_check(access, plan["predicted"]["after"])
        if snapshot_digest(access.snapshot()) != plan["snapshot_sha256"]:
            return _finish(runtime, record, "unknown", "foreign change during save")
    except Exception:
        return _finish(runtime, record, "unknown", "save outcome unverified")
    _step(runtime, record, "postcheck_passed")
    return _finish(runtime, record, "confirmed")


def _execute_exos_save(runtime, access, record):
    plan, spec = record["plan"], _spec(record)
    if record["foreign_sessions"] != 0:
        return _finish(runtime, record, "rejected", "Other Switch Engine sessions are present or unreadable",
                       reason_code="exos_save_sessions")
    try:
        exos_save.prewrite(access, spec, plan)
    except Rejected as exc:
        return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return _finish(runtime, record, "rejected", "Switch Engine could not recheck the approved save",
                       reason_code="exos_save_diff_unreadable")
    _step(runtime, record, "change_start")
    try:
        if not exec_exos.persist(access, spec):
            raise RuntimeError("save was not accepted")
        _step(runtime, record, "change_applied")
        record["readback"] = exos_save.readback(access, spec, plan)
    except Rejected as exc:
        _step(runtime, record, "postcheck_failed", exc.reason_codes[0])
        return _finish(runtime, record, "unknown", exc.reasons[0])
    except Exception:
        _step(runtime, record, "postcheck_failed", "save acceptance or readback unavailable")
        return _finish(runtime, record, "unknown", "Switch Engine save acceptance or readback is unverified")
    _step(runtime, record, "postcheck_passed")
    # the saved file with the switch identity and the running build, for the admin gate of a later exos-restore
    # (best effort: a file without this record is gated at its restore)
    from netops_admin import exos_restore

    exos_restore.record_save(runtime, record["device"], access, plan["predicted"]["after"]["selected"])
    return _finish(runtime, record, "confirmed")


def _execute_fortios_clear(runtime, access, record, target) -> dict:
    plan = record["plan"]
    approved = plan["predicted"]["before"]
    protected = runtime.config.devices[record["device"]].protected
    attempted = False

    def clear_and_read(query):
        nonlocal attempted
        before = exec_fortios.clear_observe(query, target, protected=protected)
        if before != approved:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        _step(runtime, record, "change_start")
        attempted = True
        if access.apply([fortios.SESSION_CLEAR], _spec(record)) != 1:
            raise AccessError("the session clear command was not acknowledged")
        _step(runtime, record, "change_applied")
        return exec_fortios.clear_observe(query, target)

    try:
        if exec_fortios.clear_checksum(access) != plan["snapshot_sha256"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        after = exec_fortios.with_clear_filter(access, target, plan["firmware"], clear_and_read)
        checked = exec_fortios.clear_checked_observation(access, target, plan["firmware"])
        record["readback"] = checked
        if exec_fortios.clear_checksum(access, check=True) != plan["snapshot_sha256"]:
            _step(runtime, record, "postcheck_failed", "configuration differs")
            return _finish(runtime, record, "unknown", "foreign change")
    except Rejected as exc:
        _step(runtime, record, "postcheck_failed" if attempted else "change_refused", ", ".join(exc.reason_codes))
        return _finish(runtime, record, "unknown" if attempted else "rejected", " / ".join(exc.reasons),
                       reason_code=exc.reason_codes[0])
    except AccessError:
        _step(runtime, record, "change_failed", "clear command acceptance unverified")
        return _finish(runtime, record, "unknown", "clear command acceptance unverified")
    cleared = {entry["serial"] for entry in approved["entries"]}
    if any(entry["serial"] in cleared for view in (after, checked) for entry in view["entries"]):
        _step(runtime, record, "postcheck_failed", "one or more original sessions remain")
        return _finish(runtime, record, "unknown", "clear readback mismatch")
    _step(runtime, record, "postcheck_passed")
    return _finish(runtime, record, "confirmed")


def _cisco_bgp_prechecks(access, device, target, request, text):
    platform = device.platform
    snapshot = engine.adapter_for(platform).load(text, device.firmware)
    protected = device.protected or {}
    interface = cisco_bgp_profiles.refresh_before(platform, snapshot, target, request.endpoint_impact, protected)
    cisco_routing.protected_interfaces(snapshot, protected, {interface}, engine.adapter_for(platform).short_name)
    if platform == "nxos":
        exec_nxos.routing_management(access, snapshot)
    else:
        exec_ios.routing_management(access, device, snapshot, {interface})
    observed = cisco_bgp_profiles.refresh_read(access, target)
    if observed["state"] != "established" or not observed["refresh-capable"] or not observed["queues-empty"]:
        raise cisco_routing.refuse("the BGP session must be established, idle and support route refresh")
    return observed


def _execute_cisco_bgp_refresh(runtime, access, record, target, request):
    plan = record["plan"]
    platform = plan["platform"]
    device = runtime.config.devices[plan["device"]]
    try:
        text = access.snapshot()
        if cisco_bgp_profiles.config_digest(platform, text) != plan["snapshot_sha256"]:
            raise cisco_routing.refuse(PLAN_CHANGED, "plan_changed")
        before = _cisco_bgp_prechecks(access, device, target, request, text)
        stable = ("peer", "remote-as", "established", "dropped")
        if any(before[name] != plan["predicted"]["before"][name] for name in stable):
            raise cisco_routing.refuse(PLAN_CHANGED, "plan_changed")
    except Rejected as exc:
        return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception as exc:
        _step(runtime, record, "change_refused", type(exc).__name__)
        return _finish(runtime, record, "rejected", "BGP preflight unavailable",
                       reason_code="clear_readback_unreadable")
    _step(runtime, record, "change_start")
    try:
        if access.apply(plan["commands"], _spec(record)) != 1:
            return _finish(runtime, record, "unknown", "BGP soft refresh acceptance unverified")
        _step(runtime, record, "change_applied")
        fresh_ssh_readback(access)
        for _attempt in range(10):
            runtime.sleep(3)
            after = cisco_bgp_profiles.refresh_read(access, target)
            record["readback"] = after
            if after["state"] != "established" or any(after[name] != before[name] for name in stable):
                break
            if after["refresh-sent"] > before["refresh-sent"]:
                if cisco_bgp_profiles.config_digest(platform, access.snapshot()) == plan["snapshot_sha256"]:
                    _step(runtime, record, "bgp_refresh_sent")
                    return _finish(runtime, record, "refresh-sent", BGP_REFRESH_SENT)
                break
    except Exception as exc:
        _step(runtime, record, "postcheck_failed", _error_detail(record.get("plan"), exc, type(exc).__name__))
    return _finish(runtime, record, "unknown", "BGP refresh dispatch with an unchanged session and configuration was not verified")



def _execute_junos_reboot(runtime, access, record):
    plan = record["plan"]
    before = plan["predicted"]["before"]
    try:
        snapshot = access.snapshot()
        current, device_requested_at = junos_maintenance.observe(access)
        if current != before or hashlib.sha256(snapshot.encode("utf-8")).hexdigest() != plan["snapshot_sha256"]:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        junos_maintenance.prechecks(access, snapshot, _spec(record))
    except Rejected as exc:
        return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except (AccessError, TimeoutError):
        return _finish(runtime, record, "rejected", "Junos reboot preflight read failed",
                       reason_code=junos_maintenance.UNVERIFIED)
    record.update(requested_at=time.time(), device_requested_at=device_requested_at)
    _step(runtime, record, "change_start")
    if not junos_maintenance.send(access, _spec(record)):
        deadline = _Deadline(runtime, junos_maintenance.STATUS_READ_SECONDS, "Junos reboot dispatch readback timed out")
        try:
            observed, _ = deadline.read(access, junos_maintenance.observe, floor=0)
        except Rejected:
            observed = None
        if observed == before:
            return _finish(runtime, record, "rejected", "The reboot confirmation was not sent and the boot is unchanged",
                           reason_code="junos_reboot_not_dispatched")
        return _finish(runtime, record, "unknown", "Junos reboot confirmation dispatch could not be verified",
                       reason_code=junos_maintenance.UNVERIFIED)
    record["result"] = "restarting"
    _step(runtime, record, "change_applied")
    return record


def _verify_junos_reboot(runtime, device, record):
    def unverified():
        return _finish(runtime, record, "unknown", "Junos post-reboot version, management or configuration is unverified",
                       reason_code=junos_maintenance.UNVERIFIED)

    steps = {step["step"] for step in record["steps"]}
    if "postcheck_passed" in steps:
        return _finish(runtime, record, "confirmed")
    if "change_start" not in steps:
        return _finish(runtime, record, "rejected", "interrupted before any mutation",
                       reason_code="interrupted_before_mutation")
    if "change_applied" not in steps or record.get("requested_at") is None or record.get("device_requested_at") is None:
        return unverified()
    plan = _stored_plan(runtime, record)
    expires = record["requested_at"] + plan.get(junos_maintenance.WINDOW, junos_maintenance.RETURN_SECONDS)
    remaining = expires - time.time()
    if remaining <= 0 or device.platform != plan["platform"] or device.host_key_fingerprint != plan.get("host_key_fingerprint"):
        return unverified()
    deadline = _Deadline(runtime, min(remaining, junos_maintenance.STATUS_READ_SECONDS), "Junos reboot readback timed out")
    try:
        with operation(runtime.access_factory(device)) as access:
            observed, _ = deadline.read(access, junos_maintenance.observe, floor=0)
            if not junos_maintenance.new_boot(observed, plan["predicted"]["before"], record["device_requested_at"]):
                return unverified() if time.time() >= expires else record
            record["readback"] = observed
            if any(observed[name] != value for name, value in plan["predicted"]["after"].items()):
                return unverified()
            snapshot = deadline.read(access, lambda reader: reader.snapshot(), floor=0)
    except (AccessError, TimeoutError, Rejected):
        return unverified() if time.time() >= expires else record
    if time.time() >= expires or hashlib.sha256(snapshot.encode("utf-8")).hexdigest() != plan["snapshot_sha256"]:
        return unverified()
    _step(runtime, record, "postcheck_passed")
    return _finish(runtime, record, "confirmed")


def _execute_clear(runtime, access, record, request) -> dict:
    plan = record["plan"]
    adc = plan["platform"] == "fortiadc"
    jun = plan["platform"] == "junos"
    ios_clear = plan["platform"] in engine.ios.PLATFORMS
    wireless = (plan["platform"], plan["table"]) == ("fortios", fortios_ap.CLIENT)
    target = _clear_target(plan["platform"], request)
    if isinstance(target, junos_maintenance.Target):
        return _execute_junos_reboot(runtime, access, record)
    if isinstance(target, cisco_capture_profiles.CaptureTarget):
        device = runtime.config.devices[record["device"]]
        try:
            snapshot = access.snapshot()
            if ios.clear_snapshot_digest(snapshot) != plan["snapshot_sha256"]:
                raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
            cisco_capture_profiles.capture_prechecks(access, device, target, snapshot)
        except Rejected as exc:
            return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
        except (AccessError, TimeoutError):
            return _finish(runtime, record, "rejected", "capture preflight unavailable", reason_code="capture_scope")
        _step(runtime, record, "change_start")
        try:
            record["readback"] = cisco_capture_profiles.run_capture(
                access, _spec(record), target, runtime.sleep,
                export_started=lambda: _step(runtime, record, "capture_export_started"))
            if ios.clear_snapshot_digest(access.snapshot()) != plan["snapshot_sha256"]:
                return _finish(runtime, record, "unknown", "running configuration changed during capture")
        except (Rejected, AccessError, TimeoutError):
            _step(runtime, record, "postcheck_failed", "capture export or cleanup could not be verified")
            return _finish(runtime, record, "unknown", "capture export or cleanup could not be verified")
        _step(runtime, record, "postcheck_passed")
        return _finish(runtime, record, "confirmed")
    if isinstance(target, cisco_bgp_profiles.RefreshTarget):
        return _execute_cisco_bgp_refresh(runtime, access, record, target, request)
    if plan["platform"] == "fortios" and plan["table"] == fortios.SESSION_TABLE:
        return _execute_fortios_clear(runtime, access, record, target)
    if isinstance(target, adc_counters.CounterAction):
        return exec_fortiadc.run_counter_action(runtime, access, record, target)
    spec = _spec(record)
    if wireless:
        device = runtime.config.devices[record["device"]]
        try:
            if exec_fortios.wireless_station(access, target, device.protected) != plan["predicted"]["before"]:
                return _finish(runtime, record, "rejected", "wireless association changed", reason_code="plan_changed")
        except Rejected as exc:
            return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    _step(runtime, record, "change_start")
    if plan["platform"] == "fortios" and plan["table"] == fortios.IPSEC_TUNNEL:
        try:
            readback = exec_fortios.recover_ipsec(access, spec, target, plan, runtime.sleep)
            record["readback"] = readback
            after = fortios.load(access.snapshot(), plan["firmware"])
        except Exception as exc:
            _step(runtime, record, "postcheck_failed", _error_detail(record.get("plan"), exc, type(exc).__name__))
            return _finish(runtime, record, "unknown", "IPsec recovery readback unavailable")
        if after.rest_digest(fortios.PHASE2_TABLE, "") != plan["snapshot_sha256"]:
            return _finish(runtime, record, "unknown", "configuration changed during IPsec recovery")
        if readback["after"] != plan["predicted"]["after"] or (
                plan["predicted"]["before"]["up"] and not (readback["down_observed"] or readback["sas_replaced"])):
            return _finish(runtime, record, "unknown", "IPsec recovery transition was not observed")
        _step(runtime, record, "postcheck_passed")
        return _finish(runtime, record, "confirmed")
    timed = ((plan["platform"] == "nxos" and plan["table"] in ("port-counters", "mac-address-table"))
             or (plan["platform"] == "eos" and plan["table"] == eos_clear.COUNTERS))
    sent = None

    def mark_sent():
        nonlocal sent
        if guard is not None and not guard():
            return False
        sent = runtime.monotonic()
        return True

    if timed:
        guard = access.line_guard
        access.line_guard = mark_sent
    try:
        if adc:
            fortiadc.require_ha_write(access, plan.get("fortiadc_ha_role", "standalone"))
            exec_fortiadc.write_clear(access, spec, target, plan)
            accepted = 1
        elif plan["op"] == "failover":
            current = access.snapshot()
            if hashlib.sha256(current.encode("utf-8")).hexdigest() != plan["snapshot_sha256"]:
                raise Rejected(["Configuration changed after the approved failover plan."], reason_codes=["plan_changed"])
            exec_junos_srx.failover_prechecks(access, runtime.config.devices[record["device"]], target,
                                               plan["predicted"]["before"], current)
            accepted = int(exec_junos_srx.send_failover(access, target, plan["predicted"]["before"]))
        elif ios_clear:
            accepted, before_clear = exec_ios.write_clear(access, spec, target, plan)
        else:
            accepted = access.apply(plan["commands"], spec)
    except Rejected as exc:
        if adc or ios_clear:
            _step(runtime, record, "change_refused", exc.reason_codes[0])
            return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
        _step(runtime, record, "change_failed", type(exc).__name__)
        return _finish(runtime, record, "unknown", "clear command acceptance unverified",
                       **({"reason_code": exc.reason_codes[0]} if wireless else {}))
    except Exception as exc:
        _step(runtime, record, "change_failed", type(exc).__name__)
        return _finish(runtime, record, "unknown", "clear command acceptance unverified")
    finally:
        if timed:
            access.line_guard = guard
    if accepted != 1:
        _step(runtime, record, "change_failed", "no accepted command")
        return _finish(runtime, record, "unknown", "clear command acceptance unverified")
    _step(runtime, record, "change_applied")
    try:
        fresh_ssh_readback(access)
        if adc:
            observed = exec_fortiadc.readback_clear(access, spec, target, plan["predicted"]["after"], runtime.sleep)
            record["readback"] = observed
            matches = observed == plan["predicted"]["after"]
            current_hash = fortiadc.clear_snapshot_digest(access.snapshot())
        elif wireless:
            for attempt in range(4):
                if attempt:
                    runtime.sleep(0.25)
                stations = fortios_ap.stations(exec_fortios.clear_query(access, fortios_ap.STATIONS, check=True))
                if target.key not in stations:
                    break
            matches = target.key not in stations
            record["readback"] = {"mac": target.key, "associated": not matches}
            current_hash = fortios_lease.config_digest(fortios.load(access.snapshot(), plan["firmware"]))
        elif plan["platform"] == "fortios":
            observed = exec_fortios.observe_clear(access, target)
            matches, record["readback"] = fortios_lease.readback(plan, observed)
            current_hash = fortios_lease.config_digest(fortios.load(access.snapshot(), plan["firmware"]))
        elif plan["platform"] == "nxos":
            observed = exec_nxos.observe_clear(access, plan["table"], target)
            since_send = None if sent is None else runtime.monotonic() - sent
            matches, record["readback"] = nxos_clear.readback(
                plan, observed, time.time() - record["created_at_epoch"], since_send=since_send)
            current_hash = nxos_clear.config_digest(access.snapshot())
        elif ios_clear:
            before = before_clear if plan["platform"] == "iosxe" else plan["predicted"]["before"]
            if target.table == engine.cisco_port_auth.REAUTH:
                seconds = runtime.config.devices[record["device"]].reauth_readback_seconds
                deadline = _Deadline(runtime, seconds, "reauthentication readback timed out")
                while True:
                    try:
                        observed = deadline.read(access, exec_ios.observe_clear, target, floor=0)
                    except Rejected as exc:
                        if exc.reason_codes != ["clear_readback_unreadable"] or not deadline.poll(2, reserve=1):
                            raise
                        continue
                    matches, record["readback"] = exec_ios.clear_readback(target, before, observed,
                                                                         platform=plan["platform"])
                    if matches or not deadline.poll(2, reserve=1):
                        break
            else:
                observed = exec_ios.observe_clear(access, target)
                matches, record["readback"] = exec_ios.clear_readback(target, before, observed, platform=plan["platform"])
            current_hash = engine.ios.clear_snapshot_digest(access.snapshot())
        elif plan["op"] == "failover":
            matches, record["readback"] = exec_junos_srx.read_failover(access, plan, target, runtime.sleep)
            current_hash = hashlib.sha256(access.snapshot().encode("utf-8")).hexdigest()
        elif plan["platform"] == "eos":
            for attempt in range(eos_clear.BGP_READBACK_ATTEMPTS if plan["table"] == eos_clear.BGP else 1):
                if attempt:
                    runtime.sleep(eos_clear.BGP_READBACK_WAIT_SECONDS)
                observed = exec_eos.observe_clear(access, plan["table"], target)
                since_send = None if sent is None else runtime.monotonic() - sent
                matches, record["readback"] = eos_clear.readback(
                    plan, observed, time.time() - record["created_at_epoch"], since_send=since_send)
                if matches:
                    break
            current_hash = eos_clear.config_digest(access.snapshot())
        else:
            if jun:
                matches, record["readback"] = exec_junos.read_back_clear(access, plan, target, runtime.sleep)
            else:
                observed = exec_exos.observe_clear(access, plan["table"], target)
                matches, record["readback"] = exec_exos.clear_readback(plan, observed)
            current_hash = hashlib.sha256(access.snapshot().encode("utf-8")).hexdigest()
    except Exception as exc:
        _step(runtime, record, "postcheck_failed", _error_detail(record.get("plan"), exc, type(exc).__name__))
        if wireless:
            code = exc.reason_codes[0] if isinstance(exc, Rejected) else "clear_readback_unreadable"
            return _finish(runtime, record, "unknown", "wireless readback unavailable", reason_code=code)
        return _finish(runtime, record, "unknown", "clear readback unavailable")
    if current_hash != plan["snapshot_sha256"]:
        _step(runtime, record, "postcheck_failed", "configuration differs")
        return _finish(runtime, record, "unknown", "foreign change")
    if not matches:
        _step(runtime, record, "postcheck_failed", "operational state differs")
        # A complete but inconclusive IOS XE clear readback leaves no configuration to restore.
        return _finish(runtime, record, "unknown", "clear readback mismatch",
                       verified_clear_config=plan["platform"] == "iosxe")
    relearned = 0 if adc else sum(1 for entry in record["readback"].get("entries", ()) if entry.get("relearned"))
    if relearned:
        # live traffic learned the target again after the clear; this is not a mismatch
        _step(runtime, record, "relearned", "%d entries learned again after the clear" % relearned)
    _step(runtime, record, "postcheck_passed")
    return _finish(runtime, record, "confirmed")


def _require_batch_identity(undo_plan, identity, before_text):
    """The undo of a profile batch deletes a created object only while it still holds the UUID its step journaled;
    a step journaled without it (before the binding) proves no identity. Checked before any write."""
    for index, journaled in sorted(identity.items()):
        step = undo_plan["batch_steps"][index - 1]
        uuid = fortios.object_uuid(journaled)
        if uuid is None:
            raise Rejected(["step %d of the original batch has no verified object identity" % index],
                           reason_codes=["undo_identity_mismatch"])
        entry = (fortios.load(before_text, step["firmware"]).entries(step["table"]) or {}).get(step["key"])
        if entry is None or fortios.object_uuid(entry.value("uuid")) != uuid:
            raise Rejected(["the object identity of step %d differs from the original creation" % index],
                           reason_codes=["undo_identity_mismatch"])


def _postcheck_observed(runtime, adapter, access, plan, device, due, *, created_uuid=None):
    if adapter is exec_fortios and plan["table"] in fortios_tab_admin.MANAGEMENT_TABLES:
        state = adapter.verify_management_readback(access, plan, due - device.confirm_margin_seconds)
        if plan["table"] == fortios_tab_admin.API_TABLE:
            return state
    cisco = engine.cisco_port_settings
    if device.platform in cisco.PLATFORMS and cisco.waits_for_link(plan):
        remaining = due - device.confirm_margin_seconds - runtime.monotonic()
        deadline = _Deadline(runtime, remaining, "the Cisco configuration readback deadline was reached")

        def start_link_poll():
            if deadline.left() <= 0:
                raise Rejected([deadline.expired])
            deadline.tighten(runtime.monotonic() + cisco.LINK_SETTLE_SECONDS,
                             "the Cisco link readback deadline was reached")
            return lambda: deadline.poll(1, reserve=1)

        return engine.observed_state(plan, deadline.read(
            access, lambda check_access: cisco.observe(check_access, plan, start_link_poll=start_link_poll),
            floor=0))
    if adapter is exec_fortios and plan["table"] == fortios_tab_wifi.WTP_PROFILE:
        deadline = _Deadline(runtime, min(60, due - device.confirm_margin_seconds - runtime.monotonic()),
                             "FortiAP broadcast readback deadline reached")
        deadline.read(access, lambda check_access: exec_fortios.verify_wireless_broadcast(
            check_access, plan, lambda: deadline.poll(2, reserve=1)), floor=0)
    if adapter is exec_fortios and plan["table"] == fortios.SWITCH_PORT:
        before, after = (plan["predicted"][side].get("status", "up") for side in ("before", "after"))
        if before != after:
            exec_fortios.wait_switch_state(runtime, access, plan["key"], lambda state: state["admin"] == after,
                                           min(due - device.confirm_margin_seconds, runtime.monotonic() + 10))
    if adapter is not exec_eos or plan["table"] != eos_services.NTP:
        observed = adapter.observe(access, plan, **({"operational": True} if adapter is exec_junos else {}))
        if engine.tracks_registered_fortios_uuid(plan):
            seen_uuid = fortios.object_uuid((observed or {}).get("uuid"))
            if created_uuid is None or seen_uuid is None:
                # an identity neither account read is no identity: two missing UUIDs never match
                raise Rejected(["the accounts read no identity for the created object"])
            if seen_uuid != created_uuid:
                raise Rejected(["the two accounts read different identities for the created object"])
        return engine.observed_state(plan, observed)
    deadline = min(runtime.monotonic() + 30, due - device.confirm_margin_seconds)
    expected = engine.check_view(plan, plan["predicted"]["after"])
    while True:
        remaining = deadline - runtime.monotonic()
        saved_limit = getattr(access, "read_seconds", None)
        access.read_seconds = max(1, min(remaining, 5))
        try:
            observed = adapter.observe(access, plan)
        finally:
            access.read_seconds = saved_limit
        if observed == expected or deadline - runtime.monotonic() <= 2:
            return observed
        runtime.sleep(2)


def _batch_write(runtime, adapter, access, record, plan, device, spec, due, undo):
    steps = [dict(step, safeguard_id=record["change_id"]) for step in plan["batch_steps"]]
    results = record["batch_results"]
    for step, result in zip(steps, results):
        index = result["index"]

        def sent(number=1):
            if number == 1:
                _start_batch_step(runtime, record, index)

        created_uuid = None
        try:
            current = access.snapshot()
            if engine.verify(step, current.encode("utf-8"), "before")["result"] != "match":
                raise Rejected(["batch step starting state differs from the approved plan"])
            checked = dict(step, prechecks=list(step["prechecks"]))
            adapter.batch_prechecks(access, device, checked, current, (), undo=undo)
            if engine.plan_digest(checked) != step["plan_sha256"]:
                raise Rejected(["batch step impact differs from the approved plan"])
            refused = adapter.before_write(access, record, due - runtime.monotonic(), device)
            if refused is not None:
                raise Rejected([refused])
            access.line_sent = sent
            try:
                access.apply(step["commands"], spec)
            finally:
                access.line_sent = None
            verdict = engine.verify(step, access.snapshot().encode("utf-8"))
            if verdict["result"] != "match":
                raise Rejected(["batch step configuration readback differs"])
            # a created policy step is checked against the UUID the write account read back, as a single create
            created_uuid = verdict.get("fortios_object_uuid")
            seen = _postcheck_observed(runtime, adapter, access, step, device, due, created_uuid=created_uuid)
            expected = engine.check_view(step, step["predicted"]["after"])
            if verdict.get("warnings"):
                # a firewall policy the device recreated under a UUID of its own
                expected = {**expected, "uuid": verdict["warnings"][0]["new_uuid"]}
                record.setdefault("warnings", []).extend(verdict["warnings"])
            if seen != expected:
                raise Rejected(["batch step check account readback differs"])
        except Exception as exc:
            attempted = result["result"] == "started"
            result.update(result="failed", failure=type(exc).__name__)
            if isinstance(exc, Rejected):
                result["reason_codes"] = list(exc.reason_codes)
            _step(runtime, record, "batch_step_failed", str(index))
            return _batch_return(runtime, adapter, access, record, plan, device, spec, due,
                                 steps[:index if attempted else index - 1])
        result["result"] = "verified"
        if created_uuid is not None:
            # the journaled identity of the created object: the undo of the batch deletes only the object holding it
            result["fortios_object_uuid"] = created_uuid
        _step(runtime, record, "batch_step_verified", str(index))
    return None


def _batch_return(runtime, adapter, access, record, plan, device, spec, due, steps):
    reason = "profile batch step failed"
    try:
        for index in range(len(steps), 0, -1):
            step = steps[index - 1]
            before = engine.verify(step, access.snapshot().encode("utf-8"), "before")
            if before["result"] != "match":
                # A command can fail after an earlier line modified the same object. Its
                # approved inverse may run while the rest of the configuration still matches.
                if not before["rest_matches"] or adapter.before_write(access, record, due - runtime.monotonic(), device):
                    raise Rejected(["batch inverse cannot be verified against its starting state"])
                access.apply(step["inverse"], spec)
                if engine.verify(step, access.snapshot().encode("utf-8"), "before")["result"] != "match":
                    raise Rejected(["batch inverse readback differs"])
            # a FortiOS policy is read in the order it had before the step
            observed = (adapter.observe(access, step, before=True)
                        if adapter is exec_fortios and "policy_order" in step else adapter.observe(access, step))
            seen = engine.observed_state(step, observed)
            if seen != engine.check_view(step, step["predicted"]["before"]):
                raise Rejected(["batch inverse check account readback differs"])
            result = record["batch_results"][index - 1]
            result["rollback"] = "verified"
            if result["result"] != "failed":
                result["result"] = "reverted"
            _step(runtime, record, "batch_step_reverted", str(index))
        if not _returned(plan, access.snapshot().encode("utf-8")):
            raise Rejected(["batch return did not restore the starting configuration"])
    except Exception as exc:
        _step(runtime, record, "batch_return_unverified", type(exc).__name__)
        access.line_guard = None
        return _settle_after_expiry(runtime, access, record, plan, reason, due)
    access.line_guard = None
    if not adapter.remove_safeguard(access, record, spec):
        return _settle_after_expiry(runtime, access, record, plan, "confirmation unverified", due)
    _step(runtime, record, "safeguard_removed")
    if not _returned(plan, access.snapshot().encode("utf-8")):
        return _finish(runtime, record, "unknown", "batch return changed during safeguard removal")
    if not _persist(runtime, adapter, access, record):
        return _finish(runtime, record, "reverted", "not persisted")
    return _finish(runtime, record, "reverted", reason)


def _checked_policy_return(access, plan, verdict):
    warnings = verdict.get("warnings", [])
    if warnings:
        expected = {**plan["predicted"]["before"], "uuid": warnings[0]["new_uuid"]}
        seen = engine.observed_state(plan, exec_fortios.observe(access, plan, before=True))
        if seen != expected:
            raise Rejected(["the check account could not verify the restored firewall policy and UUID"])
    return warnings


def _stop_api_before_write(runtime, access, record, plan, reason, reason_codes):
    """Disarm an unused inverse without restoring over an administrator's concurrent change."""
    access.line_guard = None
    if not (exec_fortios.safeguard_absent(access, record)
            or exec_fortios.remove_safeguard(access, record, _spec(record))):
        _step(runtime, record, "safeguard_removal_unverified")
        return _finish(runtime, record, "unknown", "safeguard cleanup unverified")
    _step(runtime, record, "safeguard_removed")
    # Sample after verified cleanup: the timer could fire while the removal is in progress.
    try:
        disarmed_in_time = exec_fortios.clock(access) < _fire_at(record)
    except Exception:
        disarmed_in_time = False
    if not disarmed_in_time:
        return _finish(runtime, record, "unknown",
                       "the timed inverse may have run; inspect the FortiOS API administrator and event log",
                       reason_code="fortios_api_safeguard_expiry_unverified")
    try:
        verdict = engine.verify(plan, access.snapshot().encode("utf-8"), expect="before")
        unchanged = (verdict["result"] == "match" and
                     fortios_tab_admin.api_checksum(access) == plan["api_checksum"])
    except Exception:
        return _finish(runtime, record, "unknown", "API administrator starting state could not be verified")
    _step(runtime, record, "starting_state_verified" if unchanged else "starting_state_changed")
    return _finish(runtime, record, "rejected", reason, reason_codes=reason_codes)


def _stop_ipsec_before_write(runtime, access, record, plan, reason, reason_codes):
    """Remove the unused safeguard of a Phase 2 update whose selector changed or vanished before the write: nothing
    was written, and the timed inverse must not write the earlier values over the change of another administrator."""
    access.line_guard = None
    if not (exec_fortios.safeguard_absent(access, record)
            or exec_fortios.remove_safeguard(access, record, _spec(record))):
        _step(runtime, record, "safeguard_removal_unverified")
        _token_revocation(runtime, exec_fortios, record, plan, False)
        return _finish(runtime, record, "unknown", "safeguard cleanup unverified")
    _step(runtime, record, "safeguard_removed")
    _token_revocation(runtime, exec_fortios, record, plan, True)
    # sampled after the verified removal: the timer could fire while the removal is in progress
    try:
        disarmed_in_time = exec_fortios.clock(access) < _fire_at(record)
    except Exception:
        disarmed_in_time = False
    if not disarmed_in_time:
        return _finish(runtime, record, "unknown", "the timed inverse may have run before the safeguard was removed")
    return _finish(runtime, record, "rejected", reason, reason_codes=reason_codes)


def _execute(runtime, adapter, access, record, plan, device, undo=False, *, adc_scope=None,
             approval_issued_at=None) -> dict:
    if plan.get("oneshot"):
        return oneshot.run(runtime, adapter, access, record, plan, device, approval_issued_at=approval_issued_at)
    change_id, spec = record["change_id"], _spec(record)
    cisco_identity_change = cisco_accounts.FIELD in plan
    if plan.get("exos_secret"):
        try:
            spec = exos_secrets.spec(spec, access, plan)
        except Rejected as exc:
            return _finish(runtime, record, "rejected", exc.reasons[0], reason_codes=exc.reason_codes)
    if adapter is exec_nxos and record.get("kind") == "port-bounce":
        try:
            oneshot.recheck(access, device, adapter, plan)
        except Rejected as exc:
            return _finish(runtime, record, "rejected", exc.reasons[0], reason_codes=exc.reason_codes)
        except Exception as exc:
            _step(runtime, record, "action_preflight_failed", type(exc).__name__)
            return _finish(runtime, record, "rejected", "could not recheck the port before the bounce",
                           reason_code="state_unreadable")
    trusthost = admin_accounts.is_plan(plan)
    if trusthost:
        try:
            current = admin_accounts.check_write_state(runtime, adapter, access, device, record, plan)
            checked_plan = plan.copy()
            admin_accounts.bind_plan(access, device, checked_plan, current, adapter.clock, time.monotonic)
            if checked_plan != plan:
                raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        except Rejected as exc:
            # A coded refusal of the repeated checks (fortios_trusthost_cuts_management,
            # fortios_session_source_unknown, fortios_admin_scope) keeps its code and reason; an uncoded one is a change
            if exc.reason_codes and exc.reason_codes != ["unspecified_refusal"]:
                return _finish(runtime, record, "rejected", "; ".join(exc.reasons) or PLAN_CHANGED,
                               reason_codes=exc.reason_codes, reason_details=exc.reason_details)
            return _finish(runtime, record, "rejected", PLAN_CHANGED, reason_code="plan_changed")
        except Exception:
            return _finish(runtime, record, "rejected", PLAN_CHANGED, reason_code="plan_changed")
    if _compensating(adapter):
        return _execute_compensating(runtime, adapter, access, record, plan, device, undo=undo, adc_scope=adc_scope)
    staged = adapter is exec_eos and exec_eos.changes_in_session(plan)
    atomic_batch = adapter is exec_junos and "batch_steps" in plan
    watched = _watched(adapter)
    ntp_clock = None
    if fortios_ntp.applies(plan):
        try:
            ntp_clock = fortios_ntp.safeguard(runtime, access, record, device)
        except Rejected as exc:
            return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    elif watched:
        record["safeguard"] = {"fire_at": adapter.FIRE_AT_TEXT, "name": adapter.safeguard_label(change_id)}
    else:
        try:
            fire_at = adapter.clock(access) + datetime.timedelta(seconds=device.safeguard_seconds)
        except Exception as exc:
            _step(runtime, record, "clock_unreadable", type(exc).__name__)
            return _finish(runtime, record, "rejected", "device clock", reason_code="device_clock_unreadable")
        record["safeguard"] = {"fire_at": fire_at.strftime(FIRE_AT_FORMAT), "name": adapter.safeguard_label(change_id)}
    if adapter is exec_fortios and exec_fortios.log_guarded(plan):
        # the result of the check plan_prechecks made under the lock of this apply, before the token exists
        _step(runtime, record, "safeguard_log_access_verified", LOG_ACCESS_VERIFIED)
    _step(runtime, record, "safeguard_install")
    if atomic_batch:
        _step(runtime, record, "change_start")

    pending_step = None

    def next_batch_step(index):
        # The atomic adapter identifies the next edit after checking the preceding reply.
        nonlocal pending_step
        pending_step = index

    def batch_line_sent(_number):
        nonlocal pending_step
        if pending_step is not None:
            _start_batch_step(runtime, record, pending_step)
            pending_step = None

    requested = runtime.monotonic()
    try:
        if atomic_batch:
            access.line_sent = batch_line_sent
            try:
                problems, commit_start, failed_index = adapter.apply_batch(
                    access, record, plan, spec, next_batch_step, runtime.monotonic)
            finally:
                access.line_sent = None
            if commit_start is not None:
                requested = commit_start
            if (problems and failed_index is None and record["safeguard"].get("install") != "refused"
                    and not _started_batch_steps(record)):
                failed_index = 1
            if failed_index is not None:
                record["batch_results"][failed_index - 1]["result"] = "failed"
                _step(runtime, record, "batch_step_failed", str(failed_index))
        elif getattr(adapter, "INSTALL_JOURNAL", False) is True:
            # the adapter notes in record["safeguard"] which objects its own session proved it created, line by line;
            # each note is saved at once, so recover knows them after an interruption of the installation
            problems = adapter.install_safeguard(access, record, plan, device, spec,
                                                 journal=lambda: runtime.store.save(record))
        else:
            problems = adapter.install_safeguard(access, record, plan, device, spec)
    except Exception as exc:
        from netops_admin.access import AccessError

        cause = "AccessError: %s" % exc if isinstance(exc, AccessError) else type(exc).__name__
        problems = ["safeguard installation failed (%s)" % cause]
    due = runtime.monotonic() + device.safeguard_seconds
    # the end of the own timer on the monotonic clock of Admin (watched adapters only), counted from before the
    # request, so never later than the device ends it
    timer_end = _timer_end(adapter, device, record, requested) if watched else None
    if watched:
        due = timer_end
    if problems and watched:
        # a timer whose installation the own session did not prove is never confirmed, returned or saved over
        _step(runtime, record, "safeguard_not_verified", problems[0])
        if record["safeguard"].get("install") == "refused":
            return _finish(runtime, record, "rejected", "safeguard refused by the device",
                           reason_code=record["safeguard"].get("refused_code")
                           or getattr(adapter, "REFUSED_REASON_CODE", "rollback_timer_pending"))
        if atomic_batch and record["safeguard"].get("install") == "candidate-discarded":
            started_steps = _started_batch_steps(record)
            for result in record["batch_results"]:
                if str(result["index"]) in started_steps:
                    result["rollback"] = "candidate-discarded"
            return _finish(runtime, record, "reverted", problems[0])
        if getattr(adapter, "discard_installation", None) is not None:
            # an adapter whose unfinished installation can block the device (NX-OS: a job armed before its checkpoint
            # holds it) removes at once what its own session proved it created, and nothing else
            return _discard_installation(runtime, adapter, access, record, plan, "safeguard not verified")
        return _finish(runtime, record, "unknown", "safeguard not verified")
    if problems:
        _step(runtime, record, "safeguard_not_verified", problems[0])
        if staged:
            try:
                cleaned = adapter.discard_routing_session(access, record, spec)
                returned = cleaned and _returned(plan, access.snapshot().encode("utf-8"))
            except Exception:
                returned = False
            return _finish(runtime, record, "reverted" if returned else "unknown", "configuration session unverified")
        cleaned = adapter.remove_safeguard(access, record, spec)
        if cleaned and not _persist(runtime, adapter, access, record):
            return _finish(runtime, record, "reverted", "not persisted")
        pending = None if cleaned else getattr(adapter, "cleanup_pending", lambda _record: None)(record)
        if pending is not None:
            _step(runtime, record, "safeguard_cleanup_pending", pending)
        return _finish(runtime, record, "reverted" if cleaned else "unknown", "safeguard not verified")
    runtime.store.save(record)
    _step(runtime, record, "safeguard_verified")
    if trusthost:
        try:
            left = (_fire_at(record) - adapter.clock(access)).total_seconds()
            refused = adapter.before_write(access, record, left, device)
        except Exception:
            refused = "the trusthost safeguard could not be verified before writing"
        if refused is not None:
            _step(runtime, record, "change_not_written", refused)
            return admin_accounts.stop_before_write(runtime, adapter, access, record, plan, device)
        try:
            admin_accounts.check_write_state(runtime, adapter, access, device, record, plan)
        except Exception:
            _step(runtime, record, "change_not_written", PLAN_CHANGED)
            return admin_accounts.stop_before_write(runtime, adapter, access, record, plan, device)
    if record.get("kind") in CYCLE_KINDS and device.platform == "fortios":
        return exec_fortios.run_switch_cycle(runtime, adapter, access, record, plan, device, due)
    if record.get("kind") == "port-bounce" and device.platform == "nxos":
        return exec_nxos.run_bounce(runtime, adapter, access, record, plan, device, due)
    if record.get("kind") in CYCLE_KINDS and device.platform == "eos":
        # PoE cycle and port bounce of an EOS port
        from netops_admin import eos_cycle
        return eos_cycle.run(runtime, adapter, access, record, plan, device, due)
    if record.get("kind") in CYCLE_KINDS and device.platform == "junos":
        # PoE cycle and port bounce of a Junos port
        from netops_admin import junos_cycle
        return junos_cycle.run(runtime, adapter, access, record, plan, device, due, requested)
    if record.get("kind") in CYCLE_KINDS and device.platform == "exos":
        from netops_admin import exos_poe
        return exos_poe.run(runtime, adapter, access, record, plan, device, due)
    if record.get("kind") in CYCLE_KINDS and device.platform in ios.PLATFORMS:
        # port bounce and PoE cycle of an IOS or IOS XE port
        from netops_admin import ios_cycle
        return ios_cycle.run(runtime, adapter, access, record, plan, device, due)
    if adapter is exec_fortios and plan["table"] == fortios.SWITCH_PORT:
        try:
            current = exec_fortios.switch_port_preflight(access, plan)
        except Rejected:
            current = None
        if current != plan["cycle_state"]:
            return _settle_after_expiry(runtime, access, record, plan, "managed switch port state changed", due)
    if watched and not atomic_batch:
        refused = adapter.before_write(access, record, timer_end - runtime.monotonic(), device)
        if refused is not None:
            _step(runtime, record, "change_not_written", refused)
            return _settle_after_expiry(runtime, access, record, plan, "no time left to write", due)
        guard = getattr(adapter, "line_guard_for", None)
        if guard is not None:
            # an adapter whose change session ends with a commit that restarts the timer (Junos) judges each line
            # itself: the lines up to that commit need the time of the commit, the lines after it nothing more
            access.line_guard = guard(plan["commands"], lambda: timer_end - runtime.monotonic())
        else:
            access.line_guard = lambda: adapter.line_allowed(timer_end - runtime.monotonic())
    def ntp_checkpoint(phase=None):
        if ntp_clock is None:
            return None
        return fortios_ntp.clock_checkpoint(runtime, access, record, plan, device, ntp_clock, phase=phase)

    completed = ntp_checkpoint("before-write")
    if completed is not None:
        return completed
    if cisco_identity_change:
        try:
            current = access.snapshot()
            cisco_accounts.plan_start(runtime, adapter, access, device, record, plan, current)
            if admin_accounts.verify(runtime, plan, current.encode(), "before")["result"] != "match":
                raise Rejected(["the Cisco identity starting scope changed"])
        except Exception as exc:
            _step(runtime, record, "identity_recheck_failed", type(exc).__name__)
            return _settle_after_expiry(runtime, access, record, plan, "Cisco identity pre-write recheck failed", due)
    api_admin = adapter is exec_fortios and plan["table"] == fortios_tab_admin.API_TABLE
    if api_admin:
        try:
            api_events_before = fortios_tab_admin.api_events(access)
            if fortios_tab_admin.api_checksum(access) != plan["api_checksum"]:
                raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        except Rejected as exc:
            _step(runtime, record, "change_not_written", exc.reasons[0])
            return _stop_api_before_write(runtime, access, record, plan, exc.reasons[0], exc.reason_codes)
    if adapter is exec_fortios and plan["table"] == fortios.PHASE2_TABLE and plan["op"] == "update":
        # right before the write the selector still exists and the check account reads it in the planned starting
        # state (its fingerprint); otherwise nothing is written and the unused safeguard is removed
        try:
            observed = exec_fortios.observe(access, plan, before=True)
            if observed is None:
                raise Rejected(["the Phase 2 selector no longer exists"], reason_codes=["plan_changed"])
            if engine.observed_state(plan, observed) != engine.check_view(plan, plan["predicted"]["before"]):
                raise Rejected(["the Phase 2 selector changed after the approved preview"],
                               reason_codes=["plan_changed"])
        except Exception as exc:
            reason = (exc.reasons[0] if isinstance(exc, Rejected)
                      else "the Phase 2 selector could not be read before the write")
            codes = exc.reason_codes if isinstance(exc, Rejected) else ["clear_readback_unreadable"]
            _step(runtime, record, "change_not_written", reason)
            return _stop_ipsec_before_write(runtime, access, record, plan, reason, codes)
    if not atomic_batch:
        _step(runtime, record, "change_start")
    sent = runtime.monotonic()
    try:
        try:
            if atomic_batch:
                pass  # The candidate was activated by installing its commit-confirmed timer.
            elif "batch_steps" in plan:
                settled = _batch_write(runtime, adapter, access, record, plan, device, spec, due, undo)
                if settled is not None:
                    return settled
            elif not staged:
                if (plan["table"] == cisco_capture_profiles.SPAN
                        or engine.cisco_snmp_profile.vacm.manages(plan["platform"], plan["table"])):
                    fresh = access.snapshot()
                    if engine.verify(plan, fresh.encode("utf-8"), "before")["result"] != "match":
                        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
                    adapter.plan_prechecks(access, device, dict(plan, prechecks=[]), fresh)
                write_spec = cisco_accounts.spec_for_write(access, spec, plan) if cisco_identity_change else spec
                if junos_aaa.STATE in plan:
                    if plan["op"] == "delete":
                        current = junos_aaa.capture(access.snapshot(), plan["table"], plan["key"])
                        if junos_aaa.tag(runtime.store.secret_tag_key(), plan, current) != plan[junos_aaa.STATE]["tag"]:
                            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
                    write_spec = junos_aaa.spec_for_secret(access, spec)
                commands = exec_fortios.api_write_commands(plan["commands"]) if api_admin else plan["commands"]
                accepted = access.apply(commands, write_spec)
                if cisco_identity_change and accepted != len(plan["commands"]):
                    raise Rejected(["the device did not acknowledge the Cisco identity change"])
        finally:
            if watched:
                access.line_guard = None
        _step(runtime, record, "change_applied")
    except Exception as exc:
        _step(runtime, record, "change_failed", _change_failure(plan, exc))
        return _settle_after_expiry(runtime, access, record, plan, "change failed", due, failure=exc)
    answered = runtime.monotonic()
    fresh_ssh_readback(access)
    rearmed = getattr(adapter, "safeguard_rearmed", None)
    if rearmed is not None and not atomic_batch:
        # the change commit restarted the device timer (Junos commit confirmed): its expiry moves with it
        failure = None
        try:
            problems = rearmed(access, record)
        except Exception as exc:
            failure = exc
            problems = ["the timer after the change is unreadable (%s)" % type(exc).__name__]
        runtime.store.save(record)
        if problems:
            _step(runtime, record, "safeguard_rearm_unverified", problems[0])
            return _settle_after_expiry(runtime, access, record, plan, "safeguard not verified after the change", due,
                                        failure=failure)
        _step(runtime, record, "safeguard_rearmed", record["safeguard"].get("device_expiry") or record["safeguard"]["fire_at"])
        if watched:
            # the restarted timer protects the readback and the confirmation (counted on the monotonic clock)
            timer_end = due = _restarted_end(adapter, device, record, requested, sent, answered)
    cause = "administrator table"
    try:
        audit_input = None
        if device.platform == "fortios":
            after_text, audit_input = exec_fortios.snapshot_for_audit(access)
        else:
            after_text = access.snapshot()
        accounts = (cisco_accounts.plan_after(runtime, adapter, access, device, record, plan, after_text)
                    if cisco_identity_change else admin_accounts.observe(runtime, adapter, access, device, after_text))
        if trusthost:
            admin_accounts.validate_record(runtime, device, record, accounts, "after")
        elif cisco_identity_change:
            record["cisco_after"] = accounts
        elif not admin_accounts.match(record, accounts):
            raise Rejected(["the administrator accounts changed during the operation"])
        cause = "postcheck rejected"
        if junos_aaa.STATE in plan and plan["op"] == "create":
            value = junos_aaa.capture(after_text, plan["table"], plan["key"])
            committed_tag = junos_aaa.tag(runtime.store.secret_tag_key(), plan, value)
            intended = getattr(access, "junos_aaa_secret", "")
            if junos_aaa.SECRET.fullmatch(intended) and value != intended:
                raise Rejected(["Junos did not restore the original AAA setting"],
                               reason_codes=["secret_readback_unverified"])
            plan[junos_aaa.STATE]["committed_tag"] = committed_tag
        verdict = admin_accounts.verify(runtime, plan, after_text.encode("utf-8"), "after")
    except Rejected as exc:
        cause = getattr(exc, "category", cause)
        _step(runtime, record, "postcheck_failed", cause)
        return _settle_after_expiry(runtime, access, record, plan, cause, due, failure=exc)
    except Exception as exc:
        _step(runtime, record, "postcheck_failed", _error_detail(plan, exc, type(exc).__name__))
        return _settle_after_expiry(runtime, access, record, plan, "postcheck unavailable", due, failure=exc)
    completed = ntp_checkpoint()
    if completed is not None:
        return completed
    if verdict["result"] != "match":
        _step(runtime, record, "postcheck_failed", "%d differences" % len(verdict["differences"]))
        record["postcheck_differences"] = verdict["differences"]
        return _settle_after_expiry(runtime, access, record, plan, "prediction mismatch", due)
    if schema_runtime.is_plan(plan):
        schema_runtime.bind_generated(plan, verdict["generated_bindings"])
    _step(runtime, record, "postcheck_passed")
    try:
        policy = record.get("audit_policy")
        # the postcheck of every FortiOS plan reads the raw text too
        raw_after = (exec_fortios.audit_source(access, after_text, audit_input)
                     if device.platform == "fortios" else None)
        audited = prediction.audited(raw_after or after_text, plan)
        if schema_runtime.is_plan(plan):
            found, record["audit_coverage"] = schema_runtime.after_audit(plan, record["audit_before"], audited, policy)
        else:
            record["audit_coverage"] = audit_gate.evaluate(device.platform, audited, policy, audit_gate.plan_tables(plan),
                                                           record["audit_before"])
            audit_gate.check_policy(plan, policy, audited, record["audit_before"])
            found = audit_gate.new_blocking(device.platform, record["audit_before"], audited, device.name, policy,
                                            fortios.SAFEGUARD_PREFIX + record["change_id"][:12] + "-",
                                            admin_accounts.audit_tolerance(plan))
    except audit_gate.Incomplete as exc:
        _step(runtime, record, "audit_incomplete", exc.summary)
        return _settle_after_expiry(runtime, access, record, plan, "audit incomplete", due)
    except Exception as exc:
        _step(runtime, record, "audit_failed", type(exc).__name__)
        return _settle_after_expiry(runtime, access, record, plan, "audit unavailable", due)
    if found:
        forbidden = getattr(access, "fortios_redaction_values", ())
        record["audit_findings"] = ([fortios_redact.scrub(item, raw_after, forbidden=forbidden)
                                     if isinstance(item, str) else item for item in found]
                                    if raw_after is not None else found)
        _step(runtime, record, "audit_failed", "%d new findings" % len(found))
        return _settle_after_expiry(runtime, access, record, plan, "audit finding", due)
    _step(runtime, record, "audit_passed", "%d rules, %d findings before, none new%s"
          % (audit_gate.rule_count(device.platform), audit_gate.finding_count(record["audit_before"]),
             audit_gate.unevaluated_note(record["audit_before"])))
    check_plans = [plan["batch_steps"][-1]] if "batch_steps" in plan else [plan]
    created_uuid = verdict.get("fortios_object_uuid")
    try:
        if atomic_batch:
            snapshot = engine.junos.load(after_text, plan["firmware"])
            check_plans = [adapter.batch_step_for_read(step, snapshot, "after") for step in plan["batch_steps"]]
        for index, check_plan in enumerate(check_plans, 1):
            if adapter is exec_fortios and check_plan["table"] == secret_object.COMMUNITY:
                observed, targeted = secret_object.read_target(access.check_query_status, check_plan)
                secret_object.matching_community_tag(after_text, targeted, check_plan["key"])
                seen = engine.observed_state(check_plan, observed)
            else:
                seen = _postcheck_observed(runtime, adapter, access, check_plan, device, due, created_uuid=created_uuid)
            if api_admin:
                api_after_checksum = fortios_tab_admin.verify_api_change(access, plan, api_events_before)
            expected = engine.check_view(check_plan, check_plan["predicted"]["after"])
            new_identity = verdict.get("warnings", [])
            if new_identity:
                expected = {**expected, "uuid": new_identity[0]["new_uuid"]}
            if seen != expected:
                _step(runtime, record, "check_identity_failed", "state differs")
                return _settle_after_expiry(runtime, access, record, plan, "check identity mismatch", due)
            if atomic_batch:
                record["batch_results"][index - 1]["result"] = "verified"
                _step(runtime, record, "batch_step_verified", str(index))
    except Exception as exc:
        detail = type(exc).__name__
        if (isinstance(exc, Rejected) and exc.reason_codes and device.platform == "fortios"
                and fortios_tables.hooks(plan.get("table")) is not None):
            # the readback of a registered table names its refusal code (fortios_service_readback_unreadable)
            detail += " (%s)" % ", ".join(exc.reason_codes)
        _step(runtime, record, "check_identity_failed", detail)
        return _settle_after_expiry(runtime, access, record, plan, "check identity unavailable", due, failure=exc)
    completed = ntp_checkpoint()
    if completed is not None:
        return completed
    _step(runtime, record, "check_identity_passed")
    if plan.get("platform") == "exos" and plan["table"] in exos_aaa.FRESH_LOGIN_TABLES:
        # an account or AAA server change is confirmed only after new SSH logins of the write and check accounts
        # (and of a changed account itself) succeed; otherwise the timed safeguard returns the change
        try:
            sessions = exec_exos.fresh_logins(access, device, plan)
        except Exception as exc:
            _step(runtime, record, "aaa_login_failed", type(exc).__name__)
            return _settle_after_expiry(runtime, access, record, plan, "new login unverified", due)
        _step(runtime, record, "aaa_fresh_logins", sessions)
    if trusthost:
        try:
            sessions = admin_accounts.verify_fresh(access, device, plan, "after", adapter.clock, time.monotonic,
                                                   fail_check=runtime.simulate_trust_check_login_failure)
        except Exception as exc:
            _step(runtime, record, "trust_login_failed", type(exc).__name__)
            return _settle_after_expiry(runtime, access, record, plan, "new administrator login unverified", due)
        _step(runtime, record, "trust_fresh_logins", sessions)
    if (cisco_identity_change or device.platform in engine.cisco_port_settings.PLATFORMS
            and plan["table"] in engine.cisco_management_auth.TABLES):
        try:
            def fresh(reader):
                remote_eos = False
                if device.platform == "eos":
                    remote_eos = eos_identity.verify_remote_logins(reader, plan, after_text)
                    if not remote_eos:
                        eos_identity.fresh_logins(reader)
                else:
                    engine.cisco_management_auth.fresh_logins(reader, device.platform, plan, spec)
                if cisco_identity_change:
                    cisco_accounts.fresh_check(reader, device.platform)
                    if not remote_eos:
                        cisco_accounts.fresh_subject(reader, spec, plan, after_text)

            _Deadline(runtime, min(30, due - device.confirm_margin_seconds - runtime.monotonic()),
                      "new Cisco administrator login timed out").read(access, fresh, floor=0)
        except Exception as exc:
            _step(runtime, record, "cisco_management_login_failed", type(exc).__name__)
            return _settle_after_expiry(runtime, access, record, plan, "new administrator login unverified", due)
        _step(runtime, record, "cisco_management_login_verified")
    if record.get("kind") == "enrollment":
        return _settle_after_expiry(runtime, access, record, plan, "enrollment self-test", due)
    if plan["table"] == cisco_capture_profiles.SPAN and plan["op"] == "create":
        _step(runtime, record, "span_session_verified", "temporary SPAN left to the device safeguard")
        return _settle_after_expiry(runtime, access, record, plan, cisco_capture_profiles.SPAN_COMPLETE, due)
    if ntp_clock is None:
        try:
            remaining = (timer_end - runtime.monotonic() if watched
                         else (_fire_at(record) - adapter.clock(access)).total_seconds())
        except Exception:
            remaining = -1
        if remaining < device.confirm_margin_seconds:
            _step(runtime, record, "confirm_skipped", "too close to the safeguard")
            return _settle_after_expiry(runtime, access, record, plan, "no time left to confirm", due)
    try:
        last = access.snapshot().encode("utf-8")
        final = admin_accounts.verify(runtime, plan, last, "after")
        if cisco_identity_change and not cisco_accounts.matches_after(runtime, adapter, access, device, record,
                                                                     plan, last.decode()):
            raise Rejected(["the verified Cisco identity changed before confirmation"])
        if trusthost and (_fire_at(record) - adapter.clock(access)).total_seconds() < device.confirm_margin_seconds:
            _step(runtime, record, "confirm_skipped", "too close to the trusthost safeguard")
            return _settle_after_expiry(runtime, access, record, plan, "no time left to confirm", due)
    except Exception as exc:
        _step(runtime, record, "final_check_failed", type(exc).__name__)
        return _settle_after_expiry(runtime, access, record, plan, "final check unavailable", due, failure=exc)
    if (final["result"] != "match" or final.get("warnings", []) != new_identity
            or final.get("fortios_object_uuid") != created_uuid):
        _step(runtime, record, "final_check_failed", "%d differences" % len(final["differences"]))
        record["final_check_differences"] = final["differences"]
        fired = (_returned_reason(adapter) if not (trusthost or cisco_identity_change)
                 and _returned(plan, last, access=access, record=record)
                 else "foreign change")
        return _settle_after_expiry(runtime, access, record, plan, fired, due)
    if created_uuid is not None:
        record["fortios_object_uuid"] = created_uuid
    if new_identity:
        # the identity the device assigned (FortiOS policy UUID) is bound before the confirmation, so recover after an
        # interruption confirms only this object, as the final and removal checks below do
        record["confirm_identity"] = new_identity
    completed = ntp_checkpoint("before-confirm")
    if completed is not None:
        return completed
    _step(runtime, record, "confirm_start")
    if not adapter.remove_safeguard(access, record, spec):
        _step(runtime, record, "confirm_unverified")
        return _settle_after_expiry(runtime, access, record, plan, "confirmation unverified", due)
    _token_revocation(runtime, adapter, record, plan, True)
    try:
        after_removal = access.snapshot()
        text = after_removal.encode("utf-8")
        removed = admin_accounts.verify(runtime, plan, text, "after")
        if cisco_identity_change and not cisco_accounts.matches_after(runtime, adapter, access, device, record,
                                                                     plan, after_removal):
            raise Rejected(["the verified Cisco identity changed during confirmation"])
        if api_admin and fortios_tab_admin.api_checksum(access) != api_after_checksum:
            raise fortios_tab_admin.refuse("the API administrator checksum changed during safeguard removal",
                                          fortios_tab_admin.MANAGEMENT_READBACK)
        if trusthost:
            accounts = admin_accounts.observe(runtime, adapter, access, device, after_removal)
            admin_accounts.validate_record(runtime, device, record, accounts, "after")
            if not adapter.safeguard_absent(access, record):
                raise Rejected(["trusthost safeguard cleanup could not be verified"])
    except Exception as exc:
        _step(runtime, record, "removal_check_failed", type(exc).__name__)
        if ntp_clock is not None:
            return fortios_ntp.settle(runtime, access, record, plan, device,
                                      reason="NTP state could not be verified after the safeguard was removed")
        return _finish(runtime, record, "unknown", "final check unavailable")
    completed = ntp_checkpoint("after-confirm")
    if completed is not None:
        return completed
    if (removed["result"] != "match" or removed.get("warnings", []) != new_identity
            or removed.get("fortios_object_uuid") != created_uuid):
        _step(runtime, record, "removal_check_failed", "%d differences" % len(removed["differences"]))
        if ntp_clock is not None:
            return fortios_ntp.settle(runtime, access, record, plan, device,
                                      reason="NTP state differs after the safeguard was removed")
        if not (trusthost or cisco_identity_change) and _returned(plan, text, access=access, record=record):
            return _finish(runtime, record, "reverted", _returned_reason(adapter))
        return _finish(runtime, record, "unknown", "foreign change after the safeguard was removed",
                       removed["differences"])
    if new_identity:
        record["warnings"] = new_identity
    if api_admin:
        record["api_after_checksum"] = api_after_checksum
    if adapter is exec_exos and plan["table"] in exec_exos.SEPARATE_SAVE:
        # A whole-device EXOS save has no condition binding it to the snapshot.
        # Check the last observable running state and leave persistence to its own approved plan.
        try:
            running = engine.verify(plan, access.snapshot().encode("utf-8"), expect="after")
        except Exception as exc:
            _step(runtime, record, "pre_persist_check_failed", type(exc).__name__)
            return _finish(runtime, record, "unknown", "running configuration could not be verified; save skipped")
        if running["result"] != "match":
            _step(runtime, record, "pre_persist_check_failed", "%d differences" % len(running["differences"]))
            return _finish(runtime, record, "unknown", "running configuration changed; save skipped",
                           running["differences"])
    if not _persist(runtime, adapter, access, record):
        return _finish(runtime, record, "confirmed", "not persisted")
    if record["steps"][-1]["step"] == "configuration_saved":
        try:
            saved = engine.verify(plan, access.snapshot().encode("utf-8"), expect="after")
        except Exception as exc:
            _step(runtime, record, "saved_check_failed", type(exc).__name__)
            return _finish(runtime, record, "confirmed", "saved configuration unverified")
        if saved["result"] != "match":
            _step(runtime, record, "saved_check_failed", "%d differences" % len(saved["differences"]))
            return _finish(runtime, record, "confirmed", "foreign change during save", saved["differences"])
    return _finish(runtime, record, "confirmed", verified_measurement=True)


def _fortiadc_post_audit(runtime, access, record, plan, device, adc_scope, compensate):
    """the FortiADC export read after the write against the audit before; None when it passed.

    An unreadable export returns the change (audit unavailable), an incomplete evaluation too (audit incomplete), a
    new blocking finding as well (audit finding); a lost write session leaves the return to recover."""
    before = record["audit_before"]
    try:
        after = access.fortiadc_audit_read()
        record["audit_coverage"].update(audit_gate.evaluate(
            device.platform, after.text, None, audit_gate.plan_tables(plan), before, context=after.context))
        found = audit_gate.new_blocking(device.platform, before, after.text, device.name, None, context=after.context)
        digest, encrypted = fortiadc_admin_session_scope.fingerprint(after, plan, side="after")
        for field in fortiadc_admin_session_scope.unverified_fields(adc_scope or {}, encrypted):
            record["audit_coverage"][ADC_ENC_COVERAGE + field] = audit_gate.NOT_EVALUATED
        matches = fortiadc_admin_session_scope.target_matches(after, plan)
    except AuditSessionLost as exc:
        _step(runtime, record, "audit_failed", exc.failure)
        return _defer_adc_compensation(runtime, record, "audit unavailable")
    except audit_gate.Incomplete as exc:
        _step(runtime, record, "audit_incomplete", exc.summary)
        return compensate("audit incomplete")
    except Rejected as exc:
        failure = next((detail.get("class") for detail in exc.reason_details if isinstance(detail, dict)
                        and detail.get("code") == audit_gate.AUDIT_UNREADABLE), None)
        _step(runtime, record, "audit_failed", failure or "unreadable")
        return compensate("audit unavailable")
    except Exception as exc:
        _step(runtime, record, "audit_failed", type(exc).__name__)
        return compensate("audit unavailable")
    if found:
        record["audit_findings"] = found
        _step(runtime, record, "audit_failed", "%d new findings" % len(found))
        return compensate("audit finding")
    approved = plan.get("fortiadc_audit_rest_sha256")
    if approved and digest != approved:
        _step(runtime, record, "audit_configuration_changed")
        return compensate("foreign change")
    if not matches:
        _step(runtime, record, "audit_target_mismatch")
        return compensate("audit target mismatch")
    _step(runtime, record, "audit_passed", "%d rules, %d findings before, none new%s"
          % (audit_gate.rule_count(device.platform), audit_gate.finding_count(before),
             audit_gate.unevaluated_note(before)))
    return None


def _execute_compensating(runtime, adapter, access, record, plan, device, undo=False, *, adc_scope=None) -> dict:
    """The change on a platform without an on-device timer (FortiADC): written, read back by the write and the check
    account and confirmed; any failure after the write is returned by the inverse in this run (_compensate)."""
    adc_postwrite = None

    def compensate(reason, *, adc_snmp_create_checked=False):
        return _compensate(runtime, adapter, access, record, plan, reason, adc_postwrite=adc_postwrite,
                           adc_snmp_create_checked=adc_snmp_create_checked)

    if adapter is exec_fortiadc:
        try:
            fortiadc.require_ha_write(access, plan.get("fortiadc_ha_role", "standalone"))
        except Rejected as exc:
            return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    record["safeguard"] = {"fire_at": "none", "name": adapter.safeguard_label(record["change_id"]),
                           "mechanism": adapter.RETURN_MECHANISM}
    runtime.store.save(record)
    _step(runtime, record, "compensation_armed", "no on-device timer; an unverified change is returned in this run")
    _step(runtime, record, "change_start")
    if adapter is exec_fortiadc and plan["op"] == "create":
        try:
            fortiadc_plan.require_create_absent(access.query, plan)
        except Rejected as exc:
            return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
        except Exception:
            return _finish(runtime, record, "rejected", "FortiADC create target could not be checked",
                           reason_code="state_unreadable")
    if plan.get("fortiadc_snmp") and plan["op"] == "delete":
        try:
            snapshot = _snapshot(access, adapter, plan["table"]).encode("utf-8")
            if engine.verify(plan, snapshot, expect="before")["result"] != "match":
                raise fortiadc_snmp.refusal("the SNMPv3 state changed before deletion")
            fortiadc_snmp.prove_credentials(access, plan)
        except Rejected as exc:
            _step(runtime, record, "snmp_credentials_unverified", exc.reasons[0])
            return _finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
        except Exception:
            return _finish(runtime, record, "rejected", "the SNMPv3 state or credentials changed before deletion",
                           reason_code="secret_readback_unverified")
    try:
        access.apply(plan["commands"], _compensating_spec(record, access))
        _step(runtime, record, "change_applied")
    except Exception as exc:
        _step(runtime, record, "change_failed", _change_failure(plan, exc))
        return compensate("change failed")
    cause = "administrator table"
    try:
        after_text = _snapshot(access, adapter, plan["table"])
        if adapter.accounts_check(access, device, after_text) != record["accounts"]:
            raise Rejected(["the administrator accounts changed during the operation"])
        cause = "postcheck rejected"
        verdict = engine.verify(plan, after_text.encode("utf-8"), expect="after")
        if adapter is exec_fortiadc and verdict["object_matches"]:
            adc_postwrite = fortiadc_admin_session_scope.target_snapshot_digest(plan, after_text)
    except Rejected as exc:
        cause = getattr(exc, "category", cause)
        _step(runtime, record, "postcheck_failed", cause)
        return compensate(cause)
    except Exception as exc:
        _step(runtime, record, "postcheck_failed", _error_detail(record.get("plan"), exc, type(exc).__name__))
        return compensate("postcheck unavailable")
    if verdict["result"] != "match":
        _step(runtime, record, "postcheck_failed", "%d differences" % len(verdict["differences"]))
        record["postcheck_differences"] = verdict["differences"]
        return compensate("prediction mismatch")
    if adapter is exec_fortiadc:
        try:
            adapter.rollout_postcheck(access, device, plan, after_text, runtime.sleep)
        except Rejected as exc:
            _step(runtime, record, "postcheck_failed", exc.reason_codes[0])
            return compensate("backend health unverified")
    _step(runtime, record, "postcheck_passed")
    if adapter is exec_fortiadc:
        returned = _fortiadc_post_audit(runtime, access, record, plan, device, adc_scope, compensate)
        if returned is not None:
            return returned
    else:
        _step(runtime, record, "audit_not_run", adapter.AUDIT_NOT_RUN[2])
    if adapter is exec_fortiadc and plan.get("fortiadc_ha_role") == "primary":
        try:
            exec_fortiadc.verify_ha_sync(access, runtime.sleep)
        except Rejected as exc:
            _step(runtime, record, "postcheck_failed", exc.reason_codes[0])
            _step(runtime, record, "compensation_recovery_pending", exc.reason_codes[0])
            return _finish(runtime, record, "unknown", exc.reasons[0], reason_code=exc.reason_codes[0])
    try:
        attributes = adapter.observe(access, plan, after=True) if adapter is exec_ruckus else adapter.observe(access, plan)
        seen = engine.observed_state(plan, attributes)
    except Exception as exc:
        _step(runtime, record, "check_identity_failed", type(exc).__name__)
        return compensate("check identity unavailable")
    if seen != engine.check_view(plan, plan["predicted"]["after"]):
        _step(runtime, record, "check_identity_failed", "state differs")
        return compensate("check identity mismatch")
    if plan.get("fortiadc_snmp") and plan["op"] == "create":
        try:
            fortiadc_snmp.prove_credentials(access, plan)
        except Rejected as exc:
            _step(runtime, record, "check_identity_failed", exc.reasons[0])
            return compensate("SNMPv3 credentials unverified", adc_snmp_create_checked=True)
    _step(runtime, record, "check_identity_passed")
    if record.get("kind") == "enrollment":
        return compensate("enrollment self-test")
    _step(runtime, record, "confirm_start")
    if not _persist(runtime, adapter, access, record):
        return _finish(runtime, record, "confirmed", "not persisted")
    if (adapter is exec_ruckus and plan["table"] == engine.ruckus.TABLE
            and any(engine.ruckus.PASSPHRASE_TOKEN in command for command in plan["commands"])):
        if undo:
            warning = engine.ruckus.NEW_PASSPHRASE if plan["op"] == "create" else engine.ruckus.CHANGED_PASSPHRASE
            _step(runtime, record, "undo_partial", warning)
        else:
            warning = engine.ruckus.CREATED_PASSPHRASE
        return _finish(runtime, record, "confirmed", warning)
    if (adapter is exec_ruckus and plan["table"] == engine.ruckus.ruckus_users.TABLE
            and plan["op"] == "create" and not plan["ruckus_user_login"]):
        return _finish(runtime, record, "confirmed", engine.ruckus.ruckus_users.PASSWORD_UNVERIFIED)
    return _finish(runtime, record, "confirmed")


FIRED_DURING_CONFIRMATION = "safeguard fired during confirmation"
RETURNED_DURING_CONFIRMATION = "the state before the change returned during confirmation; firing not observed"


def _returned_reason(adapter) -> str:
    """The reason of a confirmation that found the state before the change again. Only an adapter that reads the end
    of its own timer (FIRING_OBSERVED) may name the safeguard as its cause; on FortiOS (a one-shot stitch stays
    configured after it ran) and classic IOS the equal state alone does not prove who returned it."""
    return FIRED_DURING_CONFIRMATION if getattr(adapter, "FIRING_OBSERVED", False) else RETURNED_DURING_CONFIRMATION


def _returned(plan, text, *, access=None, record=None) -> bool:
    try:
        verdict = engine.verify(plan, text, expect="before")
        if verdict["result"] != "match":
            return False
        if verdict.get("warnings"):
            if access is None:
                return False
            record["warnings"] = _checked_policy_return(access, plan, verdict)
        return True
    except Exception:
        return False


def _raw_batch_prediction(raw_text, plan):
    """The predicted raw text of a FortiOS batch for the audit gate: its steps applied in order to the raw text."""
    text = raw_text
    for step in plan["batch_steps"]:
        text = prediction.snapshot_after(text, step)
    return text


def _require_legacy_after(access, plan) -> None:
    """the undo of a FortiOS record of Admin 1.0.13 starts only when the
    device still holds the state after that operation, compared by legacy_match over the raw text of this held session
    (object and rest, as the record hashed them). A changed identity (a uuid warning), a mismatch or a comparison that
    cannot run refuses the undo before any write."""
    outcome = exec_fortios.legacy_match(access, plan, "after")
    if outcome.get("result") == "match" and not outcome.get("warnings"):
        return
    if outcome.get("result") == "mismatch" or outcome.get("warnings"):
        raise Rejected(["the configuration differs from the state after the operation of Admin 1.0.13 this undo"
                        " reverts"])
    raise Rejected(["the configuration could not be compared with the operation of Admin 1.0.13 this undo reverts"],
                   reason_codes=[fortios_redact.LEGACY_OFFLINE])


def _stored_plan(runtime, record, *, allow_legacy_poe_reset=False) -> dict:
    try:
        return engine._read_plan(record.get("plan"), allow_legacy_poe_reset=allow_legacy_poe_reset)
    except Rejected as exc:
        if exc.reason_codes == ["redaction_version_changed"]:
            raise
        unreadable = runtime.store.unreadable(runtime.store.operations / ("%s.json" % record["change_id"]))
        if exc.reason_codes == ["ruckus_smart_roam_unbound"]:
            raise StateUnreadable([*unreadable.reasons, *exc.reasons],
                                  reason_codes=[*unreadable.reason_codes, *exc.reason_codes]) from None
        raise unreadable from None


def undo_request(record, reason: str, *, endpoint_impact=None):
    if record is not None and record.get("kind") in (FABRIC_ENGINE_KIND, FABRIC_ENGINE_RESTART_KIND):
        raise Rejected(["Fabric Engine operations without a registered inverse need a separate restore or save plan"],
                       reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == ZONEFLEX_KIND:
        raise Rejected(["a ZoneFlex change is undone through its own approved inverse"],
                       reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == eos_snmp_user.KIND:
        raise Rejected([eos_snmp_user.RETURN], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == eos_maintenance.BOOT_KIND:
        raise Rejected([eos_maintenance.BOOT_RETURN], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == eos_maintenance.RESTORE_KIND:
        raise Rejected(["restore the encrypted backup of the preceding configuration"],
                       reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") in CYCLE_KINDS:
        raise Rejected([NO_UNDO if record["kind"] == "poe-cycle" else NO_UNDO_BOUNCE], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") in (eos_save.KIND, engine.nxos.SAVE_KIND, ios_save.KIND):
        raise Rejected([eos_save.NO_UNDO], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == SECRET_REMOVE:
        raise Rejected(["the removal of an object with a secret is irreversible: the object and its secret do not"
                        " return"], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == junos_maintenance.KIND:
        raise Rejected(["a Junos reboot has no Admin undo"], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == "fortios-restore":
        raise Rejected(["a FortiOS restore returns through admin fortios-restore --undo with its own approved preview"],
                       reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == JUNOS_FAILOVER_KIND:
        raise Rejected(["Review the redundancy group and reset its manual override through dedicated management."],
                       reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") in IRREVERSIBLE_KINDS:
        if record["kind"] == cisco_restore.TABLE:
            raise Rejected(["checkpoint operations require a separate approved action"], reason_codes=["undo_not_applicable"])
        if record["kind"] == ADC_ACTION_KIND:
            raise Rejected(["FortiADC operational actions have no Admin undo"], reason_codes=["undo_not_applicable"])
        operation = "save" if record["kind"] == exos_save.KIND else "clear"
        raise Rejected(["%s is irreversible" % operation], reason_codes=["undo_not_applicable"])
    if record is not None and record.get("kind") == fortiadc_certificate_import.KIND:
        raise Rejected(["certificate import has no Admin undo"], reason_codes=["undo_not_applicable"])
    if (record is not None and record.get("status") == "finished" and record.get("result") == "reverted"
            and record.get("reason") == cisco_capture_profiles.SPAN_COMPLETE
            and (record.get("plan") or {}).get("platform") == "iosxe"):
        raise Rejected(["the temporary SPAN session already returned under the device safeguard"],
                       reason_codes=["undo_not_applicable"])
    if record is None or record.get("status") != "finished" or record.get("result") != "confirmed":
        raise Rejected(["only a confirmed operation can be undone"])
    plan = engine._read_plan(record.get("plan"))
    if (schema_runtime.legacy(plan) if schema_runtime.is_plan(plan) else
            "batch_steps" in plan and engine.legacy_fortios(plan)):
        # A schema transaction or a FortiOS batch of 1.0.13 hashed the unredacted configuration.
        # It has no live comparison and must be refused before using the profile plan fields.
        raise Rejected(["this operation was written by Admin 1.0.13 over the unredacted configuration; its undo cannot"
                        " be compared with the device after the upgrade"], reason_codes=[fortios_redact.LEGACY_OFFLINE])
    if plan.get("platform") == "ruckus" and plan["op"] == "create":
        if plan["table"] == engine.ruckus.management.TRAP_TABLE and "ruckus_community_tag" not in plan:
            raise Rejected(["the original Ruckus trap plan has no approved community tag"],
                           reason_codes=["undo_not_applicable"])
        if plan["table"] == engine.ruckus.ruckus_users.TABLE and "ruckus_user_login" not in plan:
            raise Rejected(["the original Ruckus local user plan has no password verification record"],
                           reason_codes=["undo_not_applicable"])
    if (endpoint_impact is not None and plan.get("platform") == "exos"
            and endpoint_impact == plan.get("endpoint_impact")):
        # The undo of an ExtremeXOS change carries the endpoint_impact of the approved operation; the same value
        # given again is that approval, not a new one (5320 flood limit, 4220 PoE budget, 2026-12-06).
        endpoint_impact = None
    if endpoint_impact is not None and not (
            plan.get("platform") == "ruckus" and plan["table"] in engine.ruckus.radio.TABLES):
        raise Rejected(["undo endpoint_impact applies to Ruckus WLAN tuning and roaming"])
    if schema_runtime.is_plan(plan):
        return schema_runtime.undo_request(record, reason)
    if record.get("kind") == fortios_scoped_actions.QUARANTINE_KIND:
        return fortios_scoped_actions.undo_request(record, plan, reason)
    if "batch_steps" in plan:
        changes = [_profile_undo(record, step, reason)[0] for step in reversed(plan["batch_steps"])]
        results = record.get("batch_results") or []
        identity = BatchUndoIdentity(
            (index, (results[index - 1] if index <= len(results) else {}).get("fortios_object_uuid"))
            for index, step in enumerate(plan["batch_steps"], 1) if engine.tracks_registered_fortios_uuid(step))
        body = {"device": record["device"], "table": BATCH, "op": "update", "key": BATCH,
                "reason": reason, "user_request": "undo of operation %s" % record["change_id"],
                "request_id": "undo-%s" % record["change_id"], "changes": [
                    {"table": step.table, "op": step.op, "key": step.key, "changes": step.changes,
                     **({"endpoint_impact": step.endpoint_impact} if step.endpoint_impact else {})} for step in changes]}
        return parse_request(json.dumps(body).encode("utf-8")), identity or ANY_STATE
    if plan["table"] in (cisco_accounts.USER, eos_identity.KEY) and cisco_accounts.FIELD in plan and plan["op"] != "create":
        raise Rejected(["restoring a prior local account password requires a new approved vault slot"],
                       reason_codes=["undo_not_applicable"])
    request, expected = _profile_undo(record, plan, reason, endpoint_impact=endpoint_impact)
    if plan["platform"] == "eos" and plan["table"] in eos_identity.TABLES and expected is not None:
        from dataclasses import replace
        request = replace(request, endpoint_impact=request.key)
    if engine.tracks_registered_fortios_uuid(plan):
        expected = {**expected, "uuid": record.get("fortios_object_uuid")}
    return request, expected


def _profile_undo(record, plan, reason, *, endpoint_impact=None):
    if plan["firmware"] is None:
        raise Rejected(["the plan of the operation names no firmware"])
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    key = plan["key"]
    impact = plan.get("endpoint_impact") if endpoint_impact is None else endpoint_impact
    if plan["platform"] == "fortios" and plan["table"] == fortios_tab_wifi.WTP:
        # An AP that was offline during authorization can be serving clients when undo is approved.
        impact = key
    if (plan["platform"] == "junos" and plan["table"] == "vlan-membership"
            and before.get("mode", "access") == "access" and "access-vlan" not in before
            and any(line.startswith("set ") and line.endswith(" %s %s" % (engine.junos.MEMBERS, engine.junos.DEFAULT_VLAN))
                    for line in plan["inverse"])):
        raise Rejected(["the original plan does not record whether default VLAN membership was explicit"])
    vlan_kind = engine.exos.plan_kind(before, after) if plan["platform"] == "exos" else None
    if vlan_kind == "rename" or fortios.rename_plan(plan):
        # the undo of a rename renames the VLAN (or the firewall address) back, so it is addressed by the new
        # name
        key = after["name"]
    if plan["op"] == "create" and vlan_kind == "ports":
        # a VLAN created with its ports is deleted by a request that names those ports
        op, changes = "delete", {name: after[name] for name in engine.exos.PORT_ATTRIBUTES if name in after}
    elif plan["op"] == "move":
        position = fortios.position_at(plan["policy_order"]["before"], key)
        op, changes = "move", dict([position])
    else:
        op, changes = inverse_profile_changes(plan["op"], before, after)
    if plan.get("exos_secret"):
        # the undo names the vault entries of the original write (an account password rotates back, a deleted
        # account returns with the password its delete proved); a secret object of another table goes by delete
        changes.update(exos_aaa.undo_refs(plan))
    if plan["platform"] == "ruckus":
        if op == "create" and plan["table"] == engine.ruckus.TABLE:
            engine.ruckus.restoration_security(before)
            for name in engine.ruckus.SECURITY_FIELDS:
                changes.pop(name)
        if op == "update":
            if engine.ruckus.passphrase_only(plan):
                raise Rejected(["the previous WLAN passphrase cannot be restored after a passphrase-only change"],
                               reason_codes=["undo_not_applicable"])
            changes = engine.ruckus.undo_changes(plan, before, after, changes)
            if plan["table"] == engine.ruckus.TABLE and engine.ruckus.active_impact(after, before, changes):
                impact = key
    profile = find_profile(plan["platform"], plan["table"], plan["firmware"])
    if plan.get("fortiadc_snmp"):
        changes.update({field + "-ref": ref for field, ref in plan["fortiadc_snmp"]["refs"].items()})
    if (profile.platform, profile.table) == ("iosxe", engine.cisco_snmp_vacm.GROUP):
        changes.pop(engine.cisco_snmp_vacm.GENERATED_NOTIFY, None)
    if plan["platform"] == "junos" and profile.table == engine.junos_g140.LAG and op == "update":
        # The empty aggregate is a configuration form, reconstructed from the resulting state.
        changes.pop("empty-aggregate", None)
    if op == "create" and profile.table == fortios.ADDRESS_TABLE:
        if changes.get("type") == fortios.INTERFACE_SUBNET:
            changes.pop("subnet", None)
        elif changes.get("type", "ipmask") == "ipmask":
            changes.setdefault("subnet", profile.attributes["subnet"].default)
    if op == "create" and profile.table == fortios.POLICY_TABLE:
        fortios.require_policy_uuid(changes.get("uuid"))
        changes = fortios.policy_restore_attributes(profile, changes)
    request = profile_undo_request(profile, op, key, changes, before=before, device=record["device"], impact=impact,
                                   change_id=record["change_id"], reason=reason)
    return request, after


def undo(runtime, change_id: str, reason: str, expected_plan_sha256=None, *, changeset_owner=None, allow_lab=False,
         endpoint_impact=None) -> dict:
    # expected_plan_sha256 (MCP admin_undo) binds the undo to the plan_sha256 of the approved
    # admin_undo_preview: a fresh undo plan that differs is refused with plan_changed before any write.
    # the hash is accepted only as the one of the last undo preview issued for this change, once, fresh and
    # for the unchanged journal of the device; the operator command admin undo passes no hash and needs none
    original = runtime.store.operation(change_id)
    if original is not None and original.get("kind") == FABRIC_ENGINE_PAIR_KIND:
        from . import fabric_engine_pair

        if changeset_owner is not None:
            raise Rejected(["Fabric Engine pair undo requires its own approval"], reason_codes=["action_unsupported"])
        return fabric_engine_pair.undo(runtime, original, reason, endpoint_impact,
                                       apply=True, expected=expected_plan_sha256)
    if original is not None and original.get("kind") == ZONEFLEX_KIND:
        from . import zoneflex_execution

        try:
            if changeset_owner is not None:
                raise Rejected(["ZoneFlex undo requires standalone approval"], reason_codes=["action_unsupported"])
            return zoneflex_execution.undo(runtime, original, reason, _expected_plan(None, expected_plan_sha256),
                                           endpoint_impact=endpoint_impact)
        except BudgetExhausted:
            raise
        except Rejected:
            _count_rejection(runtime)
            raise
    if original is not None and original.get("kind") == FABRIC_ENGINE_KIND:
        try:
            if changeset_owner is not None:
                raise Rejected(["Fabric Engine undo requires standalone approval"], reason_codes=["action_unsupported"])
            device, request = _fabric_engine_undo_request(runtime, original, reason, endpoint_impact)
            return _fabric_engine_apply(runtime, device, request, expected_plan_sha256, original=original)
        except BudgetExhausted:
            raise
        except Rejected as exc:
            _count_rejection(runtime)
            if exc.reasons == [REUSED_REQUEST]:
                raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"]) from None
            raise
    if original is not None and original.get("kind") == "linux-guarded":
        from netops_admin import linux_admin

        try:
            if changeset_owner is not None:
                raise Rejected(["Linux undo requires standalone approval"], reason_codes=["action_unsupported"])
            return linux_admin.undo(runtime, original, reason, _expected_plan(None, expected_plan_sha256),
                                    endpoint_impact)
        except BudgetExhausted:
            raise
        except Rejected as exc:
            _count_rejection(runtime)
            if exc.reasons == [REUSED_REQUEST]:
                raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"]) from None
            raise
    if original is not None and original.get("kind") == SECRET_CREATE:
        if original["plan"]["table"] == engine.cisco_snmp_profile.USER:
            _count_rejection(runtime)
            raise Rejected(["the SNMP user has no independent credential identity for automatic undo"],
                           reason_codes=["undo_not_applicable"])
        # the undo of a create with a secret is secret-remove, with the hash in the CLI too
        try:
            return secret_object.undo(runtime, original, reason, expected_plan_sha256,
                                      allow_lab=allow_lab and changeset_owner is None)
        except BudgetExhausted:
            raise
        except Rejected:
            _count_rejection(runtime)
            raise
    stored = (_stored_plan(runtime, original)
              if original is not None and original.get("kind") not in (
                  *CYCLE_KINDS, fortiadc_certificate_import.KIND, FABRIC_ENGINE_KIND, FABRIC_ENGINE_RESTART_KIND)
              and original.get("status") == "finished" and original.get("result") == "confirmed"
              else None)
    if stored is not None and stored.get("fortiadc_snmp") and expected_plan_sha256 is None:
        _count_rejection(runtime)
        raise Rejected(["FortiADC SNMPv3 undo requires the approved undo preview hash"],
                       reason_codes=["secret_undo_hash_required"])
    request, expected = undo_request(original, reason, endpoint_impact=endpoint_impact)
    try:
        if original.get("kind") == fortios_scoped_actions.QUARANTINE_KIND and expected_plan_sha256 is None:
            raise Rejected(["FortiOS banned-IP undo requires the approved undo preview's plan_sha256"],
                           reason_codes=["plan_changed"])
        expected_plan = _expected_plan(request, expected_plan_sha256)
    except Rejected:
        _count_rejection(runtime)
        raise
    try:
        return _apply_counted(runtime, original["device"], request, expected_before=expected, undo=True,
                              expected_plan=expected_plan, undo_plan=stored,
                              ticket=None if expected_plan is None else ("undo", change_id),
                              changeset_owner=changeset_owner, allow_lab=allow_lab)
    except Rejected as exc:
        if changeset_owner is None and exc.reasons == [REUSED_REQUEST]:
            raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"]) from None
        raise


def preview_undo(runtime, change_id: str, reason: str, issue=False, *, allow_lab=False, endpoint_impact=None) -> dict:
    """Every check of undo without a change: nothing is written to the device, the journal or a notification.

    issue (MCP admin_undo_preview with mcp_undo enabled): a ready preview is recorded as the one whose plan_sha256
    admin_undo accepts."""
    original = runtime.store.operation(change_id)
    if original is not None and original.get("kind") == FABRIC_ENGINE_PAIR_KIND:
        from . import fabric_engine_pair

        return fabric_engine_pair.undo(runtime, original, reason, endpoint_impact, issue=issue)
    if original is not None and original.get("kind") == "linux-guarded":
        from netops_admin import linux_admin

        try:
            device, request = linux_admin.undo_request(runtime, original, reason, endpoint_impact)
            if _known(runtime, device, request) is not None:
                raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"])
            return linux_admin.preview(runtime, device, request, original=original, issue=issue)
        except BudgetExhausted:
            raise
        except Rejected:
            _count_rejection(runtime)
            raise
    if original is not None and original.get("kind") == ZONEFLEX_KIND:
        from . import zoneflex_execution

        try:
            return zoneflex_execution.preview_undo(runtime, original, reason, issue=issue,
                                                   endpoint_impact=endpoint_impact)
        except BudgetExhausted:
            raise
        except Rejected:
            _count_rejection(runtime)
            raise
    if original is not None and original.get("kind") == FABRIC_ENGINE_KIND:
        try:
            device, request = _fabric_engine_undo_request(runtime, original, reason, endpoint_impact)
            with runtime.store.lock(device.name), _target_lock(device):
                request = _fabric_engine_undo_attempt(runtime, original, request)
                if _known(runtime, device, request) is not None:
                    raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"])
                _budgets(runtime, device)
                with _fabric_engine_session(runtime, device) as (writer, checker):
                    _, _, plan, _ = _fabric_engine_prepared(runtime, device, request, writer, checker,
                                                           preview_only=True, original=original)
                if issue:
                    _issue_preview(runtime, device.name, "undo", change_id, plan["plan_sha256"])
            return {"result": "ready", "plan": plan, "plan_sha256": plan["plan_sha256"]}
        except BudgetExhausted:
            raise
        except Rejected:
            _count_rejection(runtime)
            raise
    if original is not None and original.get("kind") == SECRET_CREATE:
        if original["plan"]["table"] == engine.cisco_snmp_profile.USER:
            _count_rejection(runtime)
            raise Rejected(["the SNMP user has no independent credential identity for automatic undo"],
                           reason_codes=["undo_not_applicable"])
        try:
            result = secret_object.preview_undo(runtime, original, reason, issue=issue, allow_lab=allow_lab)
        except BudgetExhausted:
            raise
        except Rejected:
            _count_rejection(runtime)
            raise
        if result["result"] != "ready":
            _count_rejection(runtime)
        return result
    try:
        request, expected = undo_request(original, reason, endpoint_impact=endpoint_impact)
        stored = (_stored_plan(runtime, original)
                  if original is not None and original.get("kind") not in (*CYCLE_KINDS, fortiadc_certificate_import.KIND)
                  and original.get("status") == "finished" and original.get("result") == "confirmed"
                  else None)
        result, refused = _preview(runtime, original["device"], request, expected_before=expected, undo=True,
                                   undo_plan=stored, ticket=("undo", change_id) if issue else None, allow_lab=allow_lab)
    except BudgetExhausted:
        raise
    except Rejected as exc:
        _count_rejection(runtime)
        if exc.reasons == [REUSED_REQUEST]:
            raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"]) from None
        raise
    if result["result"] == "known-request":
        _count_rejection(runtime)
        raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"],
                       reason_details=[{"code": "undo_already_done", "change_id": result["change_id"]}])
    if result["result"] == "rejected" and result.get("reasons") == [REUSED_REQUEST]:
        _count_rejection(runtime)
        raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"])
    if refused:
        _count_rejection(runtime)
    return dict(result, undo_of=change_id, request_id=request.request_id)


def _recover_capture(runtime, device, record, steps):
    try:
        plan = _stored_plan(runtime, record)
        target = cisco_capture_profiles.capture_from_plan(plan)
        if device.protected_device or target.key not in device.isolated_diagnostic_ports:
            raise Rejected(["the isolated capture port is no longer designated"])
        with operation(runtime.access_factory(device)) as access:
            # The interrupted capture can itself appear in running-config. Verify its scoped ownership during cleanup.
            runtime.sleep(cisco_capture_profiles.CAPTURE_SECONDS + 1)
            cisco_capture_profiles.cleanup_capture(access, _spec(record), target, verify_owner=True,
                                                   file_attempted="capture_export_started" in steps)
    except (Rejected, AccessError, TimeoutError):
        return _finish(runtime, record, "unknown", "interrupted capture cleanup could not be verified")
    _step(runtime, record, "capture_cleanup_verified")
    return _finish(runtime, record, "reverted", "interrupted capture artifacts removed")


def _recover_fabric_engine(runtime, device, record):
    from . import fabric_engine_admin

    if record.get("fabric_engine_transaction", {}).get("mode") == "account":
        return _recover_fabric_engine_account(runtime, device, record)
    try:
        with _fabric_engine_session(runtime, device) as (writer, checker):
            proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker)
            executor = _fabric_engine_executor(runtime, device, writer, proof, record)
            transaction = executor.load()
            if transaction is None:
                return _finish(runtime, record, "rejected", "No Fabric Engine write was started",
                               reason_code="fabric_engine_interrupted_before_write")
            if transaction.binding != proof.binding:
                raise Rejected(["The Fabric Engine recovery target changed"], reason_codes=["plan_changed"])
            if transaction.phase in ("confirmed", "saved", "recovered", "refused"):
                return _fabric_engine_outcome(runtime, record)
            if isinstance(transaction, exec_fabric_engine.SaveRecord):
                if (_fabric_engine_status(writer) is not None or _fabric_engine_status(checker) is not None):
                    raise Rejected(["Fabric Engine recovery awaits the reset deadline"],
                                   reason_codes=["fabric_engine_recovery_required"])
                fabric_engine_save.verify_saved(fabric_engine_save.snapshot(writer, allow_unparsed=True), record["plan"])
                executor.journal(exec_fabric_engine.SaveRecord(transaction.binding, transaction.plan_sha256, "saved"))
                return _fabric_engine_outcome(runtime, record)
            table = record["plan"]["table"]
            inverse = record.get("fabric_engine_inverse")
            verify = None
            if table in fabric_engine_admin.ACCOUNT_TYPES and inverse is not None:
                verify = lambda: fabric_engine_admin.verify_account_recovery(
                    checker, table, inverse, reverse=bool(record.get("undo_of")))
            executor.observe_recovery(transaction, verify=verify)
    except Rejected as exc:
        return _fabric_engine_outcome(runtime, record, exc)
    return _fabric_engine_outcome(runtime, record)


def recover(runtime, device_name: str) -> list:
    from netops_admin import fortios_maintenance
    from . import fabric_engine_pair

    device = runtime.config.devices.get(device_name)
    if device is None:
        with runtime.store.lock(device_name):
            boot_records = [record for record in runtime.store.running(device_name)
                            if record.get("kind") == eos_maintenance.BOOT_KIND]
            if boot_records:
                for record in boot_records:
                    _stored_plan(runtime, record)
                return [_finish(runtime, record, "unknown", eos_maintenance.BOOT_RETURN,
                                reason_code=eos_maintenance.BOOT_READ_CODE, block=True) for record in boot_records]
        raise Rejected(["device %s is not configured" % shown(device_name)])
    settled = [fabric_engine_pair.recover(runtime, record["change_id"], record["pair_devices"])
               for record in runtime.store.records()
               if record.get("kind") == FABRIC_ENGINE_PAIR_KIND and record.get("status") == "running"
               and device_name in record.get("pair_devices", ())]
    locally_restored_adc = set()
    with runtime.store.lock(device.name), _target_lock(device):
        for record in runtime.store.running(device.name):
            if record.get("kind") == FABRIC_ENGINE_PAIR_KIND:
                continue
            if record.get("kind") in (FABRIC_ENGINE_KIND, FABRIC_ENGINE_RESTART_KIND):
                if device.platform != "fabric_engine":
                    settled.append(_fabric_engine_recovery_pending(runtime, record, "plan_changed"))
                    continue
                if record["kind"] == FABRIC_ENGINE_RESTART_KIND:
                    try:
                        settled.append(_recover_fabric_engine_restart(runtime, device, record))
                    except Rejected as exc:
                        settled.append(_fabric_engine_recovery_pending(runtime, record, exc.reason_codes[0]))
                else:
                    settled.append(_recover_fabric_engine(runtime, device, record))
                continue
            if record.get("kind") == "linux-guarded":
                from netops_admin import linux_admin

                if device.platform != "linux":
                    record.update(result="unknown", reason_codes=["plan_changed"])
                    runtime.store.save(record)
                    settled.append(record)
                else:
                    settled.append(linux_admin.recover(runtime, device, record))
                continue
            if record.get("kind") == ZONEFLEX_KIND:
                from . import zoneflex_execution

                settled.append(zoneflex_execution.recover(runtime, device, record))
                continue
            if record.get("kind") == junos_maintenance.KIND:
                settled.append(_verify_junos_reboot(runtime, device, record))
                continue
            if record.get("kind") == fortios_maintenance.KIND:
                settled.append(fortios_maintenance.recover(runtime, record))
                continue
            if record.get("kind") == "fortios-restore":
                from netops_admin import fortios_restore

                settled.append(fortios_restore.recover(runtime, record))
                continue
            if record.get("kind") in EOS_INDIVIDUAL_KINDS.values():
                _stored_plan(runtime, record)
                recover_operation = {
                    eos_maintenance.BOOT_KIND: eos_maintenance.recover_boot,
                    eos_maintenance.RESTORE_KIND: eos_maintenance.recover_restore,
                    eos_snmp_user.KIND: eos_snmp_user.recover,
                }[record["kind"]]
                try:
                    with operation(runtime.access_factory(device)) as access:
                        settled.append(recover_operation(runtime, access, record))
                except AccessError:
                    settled.append(_finish(runtime, record, "unknown", record["plan"]["rollback_evidence"], block=True))
                continue
            if record.get("kind") == fortiadc_certificate_import.KIND:
                settled.append(fortiadc_certificate_import.recover(runtime, device, record))
                continue
            if record.get("kind") in SECRET_KINDS:
                # recover of a create or a removal with a secret only reads
                if record["plan"]["table"] == engine.cisco_snmp_profile.USER:
                    settled.append(engine.cisco_snmp_profile.recover_user(runtime, device, record))
                else:
                    settled.append(secret_object.recover(runtime, device, record))
                continue
            if record.get("kind") in (*IRREVERSIBLE_KINDS, fortios_scoped_actions.QUARANTINE_KIND):
                steps = {step["step"] for step in record["steps"]}
                if "change_start" in steps:
                    _step(runtime, record, "recovery_start")
                    plan = record["plan"]
                    if plan["table"] == cisco_capture_profiles.EPC and "postcheck_passed" not in steps:
                        settled.append(_recover_capture(runtime, device, record, steps))
                        continue
                    cisco_refresh = plan["table"] == cisco_bgp_profiles.REFRESH and plan["platform"] in cisco_routing.PLATFORMS
                    if cisco_refresh and steps.intersection(("bgp_refresh_sent", "postcheck_passed")):
                        settled.append(_finish(runtime, record, "refresh-sent", BGP_REFRESH_SENT))
                    elif "postcheck_passed" in steps:
                        settled.append(_finish(runtime, record, "confirmed"))
                    else:
                        settled.append(_finish(runtime, record, "unknown", "interrupted; %s outcome unverified" % plan["op"]))
                    continue
            if "safeguard" not in record:
                if (record.get("plan") or {}).get("oneshot"):
                    plan = _stored_plan(runtime, record, allow_legacy_poe_reset=True)
                    adapter = _adapter(plan["platform"], False, plan["table"])
                    settled.append(oneshot.recover(runtime, device, record, plan, adapter))
                    continue
                _step(runtime, record, "recovery_start")
                settled.append(_finish(runtime, record, "rejected", "interrupted before any mutation",
                                       reason_code="interrupted_before_mutation"))
                continue
            with ExitStack() as stack:
                plan = _stored_plan(runtime, record)
                admin_accounts.require_device(device, plan)
                adapter = _adapter(plan["platform"], schema_runtime.is_plan(plan), plan["table"])
                steps = {step["step"] for step in record.get("steps", [])}
                _step(runtime, record, "recovery_start")
                ruckus_wlan = adapter is exec_ruckus and plan["table"] == engine.ruckus.TABLE
                if adapter is exec_ruckus and "change_start" in steps and engine.ruckus.passphrase_only(plan):
                    settled.append(_finish(runtime, record, "unknown",
                                           "interrupted. " + engine.ruckus.UNVERIFIED_PASSPHRASE))
                    continue
                try:
                    access = stack.enter_context(operation(runtime.access_factory(device)))
                    if schema_runtime.is_plan(plan):
                        access = schema_runtime.Access(access, device)
                    else:
                        access = iosxe_wlc_profiles.channel_access(access, device, plan["table"], plan["key"])
                    if adapter is exec_exos_acl:
                        access = exec_exos_acl.wrap_access(access, plan["key"])
                        access.bind_plan(plan)
                        if any(step["step"] == "change_start" for step in record["steps"]):
                            access.recover_stage()
                except Exception as exc:
                    _step(runtime, record, "recovery_access_failed", type(exc).__name__)
                    if _ruckus_relay_update(adapter, plan) and "change_start" in steps and "confirm_start" not in steps:
                        settled.append(_defer_ruckus_relay_compensation(runtime, record))
                    else:
                        settled.append(_finish(runtime, record, "unknown", "interrupted; device unreachable"))
                    continue
                if fortios_ntp.applies(plan):
                    if "change_start" not in steps and exec_fortios.safeguard_absent(access, record):
                        settled.append(_finish(runtime, record, "rejected", "interrupted before any mutation",
                                               reason_code="interrupted_before_mutation"))
                    else:
                        settled.append(fortios_ntp.settle(runtime, access, record, plan, device,
                                                          reason="NTP operation interrupted"))
                    continue
                if admin_accounts.is_plan(plan):
                    settled.append(admin_accounts.recover(runtime, device, adapter, access, record, plan,
                                                          monotonic=time.monotonic))
                    continue
                if (adapter is exec_fortios and plan["table"] == fortios_tab_admin.API_TABLE
                        and "change_start" not in steps):
                    settled.append(_stop_api_before_write(
                        runtime, access, record, plan, "interrupted before any mutation",
                        ["interrupted_before_mutation"]))
                    continue
                if (getattr(adapter, "discard_installation", None) is not None
                        and "change_start" not in {step.get("step") for step in record.get("steps", [])}):
                    # the change was never sent: the safeguard (also an unfinished installation, which can block the
                    # device when its job runs) is removed at once, as far as the own session proved it created it
                    _step(runtime, record, "installation_interrupted", record["safeguard"].get("phase"))
                    settled.append(_discard_installation(runtime, adapter, access, record, plan, "interrupted"))
                    continue
                try:
                    present = not adapter.safeguard_absent(access, record)
                    disarmed = present and adapter.safeguard_disarmed(access, record)
                except Exception:
                    settled.append(_finish(runtime, record, "unknown", "interrupted; safeguard state unreadable"))
                    continue
                if disarmed:
                    if not adapter.remove_remaining(access, record, _spec(record)):
                        _step(runtime, record, "safeguard_removal_unverified")
                        settled.append(_finish(runtime, record, "unknown", "safeguard cleanup unverified"))
                        continue
                    _step(runtime, record, "safeguard_removed")
                    present = False
                # the live run did not take its confirmation as proven: recover never turns it into confirmed, in
                # any branch below (also the cycle branches, whose before side is the end of the cycle)
                unverified = "confirm_unverified" in steps
                if present and record.get("kind") in CYCLE_KINDS and device.platform == "exos" and any(
                        step.get("step") == "confirm_start" for step in record.get("steps", [])) and not unverified:
                    # the cycle may be done although its safeguard is installed: confirmed only on fresh proof; after
                    # an unverified confirmation the safeguard returns the port as for any interrupted change
                    from netops_admin import exos_poe
                    settled.append(exos_poe.recover_installed(runtime, adapter, access, record, plan, device))
                    continue
                eos_cycle_operation = device.platform == "eos" and record.get("kind") in CYCLE_KINDS
                if eos_cycle_operation:
                    from netops_admin import eos_cycle
                    cycle_failure = eos_cycle._cycle_failure(record)
                else:
                    cycle_failure = None
                if present:
                    persist_failure = eos_cycle._persistence_failure(cycle_failure) if eos_cycle_operation else "not persisted"
                    settled.append(_settle_after_expiry(runtime, access, record, plan, cycle_failure or "interrupted",
                                                        runtime.monotonic() + device.safeguard_seconds,
                                                        persist_failure=persist_failure))
                    continue
                try:
                    text = _snapshot(access, adapter, plan["table"]).encode("utf-8")
                    after = admin_accounts.verify(runtime, plan, text, "after")
                    is_after = after["result"] == "match"
                    # Check the legacy journal independently of the registered object UUID comparison.
                    warnings = after.get("warnings", [])
                    identity_unproven = bool(is_after and warnings and "confirm_identity" not in record)
                    if is_after and "fortios_object_uuid" in record:
                        is_after = after.get("fortios_object_uuid") == record["fortios_object_uuid"]
                    if adapter is exec_fortios:
                        is_before = _returned(plan, text, access=access, record=record)
                    else:
                        is_before = admin_accounts.verify(runtime, plan, text, "before")["result"] == "match"
                    is_before = is_before and _snmp_notify_matches(access, plan, "before")
                    is_after = is_after and _snmp_notify_matches(access, plan, "after")
                    if is_after and cisco_accounts.FIELD in plan:
                        is_after = (cisco_accounts.matches_after(runtime, adapter, access, device, record, plan, text.decode())
                                    and "cisco_management_login_verified" in steps)
                        if is_after and "confirm_start" in steps and not unverified:
                            if device.platform == "eos":
                                if not eos_identity.verify_remote_logins(access, plan, text.decode()):
                                    eos_identity.fresh_logins(access)
                            else:
                                engine.cisco_management_auth.fresh_logins(access, device.platform, plan, _spec(record))
                            cisco_accounts.fresh_check(access, device.platform)
                    if is_after and "confirm_identity" in record and warnings != record["confirm_identity"]:
                        # another identity than the one the run checked before its confirmation: not this change
                        is_after = False
                    if identity_unproven:
                        # a record of an earlier version holds no identity checked before its confirmation: a newly
                        # read identity (FortiOS uuid_changed) may be another object with the same settings
                        is_after = False
                    if is_after and warnings:
                        expected = {**plan["predicted"]["after"], "uuid": warnings[0]["new_uuid"]}
                        is_after = engine.observed_state(plan, adapter.observe(access, plan)) == expected
                        if is_after:
                            record["warnings"] = warnings
                except Exception:
                    if _ruckus_relay_update(adapter, plan) and "change_start" in steps and "confirm_start" not in steps:
                        settled.append(_defer_ruckus_relay_compensation(runtime, record))
                    else:
                        settled.append(_finish(runtime, record, "unknown", "interrupted; state unreadable"))
                    continue
                if unverified and record.get("kind") in CYCLE_KINDS:
                    # the port is back on its configuration before, which is also how a done cycle looks: without the
                    # proven confirmation that is no proof of the cycle; nothing is written, the device stays blocked
                    settled.append(_finish(runtime, record, "unknown", UNVERIFIED_CYCLE if is_before else
                                           "interrupted after an unverified confirmation; state matches neither side"))
                elif identity_unproven:
                    settled.append(_finish(runtime, record, "unknown", UNPROVEN_IDENTITY))
                elif eos_cycle_operation:
                    settled.append(eos_cycle.recover_disarmed(runtime, adapter, access, record, is_before))
                elif device.platform == "nxos" and record.get("kind") == "port-bounce" and "confirm_start" in steps:
                    settled.append(exec_nxos.recover_bounce(runtime, adapter, access, record, plan, is_before))
                elif device.platform == "iosxe" and record.get("kind") in CYCLE_KINDS:
                    from netops_admin import ios_cycle
                    settled.append(ios_cycle.recover_return(runtime, access, record, is_before, steps))
                elif record.get("kind") in CYCLE_KINDS and is_before and "confirm_start" in steps:
                    # the cycle ends on the before side: power was observed back on before confirm_start
                    saved = _persist(runtime, adapter, access, record)
                    settled.append(_finish(runtime, record, "confirmed",
                                           "confirmed before the interruption" if saved else "not persisted"))
                elif is_after and "confirm_unverified" in steps:
                    # the run did not take its confirmation as proven (the device refused or warned on the
                    # confirmation line, or the end of the own safeguard was not proven) and was settling the change
                    # when it was interrupted; the device shows the change, but recover never turns that into
                    # confirmed: the result is unknown and the device stays blocked for a person to inspect
                    settled.append(_finish(runtime, record, "unknown",
                                           "interrupted after an unverified confirmation; the device shows the change"))
                elif is_after and "confirm_start" in steps:
                    saved = _persist(runtime, adapter, access, record)
                    reason = "confirmed before the interruption" if saved else "not persisted"
                    if saved and ruckus_wlan and any(
                            engine.ruckus.PASSPHRASE_TOKEN in command for command in plan["commands"]):
                        warning = (engine.ruckus.CREATED_PASSPHRASE if plan["op"] == "create"
                                   else engine.ruckus.CHANGED_PASSPHRASE)
                        reason += ". " + warning
                    settled.append(_finish(runtime, record, "confirmed", reason))
                elif is_before and adapter is exec_fortiadc and plan.get("fortiadc_ha_role") == "primary":
                    failure = _adc_ha_compensation_failure(runtime, access, record, plan)
                    if failure is None:
                        _step(runtime, record, "compensation_verified")
                        settled.append(_finish(runtime, record, "reverted", "interrupted"))
                    else:
                        locally_restored_adc.add(record["change_id"])
                        settled.append(failure)
                elif is_before:
                    saved = _persist(runtime, adapter, access, record)
                    reason = "interrupted" if saved else "not persisted"
                    result = "reverted"
                    if ruckus_wlan and "compensation_applied" in steps and any(
                            engine.ruckus.PASSPHRASE_TOKEN in command for command in plan["inverse"]):
                        warning = engine.ruckus.CHANGED_PASSPHRASE
                        if plan["op"] == "delete":
                            result, warning = "revert-failed", engine.ruckus.NEW_PASSPHRASE
                        _step(runtime, record, "compensation_partial", warning)
                        reason += ". " + warning
                    settled.append(_finish(runtime, record, result, reason))
                elif ((is_after and _compensating(adapter)) or
                      (_ruckus_relay_update(adapter, plan) and "change_start" in steps
                       and _ruckus_relay_missing(plan, text.decode("utf-8")))):
                    # no on-device timer returns it: the interrupted, unconfirmed change is returned now
                    settled.append(_compensate(runtime, adapter, access, record, plan, "interrupted"))
                elif is_after:
                    settled.append(_finish(runtime, record, "unknown",
                                           "interrupted; device state matches the after side but confirm_start is missing"))
                else:
                    settled.append(_finish(runtime, record, "unknown", "interrupted; state matches neither side"))
        leftover = _unverified_safeguard(runtime, device.name)
        if leftover is not None:
            settled.append(_remove_unverified_safeguard(runtime, device, leftover))
        if device.platform == "fortiadc":
            blocked = runtime.store.blocked(device.name)
            if blocked:
                record = runtime.store.operation(blocked["change_id"])
                if record and record.get("kind") == fortiadc_certificate_import.KIND and record["device"] == device.name:
                    if all(item["change_id"] != record["change_id"] for item in settled):
                        settled.append(fortiadc_certificate_import.recover(runtime, device, record, blocked))
                elif _adc_compensation_pending(record) and record["change_id"] not in locally_restored_adc:
                    settled.append(_recover_adc_compensation(runtime, device, record))
        if device.platform == "ruckus":
            blocked = runtime.store.blocked(device.name)
            if blocked and all(item["change_id"] != blocked["change_id"] for item in settled):
                record = runtime.store.operation(blocked["change_id"])
                if (record and record.get("result") == "unknown"
                        and any(item["step"] == "relay_recovery_pending" for item in record.get("steps", []))):
                    settled.append(_recover_ruckus_relay_compensation(runtime, device, record))
    return settled


def _recover_ruckus_relay_compensation(runtime, device, record):
    plan = _stored_plan(runtime, record)
    _step(runtime, record, "recovery_start")
    with ExitStack() as stack:
        try:
            access = stack.enter_context(operation(runtime.access_factory(device)))
            text = _snapshot(access, exec_ruckus, plan["table"])
            before = engine.verify(plan, text.encode("utf-8"), expect="before")
            after = engine.verify(plan, text.encode("utf-8"), expect="after")
        except Exception as exc:
            _step(runtime, record, "recovery_access_failed", type(exc).__name__)
            return record
        if before["object_matches"] or after["object_matches"] or _ruckus_relay_missing(plan, text):
            return _compensate(runtime, exec_ruckus, access, record, plan, "interrupted")
    return _finish(runtime, record, "revert-failed", "DHCP relay profile differs from both planned states")


def _adc_compensation_pending(record):
    if record is None or (record.get("status"), record.get("result")) != ("finished", "unknown"):
        return False
    if (record.get("plan") or {}).get("platform") != "fortiadc":
        return False
    steps = {entry["step"] for entry in record.get("steps", [])}
    # Older journals recorded the failed read, inverse and verification individually.
    return ("change_start" in steps and ("compensation_recovery_pending" in steps or
            {"compensation_start", "compensation_failed", "revert_unverified"} <= steps))


def _recover_adc_compensation(runtime, device, record):
    plan = _stored_plan(runtime, record)
    _step(runtime, record, "recovery_start")
    try:
        access = runtime.access_factory(device)
    except Exception as exc:
        _step(runtime, record, "recovery_access_failed", type(exc).__name__)
        return record
    with operation(access):
        return _compensate(runtime, exec_fortiadc, access, record, plan, record["reason"], recovering=True)


def _unverified_safeguard(runtime, device_name: str):
    blocked = runtime.store.blocked(device_name)
    record = None if blocked is None else runtime.store.operation(blocked["change_id"])
    if record is None or (record.get("status"), record.get("result"), record.get("reason")) != (
            "finished", "unknown", "safeguard not verified"):
        return None
    if fortios_ntp.applies(record["plan"]):
        return None
    names = [step.get("step") for step in record.get("steps", [])]
    if "safeguard_not_verified" not in names or "change_start" in names or names[-1:] == ["safeguard_removed"]:
        return None
    return record


def _remove_unverified_safeguard(runtime, device, record) -> dict:
    plan = _stored_plan(runtime, record)
    admin_accounts.require_device(device, plan)
    adapter = _adapter(plan["platform"], schema_runtime.is_plan(plan), plan["table"])
    _step(runtime, record, "recovery_start")
    try:
        with operation(runtime.access_factory(device)) as access:
            if schema_runtime.is_plan(plan):
                access = schema_runtime.Access(access, device)
            removed = adapter.remove_remaining(access, record, _spec(record))
    except Exception as exc:
        _step(runtime, record, "recovery_access_failed", type(exc).__name__)
        return record
    _step(runtime, record, "safeguard_removed" if removed else "safeguard_removal_unverified")
    return record


def unblock(runtime, device_name: str, reason: str) -> bool:
    if device_name not in runtime.config.devices:
        raise Rejected(["device %s is not configured" % shown(device_name)])
    runtime.audit.check_writable()
    with runtime.store.lock(device_name):
        blocked = runtime.store.blocked(device_name)
        removed = blocked is not None and runtime.store.unblock(device_name, blocked)
        if removed:
            runtime.store.clear_baseline(device_name)
            runtime.audit.event("administrative", device=device_name, action="unblock",
                                reason_characters=len(reason), change_id=blocked.get("change_id"))
        waived = 0
        for change_id in _undelivered(runtime, device_name):
            if _waived(runtime, change_id):
                runtime.audit.event("administrative", device=device_name, action="notification waived",
                                    reason_characters=len(reason), change_id=change_id)
                waived += 1
    return removed or waived > 0


def since_on_sent(record, now=None):
    """Seconds since the journaled on_sent step of a one-shot action, or None without one.

    The journal stores whole UTC seconds taken after the on command was acknowledged, so one second is taken off for
    the truncation. The estimate uses the wall clock, so a forward step increases it and a backward step decreases it. If
    the estimate is negative, no LLDP age is below it."""
    sent = [event.get("at") for event in record.get("steps", []) if event.get("step") == "on_sent"]
    if not sent or not isinstance(sent[-1], str):
        return None
    try:
        at = datetime.datetime.strptime(sent[-1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    return (time.time() if now is None else now) - at.timestamp() - 1


def _unblock_check(runtime, device):
    """read the actual device for MCP admin_unblock; returns the block, its operation, the side and digest.

    Only the block of an unknown operation of a profile plan qualifies, and only when the write account reads the
    device exactly on the after side of its plan, the check account reads the same object state, no safeguard is
    left and the administrator accounts equal the baseline. Nothing is written.
    A revert-failed operation, a schema transaction and the state before stay the operator commands."""
    blocked = runtime.store.blocked(device.name)
    if blocked is None:
        return None
    record = runtime.store.operation(blocked["change_id"]) if blocked.get("change_id") else None
    if record is not None and record.get("device") == device.name and record.get("status") == "finished":
        plan = record.get("plan")
        if not plan and record.get("kind") != fortiadc_certificate_import.KIND:
            raise Rejected(["operation %s has no stored plan; inspect the device, then run the operator command"
                            " admin unblock" % record["change_id"]], reason_codes=["unblock_operator_only"])
        if record.get("result") == "reverted" and plan and fortios_ntp.applies(plan):
            raise Rejected([fortios_ntp.OPERATOR_UNBLOCK], reason_codes=["unblock_operator_only"])
    if (record is None or record.get("device") != device.name or record.get("status") != "finished"
            or record.get("result") not in MCP_UNBLOCK_RESULTS):
        raise Rejected(["the block of device %s (%s, operation %s, result %s) is not the block of an unknown"
                        " operation; a person investigates, runs admin recover if needed and lifts it with the"
                        " operator command admin unblock"
                        % (device.name, blocked.get("reason"), blocked.get("change_id") or "none",
                           (record or {}).get("result") or "none")],
                       reason_codes=["unblock_operator_only"])
    if runtime.store.running(device.name):
        raise Rejected(["an unfinished operation exists on this device; a person runs admin recover first"],
                       reason_codes=["operation_unfinished"])
    if record.get("kind") == fortiadc_certificate_import.KIND:
        raise Rejected(["run admin recover to verify the certificate import"], reason_codes=["unblock_operator_only"])
    if record.get("kind") in ("fortios-maintenance", "fortios-restore"):
        raise Rejected(["Inspect the FortiOS maintenance result before running the operator command admin unblock"],
                       reason_codes=["unblock_operator_only"])
    plan = _stored_plan(runtime, record)
    fortios_write_scope.require_plan(device, plan)
    if schema_runtime.is_plan(plan):
        raise Rejected(["the block of device %s belongs to schema transaction %s; MCP admin_unblock does not lift it:"
                        " a person checks the device, runs admin recover if needed and lifts the block with the"
                        " operator command admin unblock" % (device.name, record["change_id"])],
                       reason_codes=["unblock_operator_only"])
    if "batch_steps" in plan:
        raise Rejected(["check the state of each profile batch step and run the operator command admin unblock"],
                       reason_codes=["unblock_operator_only"])
    if admin_accounts.is_plan(plan):
        raise Rejected(["trusthost operation %s on device %s ended without a verified result. A person must check"
                        " the administrator slots and management access through the rescue account before running"
                        " the operator command admin unblock" % (record["change_id"], device.name)],
                       reason_codes=["unblock_operator_only"])
    adapter = _adapter(plan["platform"], schema_runtime.is_plan(plan), plan["table"])
    try:
        with operation(runtime.access_factory(device)) as access:
            access = iosxe_wlc_profiles.channel_access(access, device, plan["table"], plan["key"])
            if schema_runtime.is_plan(plan):
                access = schema_runtime.Access(access, device)
            if adapter is exec_exos_acl:
                access = exec_exos_acl.wrap_access(access, plan["key"])
                access.bind_plan(plan)
            text = _snapshot(access, adapter, plan["table"])
            accounts = admin_accounts.observe(runtime, adapter, access, device, text)
            leftovers = adapter.leftovers(access)
            if fortios_ntp.applies(plan) and not exec_fortios.safeguard_absent(access, record):
                leftovers = sorted({*leftovers, exec_fortios.safeguard_label(record["change_id"])})
            side = engine.observed_side(plan, text.encode("utf-8"))
            kwargs = {"side": side} if adapter is exec_junos and plan["table"] in engine.junos_g140.TABLES else {}
            if "policy_order" in plan:
                kwargs["before"] = side == "before"
            seen = engine.observed_state(plan, adapter.observe(access, plan, **kwargs)) if side is not None else None
            if plan.get("oneshot") and not oneshot.driver_for(plan).oneshot_restored(
                    access, plan, record.get("cycle", {}), since_on=since_on_sent(record)):
                raise Rejected(["the port or its powered endpoint has not returned"])
    except Exception as exc:
        detail = "; ".join(exc.reasons) if isinstance(exc, Rejected) else type(exc).__name__
        raise Rejected(["the actual state of device %s could not be verified: %s" % (device.name, detail)],
                       reason_codes=["unblock_state_unverified"]) from None
    try:
        admin_accounts.check_baseline(runtime, device, accounts, preview=True, reconcile=False)
    except Rejected:
        raise Rejected(["the administrator accounts changed since the last operation; a person investigates and"
                        " lifts the block with the operator command admin unblock"],
                       reason_codes=["unblock_operator_only"]) from None
    if leftovers:
        if fortios_ntp.applies(plan):
            raise Rejected([fortios_ntp.OPERATOR_UNBLOCK], reason_codes=["unblock_state_unverified"])
        raise Rejected(["a safeguard is still installed on the device: %s; a person runs admin recover"
                        % ", ".join(leftovers)], reason_codes=["unblock_state_unverified"])
    if side is None:
        raise Rejected(["the device matches neither the state before nor the state after operation %s; a person"
                        " investigates" % record["change_id"]], reason_codes=["unblock_state_unverified"])
    if side != MCP_UNBLOCK_SIDE:
        raise Rejected(["the device is in the state before operation %s (its change is not on the device); MCP"
                        " admin_unblock lifts only a block whose change is verified on the device: a person"
                        " investigates, runs admin recover if needed and lifts the block with the operator command"
                        " admin unblock" % record["change_id"]], reason_codes=["unblock_operator_only"])
    expected = plan["predicted"][side]
    if (plan.get("oneshot") or cisco_tracking_profiles.ios_vrrp(device.platform, plan["table"])
            or (device.platform == "eos" and plan["table"] in (eos_l2.STP_PORT, eos_l2.STP_VLAN))):
        expected = engine.check_view(plan, expected)
    if seen != expected and not _released_state(plan, seen, expected):
        raise Rejected(["the check account sees the object in another state than the write account (%s side of"
                        " operation %s)" % (side, record["change_id"])], reason_codes=["unblock_state_unverified"])
    state = plan["predicted"][side]
    return blocked, record, side, state, unblock_digest(device.name, blocked, record, side, state)


def _released_state(plan, seen, expected) -> bool:
    """A FortiOS plan of Admin 1.0.18 or earlier predicted its object over the public text of 1.0.18, which showed a
    webhook path token, a JSON integration key and the FortiToken activation code; the check account reads them masked
    (docs/security/redaction-versions.md, rule 4). engine.observed_side compared the device with the plan (over
    Public.released too, with the secret tags), so the two states are compared in their public form."""
    return (plan.get("platform") == "fortios" and "snapshot_input" in plan
            and (1, 0, 14) <= engine._admin_version(plan.get("admin_version")) < engine.RELEASED_VALUE_RULES_UNTIL
            and public_output.project(seen) == public_output.project(expected))


def _unblock_answer(device, checked) -> dict:
    blocked, record, side, state, digest = checked
    plan = record["plan"]
    return {
        "device": device.name,
        "blocked": {"reason": blocked.get("reason"), "change_id": blocked.get("change_id")},
        "change_id": record["change_id"],
        "operation_result": record.get("result"),
        "operation_reason": record.get("reason"),
        "table": plan.get("table"), "op": plan.get("op"), "key": plan.get("key"),
        "observed": side,
        # the stored state of the plan in its public form: a plan of 1.0.18 can hold a value that 1.0.19 masks
        "object": public_output.project(state),
        "unblock_sha256": digest,
        "effect": ("lifts only the block; the operation stays %s and is not confirmed, the device keeps the %s state,"
                   " the account baseline and undelivered notifications are kept" % (record.get("result"), side)),
    }


def _unblock_device(runtime, device_name: str):
    device = runtime.config.devices.get(device_name)
    if device is None:
        raise Rejected(["device %s is not configured" % shown(device_name)])
    return device


def preview_unblock(runtime, device_name: str, issue=False) -> dict:
    """Every check of admin_unblock without a change: the device is read, nothing is written or journaled.

    issue (MCP admin_unblock_preview with mcp_undo enabled): the earlier preview of the device is withdrawn and a ready
    one is recorded as the one whose unblock_sha256 admin_unblock accepts."""
    try:
        device = _unblock_device(runtime, device_name)
        with runtime.store.lock(device.name), _target_lock(device):
            if issue:
                runtime.store.withdraw_preview(device.name, "unblock")
            checked = _unblock_check(runtime, device)
            if issue and checked is not None:
                _issue_preview(runtime, device.name, "unblock", checked[1]["change_id"], checked[4])
    except BudgetExhausted:
        raise
    except Rejected:
        _count_rejection(runtime)
        raise
    if checked is None:
        return {"result": "not-blocked", "device": device.name}
    return dict(_unblock_answer(device, checked), result="ready")


def unblock_observed(runtime, device_name: str, reason: str, expected_unblock_sha256) -> dict:
    """MCP admin_unblock: lift the block approved by its admin_unblock_preview after reading the device again.

    Unlike the operator command admin unblock it keeps the account baseline and undelivered notifications, and lifts
    only the block of an unknown or revert-failed operation; the operation result is not changed."""
    try:
        device = _unblock_device(runtime, device_name)
        if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_UNBLOCK_REASON:
            raise Rejected(["reason must be a non-empty text of at most %d characters" % MAX_UNBLOCK_REASON])
        if not isinstance(expected_unblock_sha256, str) or not PLAN_SHA256.fullmatch(expected_unblock_sha256):
            raise Rejected(["expected_unblock_sha256 must be 64 lowercase hexadecimal characters"])
        runtime.audit.check_writable()
        with runtime.store.lock(device.name), _target_lock(device):
            checked = _unblock_check(runtime, device)
            if checked is None:
                return {"result": "not-blocked", "device": device.name}
            blocked, record, side, state, digest = checked
            # only the hash of the issued preview, once; the refusal never names
            # the current digest, which the action would accept
            _redeem_preview(runtime, device.name, "unblock", record["change_id"], expected_unblock_sha256,
                            "unblock_changed")
            if digest != expected_unblock_sha256:
                raise Rejected([UNBLOCK_CHANGED], reason_codes=["unblock_changed"],
                               reason_details=[{"code": "unblock_changed", "expected": expected_unblock_sha256}])
            runtime.store.unblock(device.name, blocked)
            _step(runtime, record, "unblocked_observed_%s" % side)
            runtime.audit.event("administrative", device=device.name, action="unblock observed %s" % side,
                                reason_characters=len(reason), change_id=record["change_id"])
    except BudgetExhausted:
        raise
    except Rejected:
        _count_rejection(runtime)
        raise
    return dict(_unblock_answer(device, checked), result="unblocked")


def _waived(runtime, change_id: str) -> bool:
    changed = []

    def waive(current):
        if current.get("notification") not in UNDELIVERED:
            return False
        current["notification"] = "waived"
        changed.append(True)
        return True

    runtime.store.update(change_id, waive)
    return bool(changed)
