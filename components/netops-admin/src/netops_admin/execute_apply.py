"""The entry of a write: permission, journal and dispatch.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

from contextlib import ExitStack
import secrets

from netops_core import tested

import netops_admin
from netops_admin import engine, family_ruckus, plugin_host
from netops_admin.slots import SECRET_CREATE
from netops_admin.errors import BudgetExhausted, OBJECT_MISSING, Rejected, StateUnreadable, VALUE_INVALID, shown
from netops_admin.execute_values import (
    ANY_STATE, PLAN_CHANGED, PLAN_SHA256, REUSED_REQUEST,
)


def _expected_plan(request, expected_plan_sha256):
    if expected_plan_sha256 is None:
        return None
    if not isinstance(expected_plan_sha256, str) or not PLAN_SHA256.fullmatch(expected_plan_sha256):
        raise Rejected(["expected_plan_sha256 must be 64 lowercase hexadecimal characters"],
                       reason_codes=[VALUE_INVALID])
    return expected_plan_sha256


def _check_known_plan(known, expected_plan):
    """A repeated request returns its operation without running again. A different approved hash refuses it; a record
    without a recorded plan hash (an older or foreign record) has nothing to compare and is returned as it is."""
    plan = known.get("plan")
    recorded = plan.get("plan_sha256") if isinstance(plan, dict) else None
    if recorded is not None and recorded != expected_plan:
        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])


def apply(runtime, device_name: str, request, expected_before=ANY_STATE, expected_plan_sha256=None, *,
          changeset_owner=None, allow_lab=False) -> dict:
    # expected_plan_sha256 binds the apply to an approved preview; like expected_before it stays outside
    # Request.fingerprint so retries can locate their original operation.
    from netops_admin.request import ProfileBatch
    actions = plugin_host.exports("actions")
    ft = plugin_host.family_layer("fortios", "adapter.apply_fortinet")
    extreme = plugin_host.family_layer("exos", "adapter.apply_extreme")
    linux = plugin_host.lx_layer("adapter.apply_linux")
    ruckus = plugin_host.ru_layer("adapter.apply_ruckus")
    cisco = plugin_host.cisco_layer("adapter.aapply")

    try:
        device = runtime.config.devices.get(device_name)
        actions.fortiadc_dos_clear(getattr(device, "platform", None), request)
        shared = changeset_owner is not None or expected_before is not ANY_STATE
        if device is not None and extreme.runs_apply(device.platform):
            netops_admin.execute._target(runtime, device_name, request)
            extreme.refuse_shared(shared)
            return netops_admin.execute._fabric_engine_apply(runtime, device, request, expected_plan_sha256)
        expected_plan = _expected_plan(request, expected_plan_sha256)
        if device is not None and linux.runs_apply(device.platform):
            netops_admin.execute._target(runtime, device_name, request)
            return linux.apply(runtime, device, request, expected_plan, shared=shared)
        if device is not None and ruckus.runs_apply(device.platform):
            netops_admin.execute._target(runtime, device_name, request)
            return ruckus.apply(runtime, device, request, expected_plan, shared=shared,
                                composite=ft.is_transaction(request) or isinstance(request, ProfileBatch),
                                execution=family_ruckus.zoneflex_execution)
        if not ft.is_transaction(request) and getattr(request, "op", None) == "save" and expected_plan is None:
            device = runtime.config.devices.get(device_name)
            if device is not None:
                extreme.require_save_preview(device.platform)
        if not ft.is_transaction(request) and getattr(request, "op", None) == "clear" and expected_plan is None:
            raise Rejected(["clear requires the approved preview's plan_sha256"], reason_codes=["clear_preview_required"])
        cisco.execute_apply__apply("require_port_preview", runtime, device_name, request, expected_plan)
        device = runtime.config.devices.get(device_name)
        if device is not None and not (ft.is_transaction(request) or isinstance(request, ProfileBatch)):
            cisco.execute_apply__apply("reject_user_update", device.platform, request)
        actions.require_preview(request, expected_plan)
    except BudgetExhausted:
        raise
    except Rejected:
        # a malformed or unsupported hash is a rejected apply like any other: zero device writes and
        # zero operation records, but the hourly budget of rejected requests counts it
        netops_admin.execute._count_rejection(runtime)
        raise
    ticket = (("save", request.fingerprint()) if getattr(request, "op", None) == "save" else None)
    return _apply_counted(runtime, device_name, request, expected_before, expected_plan=expected_plan, ticket=ticket,
                          changeset_owner=changeset_owner, allow_lab=allow_lab)


def _apply_counted(runtime, device_name: str, request, expected_before=ANY_STATE, undo=False, expected_plan=None,
                   action=None, undo_plan=None, ticket=None, changeset_owner=None, *, allow_lab=False) -> dict:
    try:
        with plugin_host.converting(plugin_host.host):
            return _apply(runtime, device_name, request, expected_before, undo=undo, expected_plan=expected_plan,
                          action=action, undo_plan=undo_plan, ticket=ticket, changeset_owner=changeset_owner,
                          allow_lab=allow_lab)
    except BudgetExhausted:
        raise
    except Rejected:
        netops_admin.execute._count_rejection(runtime)
        raise


def _opt_in(device, request, undo=False) -> None:
    from netops_admin.request import ProfileBatch
    actions = plugin_host.exports("actions")
    ft = plugin_host.family_layer("fortios", "adapter.apply_fortinet")

    from netops_admin.config import OPT_IN_TABLES
    ft.require_write_scope(device, request)
    if isinstance(request, ProfileBatch):
        for change in request.changes:
            _opt_in(device, change, undo)
        return
    if ft.is_transaction(request):
        actions.transaction_opt_in(request, OPT_IN_TABLES)
        return
    actions.fortiadc_certificate_pin(device, request)
    if undo and not plugin_host.family_layer("junos", "adapter.aapply").execute_apply__opt_in(device, request):
        return
    if request.table in OPT_IN_TABLES and request.table not in device.opt_in:
        raise Rejected(["table %r is not enabled for device %s (opt_in)" % (request.table, device.name)],
                       reason_codes=["opt_in_required"])


def _action(device, request, action) -> None:
    """A table with an own operation (profile action) is changed only by that operation, never by apply."""
    from netops_admin.request import ProfileBatch
    actions = plugin_host.exports("actions")
    ft = plugin_host.family_layer("fortios", "adapter.apply_fortinet")
    extreme = plugin_host.family_layer("exos", "adapter.apply_extreme")
    SAVE_KINDS = netops_admin.execute._save_kinds()
    family_eos_apply = plugin_host.family_layer("eos", "adapter.family_eos_apply")
    family_junos_apply = plugin_host.family_layer("junos", "adapter.family_junos_apply")
    cisco = plugin_host.cisco_layer("adapter.aapply")

    if ft.is_transaction(request):
        actions.transaction_action(device.platform, request, action)
        return
    if isinstance(request, ProfileBatch):
        if device.platform not in engine._batch_platforms() or action is not None:
            raise Rejected([engine.BATCH_UNSUPPORTED], reason_codes=["action_unsupported"])
        for change in request.changes:
            actions.batch_change_action(device.platform, change)
            family_junos_apply.refuse_batched(change)
            family_eos_apply.refuse_batched(device.platform, change)
            _action(device, change, None)
        return
    if cisco.execute_apply___action("exec_action", device.platform, request, action):
        return
    eos = plugin_host.family_layer("eos", "adapter.aapply")
    if eos.execute_apply__action(device, request, action):
        return
    if extreme.save_action(device.platform, request):
        return
    if ft.wireless_client(device.platform, request):
        return
    if cisco.execute_apply___action("wireless_client", device.platform, request):
        return
    if plugin_host.family_layer("junos", "adapter.aapply").execute_apply__action(device, request):
        return
    if actions.scoped_runtime_action(device.platform, request, action):
        return
    if request.op == "execute":
        ft.execute_action(device, request)
        return
    if request.op == "clear":
        if ft.fortiadc_counters_clear(device.platform, request):
            return
        if cisco.execute_apply___action("own_clear", device, request):
            return
        if ft.fortios_clear(device.platform, request):
            return
        if request.table in engine._clear_tables().get(device.platform, ()) and (
                request.endpoint_impact is None or cisco.execute_apply___action("clear_takes_impact", device.platform)
                or ft.clear_takes_impact(device.platform)):
            return
        raise Rejected(["clear is available for " + extreme.CLEAR_HELP + " and " + cisco.execute_apply___action("clear_help")
                        + family_junos_apply.CLEAR_HELP + family_eos_apply.CLEAR_HELP + ft.CLEAR_HELP],
                       reason_codes=["action_unsupported"])
    if getattr(request, "op", None) == "save":
        if eos.execute_apply__action(device, request, action, save_kinds=SAVE_KINDS):
            return
        raise Rejected(["save takes the startup-config key and table with empty changes"],
                       reason_codes=["action_unsupported"])
    profile = netops_admin.execute.load_profiles().get((device.platform, request.table))
    owner = None if profile is None else profile.action
    if extreme.cycle_action(device.platform, request, action):
        return
    if cisco.execute_apply___action("cycle_action", device.platform, request, action, owner):
        return
    actions.fortios_switch_action(device.platform, request, action, owner)
    if owner == action:
        return
    if owner is not None:
        raise Rejected(["table %r is changed only by the %s operation" % (request.table, owner)],
                       reason_codes=["action_only_table"])
    raise Rejected(["operation %s does not apply to table %r on platform %s"
                    % (action, request.table, device.platform)], reason_codes=["action_unsupported"])


def _measured(runtime, device, request, *, allow_lab=False) -> bool:
    """Report whether this is a lab measurement; a profile without live verification is never refused."""
    from netops_admin.request import ProfileBatch
    ft = plugin_host.family_layer("fortios", "adapter.apply_fortinet")

    if ft.is_transaction(request) or isinstance(request, ProfileBatch) or runtime.simulate_unmeasured_profiles:
        return False
    return _profile_measurement(runtime, device, request.table, allow_lab=allow_lab)


def _profile_measurement(runtime, device, table, *, allow_lab=False) -> bool:
    from netops_admin import oneshot
    from netops_admin.config import lab_device_enabled

    profile = netops_admin.execute.load_profiles().get((device.platform, table))
    return bool(allow_lab and profile is not None and not profile.measured and not profile.action
                and not oneshot.kind(profile, device.platform)
                and lab_device_enabled(runtime.config.lab_measurement, device))


def read_fortios_poe(runtime, device_name, key):
    return plugin_host.plugin_call("actions.read_fortios_poe", "fortios",
                                   dict(runtime=runtime, device_name=device_name, key=key),
                                   target=device_name, device=runtime.config.devices.get(device_name))


def _target(runtime, device_name: str, request):
    device = runtime.config.devices.get(device_name)
    if device is None:
        raise Rejected(["device %s is not configured" % shown(device_name)], reason_codes=[OBJECT_MISSING])
    if request.device is not None and request.device != device.name:
        raise Rejected(["the request names device %r, but it was sent to device %r" % (request.device, device.name)],
                       reason_codes=[VALUE_INVALID])
    return device


def _known(runtime, device, request, action=None):
    extreme = plugin_host.family_layer("exos", "adapter.apply_extreme")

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
    if record is not None and extreme.other_operation(device.platform, request, record, action):
        raise Rejected([REUSED_REQUEST], reason_codes=["request_id_reused"])
    return record


def _check_submission_owner(runtime, request_id):
    if runtime.submitted_request_id != request_id and runtime.store.submission(request_id) is not None:
        raise Rejected(["This request_id belongs to admin_submit. Check admin_status."],
                       reason_codes=["request_id_reused"])


def _apply(runtime, device_name: str, request, expected_before, enrolling=False, undo=False, expected_plan=None,
           action=None, undo_plan=None, ticket=None, changeset_owner=None, *, allow_lab=False,
           full_countdown=False) -> dict:
    from netops_admin import admin_accounts, audit, audit_gate, enrollment, secret_object
    from netops_admin.fortinet_execution import exec_fortiadc, exec_fortios
    from netops_admin.profiles import find_profile
    from netops_admin.request import ProfileBatch
    actions = plugin_host.exports("actions")
    ft = plugin_host.family_layer("fortios", "adapter.apply_fortinet")
    extreme = plugin_host.family_layer("exos", "adapter.apply_extreme")
    cisco = plugin_host.cisco_layer("adapter.aapply")
    CLEAR_KINDS = netops_admin.execute._clear_kinds()
    SAVE_KINDS = netops_admin.execute._save_kinds()

    if changeset_owner is not None and expected_plan is None:
        raise Rejected(["A changeset operation requires its approved plan_sha256"], reason_codes=["plan_changed"])
    device = netops_admin.execute._target(runtime, device_name, request)
    _action(device, request, action)
    _opt_in(device, request, undo)
    cisco.execute_apply___apply("refuse_upgrade", request)
    ft.refuse_execute(request, changeset=changeset_owner is not None)
    measurement = netops_admin.execute._measured(runtime, device, request, allow_lab=allow_lab and changeset_owner is None and not enrolling)
    transaction = ft.is_transaction(request)
    adapter = netops_admin.execute._adapter(device.platform, transaction, request.table)
    on_fortios, on_fortiadc = adapter is exec_fortios, adapter is exec_fortiadc
    fingerprint = request.fingerprint()
    with runtime.store.lock(device.name), netops_admin.execute._target_lock(device), ExitStack() as stack:
        batch = isinstance(request, ProfileBatch)
        netops_admin.execute._plan_required(device, request, expected_plan, undo=undo and not measurement, enrolling=enrolling)
        _check_submission_owner(runtime, request.request_id)
        known = netops_admin.execute._known(runtime, device, request, action)
        if known is not None:
            if changeset_owner is not None:
                raise Rejected([REUSED_REQUEST], reason_codes=["request_id_reused"],
                               reason_details=[{"code": "request_id_reused", "change_id": known["change_id"]}])
            return known
        approval_issued_at = None
        if ft.redeems_cycle(on_fortios, action):
            approval_issued_at = netops_admin.execute._redeem_preview(runtime, device.name, action, fingerprint, expected_plan, "plan_changed")
        adc_scope = ft.audit_scope(on_fortiadc)
        adc_action = {}
        access, before_text, accounts, hostname, plan, audit_before, policy, coverage = netops_admin.execute._prepared(
            runtime, device, adapter, request, expected_before, enrolling, stack, undo=undo, expected_plan=expected_plan,
            undo_plan=undo_plan, ticket=ticket, action=action, changeset=changeset_owner is not None,
            measurement=measurement, adc_scope=adc_scope, adc_action=adc_action)
        if ft.reads_scope(adc_scope):
            try:
                gap = ft.scope_gap(runtime.store.take_preview(device.name, ft.SCOPE_PREVIEW), fingerprint,
                                   plan["plan_sha256"], adc_scope, seconds=netops_admin.execute.PREVIEW_TICKET_SECONDS,
                                   now=runtime.store.budget_now, tag_key=runtime.store.secret_tag_key)
            except (OSError, StateUnreadable):
                gap = "preview-unavailable"
            if gap is not None:
                coverage[ft.SCOPE_COVERAGE + gap] = audit_gate.NOT_EVALUATED
        clear = plan["op"] in ("clear", "failover", "reboot")
        saving = plan["op"] == "save"
        checkpoint = cisco.execute_apply___apply("is_checkpoint", plan)
        executing = plan["op"] == "execute"
        irreversible = clear or saving or checkpoint or executing
        scoped = ft.is_runtime_action(plan["platform"], plan["table"])
        profile = (None if transaction or irreversible or batch or scoped
                   else find_profile(plan["platform"], plan["table"], plan["firmware"]))
        change_id = secrets.token_hex(16)
        secret_create = plan.get("secret_operation") == SECRET_CREATE
        snmp_user = cisco.execute_apply___apply("is_snmp_user", device.platform, plan)
        eos = plugin_host.family_layer("eos", "adapter.aapply")
        individual_kind = eos.execute_apply__apply("individual_kind", device, plan)
        safeguarded = not irreversible and not scoped and not plan.get("oneshot") and not (secret_create or snmp_user or individual_kind)
        if safeguarded:
            plan["safeguard_id"] = change_id
        adapter_key = netops_admin.execute._adapter_key(plan["platform"], plan["table"])
        dedicated_save = extreme.bind_file_plan(adapter_key, access, plan)
        clear_kind = (ft.recovery_kind(plan) or plugin_host.family_layer("junos", "adapter.aapply").execute_apply__apply(plan)
                      or CLEAR_KINDS.get(device.platform))
        record = {
            "change_id": change_id, "request_id": request.request_id, "request_sha256": fingerprint,
            "device": device.name, "status": "running", "result": None, "hostname": hostname,
            "plan": plan, "steps": [], "created_at": audit.now_utc(), "created_at_epoch": netops_admin.execute.time.time(), "budget_at_epoch": runtime.store.budget_now(),
            "kind": (clear_kind if clear else ft.ACTION_KIND if executing else SAVE_KINDS[device.platform] if saving
                     else cisco.execute_apply___apply("checkpoint_kind") if checkpoint
                     else plan["secret_operation"]
                     if secret_create or snmp_user
                     else ft.RUNTIME_KIND if scoped
                     else individual_kind or ("enrollment" if enrolling else (action or "change"))),
            "budget_changes": ft.change_count(request) if transaction else len(request.changes) if batch else 1,
            "audit_before": audit_before, "audit_policy": policy, "audit_coverage": coverage,
            **admin_accounts.journal_fields(accounts),
        }
        record.update(ft.journal_fields(on_fortiadc, before_text, plan))
        if changeset_owner is not None:
            record["changeset_owner"] = changeset_owner
        if full_countdown:
            record["full_countdown"] = True
        if measurement:
            record["profile_measurement"] = actions.measurement_target(before_text, "undo" if undo else "apply")
        record.update(cisco.execute_apply___apply("journal_fields", device.platform, before_text, plan,
                                                  irreversible=irreversible))
        if batch:
            record["batch_results"] = [
                dict(index=index, table=step["table"], op=step["op"], key=step["key"], result="not-run")
                for index, step in enumerate(plan["batch_steps"], 1)]
        attribute_changes = ft.audited_attributes(plan, request.changes if not transaction else {})
        if transaction:
            audit_changes = ft.transaction_counts(request)
        elif batch:
            audit_changes = {"operation_count": len(request.changes),
                             "attribute_count": sum(len(x.changes) for x in request.changes)}
        elif scoped or irreversible:
            audit_changes = {}
        else:
            if admin_accounts.is_plan(plan) and not undo:
                attribute_changes = ft.slot_changes(attribute_changes)
            restore_defaults = engine.default_restorations(profile, attribute_changes, op=plan["op"], undo=undo)
            canonical = engine.canonical_changes(profile, attribute_changes, restore_defaults, undo=undo)
            audit_changes = audit.summarized_changes(profile, canonical, restore_defaults)
        with runtime.store.admission():
            _check_submission_owner(runtime, request.request_id)
            known = netops_admin.execute._known(runtime, device, request, action)
            if known is not None:
                if changeset_owner is not None:
                    raise Rejected([REUSED_REQUEST], reason_codes=["request_id_reused"],
                                   reason_details=[{"code": "request_id_reused", "change_id": known["change_id"]}])
                return known
            netops_admin.execute._budgets(runtime, device, record["budget_changes"])
            runtime.store.save(record)
            # enrollment.complete updates a baseline migrated by 1.0.16 after the verified self-test.
            if not (enrolling and eos.execute_apply__apply(
                    "keeps_baseline", device, baseline_document=plugin_host._service(runtime.store.baseline_document),
                    eos_1_0_15_baseline=plugin_host._service(enrollment.eos_1_0_15_baseline))):
                admin_accounts.save_baseline(runtime, device.name, accounts,
                                             pending=change_id if admin_accounts.is_plan(plan) else None)
            runtime.store.remember_request(request.request_id, change_id, fingerprint, device.name)
        netops_admin.execute._audit_start(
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
            netops_admin.execute._step(runtime, record, "foreign_sessions_unreadable", type(exc).__name__)
        else:
            netops_admin.execute._step(runtime, record, "foreign_sessions", "%d other sessions" % record["foreign_sessions"])
        if scoped or executing:
            return ft.run_action(exec_fortios if scoped else exec_fortiadc, runtime, access, device, record, request,
                                 undo_plan, adc_action, scoped=scoped)
        if clear:
            return netops_admin.execute._execute_clear(runtime, access, record, request)
        finished = cisco.execute_apply___apply("run_checkpoint", plan, runtime, access, record, device, request, adapter)
        if finished is not None:
            return finished
        if saving:
            finished = cisco.execute_apply___apply("run_ios_save", adapter, runtime, plugin_host.cisco_access(access), record)
            if finished is not None:
                return finished
            if dedicated_save:
                save_operation = plugin_host.family_layer(plan["platform"], "adapter.clear_extreme")._execute_exos_save
            else:
                save_operation = netops_admin.execute._execute_save
            return save_operation(runtime, access, record)
        if eos.execute_apply__apply("runs", individual_kind):
            family_eos_apply = plugin_host.family_layer("eos", "adapter.family_eos_apply")
            return family_eos_apply.run(individual_kind, runtime, plugin_host.as_api(access), record, device, request)
        if enrolling:
            # a configured notification channel must deliver before the probe; without one nothing is sent
            if runtime.notifier is None:
                netops_admin.execute._step(runtime, record, "enrollment_notification_not_required")
            else:
                try:
                    delivered = runtime.notifier(dict(record, result="enrollment-preflight"))
                except Exception:
                    delivered = "failed"
                if delivered != "sent":
                    return netops_admin.execute._finish(runtime, record, "rejected", "enrollment notification unavailable",
                                   reason_code="notification_unavailable")
                netops_admin.execute._step(runtime, record, "enrollment_notification_verified")
            runtime.store.clear_enrollment(device.name)
        if snmp_user:
            return cisco.execute_apply___apply("execute_user", runtime, adapter, access, record, plan, device)
        if secret_create:
            # no safeguard, no inverse; the object is removed only by its undo (secret-remove)
            return secret_object.execute_create(runtime, adapter, access, record, plan, device)
        result = netops_admin.execute._execute(runtime, adapter, access, record, plan, device, undo=undo, adc_scope=adc_scope,
                          approval_issued_at=approval_issued_at)
        # A confirmed update of an object with a secret writes the new version of its identity
        secret_object.note_update(runtime, result)
        return enrollment.complete(runtime, device, access, result) if enrolling else result
