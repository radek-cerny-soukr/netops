"""Reading, planning and the gates before a write.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

import json

from netops_core import api
from netops_core.host import role_callback

import netops_admin
from netops_admin import family_cisco_prepare, family_ruckus, plugin_host
from netops_admin.plugin_host import as_api
from netops_admin import endpoint_neighbors, engine, gate, iosxe_wlc_profiles, port_guard
from netops_admin.slots import SECRET_CREATE
from netops_admin.errors import (
    ADMIN_CONFIGURATION_INVALID, ANSWER_UNREADABLE, DEVICE_STATE_CHANGED, OPERATION_UNFINISHED, PRECONDITION_FAILED,
    Rejected, SnapshotRejected, StateUnreadable,
)
from netops_admin.execute_values import (
    ANY_STATE, CYCLE_KINDS, PLAN_CHANGED, SAVE_PREVIEW_REQUIRED,
)


def _write_preflight(runtime, device, changes=1, *, ios_enrolling=False):
    ft = plugin_host.family_layer("fortios", "adapter.prepare_fortinet")

    records = runtime.store.records()
    netops_admin.execute._budgets(runtime, device, changes, records=records)
    ft.check_pending(runtime, device, records)
    blocked = runtime.store.blocked(device.name)
    if blocked is not None:
        change_id = family_cisco_prepare.blocking_change(ios_enrolling, blocked)
        if change_id:
            family_cisco_prepare._refuse_stale_ios_enrollment(runtime, device, (runtime.store.operation(change_id),))
        raise Rejected(["the device is blocked (%s, operation %s); a person must investigate and unblock it"
                        % (blocked.get("reason"), blocked.get("change_id") or "none")], reason_codes=["device_blocked"])
    undelivered = netops_admin.execute._undelivered(runtime, device.name, records=records)
    if undelivered:
        raise Rejected(["the notification of operation %s was not delivered; run notify-retry, or a person"
                        " unblocks the device after checking the notification channel" % undelivered[0]], reason_codes=["notification_pending"])
    running = [record for record in records
               if record.get("device") == device.name and record.get("status") == "running"]
    if running:
        family_cisco_prepare.refuse_running_enrollment(ios_enrolling, runtime, device, running)
        raise Rejected(["an unfinished operation exists on this device; run recover first"], reason_codes=["operation_unfinished"])
    runtime.store.check_writable()
    runtime.audit.check_writable()
    export, why = netops_admin.execute.export_state(runtime.config)
    if export == "blocked":
        raise Rejected(["audit export is blocked: %s" % why], reason_codes=[ADMIN_CONFIGURATION_INVALID])
    return export


def _check_accounts(runtime, adapter, access, device, text, *, preview=False, enrolling=False):
    from netops_admin import admin_accounts

    try:
        accounts = admin_accounts.observe(runtime, adapter, access, device, text)
        admin_accounts.check_baseline(runtime, device, accounts, preview=preview)
    except Rejected as exc:
        # An enrollment whose inventory `accounts` differs from the administrators the write account sees has read only:
        # a configuration error, not a change on the device, so it does not block (live, FortiGate-60F 7.6.9).
        inventory = enrolling and "accounts_inventory_mismatch" in exc.reason_codes
        if not preview and not inventory and not isinstance(exc, (SnapshotRejected, StateUnreadable)):
            netops_admin.execute._block_accounts(runtime, device)
        raise
    return accounts


def _clear_target(platform, request):
    actions = plugin_host.exports("actions")
    ft = plugin_host.family_layer("fortios", "adapter.prepare_fortinet")

    target = family_cisco_prepare.capture_target(platform, request)
    if target is None:
        target = actions.fortiadc_counters_target(platform, request)
    if target is None:
        target = family_cisco_prepare.refresh_target(platform, request)
    if target is None:
        family_junos_prepare = plugin_host.family_layer("juniper_junos", "adapter.family_junos_prepare")
        target = family_junos_prepare.action_target(platform, request)
    if target is None:
        target = family_cisco_prepare.clear_target(platform, request)
    if target is None:
        family_eos_prepare = plugin_host.family_layer("arista_eos", "adapter.family_eos_prepare")
        target = family_eos_prepare.clear_target(platform, request)
    if target is not None:
        return target
    if platform in ft.PLATFORMS:
        return ft.clear_target(platform, request)
    junos = plugin_host.family_layer("juniper_junos", "adapter.aprep")
    targets = junos.execute_prepare__clear_target(family_junos_prepare.clear_target)
    extreme = plugin_host.xt_layer("adapter.prepare_extreme")
    dispatch = plugin_host.family_layer("exos", "adapter.dispatch_extreme")
    return {**targets, **dict.fromkeys(dispatch.CLEAR_PLATFORMS, extreme.clear_target)}[platform](request)


def _prepared(runtime, device, adapter, request, expected_before, enrolling, stack, missing=None, undo=False,
              expected_plan=None, undo_plan=None, ticket=None, action=None, *, changeset=False, measurement=False,
              adc_scope=None, adc_action=None, wireless_details=None):
    from netops_admin import audit_gate, enrollment, prediction, admin_accounts, oneshot, secret_object
    from netops_admin.access import (
        AccessError, AuditSessionLost, SSHConnectionRefused, fortiadc_audit_rejected, operation,
    )
    from netops_admin.fortinet_execution import adc_step, exec_fortiadc, exec_fortios
    from netops_admin.profiles import find_profile
    from netops_admin.request import ProfileBatch
    # The steps of the plugin families, asked at the place where each applies.
    ft = plugin_host.family_layer("fortios", "adapter.prepare_fortinet")
    xt = plugin_host.xt_layer("adapter.prepare_extreme")
    ru = plugin_host.ru_layer("adapter.prepare_ruckus")

    family_eos_prepare = plugin_host.family_layer("arista_eos", "adapter.family_eos_prepare")
    family_junos_prepare = plugin_host.family_layer("juniper_junos", "adapter.family_junos_prepare")

    def preparation(platform, *args):
        layer = plugin_host.family_layer(platform, "adapter.aprep")
        steps = layer.execute_prepare__prepared(adapter, *args)
        return plugin_host.ConvertingObject(steps, plugin_host.to_role, to_api=plugin_host.to_api,
                                            host=plugin_host.host, role=api.Role.ADMIN)

    adapter_key = netops_admin.execute._adapter_key(device.platform, request.table)
    if undo_plan is not None:
        admin_accounts.require_device(device, undo_plan)
    config = runtime.config
    on_fortios, on_fortiadc = adapter is exec_fortios, adapter is exec_fortiadc
    transaction = ft.is_transaction(request)
    batch = isinstance(request, ProfileBatch)
    selected_operation = None
    clear_target = clear_firmware = None
    ha_role = None
    # the plan_sha256 that a save plan had in the earlier public form of its family
    earlier_save = None
    saving = not transaction and request.op == "save"
    # the configuration after the operation, when the plan of its family predicts it
    operation_text = None
    cisco = family_cisco_prepare.facts(adapter, device, request, transaction=transaction, batch=batch, saving=saving)
    ar = preparation("arista_eos", device, request, transaction)
    family_eos_prepare.refuse_changeset(ar.individual, changeset)
    if not (transaction or batch):
        engine.cisco_snmp_profile.reject_user_update(device.platform, request)
    guard = getattr(adapter, "request_prechecks", None)
    if guard is not None and not transaction:
        # a request the platform refuses by its target alone (Ruckus: a WLAN Admin may not write) is
        # refused before the device is contacted
        guard(device, request)
    scoped = ft.is_runtime_action(device.platform, request, transaction or batch)
    ft.refuse_shared_action(scoped, changeset or enrolling)
    if not transaction and not scoped:
        if request.op in ("clear", "failover", "reboot"):
            clear_target = _clear_target(device.platform, request)
        elif request.op == "execute":
            clear_target = ft.execute_target(request, device)
    adc_role_action = ft.is_role_action(clear_target)
    adc_clear = clear_target is not None and on_fortiadc
    fos_clear = scoped or (clear_target is not None and on_fortios and ft.is_session_clear(request))
    clears_ios = family_cisco_prepare.clears_ios(adapter, clear_target)
    ju = preparation("juniper_junos", clear_target)
    family_junos_prepare.refuse_changeset(device, request, transaction, changeset)
    family_cisco_prepare.refuse_changeset(cisco, changeset)
    count = ft.change_count(request) if transaction else len(request.changes) if batch else 1
    export = _write_preflight(runtime, device, count,
                              ios_enrolling=family_cisco_prepare.enrolls_ios(adapter, enrolling))
    audit_input = None
    try:
        access = stack.enter_context(operation(runtime.access_factory(device)))
        access = (ft.transaction_access(access, device) if ft.is_transaction(request)
                  else iosxe_wlc_profiles.channel_access(access, device, request.table, request.key))
        file_access = xt.file_access(adapter_key, as_api(access), request.key)
        if file_access is not None:
            access = file_access
        scope = ft.clear_scope(fos_clear, adapter, access)
        if scope is not None:
            (model, clear_firmware, hostname), checksum, profiles = scope
            accounts = _check_accounts(runtime, adapter, access, device, profiles, preview=missing is not None,
                                       enrolling=enrolling)
            before_text, audit_input = ft.clear_snapshot(exec_fortios, access, device)
        else:
            audited_snapshot = ft.audited_snapshot(exec_fortios, access, device.platform, saving)
            if audited_snapshot is None:
                before_text = netops_admin.execute._snapshot(access, adapter, request.table)
            else:
                before_text, audit_input = audited_snapshot
            ha_role = ft.write_role(on_fortiadc and not adc_role_action, as_api(access), preview=missing is not None,
                                    unapproved=expected_plan is None and missing is None and not enrolling and not undo)
            accounts = _check_accounts(runtime, adapter, access, device, before_text, preview=missing is not None,
                                       enrolling=enrolling)
            # a clear installs no safeguard, so the safeguard of someone else's operation does not concern it
            lease_clear = clear_target is not None and on_fortios and ft.is_lease_clear(request)
            own_clear = clear_target is not None and any(
                family.owns(adapter) for family in (family_cisco_prepare, family_junos_prepare, family_eos_prepare))
            leftovers = ([] if cisco.service_change or lease_clear or own_clear
                         else adapter.leftovers(access))
            if leftovers:
                codes = family_cisco_prepare.leftover_codes(adapter) or ar.leftover_codes()
                raise Rejected(["a safeguard of an earlier operation is still installed: %s" % ", ".join(leftovers)],
                               reason_codes=codes or [OPERATION_UNFINISHED])
            hostname = adapter.hostname(access, before_text)
            spec = adapter.prompt_spec(hostname)
        if not (clears_ios or fos_clear):
            if clear_target is not None and (family_cisco_prepare.clears_runtime(adapter) or ar.clears_runtime()):
                # a clear writes no configuration: the preconditions of a timed return do not apply
                clear_firmware, reasons = adapter.clear_device_prechecks(access, device, before_text), []
            elif ju.restarts():
                reasons = []
            elif ju.checks_clear():
                reasons = adapter.prechecks(access, device, before_text, spec, clearing=True)
            elif xt.allows_unsaved(adapter_key, request, saving):
                reasons = adapter.prechecks(access, device, before_text, spec, allow_unsaved=True)
            elif (options := family_cisco_prepare.precheck_options(cisco, adapter, device, request, action)) is not None:
                reasons = adapter.prechecks(access, device, before_text, spec, **options)
            elif saving or cisco.action or ar.individual:
                reasons = adapter.prechecks(access, device, before_text, spec, saving=True)
            else:
                reasons = adapter.prechecks(access, device, before_text, spec)
            if reasons:
                raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])
            ports = (adapter.ports(access, request.table, request.changes) if xt.configures(adapter_key)
                     else adapter.ports(access, request.table))
    except SSHConnectionRefused as exc:
        raise exc.rejection() from None
    except AuditSessionLost as exc:
        unread = ft.clear_system(adc_clear, False)
        if unread is not None:
            raise Rejected(["the %s configuration could not be read before the clear" % unread],
                           reason_codes=["clear_readback_unreadable"]) from None
        raise fortiadc_audit_rejected(exc.failure) from None
    except SnapshotRejected as exc:
        family_cisco_prepare.refuse_snapshot(cisco, saving, exc)
        raise
    except Rejected:
        raise
    except Exception as exc:
        if batch and isinstance(exc, AccessError):
            raise adapter.batch_read_error(exc) from None
        family_junos_prepare.refuse_read(adapter, request, plugin_host.to_api(exc))
        refused = xt.vlan_read_refusal(adapter_key, request, isinstance(exc, (AccessError, OSError, EOFError)))
        if refused is not None:
            raise refused from None
        refused = family_cisco_prepare.read_refusal(cisco, adapter, request, exc, transaction=transaction, saving=saving,
                                                    clear_target=clear_target)
        if refused is not None:
            raise refused from None
        unread = family_cisco_prepare.clear_system(clears_ios) or ft.clear_system(adc_clear, fos_clear)
        if unread is not None:
            raise Rejected(["the %s configuration could not be read before the clear" % unread],
                           reason_codes=["clear_readback_unreadable"]) from None
        raise Rejected(["the device could not be read before any change: %s" % exc],
                       reason_codes=[ANSWER_UNREADABLE]) from None
    prepared = ft.runtime_state(scoped, exec_fortios, access, device, request, undo_plan)
    if prepared is not None:
        plan = engine.build_fortios_runtime_plan(device, request, prepared, firmware=clear_firmware,
                                                 model=model, checksum=checksum)
    elif cisco.action:
        plan, operation_text = family_cisco_prepare.action_plan(access, device, request, before_text)
    elif ju.restarts():
        plan = ju.restart_plan(as_api(access), device, request, before_text, spec,
                               build_clear_plan=role_callback(engine.build_clear_plan))
    elif family_cisco_prepare.plans_target(clear_target):
        plan = family_cisco_prepare.target_plan(access, device, request, clear_target, before_text, clear_firmware)
    elif xt.saves(adapter_key, saving):
        plan, denied, earlier_save = xt.prepare_save(as_api(access), device, request, before_text, spec)
        if denied is not None:
            denied = plugin_host.to_role(denied)
            if missing is None:
                raise denied
            missing.append(denied)
    elif ft.is_device_action(clear_target):
        peer_access = None
        if adc_role_action:
            peer = config.devices.get(clear_target.peer)
            ft.require_peer(device, peer)
            stack.enter_context(runtime.store.lock(peer.name))
            stack.enter_context(netops_admin.execute._target_lock(peer))
            _write_preflight(runtime, peer)
            peer_access = stack.enter_context(operation(runtime.access_factory(peer)))
        action_text, observed = ft.action_state(exec_fortiadc, access, device, clear_target, peer_access)
        plan = engine.build_clear_plan(device, action_text, request, clear_target, observed)
        if adc_action is not None:
            adc_action.update(target=clear_target, peer=peer_access)
    elif adc_clear or (clear_target is not None and on_fortios and ft.verifies_clear(request)):
        clear_text, observed, fields = ft.verified_clear(
            adapter, access, device, request, clear_target, before_text, on_fortiadc=on_fortiadc,
            scope=(clear_firmware, model, checksum) if fos_clear else None, hostname=hostname)
        plan = engine.build_clear_plan(device, clear_text, request, clear_target, observed, **fields)
    elif clears_ios:
        plan = family_cisco_prepare.clear_plan(access, device, request, clear_target, before_text)
    elif clear_target is not None and on_fortios:
        try:
            observed = ft.client_clear(exec_fortios, access, device, request, clear_target)
        except Rejected:
            raise
        except Exception as exc:
            raise Rejected(["the device could not be read before any change: %s" % exc],
                           reason_codes=[ANSWER_UNREADABLE]) from None
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed)
    elif clear_target is not None:
        observed = adapter.observe_clear(access, request.table, clear_target)
        try:
            checked = adapter.clear_prechecks(access, device, request.table, clear_target, observed, before_text)
        except Rejected:
            raise
        except Exception as exc:
            raise Rejected(["the device could not be read before any change: %s" % exc],
                           reason_codes=[ANSWER_UNREADABLE]) from None
        plan = engine.build_clear_plan(device, before_text, request, clear_target, observed, firmware=clear_firmware)
        plan["prechecks"].extend(checked)
    elif saving:
        diff = (family_cisco_prepare.read_save_diff(adapter, access, device, before_text)
                if family_cisco_prepare.owns(adapter) else ar.read_save_diff(as_api(access), device, before_text))
        plan = engine.build_save_plan(device, before_text, request, diff)
        denied = family_eos_prepare.save_refusal(adapter, as_api(access), diff)
        if denied is not None:
            if missing is None:
                raise denied
            missing.append(denied)
    elif ar.individual:
        from netops_admin.cisco_accounts import inventory

        plan, operation_text = ar.individual_plan(
            runtime, as_api(access), device, request, before_text,
            baseline_document=role_callback(lambda name: runtime.store.baseline_document(name)),
            inventory=role_callback(inventory))
    elif cisco.snmp_user:
        plan = family_cisco_prepare.snmp_user_plan(access, device, request, before_text, runtime.store.secret_tag_key())
    elif cisco.identity_change:
        plan = family_cisco_prepare.identity_plan(runtime, access, device, request, before_text, undo_plan)
        if family_cisco_prepare.undoes_account(undo_plan):
            original = runtime.store.operation(request.request_id.removeprefix("undo-"))
            family_cisco_prepare.require_same_account(runtime, original, undo_plan, before_text)
    elif ft.is_transaction(request):
        plan = ft.transaction_plan(device, request, before_text, enrolling=enrolling)
    elif batch:
        batch_options = ju.batch_options(before_text)
        manual_uuid = ft.batch_policy_uuid(on_fortios, exec_fortios, access, request, undo_plan)
        plan, batch_prediction = engine.build_batch(
            device.platform, before_text.encode("utf-8"), request, device.firmware, device.protected,
            device=device.name, undo_plan=undo_plan, manual_policy_uuid=manual_uuid,
            check=lambda step, text, earlier: adapter.batch_prechecks(
                access, device, step, text, earlier, undo=undo, **batch_options))
        family_cisco_prepare.note_batch(cisco, plan)
    else:
        manual_uuid = ft.policy_uuid(on_fortios, exec_fortios, access, request, undo_plan)
        snmp_notify = family_cisco_prepare.snmp_notify(access, device, request)
        plan, selected_operation = engine.build_plan_with_operation(
                                 device.platform, before_text.encode("utf-8"), request,
                                 firmware=device.firmware, protected=device.protected, enrollment_probe=enrolling,
                                 ports=ports, undo=undo, device=device.name, undo_plan=undo_plan,
                                 manual_policy_uuid=manual_uuid, live_fortiadc_snmp=on_fortiadc,
                                 vdom=getattr(device, "vdom", None), snmp_notify=snmp_notify,
                                 defer_fortios_tagged_check=(on_fortios and action is not None
                                     and (not device.check_address or device.check_address == device.address)
                                     and gate.modes(device.name)[gate.AXIS] == gate.ENFORCE),
                                 **xt.plan_options(adapter_key, access, request, before_text, hostname),
                                 **({"trusthost_key": runtime.store.secret_tag_key()}
                                    if ft.binds_trusthosts(on_fortios, request) else {}))
        ju.bind_authorization(device, as_api(access), plan, request, before_text, undo_plan, applying=missing is None,
                              secret_tag_key=role_callback(lambda: runtime.store.secret_tag_key()),
                              plan_digest=role_callback(engine.plan_digest))
        if plan.get("secret_operation") == SECRET_CREATE:
            # the vault values are read once for the operation; the plan binds their tags
            secret_object.bind_create(runtime, device, access, plan)
        elif ft.updates_secret(on_fortios, plan):
            secret_object.check_update(runtime, access, plan)
        elif xt.binds_secret(plan):
            xt.bind_secret(runtime, as_api(access), plan, before_text,
                           find_profile(plan["platform"], plan["table"], plan["firmware"]))
        ft.bind_api_return(on_fortios, plan, undo_plan)
    # admin_gate: right after firmware_support is known from the fresh identity read, before the approvable plan of a
    # preview and before the first write of an apply
    _gate(device, plan, _gate_kind(plan, undo=undo, enrolling=enrolling, transaction=transaction, batch=batch,
                                   scoped=scoped, action=action), preview=missing is not None, operation=selected_operation)
    audited = None
    audit_export = ft.audited_export(on_fortiadc and clear_target is None, adc_step, access, plan)
    if audit_export is not None:
        audited, encrypted = audit_export
        if ft.binds_credentials(plan):
            ft.bind_credentials(adc_step, access, plan, runtime.store.secret_tag_key(), undo_plan)
        if adc_scope is not None:
            adc_scope.update(encrypted)
        plan["plan_sha256"] = engine.plan_digest(plan)
    ft.require_early_approval(on_fortiadc and ticket is None and not (saving or clear_target or batch), plan, ha_role,
                              expected_plan)
    try:
        # admin_gate enforce: the port check of a one-shot action decides on the facts these prechecks read
        with port_guard.observing() as port_facts:
            try:
                reasons = [] if (saving or clear_target or batch or cisco.snmp_user or cisco.action
                                 or ar.individual) else adapter.plan_prechecks(
                    access, device, plan, before_text,
                    **({"preview_details": wireless_details} if wireless_details is not None else {}),
                    **({"undo": True} if undo and (on_fortiadc or xt.configures(adapter_key) or
                        family_cisco_prepare.owns(adapter) or ar.owns()) else {}))
            except Rejected as exc:
                port_guard.before_consent(plan, port_facts, exc)
                raise
        if ft.returns_api_checksum(plan):
            ft.require_api_checksum(plan, runtime.store.operation(undo_plan.get("safeguard_id")))
        if not reasons:
            port_guard.enforce(plan, port_facts)
        if plan.get("oneshot"):
            plan["oneshot"] = oneshot.with_neighbor_return(plan["oneshot"], plan)
        if endpoint_neighbors.approved_switch(plan):
            family_cisco_prepare.require_switch_margin(adapter, device)
        xt.check_changeset_ports(adapter_key, changeset and not undo, access, plan, before_text)
        if admin_accounts.is_plan(plan):
            other_admins = admin_accounts.bind_plan(access, device, plan, accounts, adapter.clock, netops_admin.execute.time.monotonic)
            if missing is not None and other_admins:
                plan["prechecks"].append("Other visible administrators: " + json.dumps(other_admins))
    except Rejected:
        raise
    except Exception as exc:
        raise Rejected(["the device could not be read before any change: %s" % exc],
                       reason_codes=[ANSWER_UNREADABLE]) from None
    if reasons:
        raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])
    ru.require_trap_community(plan, undo_plan)
    oneshot_proof = None
    if ft.proves_oneshot(on_fortios, plan):
        def oneshot_proof():
            return enrollment.verify_oneshot(runtime, device, access, before_text, accounts, plan["firmware"])[0]
    if missing is not None:
        try:
            enrollment.require(runtime, device, accounts, plan["firmware"], oneshot_proof=oneshot_proof)
        except Rejected as exc:
            missing.append(exc)
    elif not enrolling:
        enrollment.require(runtime, device, accounts, plan["firmware"], migrate=True, oneshot_proof=oneshot_proof)
    elif export not in ("acknowledged", "pending") and (runtime.require_export or export != "not-configured"):
        requirement = "a healthy configured audit export" if runtime.require_export else "an available operation audit"
        raise Rejected(["enrollment requires " + requirement], reason_codes=[ADMIN_CONFIGURATION_INVALID])
    written = ft.written_steps(plan, batch)
    sized = [plan] if written is None else written
    if plan.get("oneshot"):
        sized = [dict(step, inverse=[]) for step in plan["oneshot"]["steps"]]
    if any(len(step[field]) > config.limits["plan_commands"] for step in sized for field in ("commands", "inverse")):
        raise Rejected(["the plan holds more than %d commands" % config.limits["plan_commands"]],
                       reason_codes=["plan_commands"])
    if ft.is_batch_identity(expected_before):
        ft.require_batch_identity(undo_plan, expected_before, before_text)
        expected_before = ANY_STATE
    expected_before = ft.created_state(undo_plan, plan, expected_before, before_text)
    if expected_before is not ANY_STATE:
        observed = plan["predicted"]["before"]
        observed = ft.undo_view(undo_plan, plan, expected_before, observed, scoped=scoped)
        expected_before, observed = family_eos_prepare.undo_view(undo_plan, plan, expected_before, observed)
        observed = xt.undo_view(undo_plan, plan, observed)
        observed = family_junos_prepare.undo_view(undo_plan, plan, observed)
        observed = ru.undo_view(undo_plan, plan, expected_before, observed)
        if observed != expected_before:
            raise Rejected(["the object differs from the state the undo was planned against"],
                           reason_codes=["undo_identity_mismatch"] if scoped else [DEVICE_STATE_CHANGED])
    xt.require_same_file(undo_plan, plan)
    xt.mark_plan(device.platform, plan, action, action in CYCLE_KINDS)
    ft.mark_ha_role(plan, ha_role)
    if measurement:
        plan["lab_measurement_pin"] = device.host_key_fingerprint
    if {"cycle_state", "port_impact", "cycle_action", "accounts_fp", "lab_measurement_pin"}.union(
            *(family.DIGEST_FIELDS for family in (ft, xt, ru, family_cisco_prepare, family_eos_prepare,
                                                  family_junos_prepare))).intersection(plan):
        plan["plan_sha256"] = engine.plan_digest(plan)
    ru.refuse_earlier_approval(family_ruckus.matches_legacy_ruckus_approval(plan, before_text, expected_plan))
    xt.refuse_earlier_save(earlier_save, expected_plan)
    if expected_plan is not None and ticket is not None:
        # MCP undo - the hash must be the one of the issued undo preview (used up here), and the
        # refusal never names the current plan_sha256, which the action would accept
        netops_admin.execute._redeem_preview(runtime, device.name, ticket[0], ticket[1], expected_plan, "plan_changed")
        if plan["plan_sha256"] != expected_plan:
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"],
                           reason_details=[{"code": "plan_changed", "expected": expected_plan}])
    elif expected_plan is not None and plan["plan_sha256"] != expected_plan:
        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"],
                       reason_details=[{"code": "plan_changed", "expected": expected_plan,
                                        "actual": plan["plan_sha256"]}])
    # the family's own form of the snapshot for the audit, None when the public text is audited
    source_text = None
    try:
        policy = device.audit_policy
        plan["device"] = device.name
        source_text = ft.audit_source(exec_fortios, access, device.platform, saving, before_text, audit_input)
        audit_text = source_text or before_text
        if operation_text is not None:
            predicted_text = operation_text
        elif (scoped or clear_target is not None or saving or cisco.snmp_user or cisco.action or ar.individual
              or plan.get("oneshot")):
            predicted_text = audit_text
        elif batch:
            predicted_text = ft.batch_prediction(source_text, plan, device.platform)
            if predicted_text is None:
                predicted_text = batch_prediction
        elif audited is not None:
            # no predicted text; the rules read the device export before and after
            predicted_text = None
        else:
            predicted_text = (prediction.audited(prediction.snapshot_after(audit_text, plan), plan)
                              if transaction or netops_admin.execute._audited_rules(adapter) else None)
        unevaluated = ft.unevaluated_audit(plan, unaudited_clear=fos_clear and not policy, scoped=scoped,
                                           adc_clear=adc_clear,
                                           clear_rule=plugin_host.family_layer("fortios", "adapter.dispatch_fortinet").AUDIT_CLEAR)
        if unevaluated is not None:
            rule, state, why = unevaluated
            audit_before = {audit_gate.UNEVALUATED + rule: (rule, state, why)}
            coverage, predicted_findings = {rule: state}, []
        elif audited is not None:
            audit_before = audit_gate.baseline(device.platform, audited.text, device.name, None, context=audited.context)
            coverage = audit_gate.evaluate(device.platform, audited.text, None, audit_gate.plan_tables(plan),
                                           audit_before, context=audited.context)
            predicted_findings = []
        elif not transaction and not netops_admin.execute._audited_rules(adapter):
            rule, state, why = adapter.AUDIT_NOT_RUN
            audit_before, coverage = {audit_gate.UNEVALUATED + rule: (rule, state, why)}, {rule: state}
            predicted_findings = []
        elif ft.is_transaction(request):
            audit_before, predicted_findings, coverage = ft.transaction_audit(
                plan, audit_text, policy, audit_gate.BASELINE, predicted_text, engine=plugin_host.native("schema.engine"))
        else:
            audit_before = audit_gate.baseline(device.platform, prediction.audited(audit_text, plan), device.name, policy)
            if undo_plan and admin_accounts.exact_undo(plan, undo_plan):
                # The original trusthost state may carry the finding its change removed.
                original = runtime.store.operation(undo_plan.get("safeguard_id"))
                historical = (original or {}).get("audit_before") or {}
                restored = audit_gate.baseline(device.platform, predicted_text, device.name, policy)
                audit_before.update({key: item for key, item in restored.items()
                                     if item[0] == ft.TRUSTHOST_RULE
                                     and tuple(item) == tuple(historical.get(key, ()))})
            for rule in (xt.restored_rule(adapter_key, undo_plan, plan), ft.restored_rule(on_fortios, undo_plan, plan)):
                if rule is not None:
                    restored = audit_gate.baseline(device.platform, predicted_text, device.name, policy)
                    audit_before.update({key: item for key, item in restored.items() if item[0] == rule})
            community_rule = ft.restored_community_rule(undo_plan, plan)
            if community_rule is not None:
                # Restore only the exact finding that was present before disabling this community.
                original = runtime.store.operation(undo_plan.get("safeguard_id"))
                historical = (original or {}).get("audit_before", {})
                restored = audit_gate.baseline(device.platform, predicted_text, device.name, policy)
                audit_before.update({key: item for key, item in restored.items()
                                     if item[0] == community_rule
                                     and tuple(item) == tuple(historical.get(key, ()))})
            coverage = audit_gate.evaluate(device.platform, predicted_text, policy, audit_gate.plan_tables(plan),
                                           audit_before)
            audit_gate.check_policy(plan, policy, predicted_text, audit_before)
            predicted_findings = audit_gate.new_blocking(device.platform, audit_before, predicted_text, device.name, policy,
                                                         None, admin_accounts.audit_tolerance(plan))
        if predicted_findings:
            raise Rejected(["predicted audit findings: " + ", ".join(predicted_findings)],
                           reason_codes=xt.audit_codes(device.platform))
    except Rejected as exc:
        if source_text is not None:
            exc.reasons = ft.public_reasons(exc.reasons, source_text, access)
        raise
    except Exception as exc:
        raise Rejected(["the auditor could not evaluate the snapshot before the change (%s)"
                        % type(exc).__name__], reason_codes=[ANSWER_UNREADABLE]) from None
    if scoped or clear_target is not None or saving or batch or cisco.snmp_user or cisco.action or ar.individual:
        return access, before_text, accounts, hostname, plan, audit_before, policy, coverage
    role = "write" if ft.observed_by_writer(on_fortios, plan) else "check"
    try:
        if ft.updates_secret(on_fortios, plan):
            observed, targeted = secret_object.read_target(access.check_query_status, plan)
            ft.check_community(secret_object.matching_community_tag, before_text, targeted, plan)
        else:
            observed = (adapter.observe(access, plan, before=True)
                        if "acl_attachment_links" in plan or ft.moves_policy(plan) else adapter.observe(access, plan))
        seen = engine.observed_state(plan, observed)
    except SSHConnectionRefused as exc:
        raise exc.rejection() from None
    except Rejected as exc:
        raise Rejected(["the %s account answer about the object before the change was refused: %s"
                        % (role, "; ".join(exc.reasons))],
                       reason_codes=exc.reason_codes, reason_details=exc.reason_details) from None
    except Exception as exc:
        raise Rejected(["the %s account could not read the object before the change (%s)"
                        % (role, type(exc).__name__)], reason_codes=[ANSWER_UNREADABLE]) from None
    before = engine.check_view(plan, plan["predicted"]["before"])
    if seen != before:
        xt.refuse_membership(adapter_key, plan)
        raise Rejected(["the %s account sees the object in another state than the snapshot" % role],
                       reason_codes=[DEVICE_STATE_CHANGED])
    if ft.updates_secret(on_fortios, plan):
        observed, targeted = secret_object.read_target(access.query_status, plan)
        ft.check_community(secret_object.matching_community_tag, before_text, targeted, plan)
        if engine.observed_state(plan, observed) != before:
            raise Rejected(["the write account sees the object in another state than the snapshot"],
                           reason_codes=[secret_object.CHANGED])
    return access, before_text, accounts, hostname, plan, audit_before, policy, coverage


def _gate_kind(plan, *, undo, enrolling, transaction, batch, scoped, action):
    """The operation kind of a plan in the closed classification of the gate (gate.PIPELINE)."""
    ft = plugin_host.family_layer("fortios", "adapter.prepare_fortinet")

    if undo:
        return gate.UNDO
    if enrolling:
        return gate.ENROLL
    schema = ft.transaction_kind(transaction)
    if schema is not None:
        return schema
    if batch:
        return gate.BATCH
    op = plan.get("op")
    kind = gate.OPERATIONS.get(op)
    if kind == gate.SAVE:
        return gate.SAVE
    if action is not None or plan.get("oneshot"):
        return gate.ONESHOT
    runtime = ft.runtime_kind(scoped)
    if runtime is not None:
        return runtime
    # every op has an explicit entry in gate.OPERATIONS; a new op without one stays unclassified
    return kind if kind is not None else "op:%s" % op


def _gate_support(plan, kind):
    """firmware_support that the gate decides on: the one of the plan, or what the family gives a schema transaction."""
    support = plugin_host.family_layer("fortios", "adapter.prepare_fortinet").transaction_support(plan, kind)
    return plan.get("firmware_support") if support is None else support


def gate_plan(device, plan, kind, *, preview, digest, support=None, operation=None):
    """Decide the gate of a fresh plan; a gated plan binds the mode and the basis of the decision in plan_sha256
    (digest: the plan_sha256 function of the plan format).

    A refused preview raises gate.Refused with the plan (firmware_support and commands for information, no
    plan_sha256); a refused apply raises Rejected before any write."""

    if gate.classification(kind) == gate.NOT_GATED:
        return None
    if operation is not None and (plan["table"], plan["op"], plan["firmware"], plan["device"]) != (
            operation.profile.table, operation.operation, operation.firmware, device.name):
        raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
    decision = gate.evaluate(kind, plan.get("firmware_support") if support is None else support,
                             platform=device.platform, device=device.name, operation=operation)
    if decision["gate"] != gate.ALLOWED:
        if preview:
            raise gate.Refused(decision, plan, kind)
        raise gate.refusal(decision, kind)
    plugin_host.family_layer("fortios", "adapter.prepare_fortinet").bind_model(device.platform, plan, operation)
    plan[engine.SECURITY_MODES] = gate.plan_field(decision)
    plan["plan_sha256"] = digest(plan)
    return decision


def _gate(device, plan, kind, *, preview, operation=None):
    ft = plugin_host.family_layer("fortios", "adapter.prepare_fortinet")

    return netops_admin.execute.gate_plan(device, plan, kind, preview=preview, support=_gate_support(plan, kind), operation=operation,
                     digest=ft.transaction_digest if kind == gate.SCHEMA else engine.plan_digest)


def gate_refused(device, exc) -> dict:
    """The reply of a preview that the gate refused: no plan_sha256, the plan for information only."""
    ft = plugin_host.family_layer("fortios", "adapter.prepare_fortinet")

    plan = exc.plan
    support = netops_admin.execute._support_model(plan, device) if "firmware_support" in plan else _gate_support(plan, gate.SCHEMA)
    if device.platform in ft.PLATFORMS:
        return ft.refused_reply(device.name, exc, support)
    return {
        "result": "refused", "device": device.name, "reasons": list(exc.reasons),
        "reason_codes": list(exc.reason_codes), "reason_details": list(exc.reason_details),
        "platform": plan.get("platform"), **({"vdom": plan["vdom"]} if "vdom" in plan else {}),
        "firmware": plan.get("firmware"),
        "firmware_support": support,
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
    from netops_admin.request import ProfileBatch
    ft = plugin_host.family_layer("fortios", "adapter.prepare_fortinet")

    if expected_plan is not None or undo or enrolling:
        return
    if request.op == "save":
        reason = SAVE_PREVIEW_REQUIRED.get(device.platform, "plan_changed")
    else:
        composite = ft.is_transaction(request) or isinstance(request, ProfileBatch)
        reason = (family_cisco_prepare.preview_reason(device.platform, request.table)
                  or ft.preview_reason(device.platform, request.table, composite) or "plan_changed")
    what = ("a profile batch" if isinstance(request, ProfileBatch) else "a schema transaction"
            if ft.is_transaction(request) else "the %s %s change" % (device.platform, request.table))
    raise Rejected(["%s requires the approved preview's plan_sha256" % what], reason_codes=[reason])
