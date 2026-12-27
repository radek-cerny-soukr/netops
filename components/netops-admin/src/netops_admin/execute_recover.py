"""Recovery after an interruption.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

from contextlib import ExitStack

from netops_core.host import role_callback

import netops_admin
from netops_admin import (
    family_cisco_dispatch, family_cisco_recover, family_cisco_return, family_ruckus, plugin_host,
)
from netops_admin.plugin_host import as_api
from netops_admin import engine
from netops_admin.slots import SECRET_KINDS
from netops_admin.errors import OBJECT_MISSING, Rejected, shown
from netops_admin.execute_values import (
    CYCLE_KINDS, FABRIC_ENGINE_KIND, FABRIC_ENGINE_PAIR_KIND, FABRIC_ENGINE_RESTART_KIND,
    UNPROVEN_IDENTITY, UNVERIFIED_CYCLE,
)


def recover(runtime, device_name: str) -> list:
    from netops_admin import admin_accounts, oneshot, secret_object
    from netops_admin.access import operation
    from netops_admin.fortinet_execution import adc_step, exec_fortios
    extreme = plugin_host.xt_layer("adapter.recover_extreme")
    fortinet = plugin_host.family_layer("fortios", "adapter.recover_fortinet")
    linux = plugin_host.lx_layer("adapter.recover_linux")
    ruckus = plugin_host.ru_layer("adapter.recover_ruckus")
    family_eos_recover = plugin_host.family_layer("eos", "adapter.family_eos_recover")
    family_junos_recover = plugin_host.family_layer("junos", "adapter.family_junos_recover")
    IRREVERSIBLE_KINDS = netops_admin.execute._irreversible_kinds()

    device = runtime.config.devices.get(device_name)
    if device is None:
        with runtime.store.lock(device_name):
            boot_records = [record for record in runtime.store.running(device_name)
                            if family_eos_recover.boot(record)]
            if boot_records:
                for record in boot_records:
                    netops_admin.execute._stored_plan(runtime, record)
                return [family_eos_recover.finish_boot(runtime, record) for record in boot_records]
        raise Rejected(["device %s is not configured" % shown(device_name)], reason_codes=[OBJECT_MISSING])
    settled = [extreme.recover_pair(runtime, record)
               for record in runtime.store.records()
               if record.get("kind") == FABRIC_ENGINE_PAIR_KIND and record.get("status") == "running"
               and device_name in record.get("pair_devices", ())]
    restored = set()
    with runtime.store.lock(device.name), netops_admin.execute._target_lock(device):
        for record in runtime.store.running(device.name):
            if extreme.settled_as_pair(record, FABRIC_ENGINE_PAIR_KIND):
                continue
            if extreme.owns(record, FABRIC_ENGINE_KIND, FABRIC_ENGINE_RESTART_KIND):
                settled.append(extreme.recover_transaction(
                    runtime, device, record, restart_kind=FABRIC_ENGINE_RESTART_KIND,
                    pending=role_callback(netops_admin.execute._fabric_engine_recovery_pending),
                    restart=role_callback(netops_admin.execute._recover_fabric_engine_restart),
                    transaction=role_callback(netops_admin.execute._recover_fabric_engine)))
                continue
            if linux.owns(record):
                refusal = linux.refusal(device)
                if refusal is not None:
                    record.update(refusal)
                    runtime.store.save(record)
                    settled.append(record)
                else:
                    settled.append(linux.recover(runtime, device, record))
                continue
            if ruckus.owns(record):
                settled.append(ruckus.recover_zoneflex(runtime, device, record, family_ruckus.zoneflex_execution))
                continue
            if family_junos_recover.reboot(record):
                settled.append(family_junos_recover.recover_reboot(
                    runtime, device, record, now=netops_admin.execute.time.time))
                continue
            if fortinet.maintenance(record):
                settled.append(fortinet.recover_maintenance(runtime, record, plugin_host.resources))
                continue
            if fortinet.restore(record):
                settled.append(fortinet.recover_restore(runtime, record, plugin_host.resources))
                continue
            if family_eos_recover.individual(record):
                settled.append(family_eos_recover.recover_individual(runtime, device, record))
                continue
            if fortinet.certificate_import(record):
                settled.append(fortinet.recover_certificate(plugin_host.plugin_call, runtime, device, record))
                continue
            if record.get("kind") in SECRET_KINDS:
                # recover of a create or a removal with a secret only reads; a verified Cisco SNMP user is saved
                if family_cisco_recover.snmp_user(record):
                    settled.append(family_cisco_recover.recover_snmp_user(runtime, device, record))
                else:
                    settled.append(secret_object.recover(runtime, device, record))
                continue
            if record.get("kind") in IRREVERSIBLE_KINDS or fortinet.quarantine(record):
                steps = {step["step"] for step in record["steps"]}
                if "change_start" in steps:
                    netops_admin.execute._step(runtime, record, "recovery_start")
                    plan = record["plan"]
                    if family_cisco_recover.capture_unfinished(plan, steps):
                        settled.append(family_cisco_recover._recover_capture(runtime, device, record, steps))
                        continue
                    if family_cisco_recover.refresh_sent(plan, steps):
                        settled.append(netops_admin.execute._finish(runtime, record, "refresh-sent", family_cisco_dispatch.BGP_REFRESH_SENT))
                    elif "postcheck_passed" in steps:
                        settled.append(netops_admin.execute._finish(runtime, record, "confirmed"))
                    else:
                        settled.append(netops_admin.execute._finish(runtime, record, "unknown", "interrupted; %s outcome unverified" % plan["op"]))
                    continue
            if "safeguard" not in record:
                if (record.get("plan") or {}).get("oneshot"):
                    plan = netops_admin.execute._stored_plan(runtime, record)
                    adapter = netops_admin.execute._adapter(plan["platform"], False, plan["table"])
                    settled.append(oneshot.recover(runtime, device, record, plan, adapter))
                    continue
                netops_admin.execute._step(runtime, record, "recovery_start")
                settled.append(netops_admin.execute._finish(runtime, record, "rejected", "interrupted before any mutation",
                                       reason_code="interrupted_before_mutation"))
                continue
            with ExitStack() as stack:
                plan = netops_admin.execute._stored_plan(runtime, record)
                admin_accounts.require_device(device, plan)
                adapter = netops_admin.execute._adapter(plan["platform"], fortinet.schema_plan(plan), plan["table"])
                steps = {step["step"] for step in record.get("steps", [])}
                netops_admin.execute._step(runtime, record, "recovery_start")
                unverified_passphrase = ruckus.unverified_passphrase(plan, steps)
                if unverified_passphrase is not None:
                    settled.append(netops_admin.execute._finish(runtime, record, "unknown", unverified_passphrase))
                    continue
                try:
                    access = stack.enter_context(operation(runtime.access_factory(device)))
                    if fortinet.schema_plan(plan):
                        access = fortinet.schema_access(access, device, host=plugin_host.host())
                    else:
                        access = family_cisco_recover.channel_access(access, device, plan)
                    if extreme.transfers_file(plan):
                        access = extreme.file_access(as_api(access), record, plan)
                except Exception as exc:
                    netops_admin.execute._step(runtime, record, "recovery_access_failed", type(exc).__name__)
                    if ruckus.relay_unconfirmed(family_ruckus._ruckus_relay_update(adapter, plan), steps):
                        settled.append(family_ruckus._defer_ruckus_relay_compensation(runtime, record))
                    else:
                        settled.append(netops_admin.execute._finish(runtime, record, "unknown", "interrupted; device unreachable"))
                    continue
                if fortinet.ntp_plan(plan):
                    if fortinet.ntp_not_started(exec_fortios, access, record, steps):
                        settled.append(netops_admin.execute._finish(runtime, record, "rejected", "interrupted before any mutation",
                                               reason_code="interrupted_before_mutation"))
                    else:
                        settled.append(fortinet.settle_ntp(
                            runtime, as_api(access), record, plan, device, host=plugin_host.host(),
                            exec_fortios=plugin_host.capability("execution", "fortios")))
                    continue
                if admin_accounts.is_plan(plan):
                    settled.append(admin_accounts.recover(runtime, device, adapter, access, record, plan,
                                                          monotonic=netops_admin.execute.time.monotonic))
                    continue
                if fortinet.api_not_started(plan, steps):
                    settled.append(fortinet.stop_api_before_write(
                        runtime, as_api(access), record, plan, host=plugin_host.host()))
                    continue
                if (getattr(adapter, "discard_installation", None) is not None
                        and "change_start" not in {step.get("step") for step in record.get("steps", [])}):
                    # the change was never sent: the safeguard (also an unfinished installation, which can block the
                    # device when its job runs) is removed at once, as far as the own session proved it created it
                    netops_admin.execute._step(runtime, record, "installation_interrupted", record["safeguard"].get("phase"))
                    settled.append(netops_admin.execute._discard_installation(runtime, adapter, access, record, plan, "interrupted"))
                    continue
                try:
                    present = not adapter.safeguard_absent(access, record)
                    disarmed = present and adapter.safeguard_disarmed(access, record)
                except Exception:
                    settled.append(netops_admin.execute._finish(runtime, record, "unknown", "interrupted; safeguard state unreadable"))
                    continue
                if disarmed:
                    if not adapter.remove_remaining(access, record, netops_admin.execute._spec(record)):
                        netops_admin.execute._step(runtime, record, "safeguard_removal_unverified")
                        settled.append(netops_admin.execute._finish(runtime, record, "unknown", "safeguard cleanup unverified"))
                        continue
                    netops_admin.execute._step(runtime, record, "safeguard_removed")
                    present = False
                # the live run did not take its confirmation as proven: recover never turns it into confirmed, in
                # any branch below (also the cycle branches, whose before side is the end of the cycle)
                unverified = "confirm_unverified" in steps
                if present and not unverified and extreme.cycle_needs_proof(device, record, CYCLE_KINDS):
                    # after an unverified confirmation the safeguard returns the port as for any interrupted change
                    settled.append(extreme.recover_cycle(runtime, adapter, as_api(access), record, plan, device))
                    continue
                eos_cycle = family_eos_recover.cycle(device, record, CYCLE_KINDS)
                cycle_failure, persist_failure = (family_eos_recover.cycle_failures(record) if eos_cycle
                                                  else (None, "not persisted"))
                if present:
                    left = netops_admin.execute._recovery_left(runtime, adapter, access, record, device)
                    # counted from here: the reads below take time from the timer too
                    end = None if left is None else runtime.monotonic() + left
                    at_once = (record.get("kind") not in (*CYCLE_KINDS, "enrollment") and not unverified
                               and netops_admin.execute._returns_at_once(adapter, access, record, device, steps, left))
                    if end is None:
                        # the end is not known: a watched timer is read from now on, the others end by the device clock
                        end = runtime.monotonic() + (0 if netops_admin.execute._watched(adapter)
                                                     else device.safeguard_seconds)
                    settled.append(netops_admin.execute._settle_after_expiry(runtime, access, record, plan, cycle_failure or "interrupted",
                                                        end, persist_failure=persist_failure, at_once=at_once))
                    continue
                try:
                    text = netops_admin.execute._snapshot(access, adapter, plan["table"]).encode("utf-8")
                    after = admin_accounts.verify(runtime, plan, text, "after")
                    is_after = after["result"] == "match"
                    warnings = after.get("warnings", [])
                    unproven = fortinet.unproven_identity(is_after, warnings, record)
                    is_after = is_after and fortinet.matches_object_uuid(record, after)
                    if fortinet.direct_plan(plan):
                        is_before = netops_admin.execute._returned(plan, text, access=access, record=record)
                    else:
                        is_before = admin_accounts.verify(runtime, plan, text, "before")["result"] == "match"
                    is_before = is_before and family_cisco_return._snmp_notify_matches(access, plan, "before")
                    is_after = is_after and family_cisco_return._snmp_notify_matches(access, plan, "after")
                    if is_after and family_cisco_recover.account_plan(plan):
                        is_after = family_cisco_recover.account_after(runtime, adapter, access, device, record, plan,
                                                                      text.decode(), steps, unverified)
                    if fortinet.another_identity(record, warnings, unproven):
                        is_after = False
                    if is_after and warnings:
                        expected = {**plan["predicted"]["after"], "uuid": warnings[0]["new_uuid"]}
                        is_after = engine.observed_state(plan, adapter.observe(access, plan)) == expected
                        if is_after:
                            record["warnings"] = warnings
                except Exception:
                    if ruckus.relay_unconfirmed(family_ruckus._ruckus_relay_update(adapter, plan), steps):
                        settled.append(family_ruckus._defer_ruckus_relay_compensation(runtime, record))
                    else:
                        settled.append(netops_admin.execute._finish(runtime, record, "unknown", "interrupted; state unreadable"))
                    continue
                if unverified and record.get("kind") in CYCLE_KINDS:
                    # the port is back on its configuration before, which is also how a done cycle looks: without the
                    # proven confirmation that is no proof of the cycle; nothing is written, the device stays blocked
                    settled.append(netops_admin.execute._finish(runtime, record, "unknown", UNVERIFIED_CYCLE if is_before else
                                           "interrupted after an unverified confirmation; state matches neither side"))
                elif unproven:
                    settled.append(netops_admin.execute._finish(runtime, record, "unknown", UNPROVEN_IDENTITY))
                elif eos_cycle:
                    settled.append(family_eos_recover.recover_cycle(runtime, adapter, as_api(access), record, is_before))
                elif family_cisco_recover.bounce_confirmed(device, record, steps):
                    settled.append(family_cisco_recover.recover_bounce(runtime, adapter, access, record, plan, is_before))
                elif family_cisco_recover.cycle(device, record, CYCLE_KINDS):
                    settled.append(family_cisco_recover.recover_cycle(runtime, access, record, is_before, steps))
                elif record.get("kind") in CYCLE_KINDS and is_before and "confirm_start" in steps:
                    # the cycle ends on the before side: power was observed back on before confirm_start
                    saved = netops_admin.execute._persist(runtime, adapter, access, record)
                    settled.append(netops_admin.execute._finish(runtime, record, "confirmed",
                                           "confirmed before the interruption" if saved else "not persisted"))
                elif is_after and "confirm_unverified" in steps:
                    # the run did not take its confirmation as proven (the device refused or warned on the
                    # confirmation line, or the end of the own safeguard was not proven) and was settling the change
                    # when it was interrupted; the device shows the change, but recover never turns that into
                    # confirmed: the result is unknown and the device stays blocked for a person to inspect
                    settled.append(netops_admin.execute._finish(runtime, record, "unknown",
                                           "interrupted after an unverified confirmation; the device shows the change"))
                elif is_after and "confirm_start" in steps:
                    saved = netops_admin.execute._persist(runtime, adapter, access, record)
                    reason = "confirmed before the interruption" if saved else "not persisted"
                    warning = ruckus.confirmed_warning(plan) if saved else None
                    if warning is not None:
                        reason += ". " + warning
                    settled.append(netops_admin.execute._finish(runtime, record, "confirmed", reason))
                elif is_before and fortinet.adc_primary(plan):
                    failure = fortinet.adc_return_failure(adc_step, access, runtime, record, plan)
                    if failure is None:
                        netops_admin.execute._step(runtime, record, "compensation_verified")
                        settled.append(netops_admin.execute._finish(runtime, record, "reverted", "interrupted"))
                    else:
                        restored.add(record["change_id"])
                        settled.append(failure)
                elif is_before:
                    saved = netops_admin.execute._persist(runtime, adapter, access, record)
                    reason = "interrupted" if saved else "not persisted"
                    result = "reverted"
                    partial = ruckus.returned_partially(plan, steps)
                    if partial is not None:
                        result, warning = partial
                        netops_admin.execute._step(runtime, record, "compensation_partial", warning)
                        reason += ". " + warning
                    settled.append(netops_admin.execute._finish(runtime, record, result, reason))
                elif ((is_after and netops_admin.execute._compensating(adapter)) or
                      (family_ruckus._ruckus_relay_update(adapter, plan) and "change_start" in steps
                       and family_ruckus._ruckus_relay_missing(plan, text.decode("utf-8")))):
                    # no on-device timer returns it: the interrupted, unconfirmed change is returned now
                    settled.append(netops_admin.execute._compensate(runtime, adapter, access, record, plan, "interrupted"))
                elif is_after:
                    settled.append(netops_admin.execute._finish(runtime, record, "unknown",
                                           "interrupted; device state matches the after side but confirm_start is missing"))
                else:
                    settled.append(netops_admin.execute._finish(runtime, record, "unknown", "interrupted; state matches neither side"))
        leftover = _unverified_safeguard(runtime, device.name)
        if leftover is not None:
            settled.append(_remove_unverified_safeguard(runtime, device, leftover))
        if fortinet.recovers_blocked(device):
            blocked = runtime.store.blocked(device.name)
            if blocked:
                record = runtime.store.operation(blocked["change_id"])
                if fortinet.blocked_import(record, device):
                    if all(item["change_id"] != record["change_id"] for item in settled):
                        settled.append(fortinet.recover_certificate(plugin_host.plugin_call, runtime, device, record,
                                                                    blocked=blocked))
                elif fortinet.compensation_pending(record, restored):
                    settled.append(_recover_adc_compensation(runtime, device, record))
        if ruckus.recovers_blocked(device):
            blocked = runtime.store.blocked(device.name)
            if blocked and all(item["change_id"] != blocked["change_id"] for item in settled):
                record = runtime.store.operation(blocked["change_id"])
                if ruckus.relay_recovery_pending(record):
                    settled.append(family_ruckus._recover_ruckus_relay_compensation(runtime, device, record))
    return settled


def _recover_adc_compensation(runtime, device, record):
    from netops_admin.fortinet_execution import exec_fortiadc

    return plugin_host.family_layer("fortiadc", "adapter.recover_fortinet")._recover_adc_compensation(
        runtime, device, record, host=plugin_host.host(), exec_fortiadc=exec_fortiadc)


def _unverified_safeguard(runtime, device_name: str):
    fortinet = plugin_host.family_layer("fortios", "adapter.recover_fortinet")

    blocked = runtime.store.blocked(device_name)
    record = None if blocked is None else runtime.store.operation(blocked["change_id"])
    return fortinet.unverified_safeguard(record)


def _remove_unverified_safeguard(runtime, device, record) -> dict:
    from netops_admin import admin_accounts
    from netops_admin.access import operation
    fortinet = plugin_host.family_layer("fortios", "adapter.recover_fortinet")

    plan = netops_admin.execute._stored_plan(runtime, record)
    admin_accounts.require_device(device, plan)
    adapter = netops_admin.execute._adapter(plan["platform"], fortinet.schema_plan(plan), plan["table"])
    netops_admin.execute._step(runtime, record, "recovery_start")
    try:
        with operation(runtime.access_factory(device)) as access:
            if fortinet.schema_plan(plan):
                access = fortinet.schema_access(access, device, host=plugin_host.host())
            removed = adapter.remove_remaining(access, record, netops_admin.execute._spec(record))
    except Exception as exc:
        netops_admin.execute._step(runtime, record, "recovery_access_failed", type(exc).__name__)
        return record
    netops_admin.execute._step(runtime, record, "safeguard_removed" if removed else "safeguard_removal_unverified")
    return record
