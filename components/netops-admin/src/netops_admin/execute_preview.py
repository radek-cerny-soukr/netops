"""The preview and its answer.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

from contextlib import ExitStack

from netops_core import firmware_warnings

import netops_admin
from netops_admin import family_ruckus, plugin_host
from netops_admin import gate
from netops_admin.errors import BudgetExhausted, Rejected, StateUnreadable
from netops_admin.execute_values import (
    ANY_STATE, CLEAR_RETURN, EXOS_SAVE_MODE,
)


def _extreme():
    return plugin_host.family_layer("exos", "adapter.apply_extreme")


def _named_impact(request):
    """endpoint_impact of a request or of the first step of a batch that names one."""
    steps = request.changes if isinstance(getattr(request, "changes", None), tuple) else (request,)
    return next((impact for step in steps if (impact := getattr(step, "endpoint_impact", None)) is not None), None)


def _support_model(plan, device):
    """firmware_support of the reply; on ExtremeXOS the plan has no model (show version names none), so the reply takes
    the System Type that this operation read from show switch. The plan and its digest stay unchanged."""
    from netops_admin.access import observed_model
    extreme = _extreme()

    support = plan.get("firmware_support")
    if extreme.lacks_model(plan["platform"], support):
        model = observed_model(device.name)
        if model is not None:
            return dict(support, model=model)
    return support


def _refused_support(device, request) -> dict:
    """firmware_support of a refused ExtremeXOS preview: the support of the table's profile with the System Type that
    this preview read from show switch, like a ready preview (_support_model), when the preview read the model before
    the refusal; nothing when it did not. The refusal itself has no plan whose firmware_support it could name."""
    from netops_admin.access import observed_model
    from netops_admin.profiles import firmware_support
    extreme = _extreme()

    table = getattr(request, "table", None)
    if not extreme.names_refused_support(getattr(device, "platform", None)) or not isinstance(table, str):
        return {}
    model = observed_model(device.name)
    if model is None:
        return {}
    support = extreme.clear_support(request, table, device.firmware)
    if support is None:
        profile = netops_admin.execute.load_profiles().get((device.platform, table))
        if profile is None:
            return {}
        version = firmware_warnings.observed_version(device.name)
        if profile.action and version and device.firmware == version.partition("-patch")[0]:
            # A ready port action uses the configured release after checking it against show version.
            version = device.firmware
        support = firmware_support(profile, version, model=model)
    return {"firmware_support": dict(support, model=support.get("model") or model)}


def preview(runtime, device_name: str, request, *, allow_lab=False) -> dict:
    from netops_admin.profiles import find_profile
    from netops_admin.request import ProfileBatch
    ft = plugin_host.family_layer("fortios", "adapter.apply_fortinet")
    extreme = _extreme()
    linux = plugin_host.lx_layer("adapter.apply_linux")
    ruckus = plugin_host.ru_layer("adapter.apply_ruckus")

    ticket = (("save", request.fingerprint()) if getattr(request, "op", None) == "save" else None)
    try:
        device = runtime.config.devices.get(device_name)
        if device is not None and extreme.runs_apply(device.platform):
            netops_admin.execute._target(runtime, device_name, request)
            with runtime.store.lock(device.name), netops_admin.execute._target_lock(device):
                netops_admin.execute._budgets(runtime, device)
                with netops_admin.execute._fabric_engine_session(runtime, device) as (writer, checker):
                    _, _, plan, _ = netops_admin.execute._fabric_engine_prepared(runtime, device, request, writer, checker, preview_only=True)
            # beside the plan: the approval hash binds the plan; the plan of a save has its own text
            evidence = {} if request.op == "save" else {
                "rollback_evidence": find_profile(device.platform, plan["table"], plan["firmware"]).rollback_evidence}
            return {"result": "ready", "plan": plan, "plan_sha256": plan["plan_sha256"], **evidence}
        if device is not None and linux.runs_apply(device.platform):
            netops_admin.execute._target(runtime, device_name, request)
            return linux.preview(runtime, device, request)
        if device is not None and ruckus.runs_apply(device.platform):
            return ruckus.preview(runtime, device, request,
                                  composite=ft.is_transaction(request) or isinstance(request, ProfileBatch),
                                  execution=family_ruckus.zoneflex_execution)
        result, refused = _preview(runtime, device_name, request, ticket=ticket, allow_lab=allow_lab)
    except BudgetExhausted:
        raise
    except Rejected as exc:
        netops_admin.execute._count_preview_rejection(runtime, _named_impact(request), exc.reason_codes)
        raise
    if refused:
        netops_admin.execute._count_preview_rejection(runtime, _named_impact(request), result["reason_codes"])
    return result


def _preview_refusal(device, request, exc):
    return {"result": "rejected", "device": device.name, "reasons": list(exc.reasons),
            "reason_codes": list(exc.reason_codes), "reason_details": list(exc.reason_details),
            **_refused_support(device, request)}


def _preview(runtime, device_name: str, request, expected_before=ANY_STATE, undo=False, action=None,
             undo_plan=None, ticket=None, plan_out=None, *, changeset=False, allow_lab=False):
    # ticket (kind, subject): the preview is issued for the bound MCP action; every such preview first
    # withdraws the earlier one of the device, and only a ready preview is issued
    from netops_admin import audit_gate, secret_object
    from netops_admin.fortinet_execution import exec_fortiadc, exec_fortios
    actions = plugin_host.exports("actions")
    ft = plugin_host.family_layer("fortios", "adapter.apply_fortinet")
    extreme = _extreme()
    ruckus = plugin_host.ru_layer("adapter.apply_ruckus")

    device = netops_admin.execute._target(runtime, device_name, request)
    netops_admin.execute._action(device, request, action)
    netops_admin.execute._opt_in(device, request, undo)
    measurement = netops_admin.execute._measured(runtime, device, request, allow_lab=allow_lab and not changeset)
    adapter = netops_admin.execute._adapter(device.platform, ft.is_transaction(request), request.table)
    on_fortios, on_fortiadc = adapter is exec_fortios, adapter is exec_fortiadc
    if ft.redeems_cycle(on_fortios, action):
        ticket = (action, request.fingerprint())
    with runtime.store.lock(device.name), netops_admin.execute._target_lock(device), ExitStack() as stack:
        if ticket is not None:
            runtime.store.withdraw_preview(device.name, ticket[0])
        missing = []
        adc_scope = ft.audit_scope(on_fortiadc)
        wireless_details = ft.wireless_details(on_fortios, request)
        try:
            known = netops_admin.execute._known(runtime, device, request, action)
            if known is not None:
                return {"result": "known-request", "device": device.name, "change_id": known["change_id"],
                        "reasons": ["request_id already started an operation; apply returns it without running again"]}, False
            prepared = netops_admin.execute._prepared(runtime, device, adapter, request, expected_before, False, stack, missing,
                                 undo=undo, undo_plan=undo_plan, action=action, changeset=changeset,
                                 measurement=measurement, adc_scope=adc_scope, wireless_details=wireless_details)
            if measurement:
                actions.measurement_target(prepared[1], "undo" if undo else "apply")
            leases = ft.preview_leases(on_fortios, exec_fortios, prepared[0], prepared[4])
        except gate.Refused as exc:
            return netops_admin.execute.gate_refused(device, exc), True
        except Rejected as exc:
            if isinstance(exc, secret_object.VaultValueInPlan):
                runtime.audit.event("preview-rejected", device=device.name, platform=device.platform,
                                    table=request.table, op=request.op, reason_code=exc.default_code)
            return _preview_refusal(device, request, exc), not isinstance(exc, BudgetExhausted)
        if ticket is not None and not missing:
            netops_admin.execute._issue_preview(runtime, device.name, ticket[0], ticket[1], prepared[4]["plan_sha256"])
        if ft.reads_scope(adc_scope) and not missing:
            try:
                tag = ft.scope_tag(runtime.store.secret_tag_key(), adc_scope)
                runtime.store.issue_preview(device.name, ft.SCOPE_PREVIEW, ft.scope_ticket(
                    request.fingerprint(), prepared[4]["plan_sha256"], tag, runtime.store.budget_now()))
            except (OSError, StateUnreadable):
                prepared[7][ft.SCOPE_COVERAGE + "preview-unavailable"] = audit_gate.NOT_EVALUATED
        if plan_out is not None and not missing:
            if callable(plan_out):
                plan_out(prepared[4], prepared[1])
            else:
                plan_out.append(prepared[4])
    plan, audit_before, coverage = prepared[4], prepared[5], prepared[7]
    steps = plugin_host.cisco_layer("adapter.aprep").execute_preview___preview(
        runtime, device_name, request, expected_before, undo, action, undo_plan, ticket, plan_out,
        changeset=changeset, allow_lab=allow_lab)
    cs = plugin_host.cisco_steps(steps)
    manual_return = cs.is_exec_action(plan["op"])
    irreversible = plan["op"] in ("clear", "save", "failover", "reboot", "execute") or manual_return
    scoped = ft.is_runtime_action(plan["platform"], plan["table"])
    family_eos_apply = plugin_host.family_layer("arista_eos", "adapter.family_eos_apply")
    family_junos_apply = plugin_host.family_layer("juniper_junos", "adapter.family_junos_apply")
    maintenance = family_eos_apply.individual_kind(plan["platform"], plan) is not None
    action = plan.get("oneshot")
    warnings = ft.preview_warnings(plan, prepared[1]) + extreme.preview_warnings(prepared[0])
    return {
        "result": "rejected" if missing else cs.result(plan["op"]),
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
           and (action or scoped or any(family.shows_impact(plan) for family in (
               cs, family_junos_apply, ft, ruckus))) else {}),
        **({"operations": [
            {field: step[field] for field in ("table", "op", "key", "predicted", "commands", "inverse",
                                            "prechecks", "firmware_support", "endpoint_impact", "port_impact")
             if field in step} for step in plan["batch_steps"]
        ]} if "batch_steps" in plan else {}),
        **({"policy_order": plan["policy_order"], "inverse_identity_changes": plan["inverse_identity_changes"]}
           if "policy_order" in plan else {}),
        **ruckus.preview_fields(plan),
        "plan_sha256": plan["plan_sha256"],
        "audit_findings_before": audit_gate.finding_count(audit_before),
        "audit_unevaluated": audit_gate.unevaluated(audit_before),
        "audit_coverage": coverage,
        "safeguard_seconds": None if irreversible or maintenance or action or scoped or plan.get("secret_operation") else device.safeguard_seconds,
        **({"return_mechanism": "manual"} if manual_return else
           {"return_mechanism": plan["rollback_evidence"]} if maintenance else
           {"return_mechanism": exec_fortiadc.action_return(plan["table"])} if plan["op"] == "execute" else
           {"return_mechanism": CLEAR_RETURN} if irreversible else
           {"return_mechanism": "undo"} if scoped else
           {"return_mechanism": adapter.RETURN_MECHANISM} if netops_admin.execute._compensating(adapter) else {}),
        # the FortiADC virtual servers whose service the change stops (maintain or disable)
        **({"service_outage": list(plan["service_outage"])} if "service_outage" in plan else {}),
        **({"dhcp_leases": leases} if leases is not None else {}),
    }, bool(missing)
