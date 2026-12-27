"""Undo and its preview.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

import netops_admin
from netops_admin import family_cisco_undo, family_ruckus, plugin_host
from netops_admin import engine
from netops_admin.slots import SECRET_CREATE, SECRET_REMOVE
from netops_admin.errors import ATTRIBUTE_UNSUPPORTED, BudgetExhausted, Rejected, STATE_UNREADABLE
from netops_admin.execute_values import (
    ANY_STATE, CYCLE_KINDS, NO_UNDO, NO_UNDO_BOUNCE, REUSED_REQUEST, UNDO_DONE,
)


def _stored_plan(runtime, record) -> dict:
    try:
        return engine._read_plan(record.get("plan"))
    except Rejected as exc:
        if exc.reason_codes in (["redaction_version_changed"], ["plan_changed"]):
            raise
        unreadable = runtime.store.unreadable(runtime.store.operations / ("%s.json" % record["change_id"]))
        undo_ruckus = plugin_host.ru_layer("adapter.undo_ruckus")
        raise undo_ruckus.unreadable_plan(exc, unreadable) from None


def undo_request(record, reason: str, *, endpoint_impact=None):
    undo_extreme = plugin_host.xt_layer("adapter.undo_extreme")
    undo_fortinet = plugin_host.family_layer("fortios", "adapter.undo_fortinet")
    undo_ruckus = plugin_host.ru_layer("adapter.undo_ruckus")
    family_eos_undo = plugin_host.family_layer("eos", "adapter.family_eos_undo")
    family_junos_undo = plugin_host.family_layer("junos", "adapter.family_junos_undo")
    eos = plugin_host.family_layer("eos", "adapter.aback")
    IRREVERSIBLE_KINDS = netops_admin.execute._irreversible_kinds()

    undo_extreme.refuse_unreversible(record)
    undo_ruckus.refuse_unreversible(record)
    family_eos_undo.refuse_unreversible(record)
    if record is not None and record.get("kind") in CYCLE_KINDS:
        raise Rejected([NO_UNDO if record["kind"] == "poe-cycle" else NO_UNDO_BOUNCE], reason_codes=["undo_not_applicable"])
    eos.execute_undo__undo_request(record, save_kinds=plugin_host._service(family_cisco_undo.save_kinds))
    if record is not None and record.get("kind") == SECRET_REMOVE:
        raise Rejected(["the removal of an object with a secret is irreversible: the object and its secret do not"
                        " return"], reason_codes=["undo_not_applicable"])
    family_junos_undo.refuse_reboot(record)
    undo_fortinet.refuse_unreversible(record)
    junos_values = plugin_host.family_layer("junos", "adapter.aback")
    family_junos_undo.refuse_failover(record, failover_kind=junos_values.execute_values__JUNOS_FAILOVER_KIND)
    if record is not None and record.get("kind") in IRREVERSIBLE_KINDS:
        family_cisco_undo.refuse_checkpoint(record)
        operation = "save" if undo_extreme.irreversible_save(record) else "clear"
        raise Rejected(["%s is irreversible" % operation], reason_codes=["undo_not_applicable"])
    family_cisco_undo.refuse_returned_capture(record)
    if record is None or record.get("status") != "finished" or record.get("result") != "confirmed":
        raise Rejected(["only a confirmed operation can be undone"], reason_codes=["undo_not_applicable"])
    plan = engine._read_plan(record.get("plan"))
    undo_ruckus.refuse_unverified_create(plan)
    endpoint_impact = undo_extreme.requested_impact(plan, endpoint_impact)
    if endpoint_impact is not None and not undo_ruckus.takes_impact(plan):
        raise Rejected(["undo endpoint_impact applies to Ruckus WLAN tuning and roaming"],
                       reason_codes=[ATTRIBUTE_UNSUPPORTED])
    own_request = undo_fortinet.own_undo_request(record, plan, reason)
    if own_request is not None:
        return own_request
    if "batch_steps" in plan:
        request, identity = undo_fortinet.batch_undo_request(plugin_host.host(), record, plan, reason,
                                                             plugin_host._service(_profile_undo))
        return request, identity or ANY_STATE
    from netops_admin.cisco_accounts import FIELD as account_field
    if eos.execute_undo__undo_request(plan, account_password=plugin_host._service(family_cisco_undo.account_password),
                                      account_field=account_field):
        raise Rejected(["restoring a prior local account password requires a new approved vault slot"],
                       reason_codes=["undo_not_applicable"])
    request, expected = _profile_undo(record, plan, reason, endpoint_impact=endpoint_impact)
    request = family_eos_undo.approved_request(plan, request, expected)
    expected = undo_fortinet.tracked_identity(record, plan, expected)
    return request, expected


def _profile_undo(record, plan, reason, *, endpoint_impact=None):
    from netops_admin.profiles import find_profile
    from netops_admin.request import inverse_profile_changes, profile_undo_request
    undo_extreme = plugin_host.xt_layer("adapter.undo_extreme")
    undo_fortinet = plugin_host.family_layer("fortios", "adapter.undo_fortinet")
    undo_ruckus = plugin_host.ru_layer("adapter.undo_ruckus")
    family_junos_undo = plugin_host.family_layer("junos", "adapter.family_junos_undo")

    if plan["firmware"] is None:
        raise Rejected(["the plan of the operation names no firmware"], reason_codes=[STATE_UNREADABLE])
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    key = plan["key"]
    impact = plan.get("endpoint_impact") if endpoint_impact is None else endpoint_impact
    impact = undo_fortinet.undo_impact(plan, key, impact)
    family_junos_undo.refuse_implicit_membership(plan, before)
    vlan_kind = undo_extreme.vlan_kind(plan, before, after)
    key = after["name"] if vlan_kind == "rename" else undo_fortinet.undo_key(plan, key, after)
    if plan["op"] == "create" and vlan_kind == "ports":
        # a VLAN created with its ports is deleted by a request that names those ports
        op, changes = "delete", undo_extreme.port_changes(after)
    elif plan["op"] == "move":
        op, changes = undo_fortinet.move_undo(plan, key)
    else:
        op, changes = inverse_profile_changes(plan["op"], before, after)
    changes = undo_extreme.secret_changes(plan, changes)
    changes, impact = undo_ruckus.inverse_changes(plan, op, key, before, after, changes, impact)
    profile = find_profile(plan["platform"], plan["table"], plan["firmware"])
    changes = undo_fortinet.adc_snmp_undo_changes(plan, changes)
    changes = family_cisco_undo.inverse_changes(profile, changes)
    changes = family_junos_undo.inverse_changes(plan, profile, op, changes)
    changes = undo_fortinet.create_undo_changes(profile, op, changes)
    request = profile_undo_request(profile, op, key, changes, before=before, device=record["device"], impact=impact,
                                   change_id=record["change_id"], reason=reason)
    return request, after


def _undo_original(runtime, change_id: str) -> dict:
    from netops_admin.state import CHANGE_NAME

    if not isinstance(change_id, str) or not CHANGE_NAME.fullmatch(change_id):
        raise Rejected(["change_id must be 32 lowercase hexadecimal characters"], reason_codes=["invalid_change_id"])
    original = runtime.store.operation(change_id)
    if original is None:
        raise Rejected(["only a confirmed operation can be undone"], reason_codes=["unknown_change_id"])
    return original


def undo(runtime, change_id: str, reason: str, expected_plan_sha256=None, *, changeset_owner=None, allow_lab=False,
         endpoint_impact=None) -> dict:
    with netops_admin.execute._undoing(runtime):
        return _undo(runtime, change_id, reason, expected_plan_sha256, changeset_owner=changeset_owner,
                     allow_lab=allow_lab, endpoint_impact=endpoint_impact)


def _undo(runtime, change_id, reason, expected_plan_sha256, *, changeset_owner, allow_lab=False, endpoint_impact) -> dict:
    # expected_plan_sha256 (MCP admin_undo) binds the undo to the plan_sha256 of the approved
    # admin_undo_preview: a fresh undo plan that differs is refused with plan_changed before any write.
    # the hash is accepted only as the one of the last undo preview issued for this change, once, fresh and
    # for the unchanged journal of the device; the operator command admin undo passes no hash and needs none
    from netops_admin import secret_object
    undo_extreme = plugin_host.xt_layer("adapter.undo_extreme")
    undo_fortinet = plugin_host.family_layer("fortios", "adapter.undo_fortinet")
    undo_linux = plugin_host.lx_layer("adapter.undo_linux")
    undo_ruckus = plugin_host.ru_layer("adapter.undo_ruckus")

    original = _undo_original(runtime, change_id)
    if undo_extreme.undoes_pair(original):
        return undo_extreme.undo_pair(runtime, original, reason, endpoint_impact, expected_plan_sha256,
                                      changeset_owner=changeset_owner)
    family = next((module for module in (undo_ruckus, undo_extreme, undo_linux) if module.undoes(original)), None)
    if family is not None:
        services = {}
        if family is undo_ruckus:
            services = {"execution": family_ruckus.zoneflex_execution}
        elif family is undo_extreme:
            services = {"undo_request": plugin_host._service(netops_admin.execute._fabric_engine_undo_request),
                        "apply": plugin_host._service(netops_admin.execute._fabric_engine_apply)}
        try:
            return family.undo(runtime, original, reason, expected_plan_sha256, changeset_owner=changeset_owner,
                               endpoint_impact=endpoint_impact, **services)
        except BudgetExhausted:
            raise
        except Rejected as exc:
            netops_admin.execute._count_rejection(runtime)
            if family.UNDO_REPORTS_REPEAT and exc.reasons == [REUSED_REQUEST]:
                raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"]) from None
            raise
    if original.get("kind") == SECRET_CREATE:
        if family_cisco_undo.created_snmp_user(original):
            netops_admin.execute._count_rejection(runtime)
            raise Rejected(["the SNMP user has no independent credential identity for automatic undo"],
                           reason_codes=["undo_not_applicable"])
        # the undo of a create with a secret is secret-remove, with the hash in the CLI too
        try:
            return secret_object.undo(runtime, original, reason, expected_plan_sha256,
                                      allow_lab=allow_lab and changeset_owner is None)
        except BudgetExhausted:
            raise
        except Rejected:
            netops_admin.execute._count_rejection(runtime)
            raise
    stored = (_stored_plan(runtime, original)
              if original.get("kind") not in (
                  *CYCLE_KINDS, *undo_fortinet.PLANLESS_KINDS, *undo_extreme.PLANLESS_KINDS)
              and original.get("status") == "finished" and original.get("result") == "confirmed"
              else None)
    try:
        undo_fortinet.require_snmp_undo_hash(stored, expected_plan_sha256)
    except Rejected:
        netops_admin.execute._count_rejection(runtime)
        raise
    request, expected = undo_request(original, reason, endpoint_impact=endpoint_impact)
    try:
        undo_fortinet.require_banned_ip_undo_hash(original, expected_plan_sha256)
        expected_plan = netops_admin.execute._expected_plan(request, expected_plan_sha256)
    except Rejected:
        netops_admin.execute._count_rejection(runtime)
        raise
    try:
        return netops_admin.execute._apply_counted(runtime, original["device"], request, expected_before=expected, undo=True,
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
    with netops_admin.execute._undoing(runtime):
        return _preview_undo(runtime, change_id, reason, issue, allow_lab=allow_lab, endpoint_impact=endpoint_impact)


def _preview_undo(runtime, change_id, reason, issue, *, allow_lab=False, endpoint_impact) -> dict:
    from netops_admin import secret_object
    from netops_admin.profiles import find_profile
    undo_extreme = plugin_host.xt_layer("adapter.undo_extreme")
    undo_fortinet = plugin_host.family_layer("fortios", "adapter.undo_fortinet")
    undo_linux = plugin_host.lx_layer("adapter.undo_linux")
    undo_ruckus = plugin_host.ru_layer("adapter.undo_ruckus")

    original = _undo_original(runtime, change_id)
    if undo_extreme.undoes_pair(original):
        return undo_extreme.preview_pair(runtime, original, reason, endpoint_impact, issue=issue)
    family = next((module for module in (undo_linux, undo_ruckus) if module.undoes(original)), None)
    if family is not None:
        services = ({"execution": family_ruckus.zoneflex_execution} if family is undo_ruckus
                    else {"known": plugin_host._service(netops_admin.execute._known)})
        try:
            return family.preview_undo(runtime, original, reason, issue=issue, endpoint_impact=endpoint_impact,
                                       **services)
        except BudgetExhausted:
            raise
        except Rejected as exc:
            netops_admin.execute._count_preview_rejection(runtime, endpoint_impact, exc.reason_codes)
            if family.PREVIEW_REPORTS_REPEAT and exc.reasons == [REUSED_REQUEST]:
                raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"]) from None
            raise
    if undo_extreme.undoes(original):
        def prepared(request):
            # the session translates the errors of the role's access, so both stay on the side of the role
            with netops_admin.execute._fabric_engine_session(runtime, device) as (writer, checker):
                return netops_admin.execute._fabric_engine_prepared(runtime, device, request, writer, checker,
                                                                    preview_only=True, original=original)

        try:
            device, request = netops_admin.execute._fabric_engine_undo_request(runtime, original, reason, endpoint_impact)
            with runtime.store.lock(device.name), netops_admin.execute._target_lock(device):
                plan = undo_extreme.preview_plan(
                    runtime, device, original, request,
                    undo_attempt=plugin_host._service(netops_admin.execute._fabric_engine_undo_attempt),
                    known=plugin_host._service(netops_admin.execute._known),
                    budgets=plugin_host._service(netops_admin.execute._budgets),
                    prepared=plugin_host._service(prepared))
                if issue:
                    netops_admin.execute._issue_preview(runtime, device.name, "undo", change_id, plan["plan_sha256"])
            profile = find_profile(device.platform, plan["table"], plan["firmware"])
            return {"result": "ready", "plan": plan, "plan_sha256": plan["plan_sha256"],
                    "rollback_evidence": profile.rollback_evidence}
        except BudgetExhausted:
            raise
        except Rejected as exc:
            netops_admin.execute._count_preview_rejection(runtime, endpoint_impact, exc.reason_codes)
            raise
    if original.get("kind") == SECRET_CREATE:
        if family_cisco_undo.created_snmp_user(original):
            netops_admin.execute._count_rejection(runtime)
            raise Rejected(["the SNMP user has no independent credential identity for automatic undo"],
                           reason_codes=["undo_not_applicable"])
        try:
            result = secret_object.preview_undo(runtime, original, reason, issue=issue, allow_lab=allow_lab)
        except BudgetExhausted:
            raise
        except Rejected as exc:
            netops_admin.execute._count_preview_rejection(runtime, endpoint_impact, exc.reason_codes)
            raise
        if result["result"] != "ready":
            netops_admin.execute._count_rejection(runtime)
        return result
    try:
        request, expected = undo_request(original, reason, endpoint_impact=endpoint_impact)
        stored = (_stored_plan(runtime, original)
                  if original.get("kind") not in (*CYCLE_KINDS, *undo_fortinet.PLANLESS_KINDS)
                  and original.get("status") == "finished" and original.get("result") == "confirmed"
                  else None)
        result, refused = netops_admin.execute._preview(runtime, original["device"], request, expected_before=expected, undo=True,
                                   undo_plan=stored, ticket=("undo", change_id) if issue else None, allow_lab=allow_lab)
    except BudgetExhausted:
        raise
    except Rejected as exc:
        netops_admin.execute._count_preview_rejection(runtime, endpoint_impact, exc.reason_codes)
        if exc.reasons == [REUSED_REQUEST]:
            raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"]) from None
        raise
    if result["result"] == "known-request":
        netops_admin.execute._count_rejection(runtime)
        raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"],
                       reason_details=[{"code": "undo_already_done", "change_id": result["change_id"]}])
    if result["result"] == "rejected" and result.get("reasons") == [REUSED_REQUEST]:
        netops_admin.execute._count_rejection(runtime)
        raise Rejected([UNDO_DONE], reason_codes=["undo_already_done"])
    if refused:
        netops_admin.execute._count_preview_rejection(runtime, endpoint_impact, result["reason_codes"])
    return dict(result, undo_of=change_id, request_id=request.request_id)
