"""Fortinet branches of the Admin preparation before a write (A/execute_prepare): the preflight, the clear target, the
state read before the plan, the plan and gate fields, the comparisons of an undo and the audit before the change.

The role keeps the order of the steps, the locks, the journal, the audit calls and the dispatch between the families.
It asks these functions at the place of each former branch. A function whose branch does not apply returns None, the
value it was given, or does nothing. ``on_fortios`` and ``on_fortiadc`` say which of the two profile adapters the role
selected (a schema transaction has another one); ``execution`` is the role's binding of that adapter. Errors are
``netops_core.api`` errors, which the role translates.
"""

from __future__ import annotations

from netops_core import admin_gate, tested
from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.rules import NOT_EVALUATED

from ..disclosure import fortios_redact
from ..plan import (
    fortiadc, fortiadc_counter_actions as adc_counters, fortiadc_ha_action as adc_ha, fortiadc_healthcheck, fortios,
    fortios_ap, fortios_lease, fortios_scoped_actions, fortios_tab_admin, fortios_tab_services, fortios_tables, normalize,
    schema_request, schema_runtime,
)
from . import (
    actions, batch, fortiadc_admin_session_scope as adc_scope, fortiadc_maintenance as adc_maintenance, fortiadc_snmp,
    fortios_cfg_save, fortios_maintenance, fortios_restore, gate, meta, secret_object, undo,
)

PLATFORMS = meta.FORTIOS_PLATFORMS
# the plan fields of the family that the role binds in plan_sha256 after the prechecks
DIGEST_FIELDS = frozenset(("fortiadc_ha_role", "api_checksum", "fortiadc_audit_rest_sha256", "wireless_impact"))
# the finding that the exact undo of a trusthost change may restore
TRUSTHOST_RULE = "fortios.mgmt.admin-no-trusthost"


# --- the preflight and the request --------------------------------------------------------------------------------

def check_pending(runtime, device, records) -> None:
    """An unfinished maintenance or restore of this device refuses every other write."""
    if device.platform == "fortios":
        fortios_maintenance.check_pending(runtime, device, records=records)
        fortios_restore.check_pending(runtime, device, records=records)


def clear_target(platform, request):
    """The clear target of a platform of PLATFORMS."""
    if platform == "fortios":
        return actions.fortios_clear_target(request)
    return actions.fortiadc_clear_target(request)


def is_transaction(request) -> bool:
    return isinstance(request, schema_request.Transaction)


def is_runtime_action(platform, request, composite) -> bool:
    """A FortiOS runtime table (composite: the request is a schema transaction or a batch, never one)."""
    return not composite and request.table in (fortios_scoped_actions.TABLES if platform == "fortios" else ())


def refuse_shared_action(scoped, shared) -> None:
    """A runtime action is neither a changeset step nor an enrollment."""
    if scoped and shared:
        raise Rejected(["FortiOS runtime actions require a separate request on an enrolled target"],
                       reason_codes=["action_unsupported"])


def execute_target(request, device):
    """The target of an execute request: a FortiADC HA or maintenance action."""
    module = adc_ha if request.table in adc_ha.TABLES else adc_maintenance
    return module.target(request, device)


def is_role_action(target) -> bool:
    return isinstance(target, adc_ha.HAAction)


def is_device_action(target) -> bool:
    return isinstance(target, (adc_ha.HAAction, adc_maintenance.MaintenanceAction))


class ClearChecks:
    """Which reads replace the standard safeguards, device prechecks and observation of a clear."""

    def __init__(self, request, target, scoped, *, on_fortios, on_fortiadc):
        self.adc = target is not None and on_fortiadc
        local = target is not None and on_fortios
        self.scope = scoped or (local and request.table == fortios.SESSION_TABLE)
        self.skip_leftovers = local and request.table == fortios_lease.TABLE
        self.verified = self.adc or (local and verifies_clear(request))
        self.client = local and not self.verified

    def unaudited(self, policy):
        return self.scope and not policy


def defer_tagged_check(on_fortios, action, device, enforced):
    return (on_fortios and action is not None
            and (not device.check_address or device.check_address == device.address)
            and enforced())


def prechecks_take_undo(adapter, adc_execution):
    return adapter is adc_execution


def change_count(request) -> int:
    """The changes that a schema transaction counts against the limits."""
    return len(request.operations)


# --- the reads before the plan ------------------------------------------------------------------------------------

def transaction_access(access, device):
    return schema_runtime.Access(access, device, host=current_host(Role.ADMIN))


def clear_scope(fos_clear, execution, access):
    """The scope of a runtime action or session clear, the same for both accounts: ((model, firmware, hostname),
    checksum, administrator profiles). None for any other request."""
    if not fos_clear:
        return None
    identity = execution.clear_identity(access)
    if execution.clear_identity(access, check=True) != identity:
        raise Rejected(["the FortiOS check account sees another device or scope"],
                       reason_codes=["clear_scope_unverified"])
    checksum = execution.clear_checksum(access)
    if execution.clear_checksum(access, check=True) != checksum:
        raise Rejected(["the FortiOS accounts see different configuration checksums"],
                       reason_codes=["clear_scope_unverified"])
    return identity, checksum, execution.clear_query(access, "show system accprofile")


def clear_snapshot(execution, access, device):
    """(text, audit input) of a request with a clear scope: the configuration is read only for an audit policy."""
    if device.audit_policy:
        return execution.snapshot_for_audit(access)
    return "", None


def audited_snapshot(execution, access, platform, saving):
    """(text, audit input) of a FortiOS snapshot; None when the role reads the snapshot itself."""
    if platform == "fortios" and not saving:
        return execution.snapshot_for_audit(access)
    return None


def write_role(on_fortiadc, access, *, role_action, preview, unapproved):
    """The HA role of a FortiADC that may take the write; None when the check does not apply."""
    if not on_fortiadc or role_action:
        return None
    ha_role = fortiadc.require_ha_write(access, preview=preview)
    if ha_role == "primary" and unapproved:
        raise Rejected(["FortiADC HA apply requires the approved preview's plan_sha256"],
                       reason_codes=["fortiadc_ha_preview_required"])
    return ha_role


def clear_system(adc_clear, fos_clear):
    """The system named by the refusal of a clear whose configuration could not be read."""
    if adc_clear:
        return "FortiADC"
    return "FortiOS" if fos_clear else None


# --- the plan -----------------------------------------------------------------------------------------------------

def runtime_state(scoped, execution, access, device, request, undo_plan):
    """The prepared state of a FortiOS runtime action, None for any other request."""
    if not scoped:
        return None
    return execution.prepare_scoped(access, device, request, undo_plan)


def require_peer(device, peer) -> None:
    adc_ha.require_peer(device, peer)


def action_state(execution, access, device, target, peer):
    """(snapshot text, observed state) of a FortiADC HA or maintenance action."""
    observed = execution.action_state(access, device, target, peer)
    return execution.action_snapshot(access), observed


def verifies_clear(request) -> bool:
    """A FortiOS clear with checks of its own scope: a session clear or an IPsec tunnel recovery."""
    return request.table in (fortios.SESSION_TABLE, fortios.IPSEC_TUNNEL)


def verified_clear(execution, access, device, request, target, text, *, on_fortiadc, scope, hostname):
    """(snapshot text, observed state, fields of the clear plan) of a FortiADC clear or of one that verifies_clear.

    scope: the result of clear_scope for a session clear."""
    if on_fortiadc:
        firmware, observed = execution.clear_prechecks(access, device, execution.prompt_spec(hostname), target, text)
        config_text = execution.action_snapshot(access) if isinstance(target, adc_counters.CounterAction) else text
        return config_text, observed, {"firmware": firmware}
    if request.table == fortios.IPSEC_TUNNEL:
        return text, execution.prepare_ipsec(access, device, text, target), {}
    (model, firmware, _), checksum, _ = scope
    observed = execution.clear_checked_observation(access, target, firmware, protected=device.protected)
    return text, observed, {"firmware": firmware, "model": model, "checksum": checksum}


def observe_client(execution, access, device, request, target):
    """The observed state of a FortiOS clear of one client: a wireless station or a DHCP lease."""
    if request.table == fortios_ap.CLIENT:
        return execution.wireless_station(access, target, device.protected, check=True)
    return execution.observe_clear(access, target)


def transaction_plan(device, request, text, *, enrolling):
    return schema_runtime.build(device, request, text, enrolling=enrolling, host=current_host(Role.ADMIN))


def batch_policy_uuid(on_fortios, execution, access, request, undo_plan):
    """Whether a firewall policy that a batch recreates keeps its UUID: only when the device lets a user set it."""
    policy_restore = on_fortios and any(
        change.table == fortios.POLICY_TABLE and (change.op == "delete" or undo_plan is not None)
        for change in request.changes)
    return policy_restore and execution.manual_policy_uuid(access)


def policy_uuid(on_fortios, execution, access, request, undo_plan):
    """Whether a firewall policy that this change or its undo recreates keeps its UUID."""
    policy_restore = on_fortios and request.table == fortios.POLICY_TABLE and (
        request.op == "delete" or (undo_plan is not None and undo_plan["op"] == "delete"))
    return policy_restore and execution.manual_policy_uuid(access)


def binds_trusthosts(on_fortios, request) -> bool:
    """The plan of an administrator tags its trusthosts with the key of the state."""
    return on_fortios and request.table == fortios_tab_admin.TABLE


def updates_secret(on_fortios, plan) -> bool:
    """The update of an object with a secret, which is read by its public fields only."""
    return bool(on_fortios and plan["op"] == "update" and fortios_tables.secret_attrs(plan["table"]))


def bind_api_return(on_fortios, plan, undo_plan) -> None:
    """The undo of an API administrator change returns to the checksum its original operation started from."""
    if on_fortios and plan["table"] == fortios_tab_admin.API_TABLE and undo_plan is not None:
        if undo_plan.get("api_checksum") is None:
            raise Rejected(["the original API administrator operation has no starting checksum"],
                           reason_codes=["undo_not_applicable"])
        plan["api_return_checksum"] = undo_plan["api_checksum"]


def audited_export(on_fortiadc, target, step, access, plan):
    """(export, encrypted fields) of the FortiADC audit read whose fingerprint the plan binds; None when it does not
    apply. step: the role's call of a FortiADC operation."""
    if not on_fortiadc or target is not None:
        return None
    audited = step("compensation.fortiadc_audit_read", access)
    fortiadc_healthcheck.check_audit_references(audited, plan)
    plan["fortiadc_audit_rest_sha256"], encrypted = adc_scope.fingerprint(audited, plan)
    if binds_credentials(plan) and not adc_scope.target_matches(audited, plan, side="before", host=current_host(Role.ADMIN)):
        raise fortiadc_snmp.refusal("the FortiADC export disagrees on the SNMPv3 user")
    return audited, encrypted


def binds_credentials(plan) -> bool:
    """The plan of a FortiADC SNMPv3 user binds the tags of its vault values."""
    return bool(plan.get("fortiadc_snmp"))


def bind_credentials(step, access, plan, tag_key, undo_plan) -> None:
    step("snmp.bind_bundle", access, plan=plan, tag_key=tag_key, previous=undo_plan)


def needs_early_approval(on_fortiadc, ticket, saving, target, batch):
    return on_fortiadc and ticket is None and not (saving or target or batch)


def require_early_approval(applies, plan, ha_role, expected_plan) -> None:
    """FortiADC: HA role, then the approved hash, then the prechecks that read the member health (as the direct pool
    member commands); the hash binds nothing the prechecks add."""
    if applies and expected_plan is not None:
        host = current_host(Role.ADMIN)
        early = {**plan, "fortiadc_ha_role": ha_role} if ha_role == "primary" else plan
        if host.engine.plan_digest(early) != expected_plan:
            raise Rejected([host.execute.PLAN_CHANGED], reason_codes=["plan_changed"],
                           reason_details=[{"code": "plan_changed", "expected": expected_plan,
                                            "actual": host.engine.plan_digest(early)}])


def returns_api_checksum(plan) -> bool:
    return "api_return_checksum" in plan


def require_api_checksum(plan, original) -> None:
    """The API administrator still has the checksum verified after the original operation (its journal record)."""
    checksum = (original or {}).get("api_after_checksum")
    if checksum is None:
        raise Rejected(["the original API administrator operation has no verified post-write checksum"],
                       reason_codes=["undo_not_applicable"])
    if checksum != plan["api_checksum"]:
        raise Rejected(["the current API administrator checksum differs from the verified original result"],
                       reason_codes=["plan_changed"])


def proves_oneshot(on_fortios, plan) -> bool:
    """A FortiOS one-shot action may prove the enrollment by its own check."""
    return bool(on_fortios and plan.get("oneshot"))


def written_steps(plan, composite):
    """The steps of a FortiOS batch, which is written step by step, so the command limit applies to each step (the
    safeguard script limit to all); None for any other plan."""
    return list(plan["batch_steps"]) if composite and plan["platform"] == "fortios" else None


def mark_ha_role(plan, ha_role) -> None:
    if ha_role == "primary":
        plan["fortiadc_ha_role"] = ha_role
        plan["prechecks"].append("FortiADC primary with a synchronized secondary")


# --- the state an undo returns from -------------------------------------------------------------------------------

def is_batch_identity(expected) -> bool:
    return isinstance(expected, meta.BatchUndoIdentity)


def require_batch_identity(undo_plan, identity, text) -> None:
    batch.require_batch_identity(undo_plan, identity, text, host=current_host(Role.ADMIN))


def created_state(undo_plan, plan, expected, text):
    """The state to compare with: the created object of a tracked table is recognised by its journaled UUID first.

    Every prepared plan passes here before its approval is compared and before any write, so a change that FortiOS would
    not keep over a restart (fortios_cfg_save) is refused here. An undo never is."""
    if undo_plan is None:
        fortios_cfg_save.require(plan, text)
    else:
        fortios_cfg_save.observe(plan, text)
    if undo_plan and undo_plan["platform"] == "fortios" and normalize.tracks_registered_fortios_uuid(
            undo_plan, profiles=current_host(Role.ADMIN).profiles):
        uuid = fortios.object_uuid(expected.get("uuid"))
        if uuid is None:
            # an operation journaled without the UUID read back after its create (before the identity binding, or a
            # record edited by hand) cannot prove that the current object is the one it created
            raise Rejected(["the original operation has no verified object identity"],
                           reason_codes=["undo_identity_mismatch"])
        snapshot = fortios.load(text, plan["firmware"], vdom=plan.get("vdom"),
                                requests=current_host(Role.ADMIN).request)
        entry = (snapshot.entries(plan["table"]) or {}).get(plan["key"])
        if entry is None or fortios.object_uuid(entry.value("uuid")) != uuid:
            raise Rejected(["the object identity differs from the original creation"],
                           reason_codes=["undo_identity_mismatch"])
        return undo_plan["predicted"]["after"]
    return expected


def undo_view(undo_plan, plan, expected, observed, *, scoped):
    """The observed state without the fields that the original operation did not journal."""
    if undo_plan and plan["platform"] == "fortios" and plan["table"] == fortios.SWITCH_PORT:
        observed = current_host(Role.ADMIN).engine.check_view(undo_plan, observed)
    if (undo_plan and plan["platform"] == "fortios" and plan["table"] == fortios.POLICY_TABLE
            and undo_plan["op"] == "create" and expected is not None and "uuid" not in expected):
        # the identity of the created policy was checked against the journaled UUID before (created_state)
        observed = {name: value for name, value in observed.items() if name != "uuid"}
    if scoped and plan["table"] == fortios_scoped_actions.QUARANTINE and observed is not None:
        observed = {name: observed[name] for name in ("created", "expires", "cause")}
    return observed


# --- the audit before the change ----------------------------------------------------------------------------------

def audit_source(execution, access, platform, saving, text, audit_input):
    """The raw form of the FortiOS read that the plan was built from (planning and auditing use the two forms of the
    same read); None when the public text is audited."""
    if platform == "fortios" and not saving and text:
        return execution.audit_source(access, text, audit_input)
    return None


def batch_prediction(raw_text, plan, platform):
    """The raw prediction of a FortiOS batch applies its steps to the raw text, as build_batch did to the public one (no
    step writes a secret, rule 7); None when the role's prediction is audited."""
    if raw_text is not None and platform == "fortios":
        return undo.raw_batch_prediction(current_host(Role.ADMIN), raw_text, plan)
    return None


def unevaluated_audit(plan, *, unaudited_clear, scoped, adc_clear, clear_rule):
    """(rule, state, reason) of a clear without an audit of the rules, None when the rules are audited.

    unaudited_clear: a runtime action or session clear without an audit policy; clear_rule: the FortiADC entry of the
    role (AUDIT_CLEAR)."""
    if unaudited_clear:
        return ("fortios.runtime-action" if scoped else "fortios.session-clear", NOT_EVALUATED,
                "runtime-only, configuration verified by device checksum")
    if adc_clear:
        rule, state, why = clear_rule
        if plan["table"] in (adc_counters.TABLES | adc_ha.TABLES | adc_maintenance.TABLES):
            rule, why = "fortiadc.operational-action", "full configuration export compared by SHA-256 with ENC values masked"
        return rule, state, why
    return None


def transaction_audit(plan, text, policy, baseline, predicted_text, *, engine):
    """(audit before, new findings, coverage) of a schema transaction."""
    audit_before, _before_coverage = schema_runtime.audit_snapshot(plan, text, policy, None, baseline, engine=engine)
    predicted_findings, coverage = schema_runtime.after_audit(plan, audit_before, predicted_text, policy, engine=engine)
    return audit_before, predicted_findings, coverage


def restored_rule(on_fortios, undo_plan, plan):
    """The undo of a syslog enabled from its defaults returns exactly the approved state before it, which had no syslog
    target: that return may restore the finding the change removed. The rule of the finding, else None."""
    if (undo_plan and on_fortios and plan["table"] == fortios_tab_services.SYSLOG
            and plan["predicted"]["after"] == undo_plan["predicted"]["before"]
            and plan.get("rest_sha256") is not None and plan["rest_sha256"] == undo_plan.get("rest_sha256")):
        return "fortios.logging.no-syslog-target"
    return None


def restored_community_rule(undo_plan, plan):
    """The exact undo of a disabled SNMP community may restore only the finding that was present before the change (the
    role compares it with the journaled audit). The rule of the finding, else None."""
    if (undo_plan and plan["platform"] == "fortios" and plan["table"] == secret_object.COMMUNITY
            and plan["predicted"]["after"] == undo_plan["predicted"]["before"]
            and plan["rest_sha256"] == undo_plan["rest_sha256"]
            and plan.get("secret_digest") is not None and plan["secret_digest"] == undo_plan.get("secret_digest")):
        return "fortios.snmp.v1v2c-community"
    return None


def public_reasons(reasons, raw_text, access) -> list:
    """A message of the gate over the raw text names no value the boundary hides."""
    forbidden = getattr(access, "fortios_redaction_values", ())
    configuration = current_host(Role.ADMIN).configuration
    return [fortios_redact.scrub(reason, raw_text, forbidden=forbidden, configuration=configuration)
            for reason in reasons]


# --- the object before the change ---------------------------------------------------------------------------------

def observed_by_writer(on_fortios, plan) -> bool:
    """An API administrator is observed by the write account, any other object by the check account."""
    return on_fortios and plan["table"] == fortios_tab_admin.API_TABLE


def secret_observation(access, text, plan, *, writer, read, match):
    """Both accounts must independently agree with the snapshot before the first write."""
    query = access.query_status if writer else access.check_query_status
    observed, targeted = read(query, plan)
    check_community(match, text, targeted, plan)
    return observed


def check_community(match, text, targeted, plan) -> None:
    """A read of an SNMP community object must show the community of the snapshot (match: the role's comparison)."""
    if plan["table"] == secret_object.COMMUNITY:
        match(text, targeted, plan["key"])


def moves_policy(plan) -> bool:
    return "policy_order" in plan


# --- the gate -----------------------------------------------------------------------------------------------------

def transaction_kind(transaction):
    """The operation kind of a schema transaction in the classification of the gate, None for any other plan."""
    return admin_gate.SCHEMA if transaction else None


def runtime_kind(scoped):
    """The operation kind of a runtime action, None for any other plan."""
    return admin_gate.CLEAR if scoped else None


def transaction_support(plan, kind):
    """A schema transaction is calibrated by the operator for the build and has no firmware_support of its own: NetOps
    has not verified it (untested, tested_versions empty). None for any other kind."""
    if kind == admin_gate.SCHEMA:
        return {"status": tested.UNTESTED if plan.get("firmware") else tested.UNKNOWN,
                "device_version": plan.get("firmware"), "tested_versions": []}
    return None


def transaction_digest(plan) -> str:
    return schema_runtime.digest(plan)


def bind_model(platform, plan, operation) -> None:
    if platform == "fortios" and operation is not None and operation.identity.model is not None:
        # The same release and build can run on different appliances.
        plan["target_model"] = operation.identity.model


def refused_reply(device_name, exc, support) -> dict:
    return gate.refused_reply(device_name, exc, support)


def preview_reason(platform, table, composite):
    """The reason code of an apply without the approved preview; None when the family does not name it."""
    return gate.preview_reason(platform, table, composite)
