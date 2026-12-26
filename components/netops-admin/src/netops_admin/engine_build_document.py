"""Write the plan document: the prechecks, the firmware support and the plan digest."""

from __future__ import annotations

import hashlib

import netops_admin
from netops_admin import plugin_host
from netops_admin.engine_values import EXOS_AAA_REST
from netops_admin.errors import PRECONDITION_FAILED, Rejected
from netops_admin.slots import SECRET_CREATE
from netops_core.plan_state import PLAN_FORMAT


def write_document(p):
    """Write the plan document: the prechecks, the firmware support and the plan digest.

    The steps of one vendor are in its plugin or in its family_* file. Each is called for every platform and decides by
    itself; the order of the calls is the order of the refusals and of the fields."""
    from netops_admin import family_cisco_build_document as cisco, family_eos_build_document as eos
    from netops_admin import family_junos_build_document as junos
    extreme = plugin_host.family_layer("exos", "plan.build_document_extreme")
    fortinet = plugin_host.family_layer("fortios", "plan.build_document_fortinet")
    ruckus = plugin_host.ru_layer("plan.build_document_ruckus")
    state = plugin_host.family_layer("fortios", "plan.state_fortinet")
    scopes = plugin_host.family_layer("fortios", "plan.verify_fortinet")
    fortios = netops_admin.engine.fortios

    fortinet.check_commands(p)
    extreme.check_commands(p)
    own_prechecks = junos.prechecks(p) or cisco.prechecks(p) or extreme.prechecks(p)
    if not (own_prechecks or p.junos_link_change or p.cisco_routing_state or p.cisco_port_change or p.cisco_identity_change):
        undo_flag = p.undo and p.platform in (*eos.UNDO_PRECHECKS, *fortinet.UNDO_PRECHECKS, *ruckus.UNDO_PRECHECKS)
        p.reasons.extend(p.adapter.prechecks(p.snapshot, p.profile, p.op, p.key, p.after,
                                             **({"undo": True} if undo_flag else {}), **ruckus.precheck_options(p)))
        ruckus.check_impact(p)
    fortinet.prechecks(p, fortios=fortios, rest_scope=scopes._fortios_rest_scope)
    if p.reasons:
        raise Rejected(p.reasons, reason_codes=[PRECONDITION_FAILED])
    fortinet.check_plan(p, fortios=fortios, change_secrets=state._fortios_change_secrets,
                        target_secrets=state._fortios_target_secrets,
                        normalizer=netops_admin.engine._normalizer)
    document = {
        "format": PLAN_FORMAT,
        "safeguard_id": None,
        "admin_version": netops_admin.__version__,
        "platform": p.platform,
        "firmware": p.snapshot.firmware,
        "firmware_support": p.support,
        "table": p.profile.table,
        "op": p.op,
        "key": p.key,
        "device": p.device if p.device is not None else p.request.device,
        "request_id": p.request.request_id,
        "request_sha256": p.request.fingerprint(),
        "reason_characters": len(p.request.reason),
        "user_request_characters": len(p.request.user_request),
        "snapshot_sha256": None if p.admin_slots else hashlib.sha256(p.snapshot_raw).hexdigest(),
        "rest_sha256": _rest_digest(p, fortinet),
        "prechecks": p.checks,
        "commands": p.commands,
        "inverse": p.inverse,
        "predicted": {"before": p.before, "after": p.before if p.action else p.after},
        "ignored_attributes": sorted(p.profile.volatile),
        "inverse_identity_changes": list(p.profile.inverse_identity_changes.get(p.op, ())),
        "rollback_evidence": p.profile.rollback_evidence,
        "plan_sha256": None,
    }
    extreme.add_scope(p, document)
    fortinet.add_vdom(p, document)
    if p.action:
        document["oneshot"] = p.action_plan
    cisco.add_fields(p, document)
    ruckus.add_fields(p, document)
    fortinet.add_fields(p, document, fortios=fortios)
    eos.add_state_schema(p, document)
    extreme.add_state_schema(p, document)
    junos.add_state_schema(p, document)
    if getattr(p.request, "endpoint_impact", None) is not None:
        port_change = p.platform in p.IMPACT_PLATFORMS and (
            (p.profile.table in ("interface", "vlan-membership") and not junos.membership(p))
            or cisco.impact_table(p) or junos.impact_table(p) or eos.impact_table(p))
        cisco.check_snmp_impact(p)
        if (not (port_change or cisco.takes_impact(p) or junos.default_route(p) or ruckus.takes_impact(p)
                 or fortinet.takes_impact(p, fortios=fortios))
                and p.platform not in extreme.IMPACT_PLATFORMS):
            raise Rejected(["endpoint_impact is not supported for this platform, table or object"],
                           reason_codes=["action_unsupported"])
        document["endpoint_impact"] = p.key if fortinet.impact_names_key(p, fortios=fortios) else p.request.endpoint_impact
        note = (fortinet.impact_note(p, fortios=fortios) or junos.impact_note(p) or cisco.impact_note(p)
                or ruckus.impact_note(p))
        if note is not None:
            document["prechecks"].append(note)
        elif p.eos_bgp_state or p.exos_bgp_peer:
            document["prechecks"].append("Explicit impact accepted for the BGP neighbor %s and its routes" % p.key)
        elif p.eos_service_state or p.nxos_service or p.ios_service_state or p.phase2:
            document["prechecks"].append("Explicit service impact accepted for %s" % p.key)
        else:
            warning = ("the management service may be interrupted" if extreme.interrupts_management(p)
                       else "connected clients, phones and APs may lose traffic")
            document["prechecks"].append("Explicit endpoint impact accepted for %s: %s" % (p.key, warning))
    junos.finish_document(p, document)
    cisco.finish_document(p, document, decode_snapshot=netops_admin.engine.decode_snapshot)
    extreme.finish_document(p, document, aaa_rest=EXOS_AAA_REST)
    fortinet.finish_document(p, document, secret_plan_check=netops_admin.engine.secret_plan_check,
                             secret_references=netops_admin.engine._secret_references, secret_create=SECRET_CREATE,
                             validate_undo=netops_admin.engine._validate_fortios_undo)
    ruckus.finish_document(p, document)
    document["plan_sha256"] = netops_admin.engine.plan_digest(document)
    if p.ports is not None:
        document["ports"] = extreme.port_list(p)
    return document, p.selected


def _rest_digest(p, fortinet):
    """The digest of the configuration outside the changed object, in the scope of its vendor and table."""
    checks = plugin_host.family_layer("exos", "plan.verify_extreme")
    if p.vlan_change is not None:
        return checks._g43_rest(p.snapshot, p.key, p.before, p.after, "before")
    scope = fortinet.rest_options(p, rest_scope=plugin_host.family_layer("fortios", "plan.verify_fortinet")._fortios_rest_scope)
    if scope is None:
        scope = checks._lag_scope(p.profile, p.before, p.after, p.before)
    return p.snapshot.rest_digest(
        p.profile.table, p.key, **scope, **fortinet.batch_options(p),
        **checks._exos_edge(p.platform, p.profile.table, p.snapshot, p.key, p.before, p.after), **p.admin_rest)
