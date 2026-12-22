from __future__ import annotations

from functools import cache
import hashlib
import re
from typing import TYPE_CHECKING

import netops_admin
from netops_admin import plugin_host
from netops_admin import (
    cisco_bgp_profiles, cisco_capture_profiles, cisco_management_auth, cisco_port_auth, cisco_port_settings,
    cisco_routing, cisco_snmp_profile, cisco_snmp_vacm, cisco_tracking_profiles, endpoint_neighbors, eos_save,
    junos, junos_aaa, junos_clear, junos_g140, junos_maintenance,
)
from netops_admin import eos_clear, gate, nxos_clear
from netops_admin.slots import SECRET_CREATE, SECRET_REMOVE
from netops_admin.errors import SNAPSHOT_INCOMPLETE, Rejected, SnapshotRejected, StateUnreadable, redaction_changed, require_current_plan
from netops_core import api, firmware_warnings, plan_state, tested
from netops_core.config.policy import policy_digest as _digest
from netops_core.plan_state import (MAX_SNAPSHOT_BYTES, PLAN_FORMAT, SECURITY_MODES, _without_defaults,
                                    is_isolated_plan, tracks_policy_uuid)

if TYPE_CHECKING:
    from netops_admin.profiles import ProfileOperation


FORTINET = ("fortios", "fortiadc")


class _Planner:
    """Resolve the planning adapter after the Admin host (which itself imports engine) is available."""

    def __init__(self, platform):
        self.platform = platform

    def __getattr__(self, name):
        return getattr(plugin_host.capability("planning", self.platform), name)


fortios = _Planner("fortios")


@cache
def _adapters():
    from netops_admin import eos, ios, nxos, ruckus

    return plugin_host.Adapters(
        {"fortios": fortios, "eos": eos, "ios": ios, "iosxe": ios,
         "fortiadc": _Planner("fortiadc"), "nxos": nxos, "junos": junos, "ruckus": ruckus},
        exos=lambda: plugin_host.xt_layer("plan.exos"),
    )


# (platform, table): fields whose change has no live measurement (unmeasured_fields)
UNMEASURED_FIELDS = {
    ("eos", "interface"): frozenset({"poe"}),
    ("junos", "interface"): frozenset({"speed", "auto-negotiation"}),
}
# (platform, table): (name, key test) of the keys whose change has no live measurement (unmeasured_key): a Junos IPv6
# static route (its key holds ":")
UNMEASURED_KEYS = {
    ("junos", junos.ROUTE_TABLE): ("ipv6", lambda key: ":" in key),
}
# the Junos tables that accept endpoint_impact (a port in use: bounce, PoE, speed and MTU)
JUNOS_IMPACT_TABLES = ("interface", junos.POE_TABLE, junos.POE_CYCLE_TABLE, junos.BOUNCE_TABLE, *junos_g140.TABLES, *junos.routing.BGP_TABLES,
                       *junos.fltr.TABLES, *junos.srx.TABLES, *junos.dhcp.TABLES, *junos.ADMIN_PROFILES)
REFERENCE_TEXT_ATTRIBUTES = {"vlan-membership": ("untagged",)}


def fabric_engine_plan(device, request, enrolled, configs, writer, checker, *, original=None):
    """Build the guarded change from a domain renderer and its full predicted configuration."""
    fabric_engine_admin = plugin_host.xt_layer("plan.fabric_engine_admin")

    plan = fabric_engine_admin.admin_plan(device, request, enrolled, configs, writer, checker, original=original)
    if len(plan.commands) > 32:
        raise Rejected(["The Fabric Engine profile exceeds the command limit"], reason_codes=["plan_commands"])
    return plan


@plugin_host.converting()
def adapter_for(platform: str):
    return plan_state.adapter_for(platform, adapters=_adapters())


decode_snapshot = plugin_host.converting()(plan_state.decode_snapshot)
_find_entry = plugin_host.converting()(plan_state._find_entry)
_check_value_requirements = plugin_host.converting()(plan_state._check_value_requirements)
_check_create_values = plugin_host.converting()(plan_state._check_create_values)


def find_profile(platform, table, firmware):
    from netops_admin import profiles

    return profiles.find_profile(platform, table, firmware)


def firmware_support(profile, firmware, **options):
    from netops_admin import profiles

    return profiles.firmware_support(profile, firmware, **options)


def _normalizer(platform="fortios"):
    return plugin_host.capability("plan.normalize", platform)


def _preserve_configured_default(profile, name):
    return profile.platform == "junos" and profile.table == "vlan-membership" and name == "access-vlan"


def normalize(profile, attributes: dict):
    from netops_admin import ruckus

    if profile.platform in FORTINET:
        return _normalizer(profile.platform).normalize(profile, attributes)
    state, unsupported = {}, []
    for name, value in attributes.items():
        if name in profile.volatile:
            continue
        if name in profile.fixed:
            if value != profile.fixed[name]:
                unsupported.append("%s %s" % (name, value))
            continue
        attribute = profile.attributes.get(name)
        if attribute is None:
            if ((profile.platform, profile.table, name) == ("iosxe", cisco_snmp_vacm.GROUP,
                                                           cisco_snmp_vacm.GENERATED_NOTIFY)
                    or (profile.platform == "junos" and profile.table == "vlan" and name == "l3-interface")
                    or (profile.platform == "ruckus" and name in ruckus.SECURITY_FIELDS)):
                # Read-only state is compared without making it a writable profile attribute.
                state[name] = value
            else:
                unsupported.append(name)
            continue
        if attribute.default is not None and value == attribute.default and not _preserve_configured_default(profile, name):
            continue
        if attribute.type == "name-list":
            value = " ".join(sorted(value.split()))
        if attribute.type in ("mac-address", "mac-address-list"):
            value = value.lower()
        state[name] = value
    return state, unsupported


def full_state(profile, attributes: dict, *, opaque=False) -> dict:
    return plan_state.full_state(profile, attributes, normalize=normalize, opaque=opaque)


def check_view(plan, state):
    """The part of an object state that the check account can read; the comparison of the check account takes it from
    both the observed and the predicted state (EOS hides a phone VLAN outside trunk phone mode and 802.1X that
    is not enforced; every other platform reads the whole state)."""
    from netops_admin import eos, ios, nxos
    aaa = plugin_host.xt_layer("plan.exos_aaa")
    exos_g44 = plugin_host.xt_layer("plan.exos_g44")

    schema_runtime = plugin_host.exports("schema_runtime")
    if state is None or schema_runtime.is_plan(plan):
        return state
    if cisco_tracking_profiles.ios_vrrp(plan.get("platform"), plan.get("table")):
        return cisco_tracking_profiles.vrrp_effective_state(state)
    if plan.get("platform") == "eos":
        return eos.check_view(plan["table"], state)
    if plan.get("platform") == "junos":
        return junos.check_view(plan["table"], state)
    if plan.get("platform") == "nxos" and plan["table"] in nxos.LINK_TABLES:
        return nxos.link_check_view(plan["table"], state)
    if plan.get("platform") == "fortios" and (plan["table"] == fortios.SWITCH_BOUNCE or (
            plan["table"] == fortios.SWITCH_PORT and "state_schema" not in plan)):
        return {name: value for name, value in state.items() if name in fortios.SWITCH_BASE_FIELDS}
    if plan.get("platform") == "fortios" and plan["table"] == fortios.SWITCH_POE_CYCLE:
        return {name: value for name, value in state.items() if name in fortios.SWITCH_CYCLE_FIELDS}
    if (plan.get("platform"), plan["table"]) == ("exos", exos_g44.ELRP):
        return {"action": "L", **state}
    if plan.get("platform") == "exos" and plan["table"] in aaa.TABLES:
        return aaa.check_view(plan["table"], state)
    if plan.get("platform") in ios.PLATFORMS and plan["table"] in ios.POE_TABLES:
        # show power inline of the check account names the admin mode; the maximum it prints is the default
        # of the hardware unless it is set, so the maximum is verified in the running configuration only
        return {name: value for name, value in state.items() if name != "max-milliwatts"}
    return state


@plugin_host.converting()
def observed_state(plan, attributes):
    exos_g44 = plugin_host.xt_layer("plan.exos_g44")
    fortios_tables = netops_admin.engine.fortios_tables

    schema_runtime = plugin_host.exports("schema_runtime")
    if schema_runtime.is_plan(plan):
        return attributes
    if attributes is None:
        return None
    if (plan["platform"], plan["table"]) == ("exos", exos_g44.ELRP):
        return attributes  # The independent parser supplies the port list, interval and action.
    attributes = check_view(plan, attributes)
    profile = find_profile(plan["platform"], plan["table"], plan["firmware"])
    registered = fortios_tables.hooks(plan["table"]) if plan["platform"] == "fortios" else None
    if registered is not None:
        # an excluded attribute seen after the write is a mismatch, named only
        fortios_tables.observed_scope(registered, attributes)
        attributes = without_secret_attrs(profile, attributes)
    if "policy_move_sha256" in plan:
        return normalize(profile, {name: value for name, value in attributes.items() if name in profile.attributes})[0]
    if is_isolated_plan(profile, plan):
        return full_state(profile, attributes, opaque="policy_order" in plan)
    state, unknown = normalize(profile, attributes)
    if plan["platform"] == "fortios" and fortios.rename_plan(plan):
        # the rename keeps the identity of the address: both accounts compare its uuid
        state["uuid"] = fortios.object_uuid(attributes.get("uuid"))
    if tracks_policy_uuid(plan):
        value = attributes.get("uuid")
        if fortios.valid_policy_uuid(value):
            state["uuid"] = value.lower()
    if unknown:
        raise Rejected(["the check account sees configuration outside the profile: %s" % ", ".join(sorted(unknown))],
                       reason_codes=[registered.readback_code] if registered is not None and registered.readback_code
                       else None)
    return state


def tracks_registered_fortios_uuid(plan):
    if plan["platform"] != "fortios":
        return False
    return _normalizer().tracks_registered_fortios_uuid(plan, profiles=plugin_host.host().profiles)


@plugin_host.converting()
def observed_side(plan, snapshot_raw: bytes):
    return plan_state.observed_side(plan, snapshot_raw, engine=plugin_host.host().engine)


def _difference(name, wanted, actual) -> str:
    # Only public state reaches this comparison. FortiOS drops secret attributes from both
    # sides and FortiADC projects SNMP users to manager alone. Never forward unrelated fields.
    fortios_redact = plugin_host.exports("fortios_redact")

    return plan_state._difference(name, {name: wanted.get(name)}, {name: actual.get(name)}, mask=fortios_redact.SECRET)


def without_secret_attrs(profile, attributes):
    if profile.platform == "fortios":
        return _normalizer().without_secret_attrs(profile, attributes)
    return attributes


def _entry_state(snapshot, profile, entry):
    from netops_admin.profiles import LIST_TYPES

    if profile.platform in FORTINET:
        return _normalizer(profile.platform)._entry_state(snapshot, profile, entry)
    lists = [name for name, attribute in profile.attributes.items() if attribute.type in LIST_TYPES]
    attributes, unsupported = snapshot.entry_state(entry, lists)
    state, unknown = normalize(profile, attributes)
    return state, unsupported + unknown


def default_restorations(profile, changes, *, op, undo):
    if profile.platform != "fortios":
        return frozenset()
    return _normalizer().default_restorations(profile, changes, op=op, undo=undo)


def canonical_changes(profile, changes, defaults=frozenset(), *, undo=False):
    from netops_admin.request import canonical_value
    acl = plugin_host.xt_layer("plan.exos_acl")
    fortios_secrets = plugin_host.exports("fortios_secrets")

    if profile.platform in FORTINET:
        return _normalizer(profile.platform).canonical_changes(
            profile, changes, defaults, requests=plugin_host.host().request, undo=undo)
    canonical, reasons, reason_codes = {}, [], []
    for name, value in sorted(changes.items()):
        attribute = profile.attributes.get(name)
        if attribute is None:
            reasons.append("attribute %s is not in the profile" % name)
            continue
        if value is None:
            if attribute.unset or name in defaults:
                canonical[name] = None
            else:
                reasons.append("attribute %s cannot be removed" % name if attribute.default is None else
                               "attribute %s cannot be removed; set its default %s explicitly" % (name, attribute.default))
            continue
        if (profile.platform, profile.table, name) == ("exos", acl.POLICY, acl.CONTENT):
            canonical[name] = acl.content(value)
            continue
        if attribute.type == "secret-ref":
            # the request names a vault entry, never the secret (fortios_secrets)
            try:
                canonical[name] = fortios_secrets.reference(value, name)
            except Rejected as exc:
                reasons.extend(exc.reasons)
                reason_codes.extend(code for code in exc.reason_codes if code not in reason_codes)
            continue
        if (undo and (profile.platform, profile.table, name) == ("nxos", cisco_management_auth.VTY, "idle-timeout")
                and value == "0"):
            canonical[name] = value
            continue
        if (profile.platform, profile.table, name) == ("exos", "port-flood-limit", "qosprofile") and isinstance(value, str):
            # the switch lists its profiles as QP1-QP8 and saves them as qp1-qp8: either spelling names the profile,
            # compared in lower case; the command writes the upper-case name (exos_port_controls.render)
            value = value.lower()
        if (profile.platform, profile.table) == ("iosxe", cisco_snmp_vacm.VIEW) and name in cisco_snmp_vacm.MODES:
            canonical[name] = cisco_snmp_vacm.oid_list(value, undo=undo)
            continue
        try:
            canonical[name] = canonical_value(attribute, value, profile.platform)
        except Rejected as exc:
            reasons.extend(exc.reasons)
            continue
        if canonical[name] in profile.reserved_values.get(name, ()):
            reasons.append("attribute %s: value %s is reserved on this platform" % (name, canonical[name]))
    if reasons:
        raise Rejected(reasons, reason_codes=reason_codes or None)
    return canonical


def _referenced(profile, state) -> set:
    from netops_admin.request import list_items

    names = set()
    for name, value in (state or {}).items():
        attribute = profile.attributes.get(name)
        if attribute is not None and (attribute.type == "name-list"
                                      or name in REFERENCE_TEXT_ATTRIBUTES.get(profile.table, ())):
            names.update(list_items(attribute, str(value), profile.platform))
    return names


def _linked(snapshot, profile, key, before, after, guarded) -> set:
    membership = plugin_host.xt_layer("plan.membership")

    if profile.platform == "junos" and profile.table == "vlan" and before and after and before["name"] != after["name"]:
        return snapshot.rename_ports(before["name"], guarded)
    if profile.platform != "exos" or profile.table not in ("ports", "vlan", "vrrp"):
        return set()
    _vlans, members, _descriptions = membership.model(snapshot)
    if profile.table == "ports":
        modes = members.get(key, {})
        return set(modes.get("tagged", ())) | set(modes.get("untagged", ()))
    # a VRRP instance changes its VLAN, so the member ports of the VLAN are its links
    folded = (key.split(":", 1)[0] if profile.table == "vrrp" else key).casefold()
    return {port for port, modes in members.items()
            if any(name.casefold() == folded for names in modes.values() for name in names)}


def _protected_references(snapshot, profile, protected, key, before, after) -> list:
    if profile.platform in FORTINET:
        return _normalizer(profile.platform)._protected_references(
            snapshot, profile, protected, key, before, after, requests=plugin_host.host().request)
    guarded = {name.casefold() for names in (protected or {}).values() for name in names}
    if not guarded and (profile.platform, profile.table) != ("junos", "vlan"):
        return []
    try:
        names = _referenced(profile, before) | _referenced(profile, after) | _linked(
            snapshot, profile, key, before, after, guarded)
    except Rejected as exc:
        raise Rejected(["the references of the object to protected names cannot be evaluated: %s"
                        % "; ".join(exc.reasons)]) from None
    return sorted(name for name in names if name.casefold() in guarded)


# the save mode of an ExtremeXOS change, bound when the plan has it (execute.EXOS_SAVE_MODE)
EXOS_SAVE_MODE = "exos_save_mode"
EXOS_SAVE_MODES = ("startup-config", "running-configuration-only")

# the scope of the rest digest of a FortiSwitch one-shot action (fortios.ONESHOT_REST_SCOPE, since 1.0.20), bound in
# plan_sha256; a plan without it (1.0.19 and earlier) hashes the whole configuration outside the port
REST_SCOPE = "rest_scope"


# For firmware outside the tested versions, the digest binds the firmware_support status (without a message).
# Plans for tested firmware retain the digest format used in 1.0.10 and 1.0.11.
def plan_digest(plan, *, legacy_adc_tls=False) -> str:
    """Bind the plan to the device alias, platform and firmware as well as the change and predicted states."""
    from netops_admin import (
        cisco_accounts, cisco_edge_gateway, cisco_identity, eos, eos_maintenance, eos_snmp_user, ios, nxos,
    )
    from netops_admin.profiles import CISCO_EXEC_ACTIONS
    acl = plugin_host.xt_layer("plan.exos_acl")
    exos = _adapters()["exos"]
    exos_g44 = plugin_host.xt_layer("plan.exos_g44")
    exos_g46 = plugin_host.xt_layer("plan.exos_g46")

    if plan["platform"] in FORTINET:
        return plugin_host.plugin_call("digest.plan_digest", plan["platform"],
                                       dict(plan=plan, legacy_adc_tls=legacy_adc_tls))
    if "batch_steps" in plan:
        return _digest({
            "device": plan["device"], "platform": plan["platform"], "firmware": plan["firmware"],
            "request": plan["request_sha256"],
            **({"snapshots": plan["batch_snapshots"]} if "batch_snapshots" in plan else {}),
            **({"snapshot_input": plan["snapshot_input"], "secret_digest": plan.get("secret_digest")}
               if "snapshot_input" in plan else {}),
            "steps": [(step["table"], step["op"], step["key"], step["plan_sha256"], step["rest_sha256"])
                      for step in plan["batch_steps"]],
            # Effective security modes and the gate basis, when present in the stored plan.
            **({SECURITY_MODES: plan[SECURITY_MODES]} if SECURITY_MODES in plan else {}),
        })
    bound = {"device": plan["device"], "platform": plan["platform"], "firmware": plan["firmware"],
             "commands": plan["commands"], "inverse": plan["inverse"],
             "before": plan["predicted"]["before"], "after": plan["predicted"]["after"]}
    if plan["platform"] == "junos" and plan["table"] in junos_g140.TABLES:
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
        for metadata in ("junos_lag_capacity", "junos_rstp_root"):
            if metadata in plan:
                bound[metadata] = plan[metadata]
    if plan["platform"] == "junos" and plan["table"] in (*junos.ADMIN_PROFILES, junos.srx.VPN):
        bound.update(table=plan["table"], op=plan["op"], key=plan["key"], rest_sha256=plan["rest_sha256"],
                     request_sha256=plan["request_sha256"])
    if junos_aaa.STATE in plan:
        bound[junos_aaa.STATE] = plan[junos_aaa.STATE]["tag"]
    if junos_aaa.AUTHORIZATION in plan:
        bound[junos_aaa.AUTHORIZATION] = plan[junos_aaa.AUTHORIZATION]
    if "member_digests" in plan:
        bound["member_digests"] = plan["member_digests"]
        bound["member_rest_before"] = plan["rest_sha256"]
    if cisco_edge_gateway.NAT_VFR_FIELD in plan:
        bound[cisco_edge_gateway.NAT_VFR_FIELD] = plan[cisco_edge_gateway.NAT_VFR_FIELD]
    if plan.get("ruckus_rest_bound"):
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
    if "ruckus_community_tag" in plan:
        # the HMAC tag of the SNMPv2 communities (redacted in the snapshot) binds them to the approved preview
        bound["ruckus_community_tag"] = plan["ruckus_community_tag"]
    if plan.get("ios_batch_step"):
        bound.update(table=plan["table"], key=plan["key"], ios_batch_step=True, rest_sha256=plan["rest_sha256"])
    if (cisco_routing.registered(plan["platform"], plan["table"])
            or (plan["platform"] in ios.PLATFORMS and plan["table"] in ios.ios_services.TABLES)
            or (plan["platform"] == "iosxe" and plan["table"] in ios.ios_acl.TABLES)
            or (plan["platform"] == "exos" and plan["table"] in (
                *exos_g44.TABLES, *exos.DHCP_TABLES, *exos.SCOPED_TABLES, *exos_g46.TABLES, *acl.TABLES))
            or (plan["platform"] == "nxos" and plan["table"] in (*nxos.LINK_TABLES, *nxos.ACL_TABLES,
                                                               *nxos.SERVICE_TABLES))
            or (plan["platform"] == "eos" and plan["table"] in eos.eos_l2.TABLES | eos.eos_services.TABLES
                | eos.E21_TABLES | {eos.eos_bgp.TABLE})):
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
    if plan["platform"] in cisco_port_settings.PLATFORMS and plan["table"] in cisco_port_settings.TABLES:
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
        if "cisco_link_was_up" in plan:
            bound["cisco_link_was_up"] = plan["cisco_link_was_up"]
    if cisco_identity.supports(plan["platform"], plan["table"]):
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
    if cisco_snmp_vacm.OPERATIONAL_NOTIFY in plan:
        bound[cisco_snmp_vacm.OPERATIONAL_NOTIFY] = plan[cisco_snmp_vacm.OPERATIONAL_NOTIFY]
    if cisco_accounts.FIELD in plan:
        bound[cisco_accounts.FIELD] = plan[cisco_accounts.FIELD]
        if plan["platform"] == "eos":
            bound.update(request_sha256=plan["request_sha256"], endpoint_impact=plan.get("endpoint_impact"))
    if plan["platform"] == "eos" and plan["table"] in eos_maintenance.TABLES | {eos_snmp_user.TABLE}:
        bound.update(table=plan["table"], op=plan["op"], key=plan["key"], request_sha256=plan["request_sha256"],
                     snapshot_sha256=plan["snapshot_sha256"], endpoint_impact=plan.get("endpoint_impact"))
        if eos_snmp_user.VAULT in plan:
            bound.update(rest_sha256=plan["rest_sha256"], eos_snmp_vault=plan[eos_snmp_user.VAULT])
    if plan["op"] in ("clear", "save", "failover", "reboot", "execute"):
        bound.update(table=plan["table"], op=plan["op"], snapshot_sha256=plan["snapshot_sha256"])
        if plan["op"] == "reboot":
            bound.update(key=plan["key"], request_sha256=plan["request_sha256"])
            for name in (junos_maintenance.WINDOW, "host_key_fingerprint"):
                if name in plan:
                    bound[name] = plan[name]
        elif plan["table"] == cisco_bgp_profiles.REFRESH and plan["platform"] in cisco_routing.PLATFORMS:
            for side in ("before", "after"):
                bound[side] = {key: value for key, value in bound[side].items() if key != "refresh-sent"}
            bound.update(key=plan["key"], request_sha256=plan["request_sha256"])
        elif plan["table"] == cisco_capture_profiles.EPC and plan["platform"] == "iosxe":
            bound.update(key=plan["key"], request_sha256=plan["request_sha256"])
        elif plan["table"] == "port-counters" and plan["platform"] != "junos":
            # Active counters can advance between preview and apply. The target, link state and configuration bind.
            volatile = ("counters", "last_clearing") if plan["platform"] in ios.PLATFORMS else ("counters",)
            bound["before"] = {key: value for key, value in bound["before"].items() if key not in volatile}
        elif plan["op"] == "clear" and plan["platform"] in ios.PLATFORMS:
            # Bind the selected identities. Use a fresh view of unrelated rows for the after-write comparison.
            for side in ("before", "after"):
                bound[side] = {"entries": [ios.clear_entry_identity(row) for row in bound[side].get("entries", ())]}
        if (plan["op"] == "clear" and plan["platform"] in ("nxos", "eos")
                and not (plan["platform"] == "nxos" and plan["table"] == cisco_bgp_profiles.REFRESH)):
            stabilize = nxos_clear.stable if plan["platform"] == "nxos" else eos_clear.stable
            bound["before"], bound["after"] = stabilize(bound["before"]), stabilize(bound["after"])
        elif plan["platform"] == "junos":
            # counters, time stamps, TTE and message counters change by themselves; the object binds
            bound["before"] = junos_clear.stable(plan["table"], bound["before"])
            bound["after"] = junos_clear.stable(plan["table"], bound["after"])
    if plan["op"] == "save":
        bound["request_sha256"] = plan["request_sha256"]
        if plan["platform"] == "exos":
            bound.update(key=plan["key"], rest_sha256=plan["rest_sha256"])
    if plan["op"] in CISCO_EXEC_ACTIONS:
        bound.update(table=plan["table"], op=plan["op"], key=plan["key"], snapshot_sha256=plan["snapshot_sha256"],
                     request_sha256=plan["request_sha256"])
    if "cycle_state" in plan:
        bound["cycle_state"] = plan["cycle_state"]
    if "exos_secret" in plan:
        # the vault references, the tags of their values and of the encrypted device values (exos_secrets)
        bound["exos_secret"] = plan["exos_secret"]
    if EXOS_AAA_REST in plan:
        bound[EXOS_AAA_REST] = plan[EXOS_AAA_REST]
    if "oneshot" in plan:
        bound.update(oneshot=plan["oneshot"], table=plan["table"], key=plan["key"], op=plan["op"])
    if "acl_attachment_links" in plan:
        bound["acl_attachment_links"] = plan["acl_attachment_links"]
    if "exos_acl_file_sha256" in plan:
        bound["exos_acl_file_sha256"] = plan["exos_acl_file_sha256"]
    if "link_before" in plan:
        bound["link_before"] = plan["link_before"]
    if "lag_members" in plan:
        bound["lag_members"] = plan["lag_members"]
    if "state_schema" in plan:
        bound["state_schema"] = plan["state_schema"]
    if "endpoint_impact" in plan:
        bound["endpoint_impact"] = plan["endpoint_impact"]
    if "port_impact" in plan:
        bound["port_impact"] = plan["port_impact"]
    if "cycle_action" in plan:
        bound["cycle_action"] = plan["cycle_action"]
    if EXOS_SAVE_MODE in plan:
        # whether the confirmed ExtremeXOS change is saved or stays in the running configuration (execute._persist)
        bound[EXOS_SAVE_MODE] = plan[EXOS_SAVE_MODE]
    if "secret_operation" in plan:
        # the kind, the vault references and the tags of their values (a vault entry changed between
        # the preview and the apply changes the plan_sha256), the identity of a removal and its attempt (request_id)
        bound.update(table=plan["table"], key=plan["key"], op=plan["op"], rest_sha256=plan["rest_sha256"],
                     secret_operation=plan["secret_operation"])
        for name in ("secret_refs", "secret_tags", "secret_identity", "undo_of"):
            if name in plan:
                bound[name] = plan[name]
        if plan["secret_operation"] == SECRET_REMOVE:
            bound["request_id"] = plan["request_id"]
            if plan["table"] == cisco_snmp_profile.USER:
                bound["snapshot_sha256"] = plan["snapshot_sha256"]
    if "snapshot_input" in plan:
        bound["snapshot_input"] = plan["snapshot_input"]
        # The Ruckus listing has no secret tags. Other marked plans bind even a missing digest as None.
        if plan["platform"] != "ruckus":
            bound["secret_digest"] = plan.get("secret_digest")
    status = (plan.get("firmware_support") or {}).get("status", tested.TESTED)
    if status != tested.TESTED:
        bound["firmware_support"] = status
    if SECURITY_MODES in plan:
        # A change in the effective modes between preview and apply changes the digest.
        bound[SECURITY_MODES] = plan[SECURITY_MODES]
    return _digest(bound)


def _ruckus_wlan_without_security(plan) -> bool:
    from netops_admin import ruckus

    return plan["table"] == ruckus.TABLE and all(
        ruckus.SECURITY_FIELDS.keys().isdisjoint(side or {}) for side in plan["predicted"].values()
    )


def matches_legacy_ruckus_approval(plan, snapshot_text, expected) -> bool:
    """Recognize a v1 preview hash so it can be refused with the re-preview reason."""
    from netops_admin import ruckus

    if plan.get("platform") != "ruckus" or expected is None or expected == plan["plan_sha256"]:
        return False
    snapshot = ruckus.load(snapshot_text, plan["firmware"])
    # a v1 preview (before redacted-v2) never bound the admin_gate decision (security_modes, since 1.0.19)
    legacy = {key: value for key, value in plan.items() if key not in ("snapshot_input", SECURITY_MODES)}
    legacy["rest_sha256"] = snapshot.rest_digest(plan["table"], plan["key"], legacy=True)
    return expected == plan_digest(legacy)


def _fortios_plan_input(raw, vdom):
    fortios_redact = plugin_host.exports("fortios_redact")

    redaction = plugin_host.capability("plan.redaction", "fortios")
    # Reads from the execution shim already carry live tags. Preserve them across
    # the transition to the plugin's PublicBytes type without redacting twice.
    if isinstance(raw, fortios_redact.PublicBytes) and not isinstance(raw, redaction.PublicBytes):
        converted = redaction.PublicBytes(raw)
        converted.__dict__.update(vars(raw))
        raw = converted
    return _normalizer()._fortios_plan_input(raw, vdom, configuration=plugin_host.host().configuration)


def unmeasured_fields(platform, table) -> frozenset:
    """The fields of a profile table with a firmware support of their own: a change of one of them was not measured
    live (untested with no tested versions), whatever the measured table (the doctor reports them one by one)."""
    fields = _normalizer().UNMEASURED_FIELDS if platform == "fortios" else UNMEASURED_FIELDS
    return plan_state.unmeasured_fields(platform, table, fields=fields)


def unmeasured_key(platform, table, key) -> bool:
    """A change of this key has a firmware support of its own (UNMEASURED_KEYS; the doctor reports it apart)."""
    return plan_state.unmeasured_key(platform, table, key, keys=UNMEASURED_KEYS)


def build_plan(platform: str, snapshot_raw: bytes, request, *args, **kwargs) -> dict:
    plan, _ = build_plan_with_operation(platform, snapshot_raw, request, *args, **kwargs)
    return plan


@plugin_host.converting()
def build_plan_with_operation(platform: str, snapshot_raw: bytes, request, firmware: str | None = None,
               protected: dict | None = None, enrollment_probe=False, ports=None, undo=False,
               device: str | None = None, undo_plan=None, batch_step=False, manual_policy_uuid=False,
               batch_volatile=(), trusthost_key=None, live_fortiadc_snmp=False, vdom=None, snmp_notify=None,
               exos_sysname=None, exos_model=None, defer_fortios_tagged_check=False) -> tuple[dict, ProfileOperation | None]:
    from netops_admin import (
        cisco_accounts, cisco_edge_gateway, cisco_identity, eos, eos_maintenance, eos_snmp_user, ios, nxos,
        ruckus, oneshot,
    )
    from netops_admin.profiles import profile_operation, CISCO_EXEC_ACTIONS, LIST_TYPES
    from netops_admin.request import ProfileBatch, list_items
    aaa = plugin_host.xt_layer("plan.exos_aaa")
    acl = plugin_host.xt_layer("plan.exos_acl")
    exos = _adapters()["exos"]
    exos_g44 = plugin_host.xt_layer("plan.exos_g44")
    exos_g46 = plugin_host.xt_layer("plan.exos_g46")
    exos_services = plugin_host.xt_layer("plan.exos_services")
    membership = plugin_host.xt_layer("plan.membership")
    fortios_redact = plugin_host.exports("fortios_redact")
    fortios_tab_admin = plugin_host.exports("fortios_tab_admin")
    fortios_tab_wifi = plugin_host.exports("fortios_tab_wifi")
    fortios_tables = netops_admin.engine.fortios_tables
    fortios_write_scope = plugin_host.exports("fortios_write_scope")
    PORT_TABLES = _port_tables()
    IMPACT_PLATFORMS = _impact_platforms()

    Transaction = plugin_host.exports("schema_request").Transaction
    if isinstance(request, Transaction):
        raise Rejected(["schema transaction planning requires schema-plan with a pinned library and calibration"])
    if vdom is not None:
        if platform != "fortios":
            raise plugin_host.to_role(fortios_write_scope.refuse("VDOM profiles require FortiOS"))
        fortios_write_scope.require_request(vdom, request)
    if isinstance(request, ProfileBatch):
        plan, _ = build_batch(platform, snapshot_raw, request, firmware, protected, device=device)
        return plan, None
    if not isinstance(request.key, str):
        raise Rejected(["key must be a string"])
    if request.op in ("clear", "save", "failover", "reboot", "execute", *CISCO_EXEC_ACTIONS):
        raise Rejected([f"{request.op} needs a live preview of the operational state"])
    if platform == "fortios":
        # a FortiOS plan is built over the public text only (a live read is redacted already; a file
        # of the CLI or a simulated device is redacted here, without a key)
        snapshot_raw = _fortios_plan_input(snapshot_raw, vdom)
    adapter = adapter_for(platform)
    snapshot = (fortios.load(decode_snapshot(snapshot_raw), firmware, vdom=vdom) if vdom is not None
                else adapter.load(decode_snapshot(snapshot_raw), firmware))
    if vdom is not None and fortios.webhook_firmware(snapshot.firmware):
        raise Rejected(["the FortiOS REST safeguard has no verified VDOM inverse"],
                       reason_codes=["safeguard_no_rest_inverse"])
    if platform in ios.PLATFORMS:
        snapshot.platform = platform
    if ports is not None:
        if platform != "exos":
            raise Rejected(["a port list applies only to Extreme Switch Engine (EXOS)"])
        snapshot.inventory = frozenset(ports)
    if platform == "exos":
        # System Type of show switch read by this operation (a platform without MLAG, exos_g44.without_mlag; the
        # create option of a virtual router, exos_vlan_vr.vr_type)
        snapshot.model = exos_model
        if request.table == exos.exos_vlan_vr.VR:
            snapshot.vr_type = exos.exos_vlan_vr.vr_type(exos_model)
    # the System Type of show switch that this operation read (the identity read of every live preview and apply):
    # it selects the builds of universal hardware (5320, 4220) with live Admin evidence; the plan names no model
    model = (exos_model or firmware_warnings.observed_model(device)) if platform == "exos" else getattr(snapshot, "model", None)
    selected = profile_operation(platform, request.table, snapshot.firmware, request.op, model=model)
    if platform == "fortios" and undo_plan and "target_model" in undo_plan:
        if undo_plan["target_model"] != selected.identity.model:
            raise Rejected(["the FortiGate model differs from the original change"], reason_codes=["plan_changed"])
    profile = selected.profile
    junos_target = platform == "junos" and profile.table in junos_aaa.TARGETS
    if batch_step and platform == "junos" and profile.table in junos_aaa.TABLES:
        raise Rejected(["Junos AAA changes require an individual operation"], reason_codes=["action_unsupported"])
    adc_snmp = platform == "fortiadc" and profile.table == adapter.fortiadc_snmp.TABLE
    if adc_snmp and (not live_fortiadc_snmp or batch_step):
        raise Rejected(["FortiADC SNMPv3 lifecycle requires a live individual preview"],
                       reason_codes=["secret_readback_unverified"])
    if platform in cisco_port_settings.PLATFORMS and request.table == cisco_snmp_profile.USER:
        cisco_snmp_profile.reject_user_update(platform, request)
        raise Rejected(["a Cisco SNMPv3 user requires a live user inventory and vault slots"],
                       reason_codes=["secret_readback_unverified"])
    if platform == "eos" and request.table in eos_maintenance.TABLES | {eos_snmp_user.TABLE}:
        raise Rejected(["EOS maintenance needs live reads and an individual operation"],
                       reason_codes=["action_unsupported"])
    if cisco_accounts.supports(platform, request.table):
        raise Rejected(["a Cisco identity change requires live management login checks"],
                       reason_codes=["action_unsupported"])
    if platform == "fortios":
        # the requested changes are checked before the profile
        # validates or renders anything
        _fortios_rule_7(profile, snapshot, request)
    action = oneshot.kind(profile, platform)
    action_changes = oneshot.action_adapter(platform).ACTION_CHANGES[action] if action else None
    if action and (undo or batch_step or request.op != "update" or request.changes != action_changes):
        raise Rejected(["invalid request for a one-shot port action"], reason_codes=["action_unsupported"])
    # a FortiOS table of the registry (fortios_tables) - its hooks replace table if-branches
    registered = fortios_tables.hooks(profile.table) if platform == "fortios" else None
    if registered is not None:
        fortios_tables.check_profile(profile)
    secret_table = registered is not None and bool(registered.secret_attrs)
    if secret_table:
        # A secret is written only on create; its object is removed only by the undo of that
        # create (secret-remove, secret_object), never by a delete request
        if request.op == "delete" and not undo:
            raise Rejected(["%s %s holds a secret and is removed only by the undo of the operation that "
                            "created it"
                            % (profile.table, request.key)], reason_codes=["secret_object_delete_refused"])
        rotated = sorted(name for name in _secret_references(profile) if name in (request.changes or {}))
        if request.op == "update" and rotated:
            raise Rejected(["%s %s: a secret is written only on create; %s cannot change"
                            % (profile.table, request.key, ", ".join(rotated))],
                           reason_codes=["secret_change_unsupported"])
    if platform == "fortios" and not action:
        refusal = fortios.webhook_refusal(profile, snapshot.firmware, request.op)
        if refusal is not None:
            raise Rejected([refusal], reason_codes=[fortios.NO_REST_INVERSE])
    unmeasured_change = (bool(unmeasured_fields(platform, profile.table) & (request.changes or {}).keys())
                         or unmeasured_key(platform, profile.table, request.key))
    # an IPsec update counts as tested only on the builds of its own live Admin evidence
    # (live_admin_builds.operation_versions)
    ipsec_update = (platform == "fortios" and request.op == "update"
                    and profile.table in fortios.IPSEC_UPDATE_TABLES)
    support = selected.support(unmeasured_operation=ipsec_update, unmeasured_change=unmeasured_change)
    key, op = request.key, request.op
    policy = platform == "fortios" and profile.table == fortios.POLICY_TABLE
    if key.casefold().startswith("netops-enroll-") and not enrollment_probe:
        raise Rejected(["the enrollment object namespace is reserved"])
    nxos_state = platform == "nxos" and profile.table in nxos.STATE_TABLES + nxos.L2_STATE_TABLES
    nxos_link = platform == "nxos" and profile.table in nxos.LINK_TABLES
    nxos_service = platform == "nxos" and profile.table in nxos.SERVICE_TABLES
    eos_state = platform == "eos" and profile.table in eos.eos_l3.TABLES
    eos_acl_state = platform == "eos" and profile.table in eos.eos_acl.TABLES
    eos_l2_state = platform == "eos" and profile.table in eos.eos_l2.TABLES
    ios_acl_state = platform in ios.PLATFORMS and profile.table in ios.ios_acl.TABLES
    eos_routing_state = platform == "eos" and profile.table in eos.eos_routing.TABLES
    eos_bgp_state = platform == "eos" and profile.table == eos.eos_bgp.TABLE
    eos_dhcp_state = platform == "eos" and profile.table in eos.eos_dhcp.TABLES
    eos_service_state = platform == "eos" and profile.table in eos.eos_services.TABLES
    eos_e21_state = platform == "eos" and profile.table in eos.E21_TABLES
    cisco_routing_state = cisco_routing.registered(platform, profile.table)
    ios_service_state = platform in ios.PLATFORMS and profile.table in ios.ios_services.TABLES
    junos_link_change = platform == "junos" and profile.table in junos_g140.TABLES
    exos_routing = platform == "exos" and profile.table in exos_g46.TABLES
    exos_bgp_peer = exos_routing and profile.table == exos_g46.PEER
    exos_acl_binding = platform == "exos" and profile.table == acl.BINDING
    exos_service = platform == "exos" and profile.table in exos.SCOPED_TABLES
    cisco_port_change = platform in cisco_port_settings.PLATFORMS and profile.table in cisco_port_settings.TABLES
    cisco_identity_change = cisco_identity.supports(platform, profile.table)
    if batch_step and (cisco_identity_change or cisco_port_change and profile.table == cisco_port_auth.TABLE):
        raise Rejected(["Cisco authentication and SNMP profiles require an individual operation"],
                       reason_codes=["action_unsupported"])
    scoped_state = (cisco_identity_change or cisco_port_change or nxos_state or nxos_link or nxos_service
                    or eos_state or eos_acl_state or eos_l2_state or eos_routing_state
                    or eos_bgp_state or eos_dhcp_state or eos_service_state or eos_e21_state or junos_link_change or exos_service or exos_routing
                    or ios_acl_state or ios_service_state or cisco_routing_state)
    lag_capacity = rstp_root = None
    checks = []
    if op not in profile.ops and not (undo and op in profile.undo_ops):
        raise Rejected(["operation %s is not enabled in the profile" % op])
    if not profile.key_pattern.fullmatch(key):
        if platform == "fortiadc":
            raise Rejected(["key %r does not match %s" % (key, profile.key_pattern.pattern)])
        raise Rejected(["key does not match %s" % profile.key_pattern.pattern])
    if (platform, profile.table) == ("exos", exos_g44.STP_BINDING):
        exos_g44.binding_scope(snapshot, key)
    requested_changes = request.changes
    if platform == "fortiadc" and profile.table == adapter.management.INTERFACE:
        if isinstance(requested_changes.get("allowaccess"), str):
            requested_changes = {**requested_changes, "allowaccess":
                                 adapter.management.canonical_access(requested_changes["allowaccess"])}
    admin_slots = platform == "fortios" and profile.table == fortios_tab_admin.TABLE
    admin_rest = {"tag_key": trusthost_key} if admin_slots else {}
    if admin_slots:
        if trusthost_key is None:
            raise plugin_host.to_role(fortios_tab_admin.refuse("trusthost planning needs a live administrator inventory and session proof"))
        if not undo:
            requested_changes = fortios_tab_admin.slot_changes(requested_changes)
    if platform == "fortios" and profile.table in fortios.NESTED:
        # "<interface>@<mac>" and "<zone>@<hostname>" name the object the way the operator knows it
        key, requested_changes = fortios.resolve_nested_key(snapshot, profile.table, key, op, request.changes)
    guarded = {name.casefold() for name in profile.protected_keys}
    guarded |= {name.casefold() for name in (protected or {}).get(profile.table, ())}
    if adc_snmp:
        guarded |= {name.casefold() for name in (protected or {}).get(adapter.fortiadc_snmp.SECTION, ())}
    if platform == "junos" and profile.table in ("interface", "vlan-membership"):
        protected_interfaces = {name.casefold() for name in (protected or {}).get("interface", ())}
        if {key.casefold(), key.casefold() + ".0"} & protected_interfaces:
            raise Rejected(["interface %r is protected" % key], reason_codes=["port_protected"])
    nxos_target = nxos.interface_target(profile.table, key) if platform == "nxos" else None
    if nxos_target and nxos.interface_protected(protected, nxos_target):
        raise Rejected(["interface %r is protected" % nxos_target], reason_codes=["port_protected"])
    eos_target = eos.interface_target(profile.table, key) if platform == "eos" else None
    if eos_target and eos.interface_protected(protected, eos_target):
        raise Rejected(["interface %r is protected" % eos_target], reason_codes=["port_protected"])
    nxos_physical = nxos_state and profile.table == nxos.L3_TABLE and nxos.ETHERNET.fullmatch(key)
    if nxos_physical or (platform == "nxos" and profile.table in (nxos.MEMBERSHIP_TABLE, nxos.BOUNCE_TABLE)):
        guarded |= {name.casefold() for name in (protected or {}).get("interface", ())}
    if profile.table == "inline-power" or (platform == "exos" and profile.table in (exos.BOUNCE_TABLE, exos.POE_CYCLE_TABLE)):
        guarded |= {name.casefold() for name in (protected or {}).get("ports", ())}
    if platform == "exos" and profile.table == exos.POE_CYCLE_TABLE:
        guarded |= {name.casefold() for name in (protected or {}).get("inline-power", ())}
    eos_action = ((platform == "eos" and profile.table in (eos.BOUNCE_TABLE, eos.POE_TABLE))
                  or (platform == "junos" and profile.table in (junos.POE_TABLE, *junos.CYCLE_TABLES)))
    if eos_action:
        # 1.0.12 eos port maintenance/junos port maintenance: a protected interface is protected for its bounce and PoE cycle (and Junos PoE) too
        guarded |= {name.casefold() for name in (protected or {}).get("interface", ())}
    ios_port_action = platform in ios.PLATFORMS and profile.table in ios.PORT_ACTION_TABLES
    if ios_port_action:
        # a protected interface is protected for its bounce and its PoE changes too
        guarded |= {name.casefold() for name in (protected or {}).get("interface", ())}
    if action and oneshot.port_protected(platform, key, [
            *profile.protected_keys,
            *(name for table in dict.fromkeys((profile.table, "interface", "ports", "inline-power"))
              for name in (protected or {}).get(table, ()))]):
        # One port, any spelling: abbreviation, letter case or a protected logical unit of the port.
        raise Rejected(["port %r is protected" % key], reason_codes=["port_protected"])
    if key.casefold() in guarded:
        raise Rejected(["object %r is protected" % key],
                       reason_codes=["port_protected"] if
                       (profile.table in (*PORT_TABLES, exos_g44.STP_BINDING)
                        or nxos_physical or nxos_link or eos_action or eos_l2_state or ios_port_action
                        or (ios_acl_state and profile.table == ios.ios_acl.BINDING))
                       else ["ios_acl_in_use"] if ios_acl_state else None)
    if platform == "exos" and profile.table == "vlan" and op == "create":
        exos.validate_vlan_name(key)
    if exos_routing:
        exos_g46.require_module(snapshot, profile.table, key)
    checks.append("key is valid and not protected")
    snmp_group = (platform, profile.table) == ("iosxe", cisco_snmp_vacm.GROUP)
    if cisco_snmp_vacm.manages(platform, profile.table) and not undo:
        cisco_snmp_vacm.check_name(profile.table, key, snapshot.lines)
    if cisco_routing_state:
        entries = cisco_routing.entries(platform, snapshot, profile.table, key, adapter.Entry)
    elif cisco_port_change:
        entries = cisco_port_settings.entries(platform, snapshot, profile.table, key, adapter.Entry)
    elif cisco_identity_change:
        entries = cisco_identity.entries(platform, snapshot, profile.table, key, adapter.Entry)
    else:
        entries = snapshot.entries(profile.table)
    if entries is None and registered is not None:
        raise SnapshotRejected(["snapshot holds no %s section; it cannot be evaluated" % profile.table],
                               SNAPSHOT_INCOMPLETE)
    if entries is None:
        raise Rejected(["snapshot holds no %s section; it cannot be evaluated" % profile.table])
    entry = _find_entry(entries, key)
    if snmp_group:
        snmp_notify = cisco_snmp_vacm.plan_notify(entry.attributes if entry else None, requested_changes,
                                                snmp_notify, undo_plan)
    if registered is not None:
        # excluded attributes on any object the plan reads refuse the operation before any state exists
        fortios_tables.plan_scope(snapshot, registered, profile, op, key, entry, requested_changes)
    switch_port = platform == "fortios" and profile.table in fortios.SWITCH_PORT_TABLES
    if switch_port and entry is not None:
        # Live enforce uses the detailed LLDP and management checks for tagged ports.
        fortios.protect_switch_port(key, entry, protected, action=bool(action), snapshot=snapshot,
                                   check_tagged=not defer_fortios_tagged_check)
    phase2 = platform == "fortios" and profile.table == fortios.PHASE2_TABLE
    if phase2:
        # the comments of a selector are kept as the device shows them: no create, update or undo writes them
        fortios.phase2_kept(requested_changes)
    if phase2 and "copy-from" in requested_changes:
        if op != "create":
            raise fortios.ipsec_refused("copy-from is available when creating a Phase 2 selector")
        requested_changes = dict(requested_changes)
        source = requested_changes.pop("copy-from")
        requested_changes = fortios.phase2_copy(snapshot, profile, requested_changes, source)
    supplied, position = fortios.policy_position(op, requested_changes) if policy else (requested_changes, None)
    restore_defaults = default_restorations(profile, supplied, op=op, undo=undo)
    changes = canonical_changes(profile, supplied, restore_defaults, undo=undo)
    if adc_snmp:
        adc_refs = adapter.fortiadc_snmp.references(changes)
        adc_slots = {field + "-ref": ref for field, ref in adc_refs.items()}
        adapter.rollout.require_impact({"key": key, "endpoint_impact": request.endpoint_impact})
        if op == "create" and not adapter.fortiadc_snmp.valid_manager(changes.get("manager")):
            raise Rejected(["a routable IPv4 SNMP manager is required"])
    if cisco_port_change:
        changes = cisco_port_settings.canonical_changes(platform, profile.table, changes)
    if cisco_identity_change and not undo:
        changes = cisco_management_auth.canonical_changes(platform, profile.table, changes)
    if platform == "fortios" and profile.table == fortios.SWITCH_POE_CYCLE and changes != {"poe-status": "disable"}:
        raise Rejected(["a FortiSwitch PoE cycle requires update with poe-status=disable"],
                       reason_codes=["action_unsupported"])
    if (platform == "ruckus" and profile.table == ruckus.TABLE and not undo
            and "passphrase-ref" in changes and changes["passphrase-ref"] is None):
        raise Rejected(["passphrase-ref must name a vault entry WLAN_PSK_<NAME>"])
    if platform == "junos" and profile.table in junos.G139_TABLES:
        changes = junos.l3_changes(profile.table, key, changes)
    exos_secret_table = platform == "exos" and profile.table in aaa.SECRET_TABLES
    exos_refs = {}
    if exos_secret_table:
        # the vault references name entries, never secrets; they are written by the commands only (exos_secrets)
        exos_refs = {profile.attributes[name].writes: changes.pop(name) for name in list(changes)
                     if profile.attributes[name].type == "secret-ref" and changes[name] is not None}
        aaa.check_refs(profile.table, op, exos_refs)
    if platform == "exos" and profile.table == exos_services.SYSLOG:
        changes = exos_services.canonical_changes(profile.table, changes)
    exos_dhcp = platform == "exos" and profile.table in exos.DHCP_TABLES
    if exos_dhcp and changes.get("ports") == "":
        changes["ports"] = None
    if platform == "eos":
        changes = eos.canonical_changes(profile.table, key, changes)
    if nxos_state and profile.table in nxos.ACL_TABLES:
        changes = nxos.canonical_acl_changes(profile.table, key, changes)
    if platform == "junos" and profile.table in junos.routing.TABLES:
        changes = junos.routing.canonical_changes(profile.table, changes)
    if platform == "junos" and profile.table in junos.fltr.TABLES:
        changes = junos.fltr.canonical_changes(profile.table, key, changes)
    if platform == "junos" and profile.table in junos.srx.TABLES:
        junos.srx.split_key(profile.table, key)
        changes = junos.srx.canonical_changes(profile.table, changes)
    if platform == "junos" and profile.table in junos.dhcp.TABLES:
        changes = junos.dhcp.canonical_changes(profile.table, changes)
    if ios_acl_state:
        changes = ios.ios_acl.canonical_changes(profile.table, key, changes, xe=platform == "iosxe")
    if ios_service_state:
        changes = ios.ios_services.changes(changes)
        if profile.table == ios.ios_services.HOST and request.endpoint_impact is not None:
            raise Rejected(["static host changes do not take endpoint_impact"], reason_codes=["action_unsupported"])
    # an ExtremeXOS VLAN rename or a VLAN plan with its ports ("rename", "ports" or None)
    vlan_change = exos.vlan_change(profile, op, changes) if platform == "exos" else None
    reasons = []
    _check_value_requirements(profile, changes)
    # A firewall address rename (update of the name alone); the plan key is the current name
    address_rename = platform == "fortios" and not action and fortios.rename_request(profile, op, changes)

    if address_rename:
        if batch_step:
            raise Rejected(["a firewall address rename is a request of its own, not a batch step"],
                           reason_codes=["action_unsupported"])
        if fortios.webhook_firmware(snapshot.firmware):
            raise Rejected(["the webhook safeguard of FortiOS %s cannot return a firewall address rename: its REST"
                            " inverse is not verified (technical limit, not an untested version)" % snapshot.firmware],
                           reason_codes=[fortios.NO_REST_INVERSE])
        if entry is None:
            raise Rejected(adapter.absent(snapshot, profile.table, key))
        before, unsupported = _entry_state(snapshot, profile, entry)
        if unsupported:
            raise Rejected(["object %r holds configuration outside the profile: %s"
                            % (key, ", ".join(sorted(unsupported)))])
        checks.append("object exists and holds only profile attributes")
        new_name = changes[fortios.RENAME]
        reasons.extend(fortios.rename_prechecks(snapshot, key, new_name, protected))
        if reasons:
            raise Rejected(reasons)
        uuid = fortios.object_uuid(entry.value("uuid"))
        before = fortios.rename_state(before, key, uuid)
        after = dict(before, **{fortios.RENAME: new_name})
        moved = fortios.rename_references(snapshot, key)
        checks.append("the new name is unused among the address, address group and VIP names and references")
        checks.append("references carried over to the new name: %s" % (", ".join(moved) or "none"))
        checks.append("the rename keeps the uuid %s; its inverse renames the address back" % uuid)
        commands = fortios.render_rename(key, new_name)
        inverse = fortios.render_rename(new_name, key)
        support = fortios.rename_support(profile, snapshot.firmware)
    elif op == "create":
        if entry is not None or (not profile.table_scoped_key and (
                snapshot.in_use(key, profile.table) if platform == "fortios" else snapshot.in_use(key))):
            vlan = profile.table == "vlan" or (platform == "fortios" and profile.table == fortios.INTERFACE_TABLE
                                               and fortios.vlan_name_in_use(snapshot, entries, key))
            raise Rejected(["name %r is already used in the configuration" % key],
                           reason_codes=["vlan_in_use"] if vlan else None)
        if profile.table_scoped_key:
            checks.append("key is unused in the table of the snapshot")
        else:
            checks.append("name is unused among the object names and references of the snapshot")
        if (platform, profile.table) == ("ruckus", ruckus.TABLE):
            changes.setdefault("service", "disabled")
        _check_create_values(profile, changes)
        if profile.create_values:
            checks.append("new object is created with %s; change it with a separate update"
                          % ", ".join("%s %s" % item for item in sorted(profile.create_values.items())))
        if profile.create_position:
            checks.append("new object is placed after all existing objects")
        before = None
        after = _without_defaults(profile, changes)
        if platform == "fortios" and profile.table == fortios.INTERFACE_TABLE:
            fortios.interface_create_after(changes, after)
        assign = {name: value for name, value in changes.items() if value is not None}
        if junos_target:
            after.pop(junos_aaa.REF, None)
        if secret_table:
            # the vault references are written by the commands only; the object state holds no secret attribute
            after = {name: value for name, value in after.items() if name not in _secret_references(profile)}
        if platform == "ruckus" and profile.table in ruckus.management.CREATED_WITH_REFERENCE:
            after.pop(ruckus.management.CREATED_WITH_REFERENCE[profile.table], None)
        if platform == "fortios" and profile.table == fortios.INTERFACE_TABLE:
            parent, vid = assign.get("interface"), assign.get("vlanid")
            if parent and vid is not None and any(
                    node.value("interface") == parent and node.value("vlanid") == vid for node in entries.values()):
                raise Rejected(["VLAN ID %s is already used on parent interface %s" % (vid, parent)],
                               reason_codes=["vlan_in_use"])
        if platform == "fortios" and profile.table == fortios.ADDRESS_TABLE and after.get("type") == fortios.INTERFACE_SUBNET:
            fortios.predict_interface_subnet(snapshot, key, after)
        if platform == "ruckus" and profile.table == ruckus.TABLE:
            security = (ruckus.restoration_security(undo_plan["predicted"]["before"])
                        if undo_plan else ruckus.CREATE_SECURITY)
            after.update(security)
            assign.update(security)
        if not scoped_state:
            if adc_snmp:
                assign.update(adc_slots)
            commands = adapter.render_create(profile, key, assign)
            # a create with a secret has no inverse (a timed delete could remove a foreign object of the
            # same name after a crash); its return is the undo secret-remove
            inverse = [] if secret_table else adapter.render_delete(profile, key)
    else:
        # ExtremeXOS with its factory system name: no configure snmp sysName line; the name in effect is the SysName
        # of show switch that this operation read (exos_sysname), and the inverse writes it back explicitly
        exos_factory = (exos_services.factory_state(exos_sysname)
                        if platform == "exos" and profile.table == exos_services.NAME and entry is None else None)
        if entry is None and not profile.implicit_keys and exos_factory is None:
            missing_port = (platform, profile.table) == ("eos", "vlan-membership")
            raise Rejected(adapter.absent(snapshot, profile.table, key),
                           reason_codes=["port_usage_unreadable"] if missing_port else None)
        if platform == "ruckus" and op == "delete" and profile.table == ruckus.TABLE:
            ruckus.require_restorable(snapshot, profile, entry)
        isolated = (op == "update" and profile.isolated_update and changes
                    and set(changes) <= set(profile.isolated_update))
        if policy and op == "move":
            attributes = plugin_host.plugin_call("planning.shown_attributes", "fortios", {"entry": entry})
            before, unsupported = normalize(profile, {name: value for name, value in attributes.items()
                                                      if name in profile.attributes})
        elif isolated and entry is not None:
            lists = [name for name, attribute in profile.attributes.items() if attribute.type in LIST_TYPES]
            attributes, unsupported = snapshot.entry_state(entry, lists)
            before = full_state(profile, attributes, opaque=policy)
        else:
            before, unsupported = ({}, []) if entry is None else _entry_state(snapshot, profile, entry)
        if exos_factory is not None:
            before = exos_factory
        if vlan_change == "rename" or (platform == "exos" and profile.table == "vlan" and op == "update"
                               and not snapshot.owns_vlan_l3(key) and set(exos.L3_ATTRIBUTES).isdisjoint(changes)):
            before, unsupported = exos.without_l3(before, unsupported, entry)
        if vlan_change == "rename":
            before[exos.RENAME] = entry.name
        elif vlan_change == "ports":
            before.update(exos.vlan_ports(snapshot, entry.name))
        if unsupported and exos_dhcp:
            raise exos.dhcp_refusal("the VLAN holds DHCP settings that cannot be independently verified",
                                    "exos_dhcp_readback_unreadable")
        if unsupported:
            if nxos_service:
                raise nxos.service_unrestorable()
            raise Rejected(["object %r holds configuration outside the profile: %s"
                            % (key, ", ".join(sorted(unsupported)))])
        checks.append("object exists and holds only profile attributes")
        references = [] if profile.table_scoped_key else snapshot.references(profile.table, key)
        if vlan_change == "ports":
            references = exos.references_without_members(snapshot, key)
        if (undo_plan and cisco_tracking_profiles.ios_vrrp(platform, profile.table)
                and (undo_plan["predicted"]["after"] or {}).get("preempt") == "enabled"):
            # Restore the plan's explicit form when IOS omits it from running-config.
            before = cisco_tracking_profiles.vrrp_effective_state(before)
        if op == "update":
            for name in changes:
                attribute = profile.attributes[name]
                if not attribute.update:
                    reasons.append("attribute %s cannot be updated" % name)
                elif references and not attribute.referenced_update and not (
                        platform == "fortios" and profile.table == fortios.ADDRESS_TABLE and name == "subnet"
                        and fortios.policy_only_references(snapshot, key)):
                    reasons.append("attribute %s cannot change on a referenced object (%d references)"
                                   % (name, len(references)))
            if not changes and not exos_refs:
                reasons.append("update names no attribute")
            if reasons:
                raise Rejected(reasons)
            after = dict(before)
            for name, value in changes.items():
                default = value == profile.attributes[name].default and not _preserve_configured_default(profile, name)
                if value is None or default:
                    after.pop(name, None)
                else:
                    after[name] = value
            if platform == "fortios" and profile.table == fortios.INTERFACE_TABLE:
                fortios.interface_role_after(key, before, after, changes, undo)
            if phase2:
                after = fortios.phase2_update_after(after)
                fortios.phase2_update_checks(before, after, changes, undo)
            if platform == "junos" and profile.table == "vlan-membership":
                junos.membership_target(before, after, undo)
            if platform in ios.PLATFORMS and profile.table in ios.POE_TABLES:
                after = ios.poe_after(profile.table, key, before, after, changes)
            # a passphrase reference is written but never read back, so it is not part of a stored state
            write_only = platform == "ruckus" and any(changes.get(name) is not None for name in ruckus.WRITE_ONLY)
            if platform == "ruckus":
                after = ruckus.settle(after)
            if after == before and not write_only and not exos_refs:
                if (profile.table == "inline-power" and platform not in ios.PLATFORMS
                        or (platform, profile.table) == ("exos", exos.POE_CYCLE_TABLE)):
                    if before.get("admin-state") == "disabled":
                        raise Rejected(["inline power of port %s is already configured disabled" % key],
                                       reason_codes=["poe_disabled"])
                    raise Rejected(["inline power of port %s is already configured enabled" % key])
                if profile.action == "port-bounce":
                    raise Rejected(["port %s is administratively disabled; a bounce needs it enabled" % key],
                                   reason_codes=["port_disabled"])
                if (platform, profile.action) == ("fortios", "poe-cycle"):
                    raise Rejected(["the FortiSwitch port has PoE disabled"], reason_codes=["poe_disabled"])
                raise Rejected(["update changes nothing"])
            checks.append("references allow the changed attributes")
            if action:
                action_plan = oneshot.action_adapter(platform).oneshot_plan(profile, key, before)
                commands, inverse = action_plan["steps"][0]["commands"], []
                if platform == "fortios":
                    after = before
            elif not scoped_state:
                rendered = changes
                if platform == "ruckus" and profile.table in (ruckus.radio.ROAMING_TABLE, ruckus.ruckus_users.TABLE):
                    rendered = {name: value for name, value in changes.items() if before.get(name) != after.get(name)}
                if ((platform == "eos" and profile.table == "vlan-membership")
                        or (platform == "exos" and profile.table in PORT_TABLES)):
                    # Skip requested values that already match the effective port state.
                    rendered = {name: value for name, value in changes.items() if before.get(name) != after.get(name)}
                if platform == "fortios" and (profile.table in (
                        *fortios.ADDRESS_TABLES, *fortios.NAT_TABLES, fortios_tab_wifi.WTP, fortios_tab_wifi.WTP_PROFILE
                ) or switch_port):
                    rendered = {name: value for name, value in changes.items() if before.get(name) != after.get(name)}
                if platform == "fortios" and profile.table == fortios.INTERFACE_TABLE and (
                        before.get(fortios.IDENTIFICATION) != after.get(fortios.IDENTIFICATION)):
                    # the role change drops device-identification; its inverse restores it (FOS-15)
                    rendered = {**changes, fortios.IDENTIFICATION: after.get(fortios.IDENTIFICATION)}
                if platform == "fortios" and profile.table == fortios.SWITCH_PORT:
                    # firmware status follows only the fields that really change the port (switch vlans/switch ports)
                    support = selected.support(unmeasured_change=bool(
                        unmeasured_fields(platform, profile.table) & rendered.keys()))
                if policy:
                    required = {
                        dependency for name, value in changes.items() if before.get(name) != after.get(name)
                        for dependency in (profile.value_requires or {}).get(name, {}).get(value, ())
                    }
                    rendered = {name: value for name, value in changes.items()
                                if name in required or before.get(name) != after.get(name)}
                assign = {name: value for name, value in rendered.items() if value is not None}
                remove = sorted(name for name, value in rendered.items() if value is None)
                for name in sorted(restore_defaults & set(remove)):
                    assign[name] = profile.attributes[name].default
                    remove.remove(name)
                    checks.append("%s returns to its default %s by an explicit set" % (name, assign[name]))
                if registered is not None:
                    checks.extend("%s is unset" % name for name in remove)
                radio_update = platform == "ruckus" and profile.table in ruckus.radio.TABLES
                commands = adapter.render_update(profile, key, assign, remove, **({"source": before} if radio_update else {}))
                kept = set(rendered) | (ruckus.inverse_names(before, changes) if platform == "ruckus" else set())
                restore = {name: before[name] for name in kept if name in before}
                clear = set(rendered) - set(before)
                if (platform == "ruckus" and profile.table == ruckus.TABLE
                        and restore.get("authentication") == "open" and after.get("authentication") == "dot1x"):
                    clear.add("passphrase-ref")
                if switch_port:
                    for name in sorted(clear):
                        if profile.attributes[name].undo_to_default:
                            restore[name] = profile.attributes[name].default
                            clear.remove(name)
                if registered is not None:
                    # an attribute changed from its default value returns by an
                    # explicit set of the measured default unless undo_to_default records that unset restores it
                    for name in sorted(clear):
                        if fortios_tables.explicit_default(profile.attributes.get(name)):
                            restore[name] = profile.attributes[name].default
                            clear.remove(name)
                inverse = adapter.render_update(profile, key, restore, sorted(clear),
                                                **({"source": after} if radio_update else {}))
                if platform in ios.PLATFORMS and profile.table in ios.POE_TABLES:
                    # one "power inline" line replaces the earlier one; the inverse writes the earlier line
                    commands, inverse = ios.render_poe(key, after), ios.render_poe(key, before)
                if phase2:
                    # PFS before the DH groups, which exist only while it is enabled, in both directions
                    commands = fortios.phase2_update_lines(profile, key, before, after)
                    inverse = fortios.phase2_update_lines(profile, key, after, before)
        elif op == "move":
            after = dict(before)
        else:
            if vlan_change == "ports":
                # a VLAN with ports is deleted only by a request that names exactly its current ports
                if any(changes.get(name, "") != before.get(name, "") for name in exos.PORT_ATTRIBUTES) \
                        or set(changes) - set(exos.PORT_ATTRIBUTES):
                    raise Rejected(["a delete that names ports must name exactly the current ports of the VLAN"])
            elif changes:
                raise Rejected(["delete takes no attribute changes"])
            if platform == "fortios" and profile.table == fortios.INTERFACE_TABLE:
                fortios.interface_delete_prechecks(key, before)
            if references:
                raise Rejected(["object %r is referenced in the configuration" % key],
                               reason_codes=["fortios_object_referenced"] if registered is not None else None)
            missing = [name for name, attribute in sorted(profile.attributes.items())
                       if attribute.required_on_create and not attribute.undo_to_default and name not in before]
            recreate_ruckus = undo_plan and platform == "ruckus" and profile.table in ruckus.management.CREATED_WITH_REFERENCE
            if missing and not (recreate_ruckus and missing == [ruckus.management.CREATED_WITH_REFERENCE[profile.table]]):
                raise Rejected(["object %r cannot be recreated by the inverse: it has no %s"
                                % (key, ", ".join(missing))])
            if platform == "ios" and profile.table == ios.L3_TABLE:
                # Undo sends the saved state as a create request. Validate it before rendering the delete.
                if "create" not in profile.ops and "create" not in profile.undo_ops:
                    raise Rejected(["operation create is not enabled in the profile"])
                restoration = canonical_changes(profile, before)
                _check_value_requirements(profile, restoration)
                _check_create_values(profile, restoration)
                if _without_defaults(profile, restoration) != before:
                    raise Rejected(["object %r cannot be recreated with the same values by the inverse" % key])
            checks.append("object is not referenced and can be recreated")
            after = None
            if not scoped_state and not policy:
                commands = adapter.render_delete(profile, key)
                if recreate_ruckus:
                    reference = ruckus.management.CREATED_WITH_REFERENCE[profile.table]
                    original = next((match[1] for line in undo_plan["commands"]
                                     if (match := ruckus.management.VAULT_REFERENCE.search(line))), None)
                    restoration = canonical_changes(profile, {**before, reference: original})
                    _check_create_values(profile, restoration)
                    inverse = adapter.render_create(profile, key, restoration)
                else:
                    inverse = adapter.render_create(profile, key, {**before, **adc_slots} if adc_snmp else before)

    generated_uuid = None
    if policy:
        if not fortios.valid_policy_id(key):
            raise Rejected(["the policy ID must be in 1..%d" % fortios.POLICYID_MAX])
        order, position = fortios.plan_policy_order(snapshot, key, op, position, undo_plan)
        if op == "delete":
            uuid = fortios.require_policy_uuid(entry.value("uuid"))
            restore = fortios.policy_restore_attributes(profile, before)
            restored = canonical_changes(profile, {
                name: list_items(profile.attributes[name], value, platform)
                if profile.attributes[name].type in LIST_TYPES else value for name, value in restore.items()
            })
            reasons.extend(fortios.policy_prechecks(snapshot, "create", None, restored, protected,
                                                    impact=getattr(request, "endpoint_impact", None)))
            commands = fortios.render_delete(profile, key)
            old_position = None if order["before"][-1] == key else fortios.position_at(order["before"], key)
            inverse = fortios.render_policy_create(profile, key, restored, old_position,
                                                   uuid=uuid if manual_policy_uuid else None)
            before["uuid"] = uuid
            if not manual_policy_uuid:
                generated_uuid = uuid
        elif op == "move":
            commands = fortios.render_move(key, position)
            inverse = fortios.render_move(key, fortios.position_at(order["before"], key))
        elif op == "create":
            uuid = None
            if undo_plan is not None and undo_plan["op"] == "delete":
                original = fortios.require_policy_uuid(undo_plan["predicted"]["before"].get("uuid"))
                if manual_policy_uuid:
                    uuid = after["uuid"] = original
                else:
                    generated_uuid = original
            commands = fortios.render_policy_create(profile, key, assign, position, uuid=uuid)

    if junos_link_change:
        junos_g140.prepare(snapshot, profile.table, key, before, after, op, undo,
                          getattr(request, "endpoint_impact", None))
        junos_g140.protect(snapshot, profile.table, key, before, after, protected)
        if profile.table == junos_g140.LAG:
            original_capacity = undo_plan.get("junos_lag_capacity") if undo_plan else None
            lag_capacity = junos_g140.capacity_plan(snapshot, key, after, original_capacity)
            if lag_capacity["before"] != lag_capacity["after"]:
                checks.append("Junos chassis aggregate device-count: %s → %s" %
                              (lag_capacity["before"] or "unset", lag_capacity["after"] or "unset"))
            reverse = {"before": lag_capacity["after"], "after": lag_capacity["before"]}
            commands = junos_g140.render(profile.table, key, before, after, lag_capacity)
            inverse = junos_g140.render(profile.table, key, after, before, reverse)
        else:
            original = undo_plan.get("junos_rstp_root") if undo_plan else None
            rstp_root, other_port_settings = junos_g140.rstp_layout(snapshot, profile.table, key, after, original)
            reverse = {"before": rstp_root["after"], "after": rstp_root["before"]}
            commands = junos_g140.render(profile.table, key, before, after, rstp=rstp_root,
                                         other_port_settings=other_port_settings)
            inverse = junos_g140.render(profile.table, key, after, before, rstp=reverse,
                                        other_port_settings=other_port_settings)
    touched = _protected_references(snapshot, profile, protected, key, before, after) if not junos_link_change else []
    if touched:
        # a Switch Engine VLAN membership change that names a protected port is refused as on the ports table
        exos_port = (platform == "exos" and profile.table in ("vlan-membership", "vlan")
                     and set(touched) & set((protected or {}).get("ports", ())))
        raise Rejected(["the object holds a reference to protected object %s before or after the change"
                        % ", ".join(repr(name) for name in touched)],
                       reason_codes=["port_protected"] if policy or exos_port else None)
    group_impact = False
    if (platform == "fortios" and profile.table == fortios.GROUP_TABLE and op == "update"
            and fortios.group_members(before) != fortios.group_members(after)):
        # the members of a group decide which traffic the policies that use it match
        guarded_policies, active_policies = fortios.group_policy_use(snapshot, key, protected)
        if guarded_policies:
            raise Rejected(["address group %r is used by protected firewall policy %s"
                            % (key, ", ".join(repr(name) for name in guarded_policies))])
        if active_policies:
            if getattr(request, "endpoint_impact", None) is None:
                raise Rejected(["address group %r is used by active firewall policy %s: changing its members changes"
                                " the traffic they match; endpoint_impact naming the group is required"
                                % (key, ", ".join(repr(name) for name in active_policies))],
                               reason_codes=["fortios_policy_impact_required"])
            group_impact = True
    if platform == "ruckus" and profile.table == ruckus.RELAY_TABLE and op == "update":
        commands = ruckus.render_relay_state(key, after)
        inverse = ruckus.render_relay_state(key, before)
    if platform == "exos" and profile.table == "vlan-membership":
        if key in (protected or {}).get("ports", []):
            raise Rejected(["the port is protected"], reason_codes=["port_protected"])
        # a change on the master port of a link aggregation changes every port of the group
        group = membership.lag_masters(snapshot).get(key, set())
        if group & set((protected or {}).get("ports", [])):
            raise Rejected(["a port of the link aggregation is protected"], reason_codes=["port_protected"])
        commands = membership.render(key, before, after)
        inverse = membership.render(key, after, before)
    if vlan_change is not None:
        # The stored states omit empty lists. Use the same classification for the digest as verification.
        vlan_change = exos.plan_kind(before, after)
    if vlan_change is not None:
        reasons.extend(exos.rename_prechecks(snapshot, profile, key, after[exos.RENAME], protected) if vlan_change == "rename"
                       else exos.port_prechecks(snapshot, key, before, after, protected))
        if reasons:
            raise Rejected(reasons)
        commands = exos.render_vlan(key, before, after)
        inverse = exos.render_vlan(after[exos.RENAME] if vlan_change == "rename" else key, after, before)
    if platform == "junos" and profile.table in junos.STATE_TABLES:
        # a Junos VLAN or port VLAN membership is rendered from its whole state before and after, in
        # the source that configures it (the port, an interface-range or a group); a rename moves the references
        restore = (undo_plan["inverse"]
                   if undo_plan and profile.table in (junos.srx.POLICY, *junos.srx.NAT) else None)
        commands = junos.render_state(snapshot, profile.table, key, before, after, restore,
                                      incremental_members=batch_step)
        inverse = junos.render_inverse(snapshot, profile.table, key, before, after, incremental_members=batch_step)
        checks.extend(junos.notes(snapshot, profile.table, op, key, before, after))
    if cisco_routing_state:
        commands, inverse = cisco_routing.plan(platform, snapshot, profile.table, key, before, after,
                                               protected, request.endpoint_impact, adapter.short_name)
    if ios_service_state:
        services = ios.ios_services
        services.prechecks(snapshot, profile.table, before, after, protected,
                           impact=request.endpoint_impact is not None, undo=undo)
        commands = ["configure terminal", *services.render(profile.table, key, before, after), "end"]
        inverse = ["configure terminal", *services.render(profile.table, key, after, before), "end"]
        if platform == "iosxe":
            checks.append("This change affects running-config; startup-config requires a separately approved save")
    if platform in ios.PLATFORMS and profile.table in ios.STATE_TABLES:
        # Render from the before and after states so IOS can replace or remove just the changed settings.
        if profile.table == ios.L3_TABLE and ios.SUBINTERFACE.match(key) and ios.SUBINTERFACE.match(key).group(1).casefold() \
                in {name.casefold() for name in (protected or {}).get("interface", ())}:
            raise Rejected(["the parent port of subinterface %s is protected" % key], reason_codes=["port_protected"])
        if profile.table == ios.DHCP_RELAY:
            interface = ios.dhcp_interface(key)
            names = {interface.casefold(), interface.split(".", 1)[0].casefold()}
            if names & {name.casefold() for name in (protected or {}).get("interface", ())}:
                raise Rejected(["the relay interface or its parent is protected"], reason_codes=["port_protected"])
        commands = ios.render_state(profile.table, key, before, after)
        inverse = ios.render_state(profile.table, key, after, before)
    if platform in ios.PLATFORMS and profile.table == ios.MEMBER_TABLE:
        guarded_interfaces = {name.casefold() for name in (protected or {}).get("interface", ())}
        interfaces = [key] + [ios.PORT_CHANNEL + group for group in ios.member_groups(before, after)]
        if platform == "iosxe":
            interfaces += [ios.short_name(name) for name in interfaces]
        if any(name.casefold() in guarded_interfaces for name in interfaces):
            raise Rejected(["an interface affected by the membership change is protected"],
                           reason_codes=["port_protected"])
        journaled = undo_plan.get("member_digests") if undo_plan is not None else None
        if journaled is None:
            # Older records can safely undo a mode-only change. They cannot establish what a join or leave altered.
            if undo_plan is not None and not (before and after and before["channel-group"] == after["channel-group"]):
                raise Rejected(["the original plan did not record the port-channel and port configuration"])
            commands, inverse = ios.render_member(snapshot, key, before, after)
        else:
            if ios.member_scope_digest(snapshot, key, before, after) != journaled["scope_after"]:
                raise Rejected(["the affected EtherChannel configuration differs from the original readback"])
            commands, inverse = list(undo_plan["inverse"]), list(undo_plan["commands"])
    exos_aggregation = platform == "exos" and profile.table in exos_g44.TABLES
    if exos_aggregation:
        scope = exos_g44.validate(snapshot, profile.table, key, before, after, protected, exos.Entry)
        checks.append("affected Switch Engine ports: " + (", ".join(sorted(scope, key=exos.port_order)) or "none"))
        if profile.table != exos_g44.STPD and exos_g44.without_mlag(snapshot):
            checks.append("no MLAG binding: %s has no MLAG and its configuration no vsm module" % snapshot.model)
        if profile.table == exos_g44.JUMBO:
            checks.append("switch-wide frame size for every jumbo-enabled port")
        commands = exos_g44.render(profile.table, key, before, after)
        inverse = exos_g44.render(profile.table, key, after, before)
    if exos_routing:
        routing = exos_g46
        undo_create = undo_plan is not None and undo_plan["op"] == "create" and after is None
        if exos_bgp_peer and before is not None and request.endpoint_impact != key and not undo_create:
            raise Rejected(["changing an existing Switch Engine BGP neighbor requires endpoint_impact naming the peer"],
                           reason_codes=["endpoint_impact_required"])
        routing.precheck(snapshot, profile.table, key, before, after, exos.Entry)
        exos.routing_scope(snapshot, profile.table, key, protected)
        commands = routing.render(profile.table, key, before, after)
        inverse = routing.render(profile.table, key, after, before)
    if platform == "exos" and vlan_change != "rename" and exos.touches_l3(profile.table, before, after):
        # a static route, a VRRP instance or the IP attributes of a VLAN are rendered from the whole
        # states before and after (measured order and side effects); IP routing has its own tested firmware
        reasons.extend(exos.g45_prechecks(snapshot, profile, op, key, before, after, protected))
        if reasons:
            raise Rejected(reasons)
        commands = exos.render_state(profile.table, key, before, after)
        inverse = exos.render_state(profile.table, key, after, before)
        if exos.l3_changed(profile.table, before, after):
            support = exos.l3_support(snapshot.firmware, selected.identity.model)
    if exos_dhcp:
        exos.validate_dhcp(snapshot, profile.table, key, before, after, protected or {},
                           impact=request.endpoint_impact is not None, undo=undo)
        commands = exos.render_dhcp(profile.table, key, before, after)
        inverse = exos.render_dhcp(profile.table, key, after, before)
    if exos_service:
        scoped = exos.scoped_module(profile.table)
        scoped.validate(snapshot, profile.table, key, before, after,
                        impact=request.endpoint_impact is not None,
                        undo=bool(undo_plan and _exos_exact_undo(snapshot, profile.table, key, undo_plan)),
                        protected=protected or {})
        if exos_secret_table:
            commands = scoped.render(profile.table, key, before, after, refs=exos_refs)
            inverse = scoped.safeguard_inverse(profile.table, key, before, after)
            if inverse is None:
                inverse = scoped.render(profile.table, key, after, before)
        elif profile.table in exos.exos_vlan_vr.TABLES:
            commands = scoped.render(profile.table, key, before, after, model=snapshot.model)
            inverse = scoped.render(profile.table, key, after, before, model=snapshot.model)
        else:
            commands = scoped.render(profile.table, key, before, after)
            inverse = scoped.render(profile.table, key, after, before)
        checks.append("The %s change updates running configuration. Save is a separate operation."
                      % ("service" if profile.table in exos_services.TABLES else "switch"))
    if eos_routing_state:
        eos.eos_routing.prechecks(snapshot, profile.table, key, before, after, protected or {})
        commands = eos.eos_routing.render(profile.table, key, before, after)
        inverse = eos.eos_routing.render(profile.table, key, after, before)
    if eos_bgp_state:
        drop_router, new_router = eos.eos_bgp.prechecks(
            snapshot, key, before, after, protected, request.endpoint_impact, undo_plan,
        )
        commands = eos.eos_bgp.render(key, before, after, drop_parent=drop_router)
        inverse = eos.eos_bgp.render(key, after, before, drop_parent=new_router)
    if eos_dhcp_state:
        eos.eos_dhcp.prechecks(snapshot, profile.table, key, before, after, protected,
                              impact=request.endpoint_impact, undo=undo)
        if profile.table == eos.eos_dhcp.POOL and before is None:
            checks.append("EOS cannot verify whether an external DHCP server already serves the SVI's L2 network")
        drop_parent = profile.table == eos.eos_dhcp.POOL and after is None and eos.eos_dhcp.drop_created_parent(
            snapshot, key, undo_plan)
        new_parent = profile.table == eos.eos_dhcp.POOL and eos.eos_dhcp.SERVER not in snapshot.lines
        commands = eos.eos_dhcp.render(profile.table, key, before, after, drop_parent=drop_parent)
        inverse = eos.eos_dhcp.render(profile.table, key, after, before, drop_parent=new_parent)
    if ios_acl_state:
        ios.ios_acl.prechecks(snapshot, profile.table, key, before, after, protected)
        commands = ios.ios_acl.render(profile.table, key, before, after)
        inverse = ios.ios_acl.render(profile.table, key, after, before)
        if (platform == "ios" and profile.table == ios.ios_acl.ACL and key.startswith("ipv4:")
                and (ios.ios_acl.custom_numbers(before) or ios.ios_acl.custom_numbers(after))):
            checks.append("IOS 15.9 renumbers IPv4 ACL rules to 10, 20, 30, ... when the timed safeguard returns the "
                          "configuration (measured); an Admin undo restores the numbers exactly")
    if eos_acl_state:
        eos.eos_acl.prechecks(snapshot, profile.table, key, before, after, protected)
        commands = eos.eos_acl.render(profile.table, key, before, after)
        inverse = eos.eos_acl.render(profile.table, key, after, before)
    if eos_state:
        eos.eos_l3.prechecks(snapshot, profile.table, key, op, before, after, protected)
        commands = eos.eos_l3.render(profile.table, key, before, after)
        inverse = eos.eos_l3.render(profile.table, key, after, before)
    if eos_service_state:
        services = eos.eos_services
        services.prechecks(snapshot, profile.table, key, before, after, request.endpoint_impact,
                           undo_create=undo and undo_plan is not None and undo_plan["op"] == "create")
        commands = services.render(profile.table, key, before, after)
        inverse = services.render(profile.table, key, after, before)
    if eos_e21_state:
        e21 = eos.e21_module(profile.table)
        e21.prechecks(snapshot, profile.table, key, op, before, after, request.endpoint_impact, protected or {},
                      undo=bool(undo))
        commands = e21.render(profile.table, key, before, after)
        inverse = e21.render(profile.table, key, after, before)
    if eos_l2_state:
        eos.eos_l2.prechecks(snapshot, profile.table, key, before, after, protected or {})
        commands = eos.eos_l2.render(profile.table, key, before, after)
        inverse = eos.eos_l2.render(profile.table, key, after, before)
    if nxos_state:
        if (nxos_physical and not undo and before is not None and after is not None
                and before.get("mode") != after.get("mode") and "admin-state" not in changes):
            # A mode change resets Ethernet to the destination mode's administrative default.
            if after.get("mode") == "routed":
                after["admin-state"] = "disabled"
            else:
                after.pop("admin-state", None)
        if profile.table in nxos.ACL_TABLES:
            nxos.acl_prechecks(snapshot, profile.table, key, before, after, protected)
        commands = nxos.render_state(profile.table, key, before, after, snapshot)
        inverse = nxos.render_state(profile.table, key, after, before, snapshot)
    if cisco_identity_change:
        if snmp_group and undo_plan and before is None:
            after = cisco_snmp_vacm.with_notify(after, (undo_plan["predicted"]["before"] or {}).get(
                cisco_snmp_vacm.GENERATED_NOTIFY))
        commands, inverse = cisco_identity.render(platform, snapshot, profile.table, key, before, after, undo=undo,
                                                  generated_notify=snmp_notify)
    if cisco_port_change:
        cisco_port_settings.validate(platform, snapshot, profile.table, key, before, after, protected)
        commands = cisco_port_settings.render(platform, profile.table, key, before, after)
        inverse = cisco_port_settings.render(platform, profile.table, key, after, before)
    if nxos_link:
        nxos.link_prechecks(snapshot, profile.table, key, before, after, protected)
        commands = nxos.render_link(snapshot, profile.table, key, before, after)
        inverse = nxos.render_link(snapshot, profile.table, key, after, before)
    if nxos_service:
        checks.extend(nxos.service_prechecks(snapshot, profile.table, key, before, after, protected or {},
                                             request.endpoint_impact, undo=undo))
        commands = nxos.render_service(profile.table, key, before, after)
        inverse = nxos.render_service(profile.table, key, after, before)
    if platform == "fortios" and any("%%" in line for line in commands + inverse):
        raise Rejected(["automation placeholders cannot be restored as literal values by the timed safeguard"])
    if platform == "exos" and any(exos.EXPANDED in line for line in inverse):
        raise Rejected([exos.EXPANDED_REFUSAL])
    if (platform == "exos" and not action and profile.table in PORT_TABLES
            and exos.touches_admin_state(snapshot, profile.table, key, after)):
        # the admin state and the inline-power cycle have their own tested versions
        support = exos.port_action_support(snapshot.firmware, profile.table, selected.identity.model)
    if platform == "junos" and profile.table in junos.ADMIN_MODULES:
        reasons.extend(junos.ADMIN_MODULES[profile.table].prechecks(
            snapshot, profile.table, key, before, after, protected, request.endpoint_impact, undo))
    elif platform == "junos" and profile.table in junos.routing.TABLES:
        reasons.extend(junos.routing.prechecks(snapshot, profile.table, key, before, after, protected,
                                               getattr(request, "endpoint_impact", None), undo))
    elif platform == "junos" and profile.table in junos.fltr.TABLES:
        reasons.extend(junos.fltr.prechecks(snapshot, profile.table, key, before, after, protected,
                                            getattr(request, "endpoint_impact", None), undo))
    elif platform == "junos" and profile.table in junos.srx.TABLES:
        reasons.extend(junos.srx.prechecks(snapshot, profile.table, key, before, after, protected,
                                           getattr(request, "endpoint_impact", None), undo))
    elif platform == "junos" and profile.table in junos.dhcp.TABLES:
        reasons.extend(junos.dhcp.prechecks(snapshot, profile.table, key, before, after, protected,
                                            getattr(request, "endpoint_impact", None), undo))
    elif platform in ios.PLATFORMS and profile.table == ios.L3_TABLE:
        reasons.extend(ios.prechecks(snapshot, profile, op, key, after, before=before))
    elif platform == "exos":
        impact = getattr(request, "endpoint_impact", None) is not None
        if impact and not (action or exos_dhcp or exos_service or exos_bgp_peer or exos_acl_binding
                           or (profile.table in ("ports", exos.BOUNCE_TABLE)
                               and exos.touches_admin_state(snapshot, profile.table, key, after))
                           or profile.table == "vlan-membership" or vlan_change == "ports"):
            raise Rejected(["Switch Engine endpoint_impact applies to data port actions, VLAN membership of ports, "
                            "DHCP, management services, BGP neighbors and ACL attachments"])
        reasons.extend(exos.prechecks(snapshot, profile, op, key, after, endpoint_impact=impact,
                                      oneshot=bool(action)))
    elif not (junos_link_change or cisco_routing_state or cisco_port_change or cisco_identity_change):
        reasons.extend(adapter.prechecks(snapshot, profile, op, key, after,
                                         **({"undo": True} if undo and platform in ("eos", "fortiadc", "ruckus") else {}),
                                         **({"before": before, "changes": changes} if platform == "ruckus" else {})))
        if platform == "ruckus" and profile.table in (ruckus.TABLE, *ruckus.radio.TABLES) and op == "update":
            impact = getattr(request, "endpoint_impact", None)
            active = (ruckus.active_impact(before, after, changes) if profile.table == ruckus.TABLE
                      else snapshot.wlans[key]["values"].get("Service", "").casefold() != "disabled")
            if active and impact is None:
                raise Rejected(["the WLAN broadcasts: changing its settings can cut clients"
                                " off, name the WLAN in endpoint_impact to accept it"],
                               reason_codes=["endpoint_impact_required"])
    if (platform == "fortios" and profile.table == fortios.DHCP_TABLE and not undo
            and getattr(request, "endpoint_impact", None) is None):
        # a reservation changes the address a client gets from an enabled DHCP server (checklist item 20b)
        raise Rejected(["changing a DHCP reservation affects an active DHCP server; endpoint_impact naming the request"
                        " key is required"], reason_codes=["endpoint_impact_required"])
    if policy:
        reasons.extend(fortios.policy_prechecks(snapshot, op, before, after, protected,
                                                impact=getattr(request, "endpoint_impact", None), order=order, key=key))
        support = fortios.policy_support(profile, snapshot, op, request.changes, before, after)
    nat_object = platform == "fortios" and profile.table in fortios.NAT_TABLES
    if nat_object:
        reasons.extend(fortios.nat_prechecks(snapshot, profile.table, key, before, after, protected,
                                             request.endpoint_impact))
    if platform == "fortios" and profile.table in fortios.NETWORK_TABLES:
        reasons.extend(fortios.network_prechecks(snapshot, profile, op, key, before, after, protected))
    if platform == "fortios" and profile.table == fortios.DHCP_TABLE:
        reasons.extend(fortios.dhcp_protected(snapshot, key, protected))
    if phase2:
        fortios.phase2_prechecks(snapshot, op, key, after if after is not None else before,
                                 protected, request.endpoint_impact)
    switch_port_g18 = platform == "fortios" and profile.table == fortios.SWITCH_PORT
    if switch_port_g18:
        fortios.switch_vlan_prechecks(snapshot, key, before, after, protected)
    if registered is not None:
        # a create of an explicit_create table is checked with the values it writes; the predicted state
        # omits a measured default named in the request (ip6 ::/0 of an IPv6 prefix), as show does
        checked = ({**after, **{name: value for name, value in changes.items() if value is not None}}
                   if op == "create" and registered.explicit_create else after)
        exact = bool(undo and undo_plan and snapshot.rest_digest(
            profile.table, key, **_fortios_rest_scope(profile, before, after), **admin_rest) == undo_plan.get("rest_sha256"))
        reasons.extend(fortios_tables.plan_prechecks(registered, snapshot, profile, op, key, before, checked, protected,
                                                     getattr(request, "endpoint_impact", None),
                                                     fortios_tables.EXACT_UNDO if exact else undo,
                           profiles=plugin_host.host().profiles))
    if platform == "fortios" and profile.table in fortios.ADDRESS_TABLES and not address_rename:
        reasons.extend(fortios.address_prechecks(snapshot, profile, op, key, before, after, changes))
        reasons.extend(fortios.address_policy_impact(snapshot, profile, op, key, before, after, protected,
                                                     getattr(request, "endpoint_impact", None), undo,
                                                     snapshot.firmware))
        support = fortios.address_support(profile, snapshot.firmware, op, before, after, referenced_subnet=(
            fortios.referenced_subnet_change(snapshot, profile, op, key, before, after)))
    if reasons:
        raise Rejected(reasons)
    if platform == "fortios" and profile.table == fortios.SERVICE_TABLE:
        support = fortios.service_support(profile, snapshot.firmware, before, after)
    if platform == "fortios":
        # rule 7 once more over the planned states and the resolved key (a nested key names its object only now)
        target = (snapshot.entries(profile.table) or {}).get(key) if op != "create" else None
        redacted = sorted(set(_fortios_change_secrets(profile, request.changes, before, after)
                              + _fortios_target_secrets(profile, target, existing=op != "create")))
        if redacted:
            fortios_redact.refuse_in_plan(redacted)
    if vdom is not None:
        commands = fortios_write_scope.wrap(vdom, commands)
        inverse = fortios_write_scope.wrap(vdom, inverse)
        support = fortios_write_scope.firmware_support(snapshot.firmware, snapshot.model)
    if platform == "fortios" and not action and not fortios.webhook_firmware(snapshot.firmware):
        fortios.check_cli_inverse(inverse)
    elif policy:
        fortios.rest_inverse(profile, op, key, inverse, "")
    elif registered is not None or (phase2 and op == "update"):
        # the safeguard of this plan and of its opposite operation must render on 8.0.1+
        fortios.registered_rest_check(profile, op, key, commands, inverse)
    # a FortiSwitch one-shot action binds only the sections it decides on (fortios.ONESHOT_SECTIONS, 1.0.20): a
    # quarantine entry an automation stitch writes between the preview and the apply changes nothing it decides on
    fortios_oneshot = platform == "fortios" and bool(action) and profile.table in _normalizer().FORTIOS_ONESHOT_TABLES
    document = {
        "format": PLAN_FORMAT,
        "safeguard_id": None,
        "admin_version": netops_admin.__version__,
        "platform": platform,
        "firmware": snapshot.firmware,
        "firmware_support": support,
        "table": profile.table,
        "op": op,
        "key": key,
        "device": device if device is not None else request.device,
        "request_id": request.request_id,
        "request_sha256": request.fingerprint(),
        "reason_characters": len(request.reason),
        "user_request_characters": len(request.user_request),
        "snapshot_sha256": None if admin_slots else hashlib.sha256(snapshot_raw).hexdigest(),
        "rest_sha256": (_g43_rest(snapshot, key, before, after, "before") if vlan_change is not None
                        else snapshot.rest_digest(profile.table, key, **(
                            {"omit_empty_policy": True} if policy else {"switch_port_g18": True} if switch_port_g18
                            else {"oneshot_scope": True} if fortios_oneshot
                            else _fortios_rest_scope(profile, before, after) if registered is not None
                            else {"renamed": True} if address_rename
                            else _lag_scope(profile, before, after, before)),
                            **({"batch": True, "ignore_uuid": frozenset(tuple(item) for item in batch_volatile)}
                               if batch_step and platform == "fortios" else {}),
                            **_exos_edge(platform, profile.table, snapshot, key, before, after), **admin_rest)),
        "prechecks": checks,
        "commands": commands,
        "inverse": inverse,
        "predicted": {"before": before, "after": before if action else after},
        "ignored_attributes": sorted(profile.volatile),
        "inverse_identity_changes": list(profile.inverse_identity_changes.get(op, ())),
        "rollback_evidence": profile.rollback_evidence,
        "plan_sha256": None,
    }
    if platform == "exos" and profile.table == exos_services.NAME:
        factory = exos_services.factory_of(snapshot, before, after, undo_plan)
        if factory is not None:
            document[exos_services.FACTORY_FIELD] = factory
    if platform == "exos" and profile.table == "vlan-membership" and membership.lag_masters(snapshot).get(key):
        # the readback compares every other port of the aggregation with its master
        document["lag_members"] = sorted(membership.lag_masters(snapshot)[key] - {key}, key=exos.port_order)
    if vdom is not None:
        document["vdom"] = vdom
    if action:
        document["oneshot"] = action_plan
    if fortios_oneshot:
        document[REST_SCOPE] = fortios.ONESHOT_REST_SCOPE
    if snmp_notify is not None:
        document[cisco_snmp_vacm.OPERATIONAL_NOTIFY] = snmp_notify
    if platform == "ruckus" and profile.table == ruckus.management.SNMP_TABLE:
        if snapshot.management is None or snapshot.management.community_tag is None:
            raise Rejected(["the SNMPv2 communities cannot be bound to the plan (no community tag)"])
        document["ruckus_community_tag"] = snapshot.management.community_tag
    if platform == "fortios" and profile.table == fortios_tab_wifi.WTP and before["wtp-profile"] != after["wtp-profile"]:
        document["wireless_impact"] = {
            side: fortios_tab_wifi.profile_vaps(snapshot, state["wtp-profile"])
            for side, state in document["predicted"].items()
        }
    if (platform == "ruckus" and profile.table == ruckus.management.TRAP_TABLE and op == "delete"
            and snapshot.management.trap_community_tag is not None):
        document["ruckus_community_tag"] = snapshot.management.trap_community_tag
    if platform == "ruckus" and profile.table == ruckus.radio.ROAMING_TABLE and "smart-roam" in changes:
        document["ruckus_smart_roam_bound"] = True
    if admin_slots:
        document["snapshot_sha256"] = _digest([document["rest_sha256"], key, before])
    if policy:
        document["policy_order"] = order
        if op == "move":
            document["policy_move_sha256"] = fortios.policy_move_digest(entry)
        if generated_uuid is not None:
            document["policy_uuid_generated"] = generated_uuid
            checks.append("FortiOS will assign a new UUID when recreating the firewall policy (original %s)"
                          % generated_uuid)
            if op == "delete":
                document["inverse_identity_changes"].append("uuid")
    if platform == "eos" and profile.table == "interface":
        document["state_schema"] = eos.INTERFACE_STATE_SCHEMA
    if platform == "exos" and profile.table == "ports":
        document["state_schema"] = exos.PORT_STATE_SCHEMA
    if platform == "junos" and profile.table == "interface":
        document["state_schema"] = junos.INTERFACE_STATE_SCHEMA
    if switch_port_g18:
        document["state_schema"] = fortios.SWITCH_PORT_STATE_SCHEMA
    if getattr(request, "endpoint_impact", None) is not None:
        ios_subinterface = platform == "ios" and profile.table == ios.L3_TABLE and ios.SUBINTERFACE.fullmatch(key)
        port_change = platform in IMPACT_PLATFORMS and (
            (profile.table in ("interface", "vlan-membership") and (platform != "junos" or profile.table == "interface"))
            or (platform == "nxos" and nxos.impact_table(profile.table))
            or (platform == "junos" and profile.table in JUNOS_IMPACT_TABLES)
            or (platform in ios.PLATFORMS and profile.table in ios.PORT_ACTION_TABLES)
            or (platform in ios.PLATFORMS and batch_step and profile.table in (ios.L3_TABLE, ios.MEMBER_TABLE))
            or (platform == "junos" and batch_step and profile.table in junos.BATCH_IMPACT_TABLES)
            or (platform == "eos" and (profile.table in (eos.BOUNCE_TABLE, eos.POE_TABLE)
                or (profile.table == eos.eos_l3.INTERFACE and eos.ETHERNET.fullmatch(key))
                or profile.table in eos.eos_acl.TABLES | eos.eos_dhcp.TABLES or eos_service_state or eos_bgp_state
                or eos_e21_state)))
        ios_dhcp_impact = platform in ios.PLATFORMS and profile.table in (ios.DHCP_POOL, ios.DHCP_RELAY)
        port_change = (port_change or ios_acl_state or ios_dhcp_impact or ios_service_state
                       or cisco_routing_state or cisco_port_change)
        junos_default_route = (platform == "junos" and profile.table == junos.ROUTE_TABLE
                               and junos.route_network(key).prefixlen == 0)
        ruckus_impact = (platform == "ruckus" and profile.table in (ruckus.TABLE, *ruckus.radio.TABLES)
                         and op == "update")
        fortios_dhcp = platform == "fortios" and profile.table == fortios.DHCP_TABLE
        registered_impact = registered is not None and registered.impact
        adc_impact = platform == "fortiadc" and profile.table in adapter.PROJECTED_FIELDS
        snmp_impact = ((platform, profile.table) == ("iosxe", cisco_snmp_vacm.VIEW)
                       or snmp_group and op == "update")
        if snmp_impact and request.endpoint_impact != key:
            raise Rejected(["endpoint_impact must name the exact SNMP object"], reason_codes=["endpoint_impact_required"])
        if (not (ios_subinterface or port_change or junos_default_route or policy or fortios_dhcp or phase2 or nat_object
                 or switch_port or ruckus_impact or group_impact or registered_impact or adc_impact or snmp_impact
                 or (platform == "fortios" and fortios.referenced_subnet_change(snapshot, profile, op, key, before,
                                                                                after)))
                and platform != "exos"):
            raise Rejected(["endpoint_impact is not supported for this platform, table or object"],
                           reason_codes=["action_unsupported"])
        document["endpoint_impact"] = key if fortios_dhcp or registered_impact else request.endpoint_impact
        if registered_impact:
            document["prechecks"].append("Explicit endpoint impact accepted for %s %s: the service or the traffic it"
                                         " carries may change" % (profile.table, key))
        elif policy:
            document["prechecks"].append("Explicit endpoint impact accepted for firewall policy " + key)
        elif junos_default_route:
            document["prechecks"].append("Explicit endpoint impact accepted for the default route " + key)
        elif platform == "junos" and profile.table in junos.routing.BGP_TABLES:
            document["prechecks"].append("Explicit endpoint impact accepted for %s: routing may change" % key)
        elif platform == "junos" and profile.table in junos.fltr.TABLES:
            document["prechecks"].append("Explicit endpoint impact accepted for %s: traffic may be filtered" % key)
        elif platform == "junos" and profile.table in junos.srx.TABLES:
            document["prechecks"].append("Explicit impact accepted for %s: a security boundary changes" % key)
        elif platform == "junos" and profile.table == junos.admin_access.DHCP:
            document["prechecks"].append("Explicit impact accepted for the entire VLAN %s: DHCP snooping may"
                                         " affect all clients in that VLAN" % request.endpoint_impact)
        elif platform == "junos" and profile.table in junos.ADMIN_PROFILES:
            document["prechecks"].append("Explicit endpoint impact accepted for " + key)
        elif platform == "junos" and profile.table in junos.dhcp.TABLES:
            document["prechecks"].append("Explicit endpoint impact accepted for %s: DHCP service may change" % key)
        elif eos_bgp_state or exos_bgp_peer:
            document["prechecks"].append("Explicit impact accepted for the BGP neighbor %s and its routes" % key)
        elif eos_service_state or nxos_service or ios_service_state or phase2:
            document["prechecks"].append("Explicit service impact accepted for %s" % key)
        elif ios_dhcp_impact:
            document["prechecks"].append("Explicit DHCP impact accepted for %s" % key)
        elif ruckus_impact:
            document["prechecks"].append("Explicit endpoint impact accepted for WLAN %s: connected clients may lose"
                                         " access" % key)
        elif group_impact:
            document["prechecks"].append("Explicit endpoint impact accepted for address group %s: the traffic of the"
                                         " active firewall policies that use it may change" % key)
        elif fortios_dhcp:
            document["prechecks"].append("Explicit impact accepted for the DHCP reservation %s: the address a client"
                                         " gets may change" % key)
        else:
            warning = ("the management service may be interrupted" if exos_service and profile.table in exos_services.TABLES
                       else "connected clients, phones and APs may lose traffic")
            document["prechecks"].append("Explicit endpoint impact accepted for %s: %s" % (key, warning))
    if lag_capacity is not None:
        document["junos_lag_capacity"] = lag_capacity
    if rstp_root is not None:
        document["junos_rstp_root"] = rstp_root
    if cisco_edge_gateway.ios_nat_vfr(platform, profile.table, snapshot.firmware, key):
        state = cisco_edge_gateway.nat_vfr_state(snapshot, key, after, undo_plan)
        document[cisco_edge_gateway.NAT_VFR_FIELD] = state
        document["rest_sha256"] = cisco_routing.digest(
            platform, snapshot, profile.table, key, omit_path=("interface " + key, cisco_edge_gateway.NAT_VFR))
        document["commands"] = cisco_edge_gateway.nat_vfr_commands(commands, after, state["after"])
        document["inverse"] = cisco_edge_gateway.nat_vfr_commands(inverse, before, state["before"])
    if platform in ios.PLATFORMS and profile.table == ios.MEMBER_TABLE:
        predicted_text = ios.member_snapshot_after(decode_snapshot(snapshot_raw), document)
        if batch_step:
            predicted_text = ios.batch_snapshot(predicted_text, snapshot.firmware, platform=platform)
        predicted_snapshot = ios.load(predicted_text, snapshot.firmware)
        document["member_digests"] = {
            "rest_after": ios.member_rest_digest(predicted_snapshot, key),
            "scope_before": ios.member_scope_digest(snapshot, key, before, after),
            "scope_after": ios.member_scope_digest(predicted_snapshot, key, before, after),
        }
        if journaled is not None and document["member_digests"]["scope_after"] != journaled["scope_before"]:
            raise Rejected(["the inverse will not restore the original EtherChannel configuration"])
    if adc_snmp:
        document["fortiadc_snmp"] = {"refs": adc_refs}
    if secret_table:
        secret_plan_check(profile, document)
        if op == "create":
            document["secret_operation"] = SECRET_CREATE
            document["secret_refs"] = {profile.attributes[name].writes: value for name, value in sorted(changes.items())
                                       if name in _secret_references(profile)}
    if exos_secret_table:
        # the undo of a secret object compares the rest of its own module only (_exos_exact_undo)
        document[EXOS_AAA_REST] = snapshot.aaa_rest_digest(profile.table, key)
        document["exos_secret"] = {"refs": dict(sorted(exos_refs.items())), "tags": {},
                                   "device_tags": {name: "" for name in aaa.device_attributes(
                                       profile.table, before, after)}}
        exos.exos_secrets.check_plan(aaa, profile.table, document)
    if registered is not None and not undo and not (secret_table and op == "create"):
        _validate_fortios_undo(profile, document, snapshot_raw, protected, trusthost_key=trusthost_key)
    if platform == "fortios":
        document["snapshot_input"] = fortios_redact.SNAPSHOT_INPUT
        document["secret_digest"] = getattr(snapshot_raw, "secret_digest", None)
        # Live undo and batch steps bypass the profile gate. Offline plans have no target device.
        if device is not None and (undo or batch_step) and selected.identity.model is not None:
            document["target_model"] = selected.identity.model
    if platform == "ruckus":
        document["ruckus_rest_bound"] = True
        document["snapshot_input"] = ruckus.SNAPSHOT_INPUT
    document["plan_sha256"] = plan_digest(document)
    if ports is not None:
        document["ports"] = sorted(snapshot.inventory, key=exos.port_order)
    return document, selected


def _validate_fortios_undo(profile, plan, snapshot_raw, protected, *, trusthost_key=None):
    from netops_admin.request import profile_undo_request

    batch = plugin_host.capability("plan.batch", "fortios")
    arguments = batch.undo_arguments(plan)
    try:
        request = profile_undo_request(profile, **arguments)
        predicted = _snapshot_after("fortios", None, decode_snapshot(snapshot_raw), plan)
        inverse = build_plan("fortios", predicted.encode("utf-8"), request, firmware=plan["firmware"],
                             protected=protected, undo=True, undo_plan=plan, trusthost_key=trusthost_key,
                             vdom=plan.get("vdom"))
    except Rejected as exc:
        raise plugin_host.to_role(batch.undo_refusal(plugin_host.to_api(exc))) from None
    batch.validate_fortios_undo(plan, inverse)


BATCH_UNSUPPORTED = "profile batches are available on NX-OS, EOS, Junos, FortiOS, IOS and IOS XE"


@plugin_host.converting()
def build_batch(platform, snapshot_raw, request, firmware=None, protected=None, *, device=None, check=None,
                undo_plan=None, manual_policy_uuid=False):
    """Plan ordered profile changes against each preceding predicted configuration."""
    from netops_admin import cisco_edge_gateway, ios
    from netops_admin.request import BATCH
    BATCH_PLATFORMS = _batch_platforms()
    BATCH_ROLLBACK = _batch_rollback()

    if platform not in BATCH_PLATFORMS:
        raise Rejected([BATCH_UNSUPPORTED], reason_codes=["action_unsupported"])
    adapter = adapter_for(platform)
    if platform == "fortios":
        batch = plugin_host.capability("plan.batch", platform)
        snapshot_raw = _fortios_plan_input(snapshot_raw, None)
    text = decode_snapshot(snapshot_raw)
    if platform == "fortios":
        batch.fortios_batch_allowed(request, _batch_firmware(platform, adapter, text, firmware))
    elif platform in ios.PLATFORMS:
        text = ios.batch_snapshot(text, firmware, platform=platform)
    start = text
    if platform == "junos" and undo_plan and verify(undo_plan, snapshot_raw, "after")["result"] != "match":
        raise Rejected(["the configuration differs from the state the undo was planned against"],
                       reason_codes=["plan_changed"])
    steps = []
    originals = list(reversed(undo_plan["batch_steps"])) if undo_plan else []
    seen_objects = set()
    for index, change in enumerate(request.changes):
        if change.op == "reboot" or change.table == junos_maintenance.TABLE:
            raise Rejected(["Junos reboot requires an individual operation"], reason_codes=["action_unsupported"])
        if cisco_routing.registered(platform, change.table):
            raise cisco_routing.refuse("Cisco routing dependencies are applied and undone as separately approved changes")
        profile = find_profile(platform, change.table, _batch_firmware(platform, adapter, text, firmware))
        if platform in ("eos", "fortios", *ios.PLATFORMS):
            # one object, one step: a second step would be planned against a prediction the device does not confirm
            if (change.table, change.key) in seen_objects:
                raise Rejected(["batch step %d repeats %s %s" % (index + 1, change.table, change.key)],
                               reason_codes=["action_unsupported"])
            seen_objects.add((change.table, change.key))
        if profile.action is not None:
            raise Rejected(["profile batches require reversible configuration changes"],
                           reason_codes=["action_only_table"])
        if platform in ios.PLATFORMS:
            ios.batch_scope(change, protected)
        original = originals[index] if originals else None
        volatile = batch.batch_volatile(request, index) if platform == "fortios" else []
        step = build_plan(platform, text.encode("utf-8"), change, firmware, protected,
                          undo=original is not None, undo_plan=original, device=device, batch_step=True,
                          batch_volatile=volatile, manual_policy_uuid=manual_policy_uuid)
        if platform == "fortios":
            step.update(batch.batch_step_fields(snapshot_raw, volatile))
        if not step["commands"] or not step["inverse"]:
            raise Rejected(["batch step %d does not change the configuration" % (index + 1)],
                           reason_codes=["action_unsupported"])
        if original is not None and not _batch_step_restored(platform, original, text, "after"):
            raise Rejected(["the configuration differs from the state the undo was planned against"],
                           reason_codes=["plan_changed"])
        if check:
            check(step, text, steps)
        if platform in ios.PLATFORMS:
            step["ios_batch_step"] = True
        step["plan_sha256"] = plan_digest(step)
        text = _snapshot_after(platform, adapter, text, step)
        if platform in ios.PLATFORMS:
            text = ios.batch_snapshot(text, firmware, platform=platform)
        if original is not None and not _batch_step_restored(platform, original, text, "before"):
            raise Rejected(["the predicted undo does not restore the original configuration"],
                           reason_codes=["plan_changed"])
        steps.append(step)
    first = steps[0]
    support = next((step["firmware_support"] for step in steps if not tested.is_tested(step["firmware_support"])),
                   first["firmware_support"])
    plan = dict(first, table=BATCH, key=BATCH, op="update", firmware_support=support,
                request_sha256=request.fingerprint(), batch_steps=steps, ignored_attributes=[],
                inverse_identity_changes=[],
                rollback_evidence=batch.BATCH_ROLLBACK if platform == "fortios" else BATCH_ROLLBACK[platform],
                prechecks=(["One exclusive candidate and one commit confirmed"] if platform == "junos"
                           else ["Each step is checked again on the device before it writes"]),
                predicted={side: {str(i): step["predicted"][side] for i, step in enumerate(steps, 1)}
                           for side in ("before", "after")},
                commands=_batch_commands(platform, steps, "commands"),
                inverse=_batch_commands(platform, reversed(steps), "inverse"))
    # the batch holds no field of its first step that is specific to one object (EOS interface state schema, ...)
    for field in ("target_model", "endpoint_impact", "port_impact", "state_schema", "ports", "cycle_action", "member_digests",
                  "service_outage", "cycle_state", "acl_attachment_links", "link_before", "junos_lag_capacity",
                  "lag_members", "junos_rstp_root", "policy_order", "policy_move_sha256", "policy_uuid_generated", "ios_batch_step",
                  cisco_edge_gateway.NAT_VFR_FIELD, EXOS_SAVE_MODE):
        plan.pop(field, None)
    if platform == "fortios":
        # the one device safeguard script returns every step: all inverses together must fit its limit
        fortios.check_cli_inverse(plan["inverse"])
    if platform == "junos":
        plan["batch_snapshots"] = {side: junos.batch_snapshot_digest(junos.load(value, firmware))
                                   for side, value in (("before", start), ("after", text))}
        if plan["batch_snapshots"]["before"] == plan["batch_snapshots"]["after"]:
            raise Rejected(["the Junos batch does not change the configuration"], reason_codes=["action_unsupported"])
        if undo_plan and plan["batch_snapshots"]["after"] != undo_plan["batch_snapshots"]["before"]:
            raise Rejected(["the predicted undo does not restore the original configuration"],
                           reason_codes=["plan_changed"])
    plan["plan_sha256"] = plan_digest(plan)
    return plan, text


def _batch_firmware(platform, adapter, text, firmware):
    if platform == "fortios":
        return plugin_host.capability("plan.batch", platform).batch_firmware(
            text, firmware, requests=plugin_host.host().request)
    return firmware or adapter.firmware_of(text)


def _snapshot_after(platform, adapter, text, step):
    if platform == "fortios":
        return plugin_host.plugin_call("prediction.snapshot_after", platform, dict(text=text, plan=step))
    return adapter.snapshot_after(text, step)


def _batch_commands(platform, steps, field):
    if platform == "junos":
        return junos.batch_commands(steps, field)
    return [line for step in steps for line in step[field]]


def _batch_step_restored(platform, step, text, side):
    # Batch predictions preserve the secrets from the initial read, so this check compares the public state.
    result = _verify(step, text.encode("utf-8"), side)
    if platform == "fortios":
        return plugin_host.capability("plan.batch", platform).batch_step_restored(step, result)
    return result["object_matches"] if platform == "junos" else result["result"] == "match"


def build_save_plan(device, snapshot_text, request, before):
    from netops_admin import ios, ios_save, nxos

    platform = device.platform
    save = ios_save if platform in ios.PLATFORMS else eos_save
    snapshot = adapter_for(platform).load(snapshot_text, device.firmware)
    profile = find_profile(platform, save.TABLE, snapshot.firmware)
    support = firmware_support(profile, snapshot.firmware)
    if platform in ios.PLATFORMS:
        snapshot_hash = before["running_sha256"]
    else:
        snapshot_hash = (nxos.save_snapshot_digest(snapshot_text) if platform == "nxos"
                         else hashlib.sha256(snapshot_text.encode("utf-8")).hexdigest())
    checks = ["Approve the plan_sha256 for the entire running/startup diff" if before["diff"]
              else "Running and startup configuration are identical"]
    plan = {
        "format": PLAN_FORMAT, "admin_version": netops_admin.__version__, "platform": platform, "firmware": snapshot.firmware,
        "firmware_support": support, "table": save.TABLE, "op": "save", "key": save.TABLE,
        "device": device.name, "request_id": request.request_id, "request_sha256": request.fingerprint(),
        "reason_characters": len(request.reason), "user_request_characters": len(request.user_request),
        "snapshot_sha256": snapshot_hash, "rest_sha256": snapshot_hash,
        "prechecks": checks, "commands": [save.COMMAND], "inverse": [],
        "predicted": {"before": before, "after": ios_save.after(before) if platform in ios.PLATFORMS else eos_save.parse_diff("")},
        "ignored_attributes": [], "inverse_identity_changes": [], "rollback_evidence": save.NO_UNDO,
        "safeguard_id": None,
    }
    plan["plan_sha256"] = plan_digest(plan)
    return plan


def build_cisco_action_plan(device, firmware, request, before, after, checks, commands, snapshot_hash, *, recovery=None):
    from netops_admin import cisco_restore
    from netops_admin.profiles import PLATFORM_NAMES

    support = {"status": tested.UNTESTED, "platform": PLATFORM_NAMES[device.platform],
               "device_version": firmware, "model": None, "tested_versions": [], "message": None}
    if recovery:
        evidence = f"Console recovery to the verified pre-restore configuration: {recovery}"
    elif request.op == cisco_restore.OP:
        evidence = "Checkpoints require a separate approved operation for recovery."
    else:
        evidence = "The upgrade commands form a manual plan."
    plan = {
        "format": PLAN_FORMAT, "admin_version": netops_admin.__version__, "platform": device.platform, "firmware": firmware,
        "firmware_support": support, "table": request.table, "op": request.op, "key": request.key,
        "device": device.name, "request_id": request.request_id, "request_sha256": request.fingerprint(),
        "reason_characters": len(request.reason), "user_request_characters": len(request.user_request),
        "snapshot_sha256": snapshot_hash, "rest_sha256": snapshot_hash,
        "prechecks": checks, "commands": commands, "inverse": [recovery] if recovery else [],
        "predicted": {"before": before, "after": after},
        "ignored_attributes": [], "inverse_identity_changes": [], "safeguard_id": None,
        "rollback_evidence": evidence,
    }
    if request.endpoint_impact is not None:
        plan["endpoint_impact"] = request.endpoint_impact
    plan["plan_sha256"] = plan_digest(plan)
    return plan


def build_fortios_runtime_plan(device, request, prepared, *, firmware, model, checksum):
    plan = plugin_host.capability("plan.batch", "fortios").build_fortios_runtime_plan(
        device, request, prepared, plan_format=PLAN_FORMAT, admin_version=netops_admin.__version__,
        firmware=firmware, model=model, checksum=checksum)
    plan["plan_sha256"] = plan_digest(plan)
    return plan


@plugin_host.converting()
def build_clear_plan(device, snapshot_text, request, target, before, *, firmware=None, model=None,
                     checksum=None) -> dict:
    from netops_admin import ios
    exos = _adapters()["exos"]

    if device.platform in FORTINET:
        maintenance_after = None
        if device.platform == "fortiadc":
            # execute may still supply a role target. Resolve it with the same validated request
            # so the plugin's HA and counter dispatch always sees its own action classes.
            maintenance = plugin_host.capability("plan.maintenance", device.platform)
            if request.table in maintenance.TABLES:
                target = maintenance.target(request, device)
                maintenance_after = maintenance.prediction(target, before)
            elif request.table in plugin_host.capability("plan.ha", device.platform).TABLES:
                target = plugin_host.plugin_call("fortiadc_ha_action.target", device.platform,
                                                dict(request=request, device=device))
            elif request.table in plugin_host.capability("plan.counters", device.platform).TABLES:
                target = plugin_host.plugin_call("fortiadc_counter_actions.target", device.platform, dict(request=request))
        fields = plugin_host.capability("plan.batch", device.platform).build_clear_plan(
            device, snapshot_text, request, target, before, requests=plugin_host.host().request,
            firmware=firmware, model=model, checksum=checksum, maintenance_after=maintenance_after)
    elif device.platform == "iosxe" and isinstance(target, cisco_capture_profiles.CaptureTarget):
        after = dict(before)
        commands = target.commands
        firmware = device.firmware
        snapshot_hash = ios.clear_snapshot_digest(snapshot_text)
        support = {"status": tested.UNTESTED, "platform": device.platform, "device_version": firmware,
                   "model": None, "tested_versions": [], "message": None}
        checks = ["Both accounts verified the capture point and local export name are unused"]
        scope = ["Capture only the selected ingress IPv4 transport flow on " + target.key]
        rollback = "Admin removes the temporary capture point and local PCAP. The device limits capture duration."
    elif device.platform in cisco_routing.PLATFORMS and request.table == cisco_bgp_profiles.REFRESH:
        after = dict(before)
        commands = [target.write]
        firmware = firmware or device.firmware
        snapshot_hash = cisco_bgp_profiles.config_digest(device.platform, snapshot_text)
        support = firmware_support(find_profile(device.platform, "bgp-neighbor", firmware), firmware,
                                   unmeasured_operation=True)
        checks = ["The check account identified the configured peer, session and route refresh capability"]
        scope = ["Send an inbound route refresh on the established IPv4 unicast session to " + target.key]
        rollback = "A BGP soft refresh has no Admin undo."
    elif device.platform == "junos":
        if request.op == "reboot":
            after = {name: before[name] for name in ("hostname", "model", "version")}
            scope = ["A new boot and fresh logins with both accounts must return the expected version."]
        elif request.op == "failover":
            after = junos.srx.predict_failover(target, before)
            scope = [f"Redundancy group {target.key} moves from {before['primary']} to {after['primary']}."]
        else:
            after, scope = junos_clear.prediction(request.table, target, before)
        commands = [target.write]
        firmware = (before["version"] if request.op == "reboot" else
                    junos.firmware_of(snapshot_text) if request.op == "failover" else device.firmware)
        snapshot_hash = hashlib.sha256(snapshot_text.encode("utf-8")).hexdigest()
        if request.op == "reboot":
            support = tested.support("junos", firmware, ("26.2R1.7",), function="standalone reboot")
        elif request.op == "failover":
            support = {"status": tested.UNTESTED, "platform": "junos", "device_version": firmware,
                       "model": None, "tested_versions": [], "message": None}
        else:
            support = tested.support("junos", firmware, junos_clear.FIRMWARE, function="this clear operation")
        checks = ["target read with the check account"]
        rollback = ("A reboot has no Admin undo. Use the independent console if management does not return."
                    if request.op == "reboot" else
                    "Manual failover changes cluster state. Reset the redundancy group's manual override through "
                    "the independent management path after reviewing the node state."
                    if request.op == "failover" else
                    "Cleared counters, learned entries and BGP refreshes cannot be restored by Admin.")
    elif device.platform == "eos":
        after, scope, command = eos_clear.prediction(request.table, target, before)
        commands = [command]
        snapshot_hash = eos_clear.config_digest(snapshot_text)
        support = tested.support("eos", firmware, eos_clear.FIRMWARE, function="this clear operation")
        checks = ["target read with the check account"]
        rollback = "Cleared counters, cache entries and the earlier BGP exchange cannot be restored by Admin."
    elif device.platform == "nxos":
        after, scope = nxos_clear.prediction(request.table, target, before)
        commands = [target.write]
        snapshot_hash = nxos_clear.config_digest(snapshot_text)
        support = tested.support("nxos", firmware, nxos_clear.FIRMWARE, function="this clear operation")
        checks = ["target read with the check account"]
        rollback = "Cleared counters and cache entries cannot be restored by Admin."
    elif device.platform in ios.PLATFORMS:
        after, scope = _ios_clear_prediction(target, before)
        e09_clear = request.table in (cisco_port_auth.REAUTH, cisco_management_auth.CLEAR)
        if ((e09_clear and request.endpoint_impact != request.key)
                or (not e09_clear and device.platform == "iosxe" and ios.clear_active(target, before)
                    and request.endpoint_impact is None)):
            raise Rejected(["the clear requires endpoint_impact naming the request key"],
                           reason_codes=["endpoint_impact_required"])
        commands = [cisco_port_auth.clear_command(before) if target.table == cisco_port_auth.REAUTH else target.write]
        firmware = device.firmware
        snapshot_hash = ios.clear_snapshot_digest(snapshot_text)
        versions = (ios.WIRELESS_FIRMWARE if request.table == ios.WIRELESS_CLIENT
                    else ios.CLEAR_FIRMWARE[request.table])
        if versions:
            support = tested.support(device.platform, firmware, versions, function="this clear operation")
        else:
            support = {"status": tested.UNTESTED, "platform": device.platform, "device_version": firmware,
                       "model": None, "tested_versions": [], "message": None}
        checks = ["IOS clear scope verified with the check account"]
        rollback = ("The previous authentication or VTY session cannot be restored by Admin." if e09_clear else
                    "The client can reconnect. The previous wireless association cannot be restored by Admin."
                    if request.table == ios.WIRELESS_CLIENT
                    else "Cleared counters and cache entries cannot be restored by Admin.")
    else:
        after, scope = _exos_clear_prediction(request, target, before)
        commands = [target.write]
        firmware = device.firmware
        snapshot_hash = hashlib.sha256(snapshot_text.encode("utf-8")).hexdigest()
        support = tested.support("exos", firmware, exos.CLEAR_FIRMWARE, function="this clear operation")
        checks = ["target read with the check account"]
        rollback = "Cleared counters and cache entries cannot be restored by Admin."
    if device.platform not in FORTINET:
        fields = dict(firmware=firmware, firmware_support=support, key=target.key,
                      snapshot_sha256=snapshot_hash, rest_sha256=snapshot_hash,
                      prechecks=[*checks, *scope], commands=commands,
                      predicted={"before": before, "after": after}, rollback_evidence=rollback)
    plan = {
        "format": PLAN_FORMAT, "admin_version": netops_admin.__version__, "platform": device.platform,
        "table": request.table, "op": request.op, "device": device.name,
        "request_id": request.request_id, "request_sha256": request.fingerprint(),
        "reason_characters": len(request.reason), "user_request_characters": len(request.user_request),
        "inverse": [], "ignored_attributes": [], "inverse_identity_changes": [], "safeguard_id": None, **fields,
    }
    if device.platform in cisco_routing.PLATFORMS and request.table == cisco_bgp_profiles.REFRESH:
        plan["endpoint_impact"] = request.endpoint_impact
    if request.op in ("failover", "reboot"):
        plan["endpoint_impact"] = target.key
    if request.op == "reboot":
        plan[junos_maintenance.WINDOW] = device.junos_reboot_return_seconds
        plan["host_key_fingerprint"] = device.host_key_fingerprint
        plan["prechecks"].append("Check admin_status within %d seconds of the reboot request." % plan[junos_maintenance.WINDOW])
    if device.platform in ios.PLATFORMS and request.endpoint_impact is not None:
        plan["endpoint_impact"] = target.key
    plan["plan_sha256"] = plan_digest(plan)
    return plan


def _ios_clear_prediction(target, before):
    from netops_admin import ios

    if target.table in (cisco_port_auth.REAUTH, cisco_management_auth.CLEAR):
        if len(before["entries"]) != 1:
            raise Rejected(["the selected scope has no single identifiable session"], reason_codes=["clear_no_entry"])
        effect = "restart client authentication on" if target.table == cisco_port_auth.REAUTH else "disconnect VTY"
        return dict(before, entries=[]), [effect + " " + target.key]
    if target.table == ios.WIRELESS_CLIENT:
        if len(before["entries"]) != 1:
            raise Rejected(["the selected wireless client is absent"], reason_codes=["clear_no_entry"])
        return dict(before, entries=[]), [f"Disconnect only the wireless client {target.key}"]
    if target.table == "port-counters":
        return (dict(before, counters=dict.fromkeys(ios.CLEAR_COUNTER_NAMES, 0), last_clearing="00:00:00"),
                ["interface %s: show interfaces counters will be reset" % target.port])
    entries = before["entries"]
    if not entries or not any(row["dynamic"] for row in entries):
        raise Rejected(["the selected IOS scope has no dynamic entry to clear"], reason_codes=["clear_no_entry"])
    if target.table != "fdb" or target.port is None:
        if len(entries) != 1:
            raise Rejected(["the selected IOS address matches multiple entries"], reason_codes=["clear_ambiguous_entry"])
    return (dict(before, entries=[]),
            ["%s %s%s: %d dynamic entries in scope" % (target.table, target.key,
             " in VRF " + target.vrf if target.vrf else "", len(entries))])


def _exos_clear_prediction(request, target, before):
    exos = _adapters()["exos"]

    if request.table == "port-counters":
        after = dict(before, counters=dict.fromkeys(exos.CLEAR_COUNTER_NAMES, 0))
    else:
        entries = before["entries"]
        dynamic = [entry for entry in entries if entry["dynamic"]]
        if not dynamic:
            raise Rejected(["the selected scope has no learned entry to clear"], reason_codes=["clear_no_entry"])
        if target.scope in ("mac", "ip") and len(dynamic) != 1:
            raise Rejected(["the selected address matches multiple learned entries"], reason_codes=["clear_ambiguous_entry"])
        # EXOS 33.6.1.14 also evicts a static IPv6 neighbor at the selected address (switch maintenance live measurement).
        if request.table == "neighbor-discovery" and len(entries) != 1:
            raise Rejected(["the selected IPv6 address has other entries that clear could evict"],
                           reason_codes=["clear_ambiguous_entry"])
        after = dict(before, entries=[entry for entry in entries if not entry["dynamic"]])
    if request.table == "port-counters":
        scope = ["port %s: all %d traffic counters are reset" % (target.value, len(exos.CLEAR_COUNTER_NAMES))]
    else:
        # the preview names how many learned entries the clear removes (a VLAN scope can be large)
        scope = ["%s %s: %d learned (dynamic) entries will be cleared, %d other entries stay"
                 % (request.table, target.key, len(dynamic), len(entries) - len(dynamic))]
    return after, scope


PLAN_FIELDS = frozenset((
    "format", "admin_version", "platform", "firmware", "table", "op", "key", "device", "request_id",
    "request_sha256", "reason_characters", "user_request_characters", "snapshot_sha256", "rest_sha256",
    "prechecks", "commands", "inverse", "predicted", "ignored_attributes", "inverse_identity_changes",
    "rollback_evidence", "plan_sha256", "safeguard_id",
))


def _clear_tables(platform=None):
    # The execution export requests all tables. A reader needs only the current family.
    from netops_admin import ios
    exos = _adapters()["exos"]

    ft = plugin_host.capability("plan.batch", "fortios").CLEAR_TABLES if platform is None or platform in FORTINET else {}
    return {"exos": exos.CLEAR_TABLES, **ft,
            "junos": junos_clear.TABLES, "nxos": (*nxos_clear.TABLES, cisco_bgp_profiles.REFRESH), "eos": eos_clear.TABLES,
            "ios": (*ios.CLEAR_TABLES, cisco_bgp_profiles.REFRESH),
            "iosxe": (*ios.CLEAR_TABLES, ios.WIRELESS_CLIENT, cisco_bgp_profiles.REFRESH, cisco_capture_profiles.EPC)}


PLAN_TEXTS = ("format", "admin_version", "table", "key", "request_sha256", "snapshot_sha256", "rest_sha256",
              "plan_sha256", "rollback_evidence")
PLAN_OPTIONAL_TEXTS = ("firmware", "device", "request_id", "safeguard_id")
PLAN_COUNTS = ("reason_characters", "user_request_characters")
PLAN_TEXT_LISTS = ("prechecks", "commands", "inverse", "ignored_attributes", "inverse_identity_changes")


def _texts(value) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _typed(plan) -> bool:
    ADAPTERS = _adapters()
    PLAN_OPS = _plan_ops()

    return (isinstance(plan["platform"], str) and plan["platform"] in ADAPTERS and plan["op"] in PLAN_OPS
            and all(isinstance(plan[name], str) for name in PLAN_TEXTS)
            and all(plan[name] is None or isinstance(plan[name], str) for name in PLAN_OPTIONAL_TEXTS)
            and all(isinstance(plan[name], int) and not isinstance(plan[name], bool) and plan[name] >= 0
                    for name in PLAN_COUNTS)
            and all(_texts(plan[name]) for name in PLAN_TEXT_LISTS)
            and all(side is None or isinstance(side, dict) for side in plan["predicted"].values()))


def _checks(platform="fortios"):
    return plugin_host.capability("plan.secrets", "fortiadc" if platform == "fortiadc" else "fortios")


def _secret_references(profile):
    return _checks()._secret_references(profile)


def _fortios_change_secrets(profile, changes, before=None, after=None):
    return _checks()._fortios_change_secrets(profile, changes, before, after,
                                            configuration=plugin_host.host().configuration)


def _fortios_target_secrets(profile, target, *, existing):
    return _checks()._fortios_target_secrets(profile, target, existing=existing,
                                            configuration=plugin_host.host().configuration)


def _fortios_rule_7(profile, snapshot, request):
    _checks()._fortios_rule_7(profile, snapshot, request, configuration=plugin_host.host().configuration)


def _read_snapshot_input(plan) -> None:
    """Require the current public form for plans that use a configuration snapshot."""
    from netops_admin import ruckus

    marked = "snapshot_input" in plan or "secret_digest" in plan
    if plan.get("platform") == "ruckus":
        if not marked:
            raise redaction_changed()
        if plan.get("snapshot_input") != ruckus.SNAPSHOT_INPUT or "secret_digest" in plan:
            raise StateUnreadable(["the plan names a snapshot input form this Admin does not read"])
        return
    if plan["platform"] in FORTINET:
        _checks(plan["platform"])._read_snapshot_input(plan, errors=plugin_host.host().errors)
    elif marked:
        raise StateUnreadable(["the plan names a snapshot input form this Admin does not read"])


def _reject_foreign_fortinet_fields(plan):
    """Reject Fortinet-only operations and fields even when the plugin is absent."""
    fortios_write_scope = plugin_host.exports("fortios_write_scope")

    if "vdom" in plan:
        raise plugin_host.to_role(fortios_write_scope.refuse("the plan has an invalid FortiOS VDOM scope"))
    if {"accounts_fp", "trust_before", "trust_after"} & plan.keys():
        raise Rejected(["plan holds unexpected administrator and trusthost fingerprints"])
    if {"api_checksum", "api_return_checksum"} & plan.keys():
        raise Rejected(["plan holds invalid API administrator checksums"])
    if "lab_measurement_pin" in plan:
        raise Rejected(["plan holds an invalid lab measurement SSH host key fingerprint"])
    if "batch_volatile" in plan:
        raise Rejected(["plan holds invalid objects of a FortiOS batch whose identity the rest ignores"])
    if "service_outage" in plan:
        raise Rejected(["plan holds an invalid service outage"])
    if "fortiadc_audit_rest_sha256" in plan:
        raise Rejected(["plan holds an invalid FortiADC configuration scope digest"])
    if "fortiadc_ha_role" in plan:
        raise Rejected(["plan holds an invalid FortiADC HA role"])
    if "policy_order" in plan:
        raise Rejected(["plan holds an invalid firewall policy order"])
    if plan["op"] == "move" or "policy_move_sha256" in plan:
        raise Rejected(["plan holds an invalid move operation"])
    if "policy_uuid_generated" in plan:
        raise Rejected(["plan holds an invalid original UUID for firewall policy recreation"])
    if "wireless_impact" in plan:
        raise Rejected(["plan holds invalid FortiAP profile impact"])
    if plan["op"] == "execute":
        raise Rejected(["plan holds an invalid FortiADC execute operation"])
    if REST_SCOPE in plan:
        raise Rejected(["plan holds an invalid rest scope"])
    if "fortiadc_snmp" in plan:
        raise Rejected(["plan holds invalid FortiADC SNMPv3 credential references"])


def _optional_plan_fields():
    from netops_admin import cisco_accounts, cisco_edge_gateway, eos_snmp_user
    exos_services = plugin_host.xt_layer("plan.exos_services")

    return {
        "ports", "firmware_support", "target_model", "endpoint_impact", "port_impact", "cycle_action", "member_digests",
        "service_outage", "cycle_state", "state_schema", "acl_attachment_links", "link_before",
        "lag_members", "junos_lag_capacity", "junos_rstp_root", "exos_acl_file_sha256", "batch_steps",
        "batch_snapshots", "fortiadc_ha_role", "fortiadc_audit_rest_sha256", "fortiadc_snmp", "policy_order", "policy_move_sha256",
        "policy_uuid_generated", "batch_volatile", "ios_batch_step", "oneshot", "snapshot_input",
        "secret_digest", "accounts_fp", "trust_before", "trust_after", "host_key_fingerprint",
        "lab_measurement_pin", "cisco_link_was_up", cisco_accounts.FIELD, "ruckus_community_tag",
        "ruckus_rest_bound", cisco_edge_gateway.NAT_VFR_FIELD, cisco_snmp_vacm.OPERATIONAL_NOTIFY,
        "exos_secret", EXOS_AAA_REST, exos_services.FACTORY_FIELD, junos_aaa.STATE, junos_aaa.AUTHORIZATION,
        junos_maintenance.WINDOW, "wireless_impact", "vdom", "api_checksum", "api_return_checksum",
        eos_snmp_user.VAULT,
        "ruckus_smart_roam_bound", "ruckus_user_login", "ruckus_user_password_tag",
        EXOS_SAVE_MODE, SECURITY_MODES, REST_SCOPE, *SECRET_PLAN_FIELDS,
    }


@plugin_host.converting()
def _read_plan(plan) -> dict:
    from netops_admin import (
        cisco_accounts, cisco_edge_gateway, cisco_maintenance, cisco_restore, eos, eos_maintenance, eos_snmp_user,
        ios, ios_save, nxos, ruckus, oneshot,
    )
    from netops_admin.config import PIN
    from netops_admin.profiles import CISCO_EXEC_ACTIONS, RUNTIME_TABLES
    from netops_admin.request import BATCH, MAX_BATCH_STEPS, endpoint_impact_scope
    exos_save = plugin_host.xt_layer("adapter.exos_save")
    acl = plugin_host.xt_layer("plan.exos_acl")
    exos = _adapters()["exos"]
    exos_g46 = plugin_host.xt_layer("plan.exos_g46")
    membership = plugin_host.xt_layer("plan.membership")
    fortios_scoped_actions = plugin_host.exports("fortios_scoped_actions")
    IMPACT_PLATFORMS = _impact_platforms()
    BATCH_PLATFORMS = _batch_platforms()

    schema_runtime = plugin_host.exports("schema_runtime")
    if schema_runtime.is_plan(plan):
        return schema_runtime.read_plan(plan, host=plugin_host.host())
    require_current_plan(plan)
    if (not isinstance(plan, dict)
            or set(plan) - _optional_plan_fields() != PLAN_FIELDS
            or plan.get(EXOS_SAVE_MODE, EXOS_SAVE_MODES[0]) not in EXOS_SAVE_MODES
            or plan.get("format") != PLAN_FORMAT):
        raise Rejected(["plan is not a %s document" % PLAN_FORMAT])
    predicted = plan["predicted"]
    if not isinstance(predicted, dict) or set(predicted) != {"before", "after"}:
        raise Rejected(["plan has no prediction"])
    if not _typed(plan) or ("firmware_support" in plan and not tested.valid(plan["firmware_support"])):
        raise Rejected(["plan holds a value of the wrong type"])
    if "target_model" in plan and (
            plan["platform"] != "fortios" or "batch_steps" in plan
            or not isinstance(plan["target_model"], str) or not plan["target_model"]):
        raise Rejected(["plan holds an invalid target model"])
    if SECURITY_MODES in plan and not gate.valid_plan_field(plan[SECURITY_MODES]):
        raise Rejected(["plan holds invalid security modes"])
    if cisco_snmp_vacm.OPERATIONAL_NOTIFY in plan and (
            (plan["platform"], plan["table"]) != ("iosxe", cisco_snmp_vacm.GROUP)
            or not isinstance(plan[cisco_snmp_vacm.OPERATIONAL_NOTIFY], str)
            or not cisco_snmp_vacm.GENERATED_VIEW.fullmatch(plan[cisco_snmp_vacm.OPERATIONAL_NOTIFY])):
        raise Rejected(["plan holds an invalid IOS XE generated notification binding"])
    if "ruckus_rest_bound" in plan and (plan["platform"] != "ruckus" or plan["ruckus_rest_bound"] is not True):
        raise Rejected(["plan holds an invalid Ruckus rest digest marker"])
    if plan["platform"] == "ruckus" and "ruckus_rest_bound" not in plan:
        raise Rejected(["the Ruckus plan must bind the rest digest"])
    roaming = plan["platform"] == "ruckus" and plan["table"] == ruckus.radio.ROAMING_TABLE
    if "ruckus_smart_roam_bound" in plan and (not roaming or plan["ruckus_smart_roam_bound"] is not True):
        raise Rejected(["plan holds an invalid SmartRoam transition marker"])
    if (roaming and (predicted["before"] or {}).get("smart-roam") != (predicted["after"] or {}).get("smart-roam")
            and "ruckus_smart_roam_bound" not in plan):
        raise Rejected(["the original Ruckus plan does not bind the SmartRoam factor transition"],
                       reason_codes=["ruckus_smart_roam_unbound"])
    if "ruckus_community_tag" in plan and (
            plan["platform"] != "ruckus" or plan["table"] not in (ruckus.management.SNMP_TABLE,
                                                                     ruckus.management.TRAP_TABLE)
            or not isinstance(plan["ruckus_community_tag"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", plan["ruckus_community_tag"])):
        raise Rejected(["plan holds an invalid Ruckus community tag"])
    local_user = plan["platform"] == "ruckus" and plan["table"] == ruckus.ruckus_users.TABLE
    tag = plan.get("ruckus_user_password_tag")
    if "ruckus_user_password_tag" in plan and (
            not local_user or plan["op"] not in ("create", "delete")
            or not isinstance(tag, str) or re.fullmatch(r"[0-9a-f]{64}", tag) is None):
        raise Rejected(["plan holds an invalid Ruckus user password tag"])
    if "ruckus_user_login" in plan and (
            not local_user or plan["op"] != "create" or type(plan["ruckus_user_login"]) is not bool or tag is None):
        raise Rejected(["plan holds an invalid Ruckus user login proof requirement"])
    if "cisco_link_was_up" in plan and (
            plan["platform"] not in cisco_port_settings.PLATFORMS
            or plan["table"] not in cisco_port_settings.link.TABLES
            or type(plan["cisco_link_was_up"]) is not bool):
        raise Rejected(["plan holds an invalid Cisco link state"])
    checks = _checks(plan["platform"]) if plan["platform"] in FORTINET else None
    if checks is None:
        _reject_foreign_fortinet_fields(plan)
    else:
        maintenance = plugin_host.capability("plan.maintenance", "fortiadc")
        checks.check_admin_scope(plan)
    if "host_key_fingerprint" in plan and (
            ((checks is None or not checks.is_admin_plan(plan))
             and (plan["platform"], plan["table"]) != ("junos", junos_maintenance.TABLE))
            or not isinstance(plan["host_key_fingerprint"], str) or not PIN.fullmatch(plan["host_key_fingerprint"])):
        raise Rejected(["plan holds an invalid SSH host key fingerprint"])
    if checks is not None:
        checks.check_measurement_pin(plan)
    if "exos_acl_file_sha256" in plan and (
            (plan.get("platform"), plan.get("table")) != ("exos", acl.BINDING)
            or not isinstance(plan["exos_acl_file_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", plan["exos_acl_file_sha256"])):
        raise Rejected(["plan holds an invalid Switch Engine ACL file digest"])
    if "exos_secret" in plan and not exos.exos_secrets.valid_plan_field(plan):
        raise Rejected(["plan holds an invalid Switch Engine secret binding"])
    if EXOS_AAA_REST in plan and ("exos_secret" not in plan or not isinstance(plan[EXOS_AAA_REST], str)
                                  or not re.fullmatch(r"[0-9a-f]{64}", plan[EXOS_AAA_REST])):
        raise Rejected(["plan holds an invalid Switch Engine secret object module digest"])
    if checks is not None:
        checks.check_batch_volatile(plan, texts=_texts)
    if "ios_batch_step" in plan and (plan["platform"] not in ios.PLATFORMS or plan["ios_batch_step"] is not True
                                    or plan["table"] not in ios.BATCH_TABLES):
        raise Rejected(["plan holds an invalid IOS batch step"])
    if checks is not None:
        checks.check_adc_scope(plan, texts=_texts)
    exos_impact = plan["platform"] == "exos" and plan["table"] in (
        "ports", exos.BOUNCE_TABLE, exos.POE_CYCLE_TABLE, *exos.DHCP_TABLES, *exos.SCOPED_TABLES)
    exos_endpoint_impact = exos_impact or (plan["platform"] == "exos"
                                          and plan["table"] in (exos_g46.PEER, acl.BINDING)) or (
        # the VLAN membership of ports (1.0.19): a removal on a trunk, a master or a port with a Bridge neighbor
        plan["platform"] == "exos" and (plan["table"] == "vlan-membership" or (
            plan["table"] == "vlan" and exos.plan_kind(plan["predicted"]["before"], plan["predicted"]["after"]) == "ports")))
    ruckus_impact = (plan["platform"] == "ruckus" and plan["table"] in (ruckus.TABLE, *ruckus.radio.TABLES)
                     and plan["op"] == "update")
    fortinet_impact = checks is not None and checks.check_endpoint_impact(
        plan, texts=_texts, maintenance_tables=maintenance.TABLES)
    # Accept legacy DHCP group receipts so they can be inspected and undone.
    impact_scopes = (plan["key"], endpoint_impact_scope(plan["table"], plan["key"]))
    if "endpoint_impact" in plan and (
            (plan["platform"] not in IMPACT_PLATFORMS and not (exos_endpoint_impact or fortinet_impact or ruckus_impact))
            or (plan["platform"] == "nxos" and not nxos.impact_table(plan["table"])
                and plan["table"] not in cisco_port_settings.TABLES
                and not cisco_routing.registered("nxos", plan["table"])
                and plan["table"] not in CISCO_EXEC_ACTIONS.values()
                and plan["table"] != cisco_bgp_profiles.REFRESH)
            or plan["endpoint_impact"] not in impact_scopes):
        raise Rejected(["plan holds an invalid endpoint impact confirmation"])
    if "port_impact" in plan:
        impact = plan["port_impact"]
        discovery_platform = plan["platform"] in (*ios.PLATFORMS, "eos", "junos", "exos")
        discovery_action = ((discovery_platform and "oneshot" in plan)
                            or (plan["platform"], plan["table"]) == ("nxos", nxos.BOUNCE_TABLE))
        nxos_impact = (plan["platform"] == "nxos" and
                       plan["table"] in ("interface", nxos.MEMBERSHIP_TABLE, nxos.BOUNCE_TABLE))
        fields = set()
        if nxos_impact:
            fields = {"link", "mode", "vlan", "learned_macs"}
        elif exos_impact:
            fields = {"tagged_vlans", "lag_ports", "link", "lldp", "learned_macs"}
        if (not (fields or discovery_action) or "endpoint_impact" not in plan or not isinstance(impact, dict)
                or set(impact) - {"neighbors", "discovery_tagged"} != fields
                or not all(isinstance(impact[field], str) for field in fields)
                or ("neighbors" in impact and (not discovery_action or not endpoint_neighbors.valid(
                    impact["neighbors"], cdp=plan["platform"] in (*ios.PLATFORMS, "nxos"))))
                or ("discovery_tagged" in impact and (plan["platform"] not in (*ios.PLATFORMS, "nxos")
                    or type(impact["discovery_tagged"]) is not bool
                    or not endpoint_neighbors.approved_switch(plan)))
                or not impact):
            raise Rejected(["plan holds invalid port impact"])
    if "cycle_action" in plan and (plan["platform"] != "exos" or plan["op"] != "update" or
            {"inline-power": "poe-cycle", exos.BOUNCE_TABLE: "port-bounce"}.get(plan["table"]) != plan["cycle_action"]):
        raise Rejected(["plan holds an invalid Switch Engine cycle action"])
    if checks is not None:
        checks.check_vdom_commands(plan)
    if plan["table"] == eos_maintenance.BOOT_TABLE:
        eos_maintenance.validate_boot_plan(plan)
    if plan["table"] == eos_maintenance.RESTORE_TABLE:
        eos_maintenance.validate_restore_plan(plan)
    if (plan["platform"], plan["table"]) == ("eos", eos_snmp_user.TABLE) or eos_snmp_user.VAULT in plan:
        eos_snmp_user.validate_plan(plan)
    cisco_accounts.check_plan(plan)
    if checks is not None:
        checks.check_wireless_impact(plan)
    atomic_batch = plan["platform"] == "junos" and "batch_steps" in plan
    if atomic_batch or "batch_snapshots" in plan:
        digests = plan.get("batch_snapshots")
        if (not atomic_batch or not isinstance(digests, dict) or set(digests) != {"before", "after"}
                or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
                       for value in digests.values()) or digests["before"] == digests["after"]):
            raise Rejected(["plan holds invalid Junos batch snapshots"])
    if "batch_steps" in plan:
        steps = plan["batch_steps"]
        if (plan["platform"] not in BATCH_PLATFORMS or plan["table"] != BATCH or plan["key"] != BATCH or plan["op"] != "update"
                or not isinstance(steps, list) or not 2 <= len(steps) <= MAX_BATCH_STEPS
                or any(not isinstance(step, dict) or "batch_steps" in step for step in steps)):
            raise Rejected(["plan holds an invalid profile batch"])
        for step in steps:
            _read_plan(step)
            if checks is not None:
                checks.check_batch_snapshot(plan, step)
            if (step["format"] != PLAN_FORMAT or step["op"] not in ("create", "update", "delete")
                    or not step["commands"] or not step["inverse"] or step["safeguard_id"] is not None
                    or (plan["platform"] in ios.PLATFORMS and not step.get("ios_batch_step"))
                    or any(step[field] != plan[field] for field in ("device", "platform", "firmware"))):
                raise Rejected(["plan holds an invalid profile batch step"])
        if (plan["commands"] != _batch_commands(plan["platform"], steps, "commands")
                or plan["inverse"] != _batch_commands(plan["platform"], reversed(steps), "inverse")
                or any(predicted[side] != {str(i): step["predicted"][side] for i, step in enumerate(steps, 1)}
                       for side in predicted)):
            raise Rejected(["plan holds inconsistent profile batch steps"])
    if plan["table"] in RUNTIME_TABLES.get(plan["platform"], ()):
        fortios_scoped_actions.check_plan(plan)
    if plan["op"] == "clear" and (plan["table"] not in _clear_tables(plan["platform"]).get(plan["platform"], ())
                                  or plan["inverse"] or plan["safeguard_id"] is not None
                                  or any(side is None for side in predicted.values())):
        raise Rejected(["plan holds an invalid clear operation"])
    if junos_aaa.STATE in plan:
        state = plan[junos_aaa.STATE]
        if (plan["platform"] != "junos" or plan["table"] not in junos_aaa.TARGETS
                or not isinstance(state, dict) or set(state) - {"tag", "sealed", "committed_tag"}
                or not re.fullmatch(r"[a-f0-9]{64}", str(state.get("tag", "")))
                or ("sealed" in state and (plan["op"] != "delete"
                    or not re.fullmatch(r"(?:[a-f0-9]{2}){29,512}", str(state["sealed"]))))
                or ("committed_tag" in state and (plan["op"] != "create"
                    or not re.fullmatch(r"[a-f0-9]{64}", str(state["committed_tag"]))))):
            raise Rejected(["plan holds invalid Junos AAA state"])
    if junos_aaa.AUTHORIZATION in plan:
        authorizations = plan[junos_aaa.AUTHORIZATION]
        if (plan["platform"] != "junos" or plan["table"] not in junos_aaa.TABLES
                or not isinstance(authorizations, dict) or set(authorizations) != {"write", "check"}
                or not all(junos_aaa.valid_authorization(value) for value in authorizations.values())):
            raise Rejected(["plan holds invalid Junos AAA authorization"])
    if plan["op"] == "reboot" or plan["table"] == junos_maintenance.TABLE or junos_maintenance.WINDOW in plan:
        after, before = predicted["after"], predicted["before"]
        window = plan.get(junos_maintenance.WINDOW, junos_maintenance.RETURN_SECONDS)
        if (plan["platform"] != "junos" or plan["op"] != "reboot"
                or plan["table"] != plan["key"] or plan["key"] != junos_maintenance.TABLE
                or plan.get("endpoint_impact") != plan["key"] or plan["inverse"]
                or plan["safeguard_id"] is not None or not isinstance(before, dict) or not isinstance(after, dict)
                or set(after) != {"hostname", "model", "version"} or set(before) != {*after, "boot_time"}
                or any(not isinstance(value, str) or before[name] != value for name, value in after.items())
                or type(before["boot_time"]) is not int or before["boot_time"] <= 0
                or plan["commands"] != [junos_maintenance.COMMAND] or type(window) is not int
                or not junos_maintenance.MIN_RETURN_SECONDS <= window <= junos_maintenance.MAX_RETURN_SECONDS):
            raise Rejected(["plan holds an invalid Junos reboot operation"])
    if plan["op"] == "failover":
        if (plan["platform"] != "junos" or plan["table"] != junos.srx.FAILOVER
                or plan.get("endpoint_impact") != plan["key"] or plan["inverse"]
                or plan["safeguard_id"] is not None or any(side is None for side in predicted.values())):
            raise Rejected(["plan holds an invalid Junos failover operation"])
        primary = predicted["after"].get("primary")
        if primary not in ("node0", "node1"):
            raise Rejected(["plan holds an invalid Junos failover node"])
        target = junos.srx.failover_target(plan["key"], {"node": int(primary[-1])})
        if plan["commands"] != [target.write] or predicted["after"] != junos.srx.predict_failover(target, predicted["before"]):
            raise Rejected(["plan holds an inconsistent Junos failover operation"])
    if checks is not None:
        checks.check_adc_actions(plan, maintenance_commands={
            maintenance.REBOOT: [maintenance.REBOOT_COMMAND], maintenance.FIRMWARE: []})
    if plan["table"] == cisco_bgp_profiles.REFRESH and plan["platform"] in cisco_routing.PLATFORMS and (
            plan["op"] != "clear" or plan.get("endpoint_impact") != plan["key"]
            or plan["commands"] != [cisco_bgp_profiles.refresh_target(
                plan["platform"], plan["key"], {"mode": "soft-in"}).write]):
        raise Rejected(["plan holds an invalid Cisco BGP soft refresh"])
    if plan["table"] == cisco_capture_profiles.EPC:
        cisco_capture_profiles.capture_from_plan(plan)
    if checks is not None:
        checks.check_station_command(plan)
    if plan["table"] == ios.WIRELESS_CLIENT and (
            plan["platform"] != "iosxe" or plan["op"] != "clear"
            or plan.get("endpoint_impact") != plan["key"]
            or plan["commands"] != [ios.clear_target(ios.WIRELESS_CLIENT, plan["key"], {}).write]):
        raise Rejected(["plan holds an invalid wireless client clear"])
    if plan["op"] == "save" and plan["platform"] in ("eos", "nxos") and not eos_save.valid_plan(plan):
        raise Rejected(["plan holds an invalid save operation"])
    if plan["op"] == "save" and plan["platform"] in ios.PLATFORMS and not ios_save.valid_plan(plan):
        raise Rejected(["plan holds an invalid IOS save operation"])
    if plan["op"] == cisco_restore.OP and not cisco_restore.valid_plan(plan):
        raise Rejected(["plan holds an invalid Cisco checkpoint operation"])
    if plan["op"] == cisco_maintenance.OP and not cisco_maintenance.valid_upgrade_plan(plan):
        raise Rejected(["plan holds an invalid Cisco upgrade plan"])
    if plan["op"] == "save" and plan["platform"] == "exos" and plan["table"] == exos_save.TABLE:
        exos_save.valid_plan(plan)
    if plan["op"] == "save" and plan["platform"] not in ("eos", "nxos", *ios.PLATFORMS) and (
            plan["platform"] != "exos" or plan["table"] != exos_save.TABLE
            or plan["key"] != exos_save.TABLE or plan["commands"] != [exos_save.COMMAND]
            or plan["inverse"] or plan["safeguard_id"] is not None
            or any(side is None for side in predicted.values())):
        raise Rejected(["plan holds an invalid Switch Engine save operation"])
    if (plan["op"] == "clear" and plan["platform"] in ios.PLATFORMS
            and plan["table"] not in ("port-counters", cisco_capture_profiles.EPC)):
        if any(not isinstance(side.get(field), list) or not all(isinstance(row, dict) for row in side[field])
               for side in predicted.values() for field in ("entries", "other_entries")):
            raise Rejected(["plan holds invalid IOS clear entries"])
    state_schemas = {("eos", "interface"): eos.INTERFACE_STATE_SCHEMA, ("exos", "ports"): exos.PORT_STATE_SCHEMA,
                     ("junos", "interface"): junos.INTERFACE_STATE_SCHEMA}
    if checks is not None:
        state_schemas.update(checks.SWITCH_SCHEMA)
    if "state_schema" in plan and (type(plan["state_schema"]) not in (int, str)
                                   or state_schemas.get((plan["platform"], plan["table"])) != plan["state_schema"]):
        raise Rejected(["plan holds an unsupported interface state schema"])
    if "lag_members" in plan and (plan["platform"] != "exos" or plan["table"] != "vlan-membership"
                                  or not isinstance(plan["lag_members"], list) or not plan["lag_members"]
                                  or not all(isinstance(port, str) and membership.PORT_NUMBER.fullmatch(port)
                                             for port in plan["lag_members"])):
        raise Rejected(["plan holds an invalid link aggregation member list"])
    if "link_before" in plan and (plan["platform"] != "junos" or plan["table"] != "interface"
                                  or plan["link_before"] not in ("up", "down")
                                  or "speed" not in (predicted["before"] or {})
                                  or "speed" in (predicted["after"] or {})):
        raise Rejected(["plan holds an invalid link state before speed removal"])
    if "ports" in plan and (plan["platform"] != "exos" or not isinstance(plan["ports"], list)
                            or not all(isinstance(port, str) for port in plan["ports"])):
        raise Rejected(["plan holds an invalid port list"])
    if "oneshot" in plan:
        action_plan = plan["oneshot"]
        profile = find_profile(plan["platform"], plan["table"], plan["firmware"])
        action = oneshot.kind(profile, plan["platform"])
        expected_action = (oneshot.action_adapter(plan["platform"]).oneshot_plan(
            profile, plan["key"], predicted["before"]) if action and profile.key_pattern.fullmatch(plan["key"])
            and predicted["before"] is not None else None)
        if expected_action:
            expected_action = oneshot.with_neighbor_return(expected_action, plan)
        if (not action or plan["op"] != "update" or plan["inverse"]
                or plan["safeguard_id"] is not None or plan["predicted"]["before"] is None
                or plan["predicted"]["before"] != plan["predicted"]["after"]
                or action_plan != expected_action
                or plan["commands"] != action_plan["steps"][0]["commands"]):
            raise Rejected(["plan holds an invalid one-shot port action"])
    if checks is not None:
        checks.check_rest_scope(plan)
    if "cycle_state" in plan:
        state = plan["cycle_state"]
        fields = checks.switch_cycle_fields(plan) if checks is not None else None
        switch_cycle = fields is not None
        if not switch_cycle:
            fields = {"link", "lldp", "learned_macs"}
        xe_inline_power = plan["platform"] == "iosxe" and plan["table"] == ios.POE_TABLE
        exos_poe_cycle = (plan["platform"], plan["table"]) == ("exos", exos.POE_CYCLE_TABLE)
        if xe_inline_power or exos_poe_cycle or (plan["platform"] != "exos" and
                plan["table"] in (eos.POE_TABLE, junos.POE_CYCLE_TABLE, ios.POE_CYCLE_TABLE)):
            fields.add("poe")
        if (not ((plan["platform"] == "eos" and plan["table"] in (eos.BOUNCE_TABLE, eos.POE_TABLE))
                 or (plan["platform"] == "junos" and plan["table"] in junos.CYCLE_TABLES)
                 or (plan["platform"] == "exos" and plan.get("oneshot")
                     and plan["table"] in (exos.BOUNCE_TABLE, exos.POE_CYCLE_TABLE))
                 or xe_inline_power or (plan["platform"] in ios.PLATFORMS and plan["table"] in ios.ACTION_TABLES)
                 or (plan["platform"] == "nxos" and plan["table"] == nxos.BOUNCE_TABLE) or switch_cycle)
                or not isinstance(state, dict) or set(state) != fields
                or not all(isinstance(value, str) for value in state.values())):
            raise Rejected(["plan holds invalid cycle state"])
    if "acl_attachment_links" in plan:
        links = plan["acl_attachment_links"]
        if (plan["platform"] != "eos" or plan["table"] not in eos.eos_acl.TABLES
                or not isinstance(links, dict)
                or any(type(link) is not bool or not isinstance(slot, str)
                       or not re.fullmatch(r"(?:Ethernet[0-9/]+|Vlan[0-9]+):(?:in|out)", slot)
                       for slot, link in links.items())):
            raise Rejected(["plan holds invalid EOS ACL attachment state"])
    junos_lag = plan["platform"] == "junos" and plan["table"] == junos_g140.LAG
    if junos_lag or "junos_lag_capacity" in plan:
        capacity = plan.get("junos_lag_capacity")
        if (not junos_lag or not isinstance(capacity, dict) or set(capacity) != {"before", "after"}
                or any(value is not None and (not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value))
                       for value in capacity.values())):
            raise Rejected(["plan holds invalid Junos LAG capacity"])
    rstp = plan["platform"] == "junos" and plan["table"] in (junos_g140.RSTP, junos_g140.RSTP_PORT)
    if rstp or "junos_rstp_root" in plan:
        layout = plan.get("junos_rstp_root")
        if (not rstp or not isinstance(layout, dict) or set(layout) != {"before", "after"}
                or any(value not in ("absent", "empty", "configured") for value in layout.values())):
            raise Rejected(["plan holds invalid Junos RSTP configuration hierarchy"])
    if "member_digests" in plan:
        digests = plan["member_digests"]
        if (plan["platform"] not in ios.PLATFORMS or plan["table"] != ios.MEMBER_TABLE or not isinstance(digests, dict)
                or set(digests) != {"rest_after", "scope_before", "scope_after"}
                or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
                       for value in digests.values())):
            raise Rejected(["plan holds invalid EtherChannel digests"])
    if cisco_edge_gateway.NAT_VFR_FIELD in plan:
        state = plan[cisco_edge_gateway.NAT_VFR_FIELD]
        if (not cisco_edge_gateway.ios_nat_vfr(plan["platform"], plan["table"], plan["firmware"], plan["key"])
                or not isinstance(state, dict) or set(state) != {"before", "after"}
                or any(type(value) is not bool for value in state.values())):
            raise Rejected(["plan holds invalid IOS NAT virtual reassembly state"])
    _read_secret_fields(plan)
    legacy_adc_tls = (checks is not None and checks.check_adc_credentials(plan)
                      and plan["plan_sha256"] == plan_digest(plan, legacy_adc_tls=True))
    if plan["plan_sha256"] != plan_digest(plan) and not legacy_adc_tls:
        raise Rejected(["plan content does not match its plan_sha256"])
    _read_snapshot_input(plan)
    return plan


# the fields of a plan of an object with a vault secret
SECRET_PLAN_FIELDS = ("secret_operation", "secret_refs", "secret_tags", "secret_identity", "undo_of")
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _read_secret_fields(plan) -> None:
    fortios_secrets = plugin_host.exports("fortios_secrets")

    present = [name for name in SECRET_PLAN_FIELDS if name in plan]
    if not present:
        return
    kind = plan.get("secret_operation")
    if plan.get("platform") == "fortios":
        return _checks()._read_secret_fields(plan, present=present, hex64=_HEX64)
    if plan.get("platform") not in cisco_port_settings.PLATFORMS or plan.get("table") != cisco_snmp_profile.USER:
        raise Rejected(["plan holds an invalid operation of an object with a secret"])
    refs, tags = plan.get("secret_refs"), plan.get("secret_tags")
    names = cisco_snmp_profile.USER_SLOTS
    valid = names and plan["inverse"] == [] and plan["safeguard_id"] is None
    if kind == SECRET_CREATE:
        valid = valid and plan["op"] == "create" and set(present) <= {"secret_operation", "secret_refs", "secret_tags"}
        valid = valid and isinstance(refs, dict) and set(refs) == set(names) and all(
            isinstance(value, str) and fortios_secrets.REFERENCE.fullmatch(value) for value in refs.values())
        valid = valid and (tags is None or (isinstance(tags, dict) and set(tags) == set(names) and all(
            isinstance(value, str) and _HEX64.fullmatch(value) for value in tags.values())))
        if valid:
            after = plan["predicted"]["after"] or {}
            key = plan["key"]
            group = after.get("group")
            valid = (plan["predicted"]["before"] is None and set(after) == {"group"} and tags is not None
                     and isinstance(group, str) and cisco_snmp_profile.NAME.fullmatch(group)
                     and cisco_snmp_profile.NAME.fullmatch(key)
                     and plan["commands"] == ["configure terminal",
                                              cisco_snmp_profile.user_command(plan["platform"], key, group, refs),
                                              "end"])
    elif kind == SECRET_REMOVE:
        valid = valid and plan["op"] == "delete"
        before = plan["predicted"]["before"] or {}
        key, group = plan["key"], before.get("group")
        valid = (valid and set(present) == {"secret_operation"} and plan["predicted"]["after"] is None
                 and set(before) == {"group"} and isinstance(group, str)
                 and cisco_snmp_profile.NAME.fullmatch(group) and cisco_snmp_profile.NAME.fullmatch(key)
                 and plan["commands"] == ["configure terminal",
                                          cisco_snmp_profile.user_remove_command(plan["platform"], key, group),
                                          "end"])
    else:
        valid = False
    if not valid:
        raise Rejected(["plan holds an invalid operation of an object with a secret"])


def secret_plan_check(profile, plan) -> None:
    _checks().secret_plan_check(profile, plan)


def verify(plan, snapshot_raw: bytes, expect: str = "after", *, offline: bool = False, trusthost_key=None) -> dict:
    """Compare a snapshot with the prediction of a plan. A FortiOS plan is compared over the public
    text and, besides, by the hash of its secret tags: a live read carries it, a file of the CLI (``offline``) has none
    and the result says so."""
    from netops_admin import eos_maintenance, eos_snmp_user

    schema_runtime = plugin_host.exports("schema_runtime")
    if schema_runtime.is_plan(plan):
        return schema_runtime.verify(plan, snapshot_raw, expect, offline=offline, host=plugin_host.host())
    require_current_plan(plan)
    if isinstance(plan, dict) and plan.get("table") == eos_maintenance.RESTORE_TABLE:
        raise Rejected(["a configuration alone cannot verify the EOS restore and its confirmation"],
                       reason_codes=[eos_maintenance.RESTORE_READ_CODE])
    if isinstance(plan, dict) and plan.get("table") == eos_maintenance.BOOT_TABLE:
        raise Rejected(["a configuration alone cannot verify the EOS boot image and reload"],
                       reason_codes=[eos_maintenance.BOOT_READ_CODE])
    if isinstance(plan, dict) and (plan.get("platform"), plan.get("table")) == ("eos", eos_snmp_user.TABLE):
        raise Rejected(["a configuration alone cannot verify the EOS SNMP user"],
                       reason_codes=[eos_snmp_user.UNVERIFIED])
    if (isinstance(plan, dict) and plan.get("platform") in cisco_port_settings.PLATFORMS
            and plan.get("table") == cisco_snmp_profile.USER):
        raise Rejected(["a running configuration alone cannot verify a Cisco SNMPv3 user"],
                       reason_codes=["secret_readback_unverified"])
    if not (isinstance(plan, dict) and plan.get("platform") == "fortios" and "snapshot_input" in plan):
        return _verify(plan, snapshot_raw, expect, trusthost_key=trusthost_key)
    public = _fortios_plan_input(snapshot_raw, plan.get("vdom"))
    verdict = _verify(plan, public, expect, trusthost_key=trusthost_key)
    # the safeguard of this operation may be on the device after its write: only its exact objects stay out
    observed = plugin_host.capability("plan.redaction", "fortios").observed_digest(public, plan.get("safeguard_id"))
    if offline and getattr(public, "secret_digest", None) is None:
        return dict(verdict, secrets="not-compared")
    if observed != plan["secret_digest"]:
        # a changed secret is a change of the rest of the configuration
        return dict(verdict, result="mismatch", rest_matches=False, secrets="changed",
                    differences=[*verdict["differences"], "a secret attribute of the configuration changed or could"
                                 " not be compared"])
    return dict(verdict, secrets="unchanged")


@plugin_host.converting()
def _verify(plan, snapshot_raw: bytes, expect: str = "after", *, trusthost_key=None) -> dict:
    from netops_admin import cisco_edge_gateway, cisco_identity, eos, ios, ruckus
    from netops_admin.profiles import CISCO_EXEC_ACTIONS, LIST_TYPES, RUNTIME_TABLES
    exos = _adapters()["exos"]
    exos_g46 = plugin_host.xt_layer("plan.exos_g46")
    exos_services = plugin_host.xt_layer("plan.exos_services")
    fortios_tab_admin = plugin_host.exports("fortios_tab_admin")
    fortios_tables = netops_admin.engine.fortios_tables

    plan = _read_plan(plan)
    admin_slots = plan["platform"] == "fortios" and plan["table"] == fortios_tab_admin.TABLE
    if admin_slots and trusthost_key is None:
        raise plugin_host.to_role(fortios_tab_admin.refuse("trusthost verification requires the local fingerprint key and live readback"))
    if plan["op"] in ("clear", "save", "failover", "reboot", "execute", *CISCO_EXEC_ACTIONS) or plan["table"] in RUNTIME_TABLES.get(plan["platform"], ()):
        raise Rejected([f"{plan['op']} verification requires a live operational readback"])
    if expect not in ("before", "after"):
        raise Rejected(["expect must be before or after"])
    if "batch_snapshots" in plan:
        snapshot = junos.load(decode_snapshot(snapshot_raw), plan["firmware"])
        matches = junos.batch_snapshot_digest(snapshot) == plan["batch_snapshots"][expect]
        return {"result": "match" if matches else "mismatch", "object_matches": matches, "rest_matches": matches,
                "expect": expect, "key": plan["key"], "plan_sha256": plan["plan_sha256"],
                "snapshot_sha256": hashlib.sha256(snapshot_raw).hexdigest(),
                "differences": [] if matches else ["configuration differs from the planned Junos batch state"]}
    if "batch_steps" in plan:
        # Each boundary verifies its object and the rest of the snapshot. The last step's rest
        # includes the effects of all preceding steps, as verified after each write.
        step = plan["batch_steps"][0 if expect == "before" else -1]
        verdict = _verify(dict(step, safeguard_id=plan["safeguard_id"]), snapshot_raw, expect)
        return dict(verdict, key=plan["key"], plan_sha256=plan["plan_sha256"],
                    object_matches=verdict["result"] == "match")
    adapter = adapter_for(plan["platform"])
    text = decode_snapshot(snapshot_raw)
    if plan.get("ios_batch_step"):
        text = ios.batch_snapshot(text, plan["firmware"], platform=plan["platform"])
    snapshot = (fortios.load(text, plan["firmware"], vdom=plan["vdom"]) if "vdom" in plan
                else adapter.load(text, plan["firmware"]))
    if plan["platform"] in ios.PLATFORMS:
        snapshot.platform = plan["platform"]
    if "ports" in plan:
        snapshot.inventory = frozenset(plan["ports"])
    profile = find_profile(plan["platform"], plan["table"], snapshot.firmware)
    if plan["platform"] == "fortios" and _checks().has_secret_attrs(profile.table):
        # Stored plans can come from outside build_plan. Check both predictions before comparison.
        secret_plan_check(profile, plan)
    if plan["platform"] == "exos" and profile.table in exos_g46.TABLES:
        exos_g46.require_module(snapshot, profile.table, plan["key"])
    platform, table, key = plan["platform"], profile.table, plan["key"]
    if platform == "exos" and table == exos.exos_vlan_vr.VR:
        # the VR line of the option this plan creates (on 5320 none, exos_vlan_vr.vr_type)
        snapshot.vr_type = exos.exos_vlan_vr.plan_type(plan)
    if cisco_routing.registered(platform, table):
        entries = cisco_routing.entries(platform, snapshot, table, key, adapter.Entry)
    elif platform in cisco_port_settings.PLATFORMS and table in cisco_port_settings.TABLES:
        entries = cisco_port_settings.entries(platform, snapshot, table, key, adapter.Entry)
    elif cisco_identity.supports(platform, table):
        entries = cisco_identity.entries(platform, snapshot, table, key, adapter.Entry)
    else:
        entries = snapshot.entries(table)
    if entries is None:
        raise SnapshotRejected(["snapshot holds no %s section" % profile.table], SNAPSHOT_INCOMPLETE)
    differences = []
    vlan_change = exos.plan_kind(plan["predicted"]["before"], plan["predicted"]["after"]) if plan["platform"] == "exos" else None
    if vlan_change is not None:
        return _g43_verify(plan, snapshot, profile, entries, expect, snapshot_raw, vlan_change)
    if platform == "fortios" and fortios.rename_plan(plan):
        return plugin_host.capability("plan.verify", "fortios")._rename_verify(
            plan, snapshot, profile, entries, expect, snapshot_raw)
    entry = _find_entry(entries, plan["key"])
    actual = {} if profile.implicit_keys else None
    if entry is not None and "policy_move_sha256" in plan:
        actual = observed_state(plan, plugin_host.plugin_call("planning.shown_attributes", "fortios", {"entry": entry}))
        if fortios.policy_move_digest(entry) != plan["policy_move_sha256"]:
            differences.append("the moved firewall policy configuration changed")
    elif entry is not None and is_isolated_plan(profile, plan):
        lists = [name for name, attribute in profile.attributes.items() if attribute.type in LIST_TYPES]
        attributes, unsupported = snapshot.entry_state(entry, lists)
        actual = full_state(profile, without_secret_attrs(profile, attributes), opaque="policy_order" in plan)
        differences.extend("object holds configuration outside the profile: %s" % item for item in unsupported)
    elif entry is not None:
        actual, unsupported = _entry_state(snapshot, profile, entry)
        if plan["platform"] == "exos" and profile.table == "vlan" and _preserves_exos_vlan_l3(plan, snapshot):
            actual, unsupported = exos.without_l3(actual, unsupported, entry)
        differences.extend("object holds configuration outside the profile: %s" % item for item in unsupported)
    if entry is None and plan.get(exos_services.FACTORY_FIELD) is not None:
        # no configure snmp sysName line: the factory system name that the plan read from show switch is in effect
        actual = {"sysname": plan[exos_services.FACTORY_FIELD]}
    legacy_exos_port = plan["platform"] == "exos" and profile.table == "ports" and "state_schema" not in plan
    if legacy_exos_port and actual is not None:
        actual.pop("description-string", None)
    if plan["platform"] == "fortios" and plan["table"] == fortios.SWITCH_PORT:
        actual = check_view(plan, actual)
    wanted = plan["predicted"][expect]
    if cisco_tracking_profiles.ios_vrrp(plan["platform"], plan["table"]):
        actual = cisco_tracking_profiles.vrrp_effective_state(actual)
        wanted = cisco_tracking_profiles.vrrp_effective_state(wanted)
    warnings = []
    if tracks_policy_uuid(plan) and entry is not None and actual is not None:
        value = entry.value("uuid")
        if fortios.valid_policy_uuid(value):
            actual["uuid"] = value.lower()
    original_uuid = plan.get("policy_uuid_generated")
    if original_uuid is not None and wanted is not None:
        new_uuid = (actual or {}).get("uuid")
        if new_uuid is None or (plan["op"] == "create" and new_uuid == original_uuid):
            differences.append("a FortiOS-assigned firewall policy UUID could not be verified")
        elif new_uuid != original_uuid:
            wanted = {**wanted, "uuid": new_uuid}
            warnings.append({"code": "uuid_changed", "original_uuid": original_uuid, "new_uuid": new_uuid})
    if ("policy_order" in plan and plan["op"] == "delete" and expect == "before"
            and not tracks_policy_uuid(plan)):
        differences.append("the original firewall policy UUID was not recorded")
    legacy_ruckus = plan["platform"] == "ruckus" and _ruckus_wlan_without_security(plan)
    if legacy_ruckus and wanted is not None:
        if plan["op"] == "create":
            wanted = {**wanted, **ruckus.CREATE_SECURITY}
        elif actual is not None:
            actual = {name: value for name, value in actual.items() if name not in ruckus.SECURITY_FIELDS}
    if plan["platform"] == "ruckus" and plan["op"] == "delete" and profile.table == ruckus.TABLE:
        try:
            if expect == "after":
                ruckus.require_group_membership(snapshot.group_memberships, plan["key"], present=False)
            elif entry is not None and not legacy_ruckus:
                ruckus.require_restorable(snapshot, profile, entry)
        except Rejected as exc:
            differences.extend(exc.reasons)
    if (plan["platform"] == "ios" and profile.table == ios.ios_acl.ACL and plan["key"].startswith("ipv4:")
            and expect == "before" and actual and wanted and actual != wanted
            and ios.ios_acl.same_order(actual, wanted)):
        # IOSv 15.9 returns the rules in order but can change the sequence numbers used for future edits.
        differences.append("IPv4 ACL rule sequence numbers differ from the original configuration")
        actual = wanted
    if (actual is None) != (wanted is None):
        differences.append("object %s, expected %s"
                           % ("absent" if actual is None else "present", "absent" if wanted is None else "present"))
    elif actual is not None:
        for name in sorted(set(actual) | set(wanted)):
            if actual.get(name) != wanted.get(name):
                differences.append(_difference(name, wanted, actual))
    if "policy_order" in plan:
        found = snapshot.policy_order()
        if found != plan["policy_order"][expect]:
            differences.append("the firewall policy order differs from the planned order")
    elif (plan["op"] == "create" and (profile.create_position == "last" or
          (platform == "fortios" and profile.table == fortios.POLICY_TABLE)) and expect == "after"
            and entry is not None and list(entries)[-1] != plan["key"]):
        differences.append("new object is not placed after all existing objects")
    if "junos_lag_capacity" in plan and junos_g140.capacity(snapshot) != plan["junos_lag_capacity"][expect]:
        differences.append("Junos aggregate device-count differs from the planned value")
    if "junos_rstp_root" in plan and junos_g140.rstp_root(snapshot) != plan["junos_rstp_root"][expect]:
        differences.append("Junos RSTP hierarchy differs from the planned state")
    if (plan["platform"], plan["table"]) == ("eos", eos.eos_dhcp.POOL):
        if not eos.eos_dhcp.pool_parent_matches(snapshot, plan, expect):
            differences.append("the EOS DHCP server configuration section differs from the planned state")
    if (plan["platform"], plan["table"]) == ("eos", eos.eos_bgp.TABLE):
        if not eos.eos_bgp.parent_matches(snapshot, plan, expect):
            differences.append("the EOS BGP router section differs from the planned state")
    if plan["platform"] == "junos" and profile.table in junos.srx.NAT and not junos.srx.nat_order_matches(
            snapshot, plan, expect):
        differences.append("the SRX NAT rule is outside its planned evaluation order")
    nat_vfr = plan.get(cisco_edge_gateway.NAT_VFR_FIELD)
    if nat_vfr is not None and (cisco_edge_gateway.NAT_VFR in snapshot.interface_lines(key)) != nat_vfr[expect]:
        differences.append("the IOS NAT virtual reassembly state differs from the planned state")
    object_matches = not differences
    rest_options = {"port_description": False} if legacy_exos_port else {}
    if platform == "fortios" and plan.get("state_schema") == fortios.SWITCH_PORT_STATE_SCHEMA:
        rest_options["switch_port_g18"] = True
    if platform == "fortios" and plan.get(REST_SCOPE) == fortios.ONESHOT_REST_SCOPE:
        rest_options["oneshot_scope"] = True
    rest_options.update(_lag_scope(profile, plan["predicted"]["before"], plan["predicted"]["after"], wanted))
    edge_markers = _exos_edge_markers(plan["platform"], profile.table, snapshot, plan["key"],
                                      plan["predicted"]["before"], plan["predicted"]["after"], expect)
    if plan["platform"] == "fortios" and fortios_tables.hooks(profile.table) is not None:
        rest_options.update(_fortios_rest_scope(profile, plan["predicted"]["before"], plan["predicted"]["after"]))
    if "policy_order" in plan:
        rest_options["omit_empty_policy"] = True
    if "batch_volatile" in plan:
        rest_options["batch"] = True
        rest_options["ignore_uuid"] = frozenset(tuple(item) for item in plan["batch_volatile"])
    if admin_slots:
        rest_options["tag_key"] = trusthost_key
    try:
        if nat_vfr is not None:
            rest_digest = cisco_routing.digest(platform, snapshot, profile.table, key,
                                              omit_path=("interface " + key, cisco_edge_gateway.NAT_VFR))
        elif edge_markers:
            rest_digest = _matching_digest(plan["rest_sha256"], (
                snapshot.rest_digest(profile.table, plan["key"], plan.get("safeguard_id"), edge=marker, **rest_options)
                for marker in edge_markers))
        else:
            rest_digest = snapshot.rest_digest(profile.table, plan["key"], plan.get("safeguard_id"), **rest_options)
    except (Rejected, api.Rejected):
        if not rest_options.get("scope"):
            raise
        rest_digest = None
    expected_rest = plan["rest_sha256"]
    if plan["platform"] in ios.PLATFORMS and profile.table == ios.MEMBER_TABLE:
        if "member_digests" not in plan:
            expected_rest = None
        elif expect == "after":
            expected_rest = plan["member_digests"]["rest_after"]
    rest_matches = rest_digest == expected_rest
    if not rest_matches and plan["platform"] == "fortios" and "policy_order" not in plan:
        # Previously journaled plans could include an empty addrgrp section in the digest.
        rest_matches = snapshot.rest_digest(profile.table, plan["key"], plan.get("safeguard_id"),
                                            include_empty_group=True, **rest_options) == expected_rest
    if not rest_matches:
        differences.append("configuration outside the planned object changed")
    uuid = (fortios.object_uuid(entry.value("uuid"))
            if expect == "after" and entry is not None and tracks_registered_fortios_uuid(plan) else None)
    return {
        "result": "match" if not differences else "mismatch",
        "object_matches": object_matches,
        "rest_matches": rest_matches,
        "expect": expect,
        "key": plan["key"],
        "plan_sha256": plan["plan_sha256"],
        "snapshot_sha256": (_digest([rest_digest, plan["key"], actual]) if admin_slots
                            else hashlib.sha256(snapshot_raw).hexdigest()),
        "differences": differences,
        **({"warnings": warnings} if warnings else {}),
        **({"fortios_object_uuid": uuid} if uuid is not None else {}),
    }


def _fortios_rest_scope(profile, before, after) -> dict:
    return plugin_host.capability("plan.verify", "fortios")._fortios_rest_scope(profile, before, after)


def _lag_scope(profile, before, after, expected):
    exos_g44 = plugin_host.xt_layer("plan.exos_g44")

    if (profile.platform, profile.table) == ("exos", exos_g44.LAG):
        old, new = exos_g44.lag_members(before), exos_g44.lag_members(after)
        return {"scope": old | new, "expected": expected, "require_default": old != new}
    return {}


# the rest of the module of a Switch Engine (EXOS) secret object at its plan (aaa.module_rest_digest)
EXOS_AAA_REST = "exos_aaa_rest_sha256"


def _exos_exact_undo(snapshot, table, key, undo_plan) -> bool:
    """Whether a plan is the exact undo of undo_plan: the rest of the configuration is that of the original plan. For
    a secret object (account, RADIUS or TACACS+ server, SNMPv3 user) only the rest of its own module counts, so an
    unrelated change (a VLAN, a port) between the create and its undo keeps the undo; a plan written before 1.0.18
    without that digest compares the whole rest as before."""
    aaa = plugin_host.xt_layer("plan.exos_aaa")

    if EXOS_AAA_REST in undo_plan and table in aaa.SECRET_TABLES:
        return snapshot.aaa_rest_digest(table, key) == undo_plan[EXOS_AAA_REST]
    return snapshot.rest_digest(table, key) == undo_plan["rest_sha256"]


def _exos_edge(platform, table, snapshot, key, before, after) -> dict:
    """An ExtremeXOS VLAN plan that turns IPv4 or IPv6 routing on or off leaves the OSPF Edge priority line of that
    family (ospf, ospfv3) out of the rest digest and records instead whether the line was there before
    (exos.edge_marker): the switch may add the line when routing goes on and remove it when routing goes off
    (exos.edge_expected, exos.edge_markers)."""
    exos = _adapters()["exos"]

    modules = exos.edge_expected(before, after) if platform == "exos" and table == "vlan" else ()
    return {"edge": exos.edge_marker(snapshot, key, modules)} if modules else {}


def _exos_edge_markers(platform, table, snapshot, key, before, after, expect) -> list:
    """The plan markers of the OSPF Edge priority lines that the checked snapshot may follow (empty: no tolerance)."""
    exos = _adapters()["exos"]

    if platform == "exos" and table == "vlan" and exos.edge_expected(before, after):
        return exos.edge_markers(snapshot, key, before, after, expect)
    return []


def _matching_digest(planned, digests) -> str:
    """The digest equal to the planned one, otherwise the first one (a difference)."""
    digests = list(digests)
    return planned if planned in digests else digests[0]


def _g43_rest(snapshot, key, before, after, expect, safeguard_id=None, planned=None) -> str:
    """The switch rest digest of an ExtremeXOS VLAN plan. Without planned (the plan) it records the OSPF Edge marker
    of the snapshot; with planned (the check) it returns the digest of an allowed marker equal to planned, if any."""
    exos = _adapters()["exos"]

    kind = exos.plan_kind(before, after)
    state = after if expect == "after" else before
    name = (state or {}).get(exos.RENAME, key) if kind == "rename" else key
    touched = exos.touched_untagged(before, after)
    modules = exos.edge_expected(before, after)
    if not modules:
        return exos.g43_rest_digest(snapshot, kind, name, touched, safeguard_id)
    if planned is None:
        return exos.g43_rest_digest(snapshot, kind, name, touched, safeguard_id,
                                    edge=exos.edge_marker(snapshot, name, modules))
    return _matching_digest(planned, (
        exos.g43_rest_digest(snapshot, kind, name, touched, safeguard_id, edge=marker)
        for marker in exos.edge_markers(snapshot, name, before, after, expect)))


def _preserves_exos_vlan_l3(plan, snapshot) -> bool:
    exos = _adapters()["exos"]

    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    return (plan["op"] == "update" and not snapshot.owns_vlan_l3(plan["key"])
            and not exos.touches_l3("vlan", before, after))


def _g43_verify(plan, snapshot, profile, entries, expect, snapshot_raw, kind) -> dict:
    """verify of a switch rest VLAN plan: a rename looks the VLAN up by its name on the expected side and needs the other
    name absent; a port plan compares the ports of the VLAN and the native VLAN of every untagged port it moves."""
    exos = _adapters()["exos"]

    before, after, key = plan["predicted"]["before"], plan["predicted"]["after"], plan["key"]
    wanted = plan["predicted"][expect]
    differences = []
    if kind == "rename":
        name, other = (after[exos.RENAME], before[exos.RENAME]) if expect == "after" else (before[exos.RENAME], after[exos.RENAME])
        if _find_entry(entries, other) is not None:
            differences.append("VLAN %s still exists" % other)
    else:
        name = key
    entry = _find_entry(entries, name)
    actual = None
    if entry is not None:
        actual, unsupported = _entry_state(snapshot, profile, entry)
        if kind == "rename" or _preserves_exos_vlan_l3(plan, snapshot):
            actual, unsupported = exos.without_l3(actual, unsupported, entry)
        differences.extend("object holds configuration outside the profile: %s" % item for item in unsupported)
        if kind == "rename":
            actual[exos.RENAME] = entry.name
        else:
            actual.update(exos.vlan_ports(snapshot, entry.name))
    if (actual is None) != (wanted is None):
        differences.append("object %s, expected %s"
                           % ("absent" if actual is None else "present", "absent" if wanted is None else "present"))
    elif actual is not None:
        for attribute in sorted(set(actual) | set(wanted)):
            if actual.get(attribute) != wanted.get(attribute):
                differences.append(_difference(attribute, wanted, actual))
    if kind == "ports":
        differences.extend(exos.native_differences(snapshot, key, exos.touched_untagged(before, after), wanted))
    object_matches = not differences
    rest_matches = _g43_rest(snapshot, key, before, after, expect, plan.get("safeguard_id"),
                             plan["rest_sha256"]) == plan["rest_sha256"]
    if not rest_matches:
        differences.append("configuration outside the planned object changed")
    return {
        "result": "match" if not differences else "mismatch",
        "object_matches": object_matches,
        "rest_matches": rest_matches,
        "expect": expect,
        "key": plan["key"],
        "plan_sha256": plan["plan_sha256"],
        "snapshot_sha256": hashlib.sha256(snapshot_raw).hexdigest(),
        "differences": differences,
    }


@cache
def _port_tables():
    exos = plugin_host.xt_layer("plan.exos")
    return exos.PORT_TABLES


@cache
def _impact_platforms():
    """Platforms whose port changes accept endpoint_impact."""
    from netops_admin import ios

    return ios.PLATFORMS + ("eos", "junos", "nxos")


@cache
def _batch_platforms():
    from netops_admin import ios

    return ("nxos", "eos", "junos", "fortios", *ios.PLATFORMS)


@cache
def _batch_rollback():
    from netops_admin import ios

    return {
        "nxos": "timed NX-OS configuration return",
        "eos": "timed EOS configuration session commit timer",
        "junos": "Junos commit confirmed and complete configuration readback",
        **{platform: "IOS archive and timed configuration return" for platform in ios.PLATFORMS},
    }


@cache
def _plan_ops():
    from netops_admin.profiles import CISCO_EXEC_ACTIONS

    return ("create", "update", "delete", "move", "clear", "save", "failover", "reboot", "execute", *CISCO_EXEC_ACTIONS)


def __getattr__(name):
    """Resolve the module attributes used by other Admin entry points only on demand."""
    if name == "CISCO_EXEC_ACTIONS":
        from netops_admin.profiles import CISCO_EXEC_ACTIONS
        return CISCO_EXEC_ACTIONS
    if name == "eos":
        from netops_admin import eos
        return eos
    if name == "ios":
        from netops_admin import ios
        return ios
    if name == "nxos":
        from netops_admin import nxos
        return nxos
    if name == "ruckus":
        from netops_admin import ruckus
        return ruckus
    if name == "exos_save":
        return plugin_host.xt_layer("adapter.exos_save")
    if name == "aaa":
        return plugin_host.xt_layer("plan.exos_aaa")
    if name == "acl":
        return plugin_host.xt_layer("plan.exos_acl")
    if name == "exos":
        return _adapters()["exos"]
    if name == "exos_g44":
        return plugin_host.xt_layer("plan.exos_g44")
    if name == "exos_g46":
        return plugin_host.xt_layer("plan.exos_g46")
    if name == "exos_services":
        return plugin_host.xt_layer("plan.exos_services")
    if name == "membership":
        return plugin_host.xt_layer("plan.membership")
    if name == "fortios_tables":
        return plugin_host.exports("fortios_tables")
    if name == "PORT_TABLES":
        return _port_tables()
    if name == "IMPACT_PLATFORMS":
        return _impact_platforms()
    if name == "BATCH_PLATFORMS":
        return _batch_platforms()
    if name == "BATCH_ROLLBACK":
        return _batch_rollback()
    if name == "PLAN_OPS":
        return _plan_ops()
    if name == "ADAPTERS":
        return _adapters()
    # The execution role also reads these tables. Its import must not construct the host.
    if name == "FORTIOS_ONESHOT_TABLES":
        return _normalizer().FORTIOS_ONESHOT_TABLES
    if name == "ADC_EXECUTE_TABLES":
        return (plugin_host.capability("plan.ha", "fortiadc").TABLES
                | plugin_host.capability("plan.maintenance", "fortiadc").TABLES)
    if name == "CLEAR_TABLES":
        return _clear_tables()
    if name == "FORTIOS_BATCH_TABLES":
        return plugin_host.capability("plan.batch", "fortios").FORTIOS_BATCH_TABLES
    raise AttributeError(name)
