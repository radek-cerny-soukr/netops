"""The FortiOS and FortiADC steps of the plan document of Admin: the prechecks, the firmware support, the checks of the
inverse and the fields that only a Fortinet plan has.

The role calls a step at a fixed point and hands over the state `p` of the plan; what a step needs of the role is a
parameter or comes from the host of the call. `fortios` is the FortiOS planning adapter of the role."""

from netops_core.api import OUTSIDE_PROFILE, Rejected
from netops_core.config.policy import policy_digest as _digest
from netops_core.domain import Role
from netops_core.host import current_host

from .digest import REST_SCOPE

# The platforms whose prechecks take the undo flag.
UNDO_PRECHECKS = ("fortiadc",)


def check_commands(p):
    if p.platform == "fortios" and any("%%" in line for line in p.commands + p.inverse):
        raise Rejected(["automation placeholders cannot be restored as literal values by the timed safeguard"],
                       reason_codes=[OUTSIDE_PROFILE])


def prechecks(p, *, fortios, rest_scope):
    if (p.platform == "fortios" and p.profile.table == fortios.DHCP_TABLE and not p.undo
            and getattr(p.request, "endpoint_impact", None) is None):
        # a reservation changes the address a client gets from an enabled DHCP server (checklist item 20b)
        raise Rejected(["changing a DHCP reservation affects an active DHCP server; endpoint_impact naming the request"
                        " key is required"], reason_codes=["endpoint_impact_required"])
    if p.policy:
        p.reasons.extend(fortios.policy_prechecks(p.snapshot, p.op, p.before, p.after, p.protected,
                                                  impact=getattr(p.request, "endpoint_impact", None), order=p.order, key=p.key))
        p.support = fortios.policy_support(p.profile, p.snapshot, p.op, p.request.changes, p.before, p.after)
    p.nat_object = p.platform == "fortios" and p.profile.table in fortios.NAT_TABLES
    if p.nat_object:
        p.reasons.extend(fortios.nat_prechecks(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected,
                                               p.request.endpoint_impact))
    if p.platform == "fortios" and p.profile.table in fortios.NETWORK_TABLES:
        p.reasons.extend(fortios.network_prechecks(p.snapshot, p.profile, p.op, p.key, p.before, p.after, p.protected))
    if p.platform == "fortios" and p.profile.table == fortios.DHCP_TABLE:
        p.reasons.extend(fortios.dhcp_protected(p.snapshot, p.key, p.protected))
    if p.phase2:
        fortios.phase2_prechecks(p.snapshot, p.op, p.key, p.after if p.after is not None else p.before,
                                 p.protected, p.request.endpoint_impact)
    p.switch_port_g18 = p.platform == "fortios" and p.profile.table == fortios.SWITCH_PORT
    if p.switch_port_g18:
        fortios.switch_vlan_prechecks(p.snapshot, p.key, p.before, p.after, p.protected)
    if p.registered is not None:
        # a create of an explicit_create table is checked with the values it writes; the predicted state
        # omits a measured default named in the request (ip6 ::/0 of an IPv6 prefix), as show does
        checked = ({**p.after, **{name: value for name, value in p.changes.items() if value is not None}}
                   if p.op == "create" and p.registered.explicit_create else p.after)
        exact = bool(p.undo and p.undo_plan and p.snapshot.rest_digest(
            p.profile.table, p.key, **rest_scope(p.profile, p.before, p.after), **p.admin_rest) == p.undo_plan.get("rest_sha256"))
        p.reasons.extend(p.fortios_tables.plan_prechecks(p.registered, p.snapshot, p.profile, p.op, p.key, p.before, checked, p.protected,
                                                         getattr(p.request, "endpoint_impact", None),
                                                         p.fortios_tables.EXACT_UNDO if exact else p.undo,
                                                         profiles=current_host(Role.ADMIN).profiles))
    if p.platform == "fortios" and p.profile.table in fortios.ADDRESS_TABLES and not p.address_rename:
        p.reasons.extend(fortios.address_prechecks(p.snapshot, p.profile, p.op, p.key, p.before, p.after, p.changes))
        p.reasons.extend(fortios.address_policy_impact(p.snapshot, p.profile, p.op, p.key, p.before, p.after, p.protected,
                                                       getattr(p.request, "endpoint_impact", None), p.undo,
                                                       p.snapshot.firmware))
        p.support = fortios.address_support(p.profile, p.snapshot.firmware, p.op, p.before, p.after, referenced_subnet=(
            fortios.referenced_subnet_change(p.snapshot, p.profile, p.op, p.key, p.before, p.after)))


def check_plan(p, *, fortios, change_secrets, target_secrets, normalizer):
    """After the prechecks: the support of a service, rule 7, the scope of a VDOM and the inverse of the safeguard."""
    if p.platform == "fortios" and p.profile.table == fortios.SERVICE_TABLE:
        p.support = fortios.service_support(p.profile, p.snapshot.firmware, p.before, p.after)
    if p.platform == "fortios":
        # rule 7 once more over the planned states and the resolved key (a nested key names its object only now)
        target = (p.snapshot.entries(p.profile.table) or {}).get(p.key) if p.op != "create" else None
        redacted = sorted(set(change_secrets(p.profile, p.request.changes, p.before, p.after)
                              + target_secrets(p.profile, target, existing=p.op != "create")))
        if redacted:
            p.fortios_redact.refuse_in_plan(redacted)
    if p.vdom is not None:
        p.commands = p.fortios_write_scope.wrap(p.vdom, p.commands)
        p.inverse = p.fortios_write_scope.wrap(p.vdom, p.inverse)
        p.support = p.fortios_write_scope.firmware_support(p.snapshot.firmware, p.snapshot.model)
    if p.platform == "fortios" and not p.action and not fortios.webhook_firmware(p.snapshot.firmware):
        fortios.check_cli_inverse(p.inverse)
    elif p.policy:
        fortios.rest_inverse(p.profile, p.op, p.key, p.inverse, "")
    elif p.registered is not None or (p.phase2 and p.op == "update"):
        # the safeguard of this plan and of its opposite operation must render on 8.0.1+
        fortios.registered_rest_check(p.profile, p.op, p.key, p.commands, p.inverse)
    # a FortiSwitch one-shot action binds only the sections it decides on (fortios.ONESHOT_SECTIONS, 1.0.20): a
    # quarantine entry an automation stitch writes between the preview and the apply changes nothing it decides on
    p.fortios_oneshot = p.platform == "fortios" and bool(p.action) and p.profile.table in normalizer().FORTIOS_ONESHOT_TABLES


def rest_options(p, *, rest_scope):
    """The scope of the rest digest of a FortiOS table; None where the shared scope applies."""
    if p.policy:
        return {"omit_empty_policy": True}
    if p.switch_port_g18:
        return {"switch_port_g18": True}
    if p.fortios_oneshot:
        return {"oneshot_scope": True}
    if p.registered is not None:
        return rest_scope(p.profile, p.before, p.after)
    if p.address_rename:
        return {"renamed": True}
    return None


def batch_options(p):
    """The volatile values that the rest digest of a batch step leaves out."""
    return ({"batch": True, "ignore_uuid": frozenset(tuple(item) for item in p.batch_volatile)}
            if p.batch_step and p.platform == "fortios" else {})


def add_vdom(p, document):
    if p.vdom is not None:
        document["vdom"] = p.vdom


def add_fields(p, document, *, fortios):
    if p.fortios_oneshot:
        document[REST_SCOPE] = fortios.ONESHOT_REST_SCOPE
    if p.platform == "fortios" and p.profile.table == p.fortios_tab_wifi.WTP and p.before["wtp-profile"] != p.after["wtp-profile"]:
        document["wireless_impact"] = {
            side: p.fortios_tab_wifi.profile_vaps(p.snapshot, state["wtp-profile"])
            for side, state in document["predicted"].items()
        }
    if p.admin_slots:
        document["snapshot_sha256"] = _digest([document["rest_sha256"], p.key, p.before])
    if p.policy:
        document["policy_order"] = p.order
        if p.op == "move":
            document["policy_move_sha256"] = fortios.policy_move_digest(p.entry)
        if p.generated_uuid is not None:
            document["policy_uuid_generated"] = p.generated_uuid
            p.checks.append("FortiOS will assign a new UUID when recreating the firewall policy (original %s)"
                            % p.generated_uuid)
            if p.op == "delete":
                document["inverse_identity_changes"].append("uuid")
    if p.switch_port_g18:
        document["state_schema"] = fortios.SWITCH_PORT_STATE_SCHEMA


def _dhcp_impact(p, fortios):
    return p.platform == "fortios" and p.profile.table == fortios.DHCP_TABLE


def _registered_impact(p):
    return p.registered is not None and p.registered.impact


def takes_impact(p, *, fortios):
    adc_impact = p.platform == "fortiadc" and p.profile.table in p.adapter.PROJECTED_FIELDS
    return (p.policy or _dhcp_impact(p, fortios) or p.phase2 or p.nat_object or p.switch_port or p.group_impact
            or _registered_impact(p) or adc_impact
            or (p.platform == "fortios" and fortios.referenced_subnet_change(p.snapshot, p.profile, p.op, p.key, p.before,
                                                                             p.after)))


def impact_names_key(p, *, fortios):
    """Whether the document names the resolved key of the device instead of the object of the request."""
    return _dhcp_impact(p, fortios) or _registered_impact(p)


def impact_note(p, *, fortios):
    if _registered_impact(p):
        return ("Explicit endpoint impact accepted for %s %s: the service or the traffic it"
                " carries may change" % (p.profile.table, p.key))
    if p.policy:
        return "Explicit endpoint impact accepted for firewall policy " + p.key
    if p.group_impact:
        return ("Explicit endpoint impact accepted for address group %s: the traffic of the"
                " active firewall policies that use it may change" % p.key)
    if _dhcp_impact(p, fortios):
        return ("Explicit impact accepted for the DHCP reservation %s: the address a client"
                " gets may change" % p.key)
    return None


def finish_document(p, document, *, secret_plan_check, secret_references, secret_create, validate_undo):
    """The secrets of the plan, the check of its undo and the binding of the snapshot input."""
    if p.adc_snmp:
        document["fortiadc_snmp"] = {"refs": p.adc_refs}
    if p.secret_table:
        secret_plan_check(p.profile, document)
        if p.op == "create":
            document["secret_operation"] = secret_create
            document["secret_refs"] = {p.profile.attributes[name].writes: value for name, value in sorted(p.changes.items())
                                       if name in secret_references(p.profile)}
    if p.registered is not None and not p.undo and not (p.secret_table and p.op == "create"):
        validate_undo(p.profile, document, p.snapshot_raw, p.protected, trusthost_key=p.trusthost_key)
    if p.platform == "fortios":
        document["snapshot_input"] = p.fortios_redact.SNAPSHOT_INPUT
        document["secret_digest"] = getattr(p.snapshot_raw, "secret_digest", None)
        # Live undo and batch steps bypass the profile gate. Offline plans have no target device.
        if p.device is not None and (p.undo or p.batch_step) and p.selected.identity.model is not None:
            document["target_model"] = p.selected.identity.model
