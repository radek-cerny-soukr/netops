"""The FortiOS and FortiADC steps of the plan input of Admin, the public form of a FortiOS plan input and the check that
the undo of a finished FortiOS plan restores the original state.

The role calls a step at a fixed point and hands over the state `p` of the plan; what a step needs of the role is a
parameter or comes from the host of the call. `fortios` is the FortiOS planning adapter of the role. A field that
another step of the plan reads is set for every platform."""

from netops_core.api import ACTION_UNSUPPORTED, Rejected, SNAPSHOT_INCOMPLETE, SnapshotRejected, VALUE_INVALID
from netops_core.domain import Role
from netops_core.host import current_host, role_callback

from . import batch, fortios_tab_admin, schema_request


def _fortios_plan_input(raw, vdom, *, fortios_redact, redaction):
    # Reads from the execution shim already carry live tags. Preserve them across
    # the transition to the plugin's PublicBytes type without redacting twice.
    if isinstance(raw, fortios_redact.PublicBytes) and not isinstance(raw, redaction.PublicBytes):
        converted = redaction.PublicBytes(raw)
        converted.__dict__.update(vars(raw))
        raw = converted
    host = current_host(Role.ADMIN)
    return host.engine.normalizer()._fortios_plan_input(raw, vdom, configuration=host.configuration)


def unmeasured_fields(platform, shared):
    """The fields with a firmware support of their own: the FortiOS ones, `shared` for any other platform."""
    return current_host(Role.ADMIN).engine.normalizer().UNMEASURED_FIELDS if platform == "fortios" else shared


def _validate_fortios_undo(profile, plan, snapshot_raw, protected, *, trusthost_key=None, profile_undo_request):
    engine = current_host(Role.ADMIN).engine
    arguments = batch.undo_arguments(plan)
    try:
        request = role_callback(profile_undo_request)(profile, **arguments)
        predicted = engine.snapshot_after("fortios", None, engine.decode_snapshot(snapshot_raw), plan)
        inverse = engine.build_plan("fortios", predicted.encode("utf-8"), request, firmware=plan["firmware"],
                                    protected=protected, undo=True, undo_plan=plan, trusthost_key=trusthost_key,
                                    vdom=plan.get("vdom"))
    except Rejected as exc:
        raise batch.undo_refusal(exc) from None
    batch.validate_fortios_undo(plan, inverse)


def bind_modules(p, *, exports, tables):
    """The modules that every step of the plan reads from the state, as the role sees them."""
    p.fortios_redact = exports("fortios_redact")
    p.fortios_tab_wifi = exports("fortios_tab_wifi")
    p.fortios_tables = tables
    p.fortios_write_scope = exports("fortios_write_scope")


def check_request(p):
    if isinstance(p.request, schema_request.Transaction):
        raise Rejected(["schema transaction planning requires schema-plan with a pinned library and calibration"],
                       reason_codes=[ACTION_UNSUPPORTED])
    if p.vdom is not None:
        if p.platform != "fortios":
            raise p.fortios_write_scope.refuse("VDOM profiles require FortiOS")
        p.fortios_write_scope.require_request(p.vdom, p.request)


def public_snapshot(p, *, plan_input):
    if p.platform == "fortios":
        # a FortiOS plan is built over the public text only (a live read is redacted already; a file
        # of the CLI or a simulated device is redacted here, without a key)
        p.snapshot_raw = plan_input(p.snapshot_raw, p.vdom)


def check_vdom(p, text, *, fortios):
    """Load the selected scope before checking its safeguard."""
    if p.vdom is None:
        return p.adapter.load(text, p.firmware)
    snapshot = fortios.load(text, p.firmware, vdom=p.vdom)
    if fortios.webhook_firmware(snapshot.firmware):
        raise Rejected(["the FortiOS REST safeguard has no verified VDOM inverse"],
                       reason_codes=["safeguard_no_rest_inverse"])
    return snapshot


def check_model(p):
    if p.platform == "fortios" and p.undo_plan and "target_model" in p.undo_plan:
        if p.undo_plan["target_model"] != p.selected.identity.model:
            raise Rejected(["the FortiGate model differs from the original change"], reason_codes=["plan_changed"])


def check_operation(p, *, rule_7):
    p.adc_snmp = p.platform == "fortiadc" and p.profile.table == p.adapter.fortiadc_snmp.TABLE
    if p.adc_snmp and (not p.live_fortiadc_snmp or p.batch_step):
        raise Rejected(["FortiADC SNMPv3 lifecycle requires a live individual preview"],
                       reason_codes=["secret_readback_unverified"])
    if p.platform == "fortios":
        # the requested changes are checked before the profile
        # validates or renders anything
        rule_7(p.profile, p.snapshot, p.request)


def check_table(p, *, fortios, secret_references):
    # a FortiOS table of the registry (fortios_tables) - its hooks replace table if-branches
    p.registered = p.fortios_tables.hooks(p.profile.table) if p.platform == "fortios" else None
    if p.registered is not None:
        p.fortios_tables.check_profile(p.profile)
    p.secret_table = p.registered is not None and bool(p.registered.secret_attrs)
    if p.secret_table:
        # A secret is written only on create; its object is removed only by the undo of that
        # create (secret-remove, secret_object), never by a delete request
        if p.request.op == "delete" and not p.undo:
            raise Rejected(["%s %s holds a secret and is removed only by the undo of the operation that "
                            "created it"
                            % (p.profile.table, p.request.key)], reason_codes=["secret_object_delete_refused"])
        rotated = sorted(name for name in secret_references(p.profile) if name in (p.request.changes or {}))
        if p.request.op == "update" and rotated:
            raise Rejected(["%s %s: a secret is written only on create; %s cannot change"
                            % (p.profile.table, p.request.key, ", ".join(rotated))],
                           reason_codes=["secret_change_unsupported"])
    if p.platform == "fortios" and not p.action:
        refusal = fortios.webhook_refusal(p.profile, p.snapshot.firmware, p.request.op)
        if refusal is not None:
            raise Rejected([refusal], reason_codes=[fortios.NO_REST_INVERSE])


def ipsec_update(p, *, fortios):
    # an IPsec update counts as tested only on the builds of its own live Admin evidence
    # (live_admin_builds.operation_versions)
    return (p.platform == "fortios" and p.request.op == "update"
            and p.profile.table in fortios.IPSEC_UPDATE_TABLES)


def table_state(p, *, fortios):
    """The kinds of the table that the later steps ask for."""
    p.policy = p.platform == "fortios" and p.profile.table == fortios.POLICY_TABLE
    p.admin_slots = p.platform == "fortios" and p.profile.table == fortios_tab_admin.TABLE
    p.admin_rest = {"tag_key": p.trusthost_key} if p.admin_slots else {}
    p.switch_port = p.platform == "fortios" and p.profile.table in fortios.SWITCH_PORT_TABLES
    p.phase2 = p.platform == "fortios" and p.profile.table == fortios.PHASE2_TABLE


def check_key(p):
    """The key does not match the profile: FortiADC names it in the refusal."""
    if p.platform == "fortiadc":
        raise Rejected(["key %r does not match %s" % (p.key, p.profile.key_pattern.pattern)],
                       reason_codes=[VALUE_INVALID])


def resolve_request(p, requested_changes, *, fortios):
    """The requested changes in the form of the profile; a nested key becomes the key of the device."""
    if p.platform == "fortiadc" and p.profile.table == p.adapter.management.INTERFACE:
        if isinstance(requested_changes.get("allowaccess"), str):
            requested_changes = {**requested_changes, "allowaccess":
                                 p.adapter.management.canonical_access(requested_changes["allowaccess"])}
    if p.admin_slots:
        if p.trusthost_key is None:
            raise fortios_tab_admin.refuse("trusthost planning needs a live administrator inventory and session proof")
        if not p.undo:
            requested_changes = fortios_tab_admin.slot_changes(requested_changes)
    if p.platform == "fortios" and p.profile.table in fortios.NESTED:
        # "<interface>@<mac>" and "<zone>@<hostname>" name the object the way the operator knows it
        p.key, requested_changes = fortios.resolve_nested_key(p.snapshot, p.profile.table, p.key, p.op, p.request.changes)
    return requested_changes


def guarded(p):
    """The protected names of another table that guard the key as well."""
    if p.adc_snmp:
        return {name.casefold() for name in (p.protected or {}).get(p.adapter.fortiadc_snmp.SECTION, ())}
    return set()


def check_entries(p):
    if p.registered is not None:
        raise SnapshotRejected(["snapshot holds no %s section; it cannot be evaluated" % p.profile.table],
                               SNAPSHOT_INCOMPLETE)


def check_object(p, requested_changes, *, fortios):
    """Check the object and return the requested changes, with the values of a copied Phase 2 selector."""
    if p.registered is not None:
        # excluded attributes on any object the plan reads refuse the operation before any state exists
        p.fortios_tables.plan_scope(p.snapshot, p.registered, p.profile, p.op, p.key, p.entry, requested_changes)
    if p.switch_port and p.entry is not None:
        # Live enforce uses the detailed LLDP and management checks for tagged ports.
        fortios.protect_switch_port(p.key, p.entry, p.protected, action=bool(p.action), snapshot=p.snapshot,
                                    check_tagged=not p.defer_fortios_tagged_check)
    if p.phase2:
        # the comments of a selector are kept as the device shows them: no create, update or undo writes them
        fortios.phase2_kept(requested_changes)
    if p.phase2 and "copy-from" in requested_changes:
        if p.op != "create":
            raise fortios.ipsec_refused("copy-from is available when creating a Phase 2 selector")
        requested_changes = dict(requested_changes)
        source = requested_changes.pop("copy-from")
        requested_changes = fortios.phase2_copy(p.snapshot, p.profile, requested_changes, source)
    return requested_changes


def convert(p, *, fortios):
    if p.adc_snmp:
        p.adc_refs = p.adapter.fortiadc_snmp.references(p.changes)
        p.adc_slots = {field + "-ref": ref for field, ref in p.adc_refs.items()}
        p.adapter.rollout.require_impact({"key": p.key, "endpoint_impact": p.request.endpoint_impact})
        if p.op == "create" and not p.adapter.fortiadc_snmp.valid_manager(p.changes.get("manager")):
            raise Rejected(["a routable IPv4 SNMP manager is required"], reason_codes=[VALUE_INVALID])
    if p.platform == "fortios" and p.profile.table == fortios.SWITCH_POE_CYCLE and p.changes != {"poe-status": "disable"}:
        raise Rejected(["a FortiSwitch PoE cycle requires update with poe-status=disable"],
                       reason_codes=["action_unsupported"])
