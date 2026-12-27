"""Read the input of a plan: the snapshot, the profile, the protected objects and the requested values."""

from __future__ import annotations

import netops_admin
from netops_admin import family_ruckus, plugin_host
from netops_admin.errors import (
    ACTION_UNSUPPORTED, ANSWER_UNREADABLE, ATTRIBUTE_UNSUPPORTED, OBJECT_PROTECTED, Rejected, VALUE_INVALID,
)
from netops_core import firmware_warnings


def read_input(p):
    """Read the input of a plan: the snapshot, the profile, the protected objects and the requested values.

    The steps of one vendor are in its plugin or in its family_* file. Each is called for every platform and decides by
    itself; the order of the calls is the order of the refusals."""
    from netops_admin import family_cisco_build_input as cisco, oneshot
    eos = plugin_host.family_layer("eos", "adapter.family_eos_build_input")
    junos = plugin_host.family_layer("junos", "adapter.family_junos_build_input")
    from netops_admin.profiles import profile_operation
    from netops_admin.request import ProfileBatch
    extreme = plugin_host.xt_layer("plan.build_input_extreme")
    fortinet = plugin_host.family_layer("fortios", "plan.build_input_fortinet")
    ruckus = plugin_host.ru_layer("plan.build_input_ruckus")
    fortios = netops_admin.engine.fortios
    ruckus.bind_modules(p, planning=family_ruckus.planning)
    extreme.bind_modules(p, layer=plugin_host.family_layer, exos=netops_admin.engine._adapters()["exos"])
    fortinet.bind_modules(p, exports=plugin_host.exports, tables=plugin_host.exports("fortios_tables"))
    p.PORT_TABLES = netops_admin.engine._port_tables()
    p.IMPACT_PLATFORMS = netops_admin.engine._impact_platforms()

    fortinet.check_request(p)
    if isinstance(p.request, ProfileBatch):
        plan, _ = netops_admin.engine.build_batch(p.platform, p.snapshot_raw, p.request, p.firmware, p.protected, device=p.device)
        return plan, None
    if not isinstance(p.request.key, str):
        raise Rejected(["key must be a string"], reason_codes=[VALUE_INVALID])
    if p.request.op in ("clear", "save", "failover", "reboot", "execute", *cisco.EXEC_ACTIONS):
        raise Rejected([f"{p.request.op} needs a live preview of the operational state"],
                       reason_codes=[ACTION_UNSUPPORTED])
    fortinet.public_snapshot(p, plan_input=netops_admin.engine._fortios_plan_input)
    p.adapter = netops_admin.engine.adapter_for(p.platform)
    p.snapshot = (fortios.load(netops_admin.engine.decode_snapshot(p.snapshot_raw), p.firmware, vdom=p.vdom) if p.vdom is not None
                else p.adapter.load(netops_admin.engine.decode_snapshot(p.snapshot_raw), p.firmware))
    fortinet.check_vdom(p, fortios=fortios)
    cisco.mark_snapshot(p)
    if p.ports is not None:
        if p.platform not in extreme.PLATFORMS:
            raise Rejected(["a port list applies only to Extreme Switch Engine (EXOS)"],
                           reason_codes=[ATTRIBUTE_UNSUPPORTED])
        p.snapshot.inventory = frozenset(p.ports)
    extreme.mark_snapshot(p)
    # the System Type of show switch that this operation read (the identity read of every live preview and apply):
    # it selects the builds of universal hardware (5320, 4220) with live Admin evidence; the plan names no model
    model = (p.exos_model or firmware_warnings.observed_model(p.device)) if p.platform in extreme.PLATFORMS else getattr(p.snapshot, "model", None)
    p.selected = profile_operation(p.platform, p.request.table, p.snapshot.firmware, p.request.op, model=model)
    fortinet.check_model(p)
    p.profile = p.selected.profile
    junos.check_operation(p)
    cisco.check_operation(p)
    eos.check_operation(p)
    cisco.check_identity(p)
    fortinet.check_operation(p, rule_7=plugin_host.family_layer("fortios", "plan.state_fortinet")._fortios_rule_7)
    p.action = oneshot.kind(p.profile, p.platform)
    action_changes = oneshot.action_adapter(p.platform).ACTION_CHANGES[p.action] if p.action else None
    if p.action and (p.undo or p.batch_step or p.request.op != "update" or p.request.changes != action_changes):
        raise Rejected(["invalid request for a one-shot port action"], reason_codes=["action_unsupported"])
    fortinet.check_table(p, fortios=fortios, secret_references=netops_admin.engine._secret_references)
    unmeasured_change = (bool(netops_admin.engine.unmeasured_fields(p.platform, p.profile.table) & (p.request.changes or {}).keys())
                         or netops_admin.engine.unmeasured_key(p.platform, p.profile.table, p.request.key))
    p.support = p.selected.support(unmeasured_operation=fortinet.ipsec_update(p, fortios=fortios),
                                   unmeasured_change=unmeasured_change)
    p.key, p.op = p.request.key, p.request.op
    if p.key.casefold().startswith("netops-enroll-") and not p.enrollment_probe:
        raise Rejected(["the enrollment object namespace is reserved"], reason_codes=[OBJECT_PROTECTED])
    fortinet.table_state(p, fortios=fortios)
    eos.table_state(p)
    junos.table_state(p)
    extreme.table_state(p)
    cisco.table_state(p)
    p.scoped_state = eos.scoped(p) or junos.scoped(p) or extreme.scoped(p) or cisco.scoped(p)
    p.checks = []
    if p.op not in p.profile.ops and not (p.undo and p.op in p.profile.undo_ops):
        raise Rejected(["operation %s is not enabled in the profile" % p.op], reason_codes=[ACTION_UNSUPPORTED])
    if not p.profile.key_pattern.fullmatch(p.key):
        fortinet.check_key(p)
        raise Rejected(["key does not match %s" % p.profile.key_pattern.pattern], reason_codes=[VALUE_INVALID])
    extreme.check_key(p)
    requested_changes = fortinet.resolve_request(p, p.request.changes, fortios=fortios)
    guarded = {name.casefold() for name in p.profile.protected_keys}
    guarded |= {name.casefold() for name in (p.protected or {}).get(p.profile.table, ())}
    guarded |= fortinet.guarded(p)
    junos.check_interface(p)
    cisco.check_interface(p)
    eos.check_interface(p)
    port_action = eos.port_action(p) or junos.port_action(p) or cisco.port_action(p)
    if cisco.interface_table(p) or port_action:
        guarded |= {name.casefold() for name in (p.protected or {}).get("interface", ())}
    if p.profile.table == "inline-power" or extreme.port_table(p):
        guarded |= {name.casefold() for name in (p.protected or {}).get("ports", ())}
    guarded |= extreme.guarded(p)
    if p.action and oneshot.port_protected(p.platform, p.key, [
            *p.profile.protected_keys,
            *(name for table in dict.fromkeys((p.profile.table, "interface", "ports", "inline-power"))
              for name in (p.protected or {}).get(table, ()))]):
        # One port, any spelling: abbreviation, letter case or a protected logical unit of the port.
        raise Rejected(["port %r is protected" % p.key], reason_codes=["port_protected"])
    if p.key.casefold() in guarded:
        raise Rejected(["object %r is protected" % p.key],
                       reason_codes=["port_protected"] if
                       (p.profile.table in (*p.PORT_TABLES, extreme.STP_BINDING)
                        or port_action or cisco.port_object(p) or eos.port_object(p))
                       else cisco.protected_codes(p))
    extreme.check_object(p)
    p.checks.append("key is valid and not protected")
    cisco.check_name(p)
    p.entries = cisco.entries(p) if cisco.own_entries(p) else p.snapshot.entries(p.profile.table)
    if p.entries is None:
        fortinet.check_entries(p)
        raise Rejected(["snapshot holds no %s section; it cannot be evaluated" % p.profile.table],
                       reason_codes=[ANSWER_UNREADABLE])
    p.entry = netops_admin.engine._find_entry(p.entries, p.key)
    cisco.plan_notify(p, requested_changes)
    requested_changes = fortinet.check_object(p, requested_changes, fortios=fortios)
    supplied, p.position = fortios.policy_position(p.op, requested_changes) if p.policy else (requested_changes, None)
    p.restore_defaults = netops_admin.engine.default_restorations(p.profile, supplied, op=p.op, undo=p.undo)
    p.changes = netops_admin.engine.canonical_changes(p.profile, supplied, p.restore_defaults, undo=p.undo)
    fortinet.convert(p, fortios=fortios)
    cisco.convert_shared(p)
    ruckus.convert(p)
    junos.convert(p)
    extreme.convert(p)
    eos.convert(p)
    cisco.convert(p)
