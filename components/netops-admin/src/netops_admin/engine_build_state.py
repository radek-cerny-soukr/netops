"""Plan the state before and after a change, its general commands and the policy order."""

from __future__ import annotations

import netops_admin
from netops_admin import family_cisco_build_state, plugin_host
from netops_admin.errors import (
    ACTION_UNSUPPORTED, ATTRIBUTE_UNSUPPORTED, OBJECT_EXISTS, OBJECT_IN_USE, OBJECT_MISSING, OUTSIDE_PROFILE, Rejected,
    VALUE_INVALID,
)
from netops_core.plan_state import _without_defaults


def plan_state(p):
    """Plan the state before and after a change, its general commands and the policy order."""
    from netops_admin import oneshot
    from netops_admin.profiles import LIST_TYPES
    from netops_admin.request import list_items
    # The steps of the plugin families, asked at the place where each applies.
    family_eos_build_state = plugin_host.family_layer("eos", "adapter.family_eos_build_state")
    family_junos_build_state = plugin_host.family_layer("junos", "adapter.family_junos_build_state")
    ft = plugin_host.family_layer("fortios", "plan.build_state_fortinet")
    ru = plugin_host.ru_layer("plan.build_state_ruckus")
    xt = plugin_host.family_layer("exos", "plan.build_state_extreme")
    assign = None
    p.reasons = []
    netops_admin.engine._check_value_requirements(p.profile, p.changes)
    p.address_rename = ft.address_rename(p)

    if p.op == "create":
        if p.entry is not None or (not p.profile.table_scoped_key and p.snapshot.in_use(p.key, *ft.name_scope(p))):
            vlan = p.profile.table == "vlan" or ft.vlan_name_in_use(p)
            raise Rejected(["name %r is already used in the configuration" % p.key],
                           reason_codes=["vlan_in_use"] if vlan else [OBJECT_EXISTS])
        if p.profile.table_scoped_key:
            p.checks.append("key is unused in the table of the snapshot")
        else:
            p.checks.append("name is unused among the object names and references of the snapshot")
        ru.create_defaults(p)
        netops_admin.engine._check_create_values(p.profile, p.changes)
        if p.profile.create_values:
            p.checks.append("new object is created with %s; change it with a separate update"
                          % ", ".join("%s %s" % item for item in sorted(p.profile.create_values.items())))
        if p.profile.create_position:
            p.checks.append("new object is placed after all existing objects")
        p.before = None
        p.after = _without_defaults(p.profile, p.changes)
        ft.create_after(p)
        assign = {name: value for name, value in p.changes.items() if value is not None}
        family_junos_build_state.create_after(p)
        ft.without_secret_references(p, secret_references=netops_admin.engine._secret_references)
        ru.without_reference(p)
        ft.refuse_used_vlan_id(p, assign)
        ft.predict_interface_subnet(p)
        ru.create_security(p, assign)
        if not p.scoped_state:
            ft.assign_snmp_slots(p, assign)
            p.commands = p.adapter.render_create(p.profile, p.key, assign)
            # a create with a secret has no inverse (a timed delete could remove a foreign object of the
            # same name after a crash); its return is the undo secret-remove
            p.inverse = [] if p.secret_table else p.adapter.render_delete(p.profile, p.key)
    elif not ft.plan_rename(p, entry_state=netops_admin.engine._entry_state):
        exos_factory = xt.factory_state(p)
        if p.entry is None and not p.profile.implicit_keys and exos_factory is None:
            missing_port = family_eos_build_state.missing_port(p)
            raise Rejected(p.adapter.absent(p.snapshot, p.profile.table, p.key),
                           reason_codes=["port_usage_unreadable"] if missing_port else [OBJECT_MISSING])
        ru.require_restorable(p)
        isolated = (p.op == "update" and p.profile.isolated_update and p.changes
                    and set(p.changes) <= set(p.profile.isolated_update))
        moved = ft.moved_policy(p, normalize=netops_admin.engine.normalize)
        if moved is not None:
            p.before, unsupported = moved
        elif isolated and p.entry is not None:
            lists = [name for name, attribute in p.profile.attributes.items() if attribute.type in LIST_TYPES]
            attributes, unsupported = p.snapshot.entry_state(p.entry, lists)
            p.before = netops_admin.engine.full_state(p.profile, attributes, opaque=p.policy)
        else:
            p.before, unsupported = ({}, []) if p.entry is None else netops_admin.engine._entry_state(p.snapshot, p.profile, p.entry)
        unsupported = xt.current_state(p, exos_factory, unsupported)
        if unsupported:
            family_cisco_build_state.refuse_unsupported(p)
            raise Rejected(["object %r holds configuration outside the profile: %s"
                            % (p.key, ", ".join(sorted(unsupported)))], reason_codes=[OUTSIDE_PROFILE])
        p.checks.append("object exists and holds only profile attributes")
        references = [] if p.profile.table_scoped_key else p.snapshot.references(p.profile.table, p.key)
        references = xt.references(p, references)
        family_cisco_build_state.effective_before(p)
        if p.op == "update":
            codes = []
            for name in p.changes:
                attribute = p.profile.attributes[name]
                if not attribute.update:
                    p.reasons.append("attribute %s cannot be updated" % name)
                    codes.append(ATTRIBUTE_UNSUPPORTED)
                elif references and not attribute.referenced_update and not ft.changes_referenced(p, name):
                    p.reasons.append("attribute %s cannot change on a referenced object (%d references)"
                                   % (name, len(references)))
                    codes.append(OBJECT_IN_USE)
            if not p.changes and not p.exos_refs:
                p.reasons.append("update names no attribute")
                codes.append(VALUE_INVALID)
            if p.reasons:
                raise Rejected(p.reasons, reason_codes=dict.fromkeys(codes))
            p.after = dict(p.before)
            for name, value in p.changes.items():
                default = value == p.profile.attributes[name].default and not netops_admin.engine._preserve_configured_default(p.profile, name)
                if value is None or default:
                    p.after.pop(name, None)
                else:
                    p.after[name] = value
            ft.update_after(p)
            family_junos_build_state.update_after(p)
            family_cisco_build_state.update_after(p)
            write_only = ru.writes_only(p)
            ru.settle_after(p)
            if p.after == p.before and not write_only and not p.exos_refs:
                if (p.profile.table == "inline-power" and not family_cisco_build_state.keeps_poe_state(p)
                        or xt.cycles_poe(p)):
                    if p.before.get("admin-state") == "disabled":
                        raise Rejected(["inline power of port %s is already configured disabled" % p.key],
                                       reason_codes=["poe_disabled"])
                    raise Rejected(["inline power of port %s is already configured enabled" % p.key],
                                   reason_codes=[OBJECT_EXISTS])
                if p.profile.action == "port-bounce":
                    raise Rejected(["port %s is administratively disabled; a bounce needs it enabled" % p.key],
                                   reason_codes=["port_disabled"])
                ft.refuse_poe_cycle(p)
                raise Rejected(["update changes nothing"], reason_codes=[OBJECT_EXISTS])
            p.checks.append("references allow the changed attributes")
            if p.action:
                p.action_plan = oneshot.action_adapter(p.platform).oneshot_plan(p.profile, p.key, p.before)
                p.commands, p.inverse = p.action_plan["steps"][0]["commands"], []
                ft.action_after(p)
            elif not p.scoped_state:
                rendered = p.changes
                rendered = ru.rendered_changes(p, rendered)
                if family_eos_build_state.skips_unchanged(p) or xt.skips_unchanged(p):
                    # Skip requested values that already match the effective port state.
                    rendered = {name: value for name, value in p.changes.items() if p.before.get(name) != p.after.get(name)}
                rendered = ft.rendered_changes(p, rendered, unmeasured_fields=netops_admin.engine.unmeasured_fields)
                assign = {name: value for name, value in rendered.items() if value is not None}
                remove = sorted(name for name, value in rendered.items() if value is None)
                for name in sorted(p.restore_defaults & set(remove)):
                    assign[name] = p.profile.attributes[name].default
                    remove.remove(name)
                    p.checks.append("%s returns to its default %s by an explicit set" % (name, assign[name]))
                ft.unset_checks(p, remove)
                radio_update = ru.renders_from_source(p)
                p.commands = p.adapter.render_update(p.profile, p.key, assign, remove, **({"source": p.before} if radio_update else {}))
                kept = set(rendered) | ru.inverse_names(p)
                p.restore = {name: p.before[name] for name in kept if name in p.before}
                clear = set(rendered) - set(p.before)
                ru.clear_passphrase(p, clear)
                ft.explicit_returns(p, clear)
                p.inverse = p.adapter.render_update(p.profile, p.key, p.restore, sorted(clear),
                                                **({"source": p.after} if radio_update else {}))
                family_cisco_build_state.render_poe(p)
                ft.render_phase2(p)
        elif p.op == "move":
            p.after = dict(p.before)
        else:
            if not xt.deletes_ports(p) and p.changes:
                raise Rejected(["delete takes no attribute changes"], reason_codes=[ACTION_UNSUPPORTED])
            ft.delete_prechecks(p)
            if references:
                raise Rejected(["object %r is referenced in the configuration" % p.key],
                               reason_codes=ft.reference_codes(p))
            missing = [name for name, attribute in sorted(p.profile.attributes.items())
                       if attribute.required_on_create and not attribute.undo_to_default and name not in p.before]
            if missing and not ru.recreates_without(p, missing):
                raise Rejected(["object %r cannot be recreated by the inverse: it has no %s"
                                % (p.key, ", ".join(missing))], reason_codes=[OUTSIDE_PROFILE])
            family_cisco_build_state.check_recreation(p)
            p.checks.append("object is not referenced and can be recreated")
            p.after = None
            if not p.scoped_state and not p.policy:
                p.commands = p.adapter.render_delete(p.profile, p.key)
                if not ru.render_recreation(p, canonical_changes=netops_admin.engine.canonical_changes,
                                            check_create_values=netops_admin.engine._check_create_values):
                    p.inverse = p.adapter.render_create(p.profile, p.key, {**p.before, **p.adc_slots} if p.adc_snmp else p.before)

    ft.plan_policy(p, assign, canonical_changes=netops_admin.engine.canonical_changes, list_items=list_items)
