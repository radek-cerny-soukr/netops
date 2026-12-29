"""Cisco plan steps, deferred until their turn in the shared Admin flow."""

from functools import partial
from types import SimpleNamespace


def engine_build_commands__render_commands(p):
    """Keep the three groups separate so other families can render between them."""
    from ..adapter import family_cisco_build_commands as cisco

    def render_initial():
        cisco.render_routing(p)
        cisco.render_ios_service(p)
        cisco.render_ios_state(p)
        cisco.render_ios_member(p)

    def render_acl():
        cisco.render_ios_acl(p)

    def render_final():
        cisco.render_nxos_state(p)
        cisco.render_identity(p)
        cisco.render_port_settings(p)
        cisco.render_nxos_link(p)
        cisco.render_nxos_service(p)

    return render_initial, render_acl, render_final


def engine_build_document__write_document(p):
    from ..adapter import family_cisco_build_document as cisco

    return SimpleNamespace(
        prechecks=partial(cisco.prechecks, p),
        add_fields=partial(cisco.add_fields, p),
        impact_table=partial(cisco.impact_table, p),
        check_snmp_impact=partial(cisco.check_snmp_impact, p),
        takes_impact=partial(cisco.takes_impact, p),
        impact_note=partial(cisco.impact_note, p),
        finish_document=partial(cisco.finish_document, p),
    )


def engine_build_input__read_input(p):
    from ..adapter import family_cisco_build_input as cisco

    def needs_preview():
        return p.request.op in ("clear", "save", "failover", "reboot", "execute", *cisco.EXEC_ACTIONS)

    def guard_interface(port_action):
        return cisco.interface_table(p) or port_action

    def entries():
        return cisco.entries(p) if cisco.own_entries(p) else p.snapshot.entries(p.profile.table)

    return SimpleNamespace(
        needs_preview=needs_preview,
        mark_snapshot=partial(cisco.mark_snapshot, p),
        check_operation=partial(cisco.check_operation, p),
        check_identity=partial(cisco.check_identity, p),
        table_state=partial(cisco.table_state, p),
        scoped=partial(cisco.scoped, p),
        check_interface=partial(cisco.check_interface, p),
        port_action=partial(cisco.port_action, p),
        guard_interface=guard_interface,
        port_object=partial(cisco.port_object, p),
        protected_codes=partial(cisco.protected_codes, p),
        check_name=partial(cisco.check_name, p),
        entries=entries,
        plan_notify=partial(cisco.plan_notify, p),
        convert_shared=partial(cisco.convert_shared, p),
        convert=partial(cisco.convert, p),
    )


def engine_build_state__plan_state(p):
    from ..adapter import family_cisco_build_state

    def cycles_poe():
        return p.profile.table == "inline-power" and not family_cisco_build_state.keeps_poe_state(p)

    return SimpleNamespace(
        refuse_unsupported=partial(family_cisco_build_state.refuse_unsupported, p),
        effective_before=partial(family_cisco_build_state.effective_before, p),
        update_after=partial(family_cisco_build_state.update_after, p),
        cycles_poe=cycles_poe,
        render_poe=partial(family_cisco_build_state.render_poe, p),
        check_recreation=partial(family_cisco_build_state.check_recreation, p),
    )


def engine_digest__plan_digest(plan, *, legacy_adc_tls=False):
    """Bind fields in place, interleaved with the other families' contributions."""
    from ..adapter import family_cisco_state as cisco

    def bind_operation(bound, is_own):
        if cisco.is_refresh(plan):
            cisco.bind_refresh(plan, bound)
        elif cisco.is_capture(plan):
            cisco.bind_capture(plan, bound)
        elif plan["table"] == "port-counters" and not is_own():
            # Active counters can advance between preview and apply. The target, link state and configuration bind.
            volatile = cisco.volatile_counters(plan)
            bound["before"] = {key: value for key, value in bound["before"].items() if key not in volatile}
        elif cisco.is_ios_clear(plan):
            cisco.bind_ios_clear(plan, bound)

    return SimpleNamespace(
        bind_members=partial(cisco.bind_members, plan),
        bind_batch_step=partial(cisco.bind_batch_step, plan),
        binds_object=partial(cisco.binds_object, plan),
        bind_profile=partial(cisco.bind_profile, plan),
        bind_operation=bind_operation,
        stable_rows=partial(cisco.stable_rows, plan),
        bind_exec_action=partial(cisco.bind_exec_action, plan),
        bind_removal=partial(cisco.bind_removal, plan),
    )
