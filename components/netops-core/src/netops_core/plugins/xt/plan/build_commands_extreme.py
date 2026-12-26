"""The commands of an Admin plan and their inverse for Switch Engine (EXOS).

The role calls a step at a fixed point and hands over the state `p` of the plan; a step decides by itself whether the
plan is its own. What a step needs of the role is a parameter."""

from netops_core.api import PRECONDITION_FAILED, Rejected


def port_protected(p, touched):
    """Whether a reference to a protected object is refused as a protected port."""
    # a Switch Engine VLAN membership change that names a protected port is refused as on the ports table
    return (p.platform == "exos" and p.profile.table in ("vlan-membership", "vlan")
            and set(touched) & set((p.protected or {}).get("ports", ())))


def render_membership(p):
    if p.platform == "exos" and p.profile.table == "vlan-membership":
        if p.key in (p.protected or {}).get("ports", []):
            raise Rejected(["the port is protected"], reason_codes=["port_protected"])
        # a change on the master port of a link aggregation changes every port of the group
        group = p.membership.lag_masters(p.snapshot).get(p.key, set())
        if group & set((p.protected or {}).get("ports", [])):
            raise Rejected(["a port of the link aggregation is protected"], reason_codes=["port_protected"])
        p.commands = p.membership.render(p.key, p.before, p.after)
        p.inverse = p.membership.render(p.key, p.after, p.before)


def render_vlan(p):
    if p.vlan_change is not None:
        # The stored states omit empty lists. Use the same classification for the digest as verification.
        p.vlan_change = p.exos.plan_kind(p.before, p.after)
    if p.vlan_change is not None:
        p.reasons.extend(p.exos.rename_prechecks(p.snapshot, p.profile, p.key, p.after[p.exos.RENAME], p.protected) if p.vlan_change == "rename"
                       else p.exos.port_prechecks(p.snapshot, p.key, p.before, p.after, p.protected))
        if p.reasons:
            raise Rejected(p.reasons, reason_codes=[PRECONDITION_FAILED])
        p.commands = p.exos.render_vlan(p.key, p.before, p.after)
        p.inverse = p.exos.render_vlan(p.after[p.exos.RENAME] if p.vlan_change == "rename" else p.key, p.after, p.before)


def render_aggregation(p):
    exos_aggregation = p.platform == "exos" and p.profile.table in p.exos_g44.TABLES
    if exos_aggregation:
        scope = p.exos_g44.validate(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected, p.exos.Entry)
        p.checks.append("affected Switch Engine ports: " + (", ".join(sorted(scope, key=p.exos.port_order)) or "none"))
        if p.profile.table != p.exos_g44.STPD and p.exos_g44.without_mlag(p.snapshot):
            p.checks.append("no MLAG binding: %s has no MLAG and its configuration no vsm module" % p.snapshot.model)
        if p.profile.table == p.exos_g44.JUMBO:
            p.checks.append("switch-wide frame size for every jumbo-enabled port")
        p.commands = p.exos_g44.render(p.profile.table, p.key, p.before, p.after)
        p.inverse = p.exos_g44.render(p.profile.table, p.key, p.after, p.before)


def render_routing(p):
    if p.exos_routing:
        routing = p.exos_g46
        undo_create = p.undo_plan is not None and p.undo_plan["op"] == "create" and p.after is None
        if p.exos_bgp_peer and p.before is not None and p.request.endpoint_impact != p.key and not undo_create:
            raise Rejected(["changing an existing Switch Engine BGP neighbor requires endpoint_impact naming the peer"],
                           reason_codes=["endpoint_impact_required"])
        routing.precheck(p.snapshot, p.profile.table, p.key, p.before, p.after, p.exos.Entry)
        p.exos.routing_scope(p.snapshot, p.profile.table, p.key, p.protected)
        p.commands = routing.render(p.profile.table, p.key, p.before, p.after)
        p.inverse = routing.render(p.profile.table, p.key, p.after, p.before)


def render_l3(p):
    if p.platform == "exos" and p.vlan_change != "rename" and p.exos.touches_l3(p.profile.table, p.before, p.after):
        # a static route, a VRRP instance or the IP attributes of a VLAN are rendered from the whole
        # states before and after (measured order and side effects); IP routing has its own tested firmware
        p.reasons.extend(p.exos.g45_prechecks(p.snapshot, p.profile, p.op, p.key, p.before, p.after, p.protected))
        if p.reasons:
            raise Rejected(p.reasons, reason_codes=[PRECONDITION_FAILED])
        p.commands = p.exos.render_state(p.profile.table, p.key, p.before, p.after)
        p.inverse = p.exos.render_state(p.profile.table, p.key, p.after, p.before)
        if p.exos.l3_changed(p.profile.table, p.before, p.after):
            p.support = p.exos.l3_support(p.snapshot.firmware, p.selected.identity.model)


def render_dhcp(p):
    if p.exos_dhcp:
        p.exos.validate_dhcp(p.snapshot, p.profile.table, p.key, p.before, p.after, p.protected or {},
                           impact=p.request.endpoint_impact is not None, undo=p.undo)
        p.commands = p.exos.render_dhcp(p.profile.table, p.key, p.before, p.after)
        p.inverse = p.exos.render_dhcp(p.profile.table, p.key, p.after, p.before)


def render_service(p, *, exact_undo):
    if p.exos_service:
        scoped = p.exos.scoped_module(p.profile.table)
        scoped.validate(p.snapshot, p.profile.table, p.key, p.before, p.after,
                        impact=p.request.endpoint_impact is not None,
                        undo=bool(p.undo_plan and exact_undo(p.snapshot, p.profile.table, p.key, p.undo_plan)),
                        protected=p.protected or {})
        if p.exos_secret_table:
            p.commands = scoped.render(p.profile.table, p.key, p.before, p.after, refs=p.exos_refs)
            p.inverse = scoped.safeguard_inverse(p.profile.table, p.key, p.before, p.after)
            if p.inverse is None:
                p.inverse = scoped.render(p.profile.table, p.key, p.after, p.before)
        elif p.profile.table in p.exos.exos_vlan_vr.TABLES:
            p.commands = scoped.render(p.profile.table, p.key, p.before, p.after, model=p.snapshot.model)
            p.inverse = scoped.render(p.profile.table, p.key, p.after, p.before, model=p.snapshot.model)
        else:
            p.commands = scoped.render(p.profile.table, p.key, p.before, p.after)
            p.inverse = scoped.render(p.profile.table, p.key, p.after, p.before)
        p.checks.append("The %s change updates running configuration. Save is a separate operation."
                      % ("service" if p.profile.table in p.exos_services.TABLES else "switch"))
