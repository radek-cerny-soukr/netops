"""The Switch Engine (EXOS) steps of the plan document of Admin.

The role calls a step at a fixed point and hands over the state `p` of the plan; what a step needs of the role is a
parameter."""

from netops_core.api import ATTRIBUTE_UNSUPPORTED, OUTSIDE_PROFILE, Rejected

# The platforms that take endpoint_impact for every table; their prechecks refuse it where it does not apply.
IMPACT_PLATFORMS = ("exos",)


def check_commands(p):
    if p.platform == "exos" and any(p.exos.EXPANDED in line for line in p.inverse):
        raise Rejected([p.exos.EXPANDED_REFUSAL], reason_codes=[OUTSIDE_PROFILE])
    if (p.platform == "exos" and not p.action and p.profile.table in p.PORT_TABLES
            and p.exos.touches_admin_state(p.snapshot, p.profile.table, p.key, p.after)):
        # the admin state and the inline-power cycle have their own tested versions
        p.support = p.exos.port_action_support(p.snapshot.firmware, p.profile.table, p.selected.identity.model)


def prechecks(p):
    """Whether the prechecks of the plan are the ones of Switch Engine."""
    if p.platform == "exos":
        impact = getattr(p.request, "endpoint_impact", None) is not None
        if impact and not (p.action or p.exos_dhcp or p.exos_service or p.exos_bgp_peer or p.exos_acl_binding
                           or (p.profile.table in ("ports", p.exos.BOUNCE_TABLE)
                               and p.exos.touches_admin_state(p.snapshot, p.profile.table, p.key, p.after))
                           or p.profile.table == "vlan-membership" or p.vlan_change == "ports"):
            raise Rejected(["Switch Engine endpoint_impact applies to data port actions, VLAN membership of ports, "
                            "DHCP, management services, BGP neighbors and ACL attachments"],
                           reason_codes=[ATTRIBUTE_UNSUPPORTED])
        p.reasons.extend(p.exos.prechecks(p.snapshot, p.profile, p.op, p.key, p.after, endpoint_impact=impact,
                                          oneshot=bool(p.action)))
        return True
    return False


def add_scope(p, document):
    if p.platform == "exos" and p.profile.table == p.exos_services.NAME:
        factory = p.exos_services.factory_of(p.snapshot, p.before, p.after, p.undo_plan)
        if factory is not None:
            document[p.exos_services.FACTORY_FIELD] = factory
    if p.platform == "exos" and p.profile.table == "vlan-membership" and p.membership.lag_masters(p.snapshot).get(p.key):
        # the readback compares every other port of the aggregation with its master
        document["lag_members"] = sorted(p.membership.lag_masters(p.snapshot)[p.key] - {p.key}, key=p.exos.port_order)


def add_state_schema(p, document):
    if p.platform == "exos" and p.profile.table == "ports":
        document["state_schema"] = p.exos.PORT_STATE_SCHEMA


def interrupts_management(p):
    return p.exos_service and p.profile.table in p.exos_services.TABLES


def finish_document(p, document, *, aaa_rest):
    if p.exos_secret_table:
        # the undo of a secret object compares the rest of its own module only (_exos_exact_undo)
        document[aaa_rest] = p.snapshot.aaa_rest_digest(p.profile.table, p.key)
        document["exos_secret"] = {"refs": dict(sorted(p.exos_refs.items())), "tags": {},
                                   "device_tags": {name: "" for name in p.aaa.device_attributes(
                                       p.profile.table, p.before, p.after)}}
        p.exos.exos_secrets.check_plan(p.aaa, p.profile.table, document)


def port_list(p):
    return sorted(p.snapshot.inventory, key=p.exos.port_order)
