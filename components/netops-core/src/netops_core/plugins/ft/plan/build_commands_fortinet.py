"""The FortiOS step of the plan commands of Admin: the use of an address group by firewall policies.

The role calls a step at a fixed point and hands over the state `p` of the plan; a step decides by itself whether the
plan is its own. `fortios` is the FortiOS planning adapter of the role."""

from netops_core.api import OBJECT_PROTECTED, Rejected


def port_protected(p):
    """Whether a reference to a protected object is refused as a protected port."""
    return p.policy


def check_group(p, *, fortios):
    p.group_impact = False
    if (p.platform == "fortios" and p.profile.table == fortios.GROUP_TABLE and p.op == "update"
            and fortios.group_members(p.before) != fortios.group_members(p.after)):
        # the members of a group decide which traffic the policies that use it match
        guarded_policies, active_policies = fortios.group_policy_use(p.snapshot, p.key, p.protected)
        if guarded_policies:
            raise Rejected(["address group %r is used by protected firewall policy %s"
                            % (p.key, ", ".join(repr(name) for name in guarded_policies))],
                           reason_codes=[OBJECT_PROTECTED])
        if active_policies:
            if getattr(p.request, "endpoint_impact", None) is None:
                raise Rejected(["address group %r is used by active firewall policy %s: changing its members changes"
                                " the traffic they match; endpoint_impact naming the group is required"
                                % (p.key, ", ".join(repr(name) for name in active_policies))],
                               reason_codes=["fortios_policy_impact_required"])
            p.group_impact = True
