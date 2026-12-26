"""FortiOS and FortiADC branches of the plan step that holds the state before and after a change
(A/engine_build_state): the rename of a firewall address, the VLAN interfaces, the managed switch ports, the Phase 2
selectors, the FortiADC SNMP user and the order of the firewall policies.

The role keeps the order of the steps and asks these functions at the place of each former branch. ``p`` is the state
that the steps of one plan share. A function whose branch does not apply returns the value it was given, a neutral
value, or does nothing. The functions of the role arrive as parameters; ``p.adapter`` is the role's planning adapter,
bound to its host. Errors are ``netops_core.api`` errors, which the role translates.
"""

from __future__ import annotations

from netops_core.api import OBJECT_IN_USE, OBJECT_MISSING, OUTSIDE_PROFILE, PRECONDITION_FAILED, Rejected, VALUE_INVALID
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.profiles import LIST_TYPES

from . import fortios, fortios_tab_wifi


# --- the rename of a firewall address -----------------------------------------------------------------------------

def address_rename(p):
    """A firewall address rename (update of the name alone); the plan key is the current name."""
    return p.platform == "fortios" and not p.action and fortios.rename_request(p.profile, p.op, p.changes)


def plan_rename(p, *, entry_state) -> bool:
    """The whole step of a rename, which is an update; False leaves any other change to the role."""
    if p.address_rename:
        if p.batch_step:
            raise Rejected(["a firewall address rename is a request of its own, not a batch step"],
                           reason_codes=["action_unsupported"])
        if fortios.webhook_firmware(p.snapshot.firmware):
            raise Rejected(["the webhook safeguard of FortiOS %s cannot return a firewall address rename: its REST"
                            " inverse is not verified (technical limit, not an untested version)" % p.snapshot.firmware],
                           reason_codes=[fortios.NO_REST_INVERSE])
        if p.entry is None:
            raise Rejected(p.adapter.absent(p.snapshot, p.profile.table, p.key), reason_codes=[OBJECT_MISSING])
        p.before, unsupported = entry_state(p.snapshot, p.profile, p.entry)
        if unsupported:
            raise Rejected(["object %r holds configuration outside the profile: %s"
                            % (p.key, ", ".join(sorted(unsupported)))], reason_codes=[OUTSIDE_PROFILE])
        p.checks.append("object exists and holds only profile attributes")
        new_name = p.changes[fortios.RENAME]
        p.reasons.extend(fortios.rename_prechecks(p.snapshot, p.key, new_name, p.protected))
        if p.reasons:
            raise Rejected(p.reasons, reason_codes=[PRECONDITION_FAILED])
        uuid = fortios.object_uuid(p.entry.value("uuid"))
        p.before = fortios.rename_state(p.before, p.key, uuid)
        p.after = dict(p.before, **{fortios.RENAME: new_name})
        moved = fortios.rename_references(p.snapshot, p.key)
        p.checks.append("the new name is unused among the address, address group and VIP names and references")
        p.checks.append("references carried over to the new name: %s" % (", ".join(moved) or "none"))
        p.checks.append("the rename keeps the uuid %s; its inverse renames the address back" % uuid)
        p.commands = fortios.render_rename(p.key, new_name)
        p.inverse = fortios.render_rename(new_name, p.key)
        p.support = p.adapter.rename_support(p.profile, p.snapshot.firmware)
        return True
    return False


# --- the create ---------------------------------------------------------------------------------------------------

def name_scope(p) -> tuple:
    """What the search for a used name takes besides the name: FortiOS has a name space per table."""
    return (p.profile.table,) if p.platform == "fortios" else ()


def vlan_name_in_use(p) -> bool:
    return (p.platform == "fortios" and p.profile.table == fortios.INTERFACE_TABLE
            and fortios.vlan_name_in_use(p.snapshot, p.entries, p.key))


def create_after(p) -> None:
    if p.platform == "fortios" and p.profile.table == fortios.INTERFACE_TABLE:
        fortios.interface_create_after(p.changes, p.after)


def without_secret_references(p, *, secret_references) -> None:
    if p.secret_table:
        # the vault references are written by the commands only; the object state holds no secret attribute
        p.after = {name: value for name, value in p.after.items() if name not in secret_references(p.profile)}


def refuse_used_vlan_id(p, assign) -> None:
    if p.platform == "fortios" and p.profile.table == fortios.INTERFACE_TABLE:
        parent, vid = assign.get("interface"), assign.get("vlanid")
        if parent and vid is not None and any(
                node.value("interface") == parent and node.value("vlanid") == vid for node in p.entries.values()):
            raise Rejected(["VLAN ID %s is already used on parent interface %s" % (vid, parent)],
                           reason_codes=["vlan_in_use"])


def predict_interface_subnet(p) -> None:
    if p.platform == "fortios" and p.profile.table == fortios.ADDRESS_TABLE and p.after.get("type") == fortios.INTERFACE_SUBNET:
        fortios.predict_interface_subnet(p.snapshot, p.key, p.after)


def assign_snmp_slots(p, assign) -> None:
    if p.adc_snmp:
        assign.update(p.adc_slots)


# --- the update ---------------------------------------------------------------------------------------------------

def moved_policy(p, *, normalize):
    """(state, unsupported) of a policy that is moved, None for any other operation."""
    if p.policy and p.op == "move":
        attributes = fortios._shown_attributes(p.entry, requests=current_host(Role.ADMIN).request)
        return normalize(p.profile, {name: value for name, value in attributes.items()
                                     if name in p.profile.attributes})
    return None


def changes_referenced(p, name) -> bool:
    """The subnet of an address may change while only policies and address groups refer to it."""
    return (p.platform == "fortios" and p.profile.table == fortios.ADDRESS_TABLE and name == "subnet"
            and fortios.policy_only_references(p.snapshot, p.key))


def update_after(p) -> None:
    if p.platform == "fortios" and p.profile.table == fortios.INTERFACE_TABLE:
        fortios.interface_role_after(p.key, p.before, p.after, p.changes, p.undo)
    if p.phase2:
        p.after = fortios.phase2_update_after(p.after)
        fortios.phase2_update_checks(p.before, p.after, p.changes, p.undo)


def refuse_poe_cycle(p) -> None:
    if (p.platform, p.profile.action) == ("fortios", "poe-cycle"):
        raise Rejected(["the FortiSwitch port has PoE disabled"], reason_codes=["poe_disabled"])


def action_after(p) -> None:
    if p.platform == "fortios":
        p.after = p.before


def rendered_changes(p, rendered, *, unmeasured_fields):
    """The requested changes that the commands write."""
    if p.platform == "fortios" and (p.profile.table in (
            *fortios.ADDRESS_TABLES, *fortios.NAT_TABLES, fortios_tab_wifi.WTP, fortios_tab_wifi.WTP_PROFILE
    ) or p.switch_port):
        rendered = {name: value for name, value in p.changes.items() if p.before.get(name) != p.after.get(name)}
    if p.platform == "fortios" and p.profile.table == fortios.INTERFACE_TABLE and (
            p.before.get(fortios.IDENTIFICATION) != p.after.get(fortios.IDENTIFICATION)):
        # the role change drops device-identification; its inverse restores it (FOS-15)
        rendered = {**p.changes, fortios.IDENTIFICATION: p.after.get(fortios.IDENTIFICATION)}
    if p.platform == "fortios" and p.profile.table == fortios.SWITCH_PORT:
        # firmware status follows only the fields that really change the port (switch vlans/switch ports)
        p.support = p.selected.support(unmeasured_change=bool(
            unmeasured_fields(p.platform, p.profile.table) & rendered.keys()))
    if p.policy:
        required = {
            dependency for name, value in p.changes.items() if p.before.get(name) != p.after.get(name)
            for dependency in (p.profile.value_requires or {}).get(name, {}).get(value, ())
        }
        rendered = {name: value for name, value in p.changes.items()
                    if name in required or p.before.get(name) != p.after.get(name)}
    return rendered


def unset_checks(p, remove) -> None:
    if p.registered is not None:
        p.checks.extend("%s is unset" % name for name in remove)


def explicit_returns(p, clear) -> None:
    """The attributes that the inverse returns by an explicit set of their default."""
    if p.switch_port:
        for name in sorted(clear):
            if p.profile.attributes[name].undo_to_default:
                p.restore[name] = p.profile.attributes[name].default
                clear.remove(name)
    if p.registered is not None:
        # an attribute changed from its default value returns by an
        # explicit set of the measured default unless undo_to_default records that unset restores it
        for name in sorted(clear):
            if p.fortios_tables.explicit_default(p.profile.attributes.get(name)):
                p.restore[name] = p.profile.attributes[name].default
                clear.remove(name)


def render_phase2(p) -> None:
    if p.phase2:
        # PFS before the DH groups, which exist only while it is enabled, in both directions
        p.commands = p.adapter.phase2_update_lines(p.profile, p.key, p.before, p.after)
        p.inverse = p.adapter.phase2_update_lines(p.profile, p.key, p.after, p.before)


# --- the delete ---------------------------------------------------------------------------------------------------

def delete_prechecks(p) -> None:
    if p.platform == "fortios" and p.profile.table == fortios.INTERFACE_TABLE:
        fortios.interface_delete_prechecks(p.key, p.before)


def reference_codes(p):
    """The reason codes of the refusal to delete a referenced object."""
    return ["fortios_object_referenced"] if p.registered is not None else [OBJECT_IN_USE]


# --- the order of the firewall policies ---------------------------------------------------------------------------

def plan_policy(p, assign, *, canonical_changes, list_items) -> None:
    """assign: the values of a create, None for any other operation."""
    p.generated_uuid = None
    if p.policy:
        if not fortios.valid_policy_id(p.key):
            raise Rejected(["the policy ID must be in 1..%d" % fortios.POLICYID_MAX], reason_codes=[VALUE_INVALID])
        p.order, p.position = fortios.plan_policy_order(p.snapshot, p.key, p.op, p.position, p.undo_plan)
        if p.op == "delete":
            uuid = fortios.require_policy_uuid(p.entry.value("uuid"))
            p.restore = fortios.policy_restore_attributes(p.profile, p.before)
            restored = canonical_changes(p.profile, {
                name: list_items(p.profile.attributes[name], value, p.platform)
                if p.profile.attributes[name].type in LIST_TYPES else value for name, value in p.restore.items()
            })
            p.reasons.extend(fortios.policy_prechecks(p.snapshot, "create", None, restored, p.protected,
                                                      impact=getattr(p.request, "endpoint_impact", None)))
            p.commands = fortios.render_delete(p.profile, p.key)
            old_position = None if p.order["before"][-1] == p.key else fortios.position_at(p.order["before"], p.key)
            p.inverse = p.adapter.render_policy_create(p.profile, p.key, restored, old_position,
                                                       uuid=uuid if p.manual_policy_uuid else None)
            p.before["uuid"] = uuid
            if not p.manual_policy_uuid:
                p.generated_uuid = uuid
        elif p.op == "move":
            p.commands = fortios.render_move(p.key, p.position)
            p.inverse = fortios.render_move(p.key, fortios.position_at(p.order["before"], p.key))
        elif p.op == "create":
            uuid = None
            if p.undo_plan is not None and p.undo_plan["op"] == "delete":
                p.original = fortios.require_policy_uuid(p.undo_plan["predicted"]["before"].get("uuid"))
                if p.manual_policy_uuid:
                    uuid = p.after["uuid"] = p.original
                else:
                    p.generated_uuid = p.original
            p.commands = p.adapter.render_policy_create(p.profile, p.key, assign, p.position, uuid=uuid)
