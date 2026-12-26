"""The Extreme steps of the Admin's planned operations: the guarded Fabric Engine change, the clear of Switch Engine
(EXOS) and its predicted snapshot.

The role calls a step at a fixed point; what a step needs of the role is a parameter (`adapters`: the planning adapters of
the role), so that a clear needs neither the host of the role nor the plugin of another family."""

from __future__ import annotations

import hashlib

from netops_core import tested
from netops_core.api import Rejected

from . import exos, exos_acl as acl, exos_g44, exos_g46, membership


def fabric_engine_plan(device, request, enrolled, configs, writer, checker, *, original=None, fabric_engine_admin):
    """Build the guarded change from a domain renderer and its full predicted configuration."""
    plan = fabric_engine_admin.admin_plan(device, request, enrolled, configs, writer, checker, original=original)
    if len(plan.commands) > 32:
        raise Rejected(["The Fabric Engine profile exceeds the command limit"], reason_codes=["plan_commands"])
    return plan


def clear(device, snapshot_text, request, target, before, *, adapters):
    """The decision of a clear: after, scope, commands, firmware, support, snapshot hash, checks and rollback."""
    exos = adapters["exos"]

    after, scope = _exos_clear_prediction(request, target, before, adapters=adapters)
    commands = [target.write]
    firmware = device.firmware
    snapshot_hash = hashlib.sha256(snapshot_text.encode("utf-8")).hexdigest()
    support = tested.support("exos", firmware, exos.CLEAR_FIRMWARE, function="this clear operation")
    checks = ["target read with the check account"]
    rollback = "Cleared counters and cache entries cannot be restored by Admin."
    return after, scope, commands, firmware, support, snapshot_hash, checks, rollback


def _exos_clear_prediction(request, target, before, *, adapters):
    exos = adapters["exos"]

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


def clear_tables(*, adapters):
    """The clear tables by platform."""
    return {"exos": adapters["exos"].CLEAR_TABLES}


def audited(text, plan):
    """The snapshot of a plan with its port list, with the implied members of the default VLAN."""
    states = plan.get("predicted", {})
    grouped = plan["table"] == "vlan" and exos.plan_kind(states.get("before"), states.get("after")) == "ports"
    if not grouped and plan["table"] not in ("vlan-membership", "ports"):
        return text
    snapshot = exos.load(text, plan["firmware"])
    snapshot.inventory = frozenset(plan["ports"])
    implied = sorted(membership.implicit_default(snapshot), key=exos.port_order)
    lines = "".join("configure vlan %s add ports %s untagged\n" % (membership.DEFAULT_VLAN, port) for port in implied)
    return (text if text.endswith("\n") else text + "\n") + lines


def snapshot_after(text, plan):
    state = plan["predicted"]["after"]
    key, table = plan["key"], plan["table"]
    snapshot = exos.load(text, plan["firmware"])
    if "ports" in plan:
        snapshot.inventory = frozenset(plan["ports"])
    if table == "vlan-membership":
        return membership.prediction(snapshot, key, state)
    if table == acl.POLICY:
        return text
    if table == acl.BINDING:
        kept = [command for command in snapshot.commands if not acl.owns_binding(command, key)]
        added = acl.render_binding(key, state) if state else []
        return "\n".join(membership.modular(snapshot, kept, added, module="acl")) + "\n"
    if table == "vlan" and exos.plan_kind(plan["predicted"]["before"], state) is not None:
        return exos.predicted_text(snapshot, plan, text)
    if table == exos.exos_vlan_vr.VR:
        return exos.exos_vlan_vr.prediction(snapshot, table, key, state, exos.exos_vlan_vr.plan_type(plan))
    if table in exos.SCOPED_TABLES:
        return exos.scoped_module(table).prediction(snapshot, table, key, state)
    if table in exos_g44.TABLES:
        return exos_g44.prediction(snapshot, table, key, state, plan["predicted"]["before"])
    if table in exos.DHCP_TABLES:
        return exos.dhcp_prediction(snapshot, table, key, state)
    if table in exos_g46.TABLES:
        return exos_g46.prediction(snapshot, table, key, state)
    if table in exos.STATE_TABLES:
        return exos.state_prediction(snapshot, table, key, state)
    owns_l3 = snapshot.owns_vlan_l3(key)
    kept = []
    for command in snapshot.commands:
        own = (exos.port_owned(command, table, key) if table in exos.PORT_TABLES
               else snapshot._is_own(command, key, l3=owns_l3,
                                     edge=exos.edge_expected(plan["predicted"]["before"], state)))
        if not own:
            kept.append(command)
    lines = []
    if table == "inline-power":
        added = ["disable inline-power ports %s" % key] if (state or {}).get("admin-state") == "disabled" else []
        return "\n".join(membership.modular(snapshot, kept, added, module="poe")) + "\n"
    if state is not None:
        if table in ("ports", exos.BOUNCE_TABLE):
            if state.get("admin-state") == "disabled":
                lines += ["disable port %s" % key]
            if "display-string" in state:
                lines += ["configure ports %s display-string %s" % (key, state["display-string"])]
            if "description-string" in state:
                lines += ['configure ports %s description-string "%s"' % (key, state["description-string"])]
        else:
            lines += ["create vlan %s" % key]
            if "tag" in state:
                lines += ["configure vlan %s tag %s" % (key, state["tag"])]
            if "description" in state:
                lines += ['configure vlan %s description "%s"' % (key, state["description"])]
            lines += exos.l3_config_lines(key, state)
    return "\n".join(membership.modular(snapshot, kept, lines)) + "\n"
