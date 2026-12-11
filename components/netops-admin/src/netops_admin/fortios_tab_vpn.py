"""vpn ipsec phase1-interface: an IKEv2 PSK gateway with its key from the vault.

The only owner of the table (fortios.py reads phase1 only for the Phase 2 selectors and the tunnels). A create is the
operation kind secret-create (secret_object): no safeguard, the object is created inactive (no Phase 2, no route, no
policy on its interface), the readback needs the encrypted key (marks == enc) by both accounts, and its return is the
undo secret-remove. FortiOS creates an interface of the same name with the tunnel (the derived object); a create
refuses an existing one (fortios_derived_object_conflict), the undo removes both or nothing.

``psksecret`` is written only on create from ``psksecret-ref``: a rotation is secret_change_unsupported, a direct
delete secret_object_delete_refused; an update of the other managed attributes runs the ordinary path with the
safeguard, its changes, inverse and expectation never hold psksecret. An update (and the undo of one) changes only the
proposals and the DH groups (UPDATE_ATTRIBUTES, since 1.0.21): any other changed attribute, comments included, is
refused while the plan is built, before the CLI or REST inverse is rendered (fortios_ipsec_target_invalid, as is an
endpoint_impact: an unreferenced gateway carries no traffic). On 8.0.1+ only update has a REST pair: the
webhook safeguard returns it with PUT /api/v2/cmdb/vpn.ipsec/phase1-interface/NAME and a body of the changed
attributes alone, so the key and the references (Phase 2 selectors, the tunnel interface) stay as they are; a create
(its return is a delete) stays safeguard_no_rest_inverse.
"""
from __future__ import annotations

from netops_admin import fortios_secrets
from netops_admin.errors import Rejected
from netops_admin.fortios_tables import TableHooks

PHASE1 = "vpn ipsec phase1-interface"
# FortiOS needs the interface and the IKE version before the attributes they enable
ORDER = ("interface", "ike-version", "peertype", "net-device", "remote-gw", "authmethod", "proposal", "dhgrp",
         "comments")
# an update writes an option list as FortiOS documents it, one unquoted word per option (set proposal aes128-sha256
# aes256-sha256); the profile patterns allow lower-case words, digits and hyphens only
OPTION_LISTS = ("proposal", "dhgrp")
# the only attributes an update or its undo changes; psksecret is never part of a state or a rendered change
UPDATE_ATTRIBUTES = frozenset(("proposal", "dhgrp"))
# the object FortiOS derives from a phase1-interface: the tunnel interface of the same name
DERIVED_TABLE = "system interface"
DERIVED_TYPE = "tunnel"


def _outside_update(names) -> list:
    return sorted(set(names) - UPDATE_ATTRIBUTES)


def _update_refusal(names):
    return Rejected(["a Phase 1 update changes only %s; refused: %s"
                     % (" and ".join(sorted(UPDATE_ATTRIBUTES)), ", ".join(names))],
                    reason_codes=["fortios_ipsec_target_invalid"])


def _render(profile, op, key, assign, remove):
    if op == "update":
        # the apply and the inverse (CLI safeguard on 7.6, REST PUT on 8.0.1+) are rendered from these
        outside = _outside_update([*assign, *remove])
        if outside:
            raise _update_refusal(outside)
    lines = fortios_secrets.render(profile, op, key, assign, remove, ORDER)
    if op != "update":
        return lines
    from netops_admin import fortios

    raw = {"        set %s %s" % (name, fortios._value(profile, name, assign[name])): "        set %s %s" % (name, assign[name])
           for name in OPTION_LISTS if name in assign}
    return [raw.get(line, line) for line in lines]


def _prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    from netops_admin import fortios

    reasons = []
    if impact is not None:
        # a gateway is changed only while nothing refers to it, so it carries no traffic: endpoint_impact belongs to
        # the Phase 2 selector (the generic refusal would be unspecified_refusal)
        raise Rejected(["a Phase 1 gateway takes no endpoint_impact: it is changed only while no Phase 2 or other"
                        " object refers to it; omit endpoint_impact"], reason_codes=["fortios_ipsec_target_invalid"])
    if op == "update":
        changed = {name for name in set(before or {}) | set(after or {})
                   if (before or {}).get(name) != (after or {}).get(name)}
        outside = _outside_update(changed)
        if outside:
            raise _update_refusal(outside)
        names = {name.casefold() for values in (protected or {}).values() for name in values}
        if key.casefold() in names:
            raise Rejected(["the gateway %s or its tunnel interface is protected" % key],
                           reason_codes=["port_protected"])
    interface = (after or {}).get("interface")
    if op == "create" and interface:
        if not (snapshot.entries("system interface") or {}).get(interface):
            reasons.append("interface %s of the gateway does not exist" % interface)
        exposed = fortios.protected_exposure(snapshot, (protected or {}).get("system interface", ()), [interface])
        if exposed:
            raise Rejected(["the gateway interface %s is on the management path or protected" % exposed[0]],
                           reason_codes=["port_protected"])
    return reasons


TABLES = {
    PHASE1: TableHooks(PHASE1, kind="object", changeset_step=False, secret_attrs=("psksecret",),
                       child_sections=("ipv4-exclude-range",),
                       render=_render, prechecks=_prechecks, rest_permission="vpngrp",
                       rest_path="vpn.ipsec/phase1-interface", rest_key="name", rest_verified=frozenset({"update"})),
}

# secret_object: the derived interface and the reason code of a foreign reference
DERIVED = {PHASE1: (DERIVED_TABLE, DERIVED_TYPE)}
IN_USE_CODE = {PHASE1: "fortios_derived_object_in_use"}
