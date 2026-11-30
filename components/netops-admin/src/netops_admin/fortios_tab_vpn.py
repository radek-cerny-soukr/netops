"""vpn ipsec phase1-interface: an IKEv2 PSK gateway with its key from the vault.

The only owner of the table (fortios.py reads phase1 only for the Phase 2 selectors and the tunnels). A create is the
operation kind secret-create (secret_object): no safeguard, the object is created inactive (no Phase 2, no route, no
policy on its interface), the readback needs the encrypted key (marks == enc) by both accounts, and its return is the
undo secret-remove. FortiOS creates an interface of the same name with the tunnel (the derived object); a create
refuses an existing one (fortios_derived_object_conflict), the undo removes both or nothing.

``psksecret`` is written only on create from ``psksecret-ref``: a rotation is secret_change_unsupported, a direct
delete secret_object_delete_refused; an update of the other managed attributes runs the ordinary path with the
safeguard, its changes, inverse and expectation never hold psksecret. On 8.0.1+ the registration has no
verified REST pair, so every operation is safeguard_no_rest_inverse.
"""
from __future__ import annotations

from netops_admin import fortios_secrets
from netops_admin.errors import Rejected
from netops_admin.fortios_tables import TableHooks

PHASE1 = "vpn ipsec phase1-interface"
# FortiOS needs the interface and the IKE version before the attributes they enable
ORDER = ("interface", "ike-version", "peertype", "net-device", "remote-gw", "authmethod", "proposal", "dhgrp",
         "comments")
# the object FortiOS derives from a phase1-interface: the tunnel interface of the same name
DERIVED_TABLE = "system interface"
DERIVED_TYPE = "tunnel"


def _prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    from netops_admin import fortios

    reasons = []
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
                       render=fortios_secrets.renderer(ORDER), prechecks=_prechecks, rest_permission="vpngrp"),
}

# secret_object: the derived interface and the reason code of a foreign reference
DERIVED = {PHASE1: (DERIVED_TABLE, DERIVED_TYPE)}
IN_USE_CODE = {PHASE1: "fortios_derived_object_in_use"}
