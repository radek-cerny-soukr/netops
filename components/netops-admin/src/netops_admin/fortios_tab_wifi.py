"""wireless-controller vap with WPA2 or WPA3 personal credentials from the vault.

A create (secret-create) is an unassigned VAP: no wtp-profile and no override of a wtp names it, so no access point
broadcasts it. FortiOS creates an interface of the same name (type vap-switch, the derived object). ``security``
and the credentials never change (an update refuses them). Undo verifies the identity of the created object by its
ciphertext; when a model or build does not return stable SAE ciphertext, undo refuses the changed object.
"""
from __future__ import annotations

from netops_admin import fortios_secrets
from netops_admin.errors import Rejected
from netops_admin.fortios_tables import TableHooks

VAP = "wireless-controller vap"
ORDER = ("ssid", "security", "pmf", "schedule")
DERIVED_TABLE = "system interface"
DERIVED_TYPE = "vap-switch"
SECRETS = {"wpa2-only-personal": ("passphrase",), "wpa3-sae": ("sae-password",),
           "wpa3-sae-transition": ("passphrase", "sae-password")}


def secret_names(state):
    security = (state or {}).get("security")
    return SECRETS.get(security, ()) if isinstance(security, str) else ()


def render(profile, op, key, assign, remove):
    if op == "create":
        required = {name + "-ref" for name in secret_names(assign)}
        supplied = assign.keys() & {"passphrase-ref", "sae-password-ref"}
        if supplied != required:
            raise Rejected(["security %s requires exactly these vault references: %s"
                            % (assign["security"], ", ".join(sorted(required)))],
                           reason_codes=[fortios_secrets.REF_UNUSABLE])
    return fortios_secrets.render(profile, op, key, assign, remove, ORDER)


def prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if "sae-password" not in secret_names(after):
        return []
    allowed = ("enable",) if after["security"] == "wpa3-sae" else ("enable", "optional")
    if after.get("pmf") not in allowed:
        raise Rejected(["security %s requires pmf %s" % (after["security"], " or ".join(allowed))])
    return []

TABLES = {
    VAP: TableHooks(VAP, kind="object", changeset_step=False, secret_attrs=("passphrase", "sae-password"),
                    render=render, prechecks=prechecks, rest_permission="wifi"),
}

DERIVED = {VAP: (DERIVED_TABLE, DERIVED_TYPE)}
IN_USE_CODE = {VAP: "fortios_derived_object_in_use"}
