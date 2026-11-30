"""system snmp user: an SNMPv3 user auth-priv with both keys from the vault.

A create (secret-create) is ``status disable``; ``auth-pwd`` and ``priv-pwd`` are written only on create from
``auth-pwd-ref`` and ``priv-pwd-ref``. The undo (secret-remove) needs the user disabled and named nowhere else
(secret_object_active). The SNMPv2c community is not offered in 1.0.14: its secret is its plain name without an ENC
form, so the identity of the undo cannot be proved.
"""
from __future__ import annotations

from netops_admin import fortios_secrets
from netops_admin.fortios_tables import TableHooks

SNMP_USER = "system snmp user"
ORDER = ("status", "security-level", "auth-proto", "auth-pwd-ref", "priv-proto", "priv-pwd-ref", "notify-hosts")

TABLES = {
    SNMP_USER: TableHooks(SNMP_USER, kind="object", changeset_step=False, secret_attrs=("auth-pwd", "priv-pwd"),
                          render=fortios_secrets.renderer(ORDER), rest_permission="sysgrp"),
}

DERIVED = {}
IN_USE_CODE = {SNMP_USER: "secret_object_active"}
# an active SNMP user (status enable) is in use: its undo refuses it
ACTIVE = {SNMP_USER: ("status", "enable")}
