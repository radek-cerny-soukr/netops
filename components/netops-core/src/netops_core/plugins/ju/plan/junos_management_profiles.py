"""Junos login users, existing AAA server timing and SNMPv3 access and trap targets."""

import base64

import binascii
import re

from . import junos_aaa
from .junos_profile_leaves import NAME, Leaf, Object, refuse, require_impact

LOGIN = "login-user"
RADIUS = "radius-server"
TACACS = "tacplus-server"
SNMP_GROUP = "snmp-v3-user-group"
SNMP_ACCESS = "snmp-v3-access"
SNMP_TARGET = "snmp-v3-target"

# The key is public. This bounded profile accepts one canonical OpenSSH Ed25519 public key without its comment.
PUBLIC_KEY = r"ssh-ed25519 [A-Za-z0-9+/]{68}"
LOGIN_NAME = re.compile(r"[a-z][a-z0-9_-]{0,30}")
OBJECTS = {
    LOGIN: Object("system login user %s", {
        "class": Leaf("class", NAME), "uid": Leaf("uid", r"[0-9]+"),
        "ssh-ed25519": Leaf("authentication ssh-ed25519", PUBLIC_KEY, quoted=True),
    }),
    RADIUS: Object("system radius-server %s", {
        "timeout": Leaf("timeout", r"[0-9]+"), "retry": Leaf("retry", r"[0-9]+"),
    }, preserve=("secret", "port", "accounting-port", "source-address", "routing-instance", "dynamic-request-port")),
    TACACS: Object("system tacplus-server %s", {
        "timeout": Leaf("timeout", r"[0-9]+"),
    }, preserve=("secret", "port", "source-address", "routing-instance", "single-connection")),
    SNMP_GROUP: Object("snmp v3 vacm security-to-group security-model usm security-name %s", {
        "group": Leaf("group", NAME),
    }),
    SNMP_ACCESS: Object("snmp v3 vacm access group %s default-context-prefix security-model usm security-level privacy", {
        "read-view": Leaf("read-view", NAME), "notify-view": Leaf("notify-view", NAME),
    }),
    SNMP_TARGET: Object("snmp v3 target-address %s", {
        "address": Leaf("address"), "tag-list": Leaf("tag-list", NAME),
        "target-parameters": Leaf("target-parameters", NAME),
    }),
}
OBJECTS.update(junos_aaa.make_objects(OBJECTS[RADIUS], OBJECTS[TACACS]))


def _has(snapshot, path):
    return any(row.startswith("set " + path + " ") for row in snapshot.lines)


def valid_public_key(key):
    if not re.fullmatch(PUBLIC_KEY, key):
        return False
    try:
        raw = base64.b64decode(key.split()[1], validate=True)
    except binascii.Error:
        return False
    return len(raw) == 51 and raw.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")


def readonly_user(entry):
    attrs = entry.attributes
    return (not entry.unsupported and attrs.get("class") == "read-only"
            and attrs.get("uid", "").isdecimal() and 100 <= int(attrs["uid"]) <= 64000
            and valid_public_key(attrs.get("ssh-ed25519", "")))


def _private_usm(snapshot, key):
    path = "set snmp v3 usm local-engine user " + key + " "
    managed = [row[len(path):].split()[0] for row in snapshot.lines if row.startswith(path)]
    return (any(word.startswith("authentication-") and word != "authentication-none" for word in managed)
            and any(word.startswith("privacy-") and word != "privacy-none" for word in managed))


def _private_group(snapshot, key):
    prefix = "set snmp v3 vacm access group " + key + " "
    scope = "set " + OBJECTS[SNMP_ACCESS].path(key) + " "
    return all(not row.startswith(prefix) or row.startswith(scope) for row in snapshot.lines)


def prechecks(snapshot, table, key, before, after, protected, impact, undo):
    obj = OBJECTS[table]
    obj.guard_scope(snapshot, key)
    require_impact(key, impact, undo, required=before is not None or table in junos_aaa.TABLES)
    if table in junos_aaa.TABLES:
        junos_aaa.guard(snapshot, table, key, before, after, undo)
    if table == LOGIN:
        if key in {"root", "remote"} or key in (protected or {}).get(LOGIN, ()):
            refuse("the special or protected login user cannot be changed", "port_protected")
        if after is not None:
            if after.get("class") != "read-only" or not valid_public_key(after.get("ssh-ed25519", "")):
                refuse("a read-only class and a canonical OpenSSH Ed25519 public key are required")
            uid = after.get("uid")
            if uid is None or any(row.startswith("set system login user ") and row.endswith(" uid " + uid)
                                  and row.split()[4] != key for row in snapshot.lines):
                refuse("the login user needs a unique explicit UID")
    if table in (RADIUS, TACACS) and not _has(snapshot, obj.path(key) + " secret"):
        refuse("the AAA server must already hold its shared secret")
    if table == SNMP_GROUP and after is not None:
        if not _private_usm(snapshot, key):
            refuse("the SNMPv3 USM user must already have authentication and privacy")
        group = after["group"]
        rule = OBJECTS[SNMP_ACCESS].entries(snapshot.lines).get(group)
        if rule is None or rule.unsupported or not _private_group(snapshot, group):
            refuse("the SNMPv3 VACM group needs a supported privacy access rule")
    if table == SNMP_ACCESS:
        if not _private_group(snapshot, key):
            refuse("the SNMPv3 group has other security levels or contexts")
        if after is None and any(row.startswith("set snmp v3 vacm security-to-group ")
                                 and row.endswith(" group " + key) for row in snapshot.lines):
            refuse("the SNMPv3 VACM group is still referenced")
        for view in (after or {}).values():
            if not _has(snapshot, "snmp view " + view):
                refuse("the SNMPv3 view must already exist")
    if table == SNMP_TARGET and after is not None:
        prefix = "set snmp v3 target-parameters " + after["target-parameters"] + " parameters "
        values = {row[len(prefix):] for row in snapshot.lines if row.startswith(prefix)}
        if not {"message-processing-model v3", "security-model usm", "security-level privacy"} <= values:
            refuse("the SNMPv3 target parameters must use USM with privacy")
        users = [row.split()[-1] for row in values if row.startswith("security-name ")]
        if len(users) != 1 or not _private_usm(snapshot, users[0]):
            refuse("the SNMPv3 target needs an existing USM user with authentication and privacy")
        if not any(row.startswith("set snmp v3 notify ") and row.endswith(" tag " + after["tag-list"])
                   for row in snapshot.lines):
            refuse("the SNMPv3 notification tag must already exist")
    return []
